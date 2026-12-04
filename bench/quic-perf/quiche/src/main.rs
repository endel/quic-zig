// The perf workload (see apps/perf.zig) on quiche. The I/O loop follows
// quiche's own examples/server.rs and apps: mio, one recv_from per datagram,
// and on Linux UDP GSO for sends as apps/src/sendto.rs does.

use std::collections::HashMap;
use std::io::ErrorKind::WouldBlock;
use std::net::SocketAddr;
use std::time::Instant;

use ring::rand::*;

const ALPN: &[u8] = b"perf";
const MAX_UDP: usize = 1452;
const CHUNK: [u8; 64 << 10] = [0x5a; 64 << 10];

fn config() -> quiche::Config {
    let mut c = quiche::Config::new(quiche::PROTOCOL_VERSION).unwrap();
    c.set_application_protos(&[ALPN]).unwrap();
    c.set_max_idle_timeout(30_000);
    c.set_max_recv_udp_payload_size(65527);
    c.set_max_send_udp_payload_size(MAX_UDP);
    c.discover_pmtu(true);
    // quic-zig's defaults, fixed so no implementation autotunes past the others.
    c.set_initial_max_data(16 << 20);
    c.set_max_connection_window(16 << 20);
    c.set_initial_max_stream_data_bidi_local(6 << 20);
    c.set_initial_max_stream_data_bidi_remote(6 << 20);
    c.set_max_stream_window(6 << 20);
    c.set_initial_max_stream_data_uni(1 << 20);
    c.set_initial_max_streams_bidi(100);
    c.set_initial_max_streams_uni(100);
    c.set_disable_active_migration(true);
    c
}

#[cfg(target_os = "linux")]
fn enable_gso(socket: &mio::net::UdpSocket) -> bool {
    use std::os::fd::AsRawFd;
    let seg: libc::c_int = MAX_UDP as libc::c_int;
    unsafe {
        libc::setsockopt(
            socket.as_raw_fd(),
            libc::SOL_UDP,
            libc::UDP_SEGMENT,
            &seg as *const _ as *const libc::c_void,
            std::mem::size_of::<libc::c_int>() as libc::socklen_t,
        ) == 0
    }
}

#[cfg(target_os = "linux")]
fn send_gso(
    socket: &mio::net::UdpSocket, buf: &[u8], to: &SocketAddr, seg: usize,
) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;
    let (addr, addr_len) = match to {
        SocketAddr::V4(a) => {
            let mut s: libc::sockaddr_storage = unsafe { std::mem::zeroed() };
            let sin = &mut s as *mut _ as *mut libc::sockaddr_in;
            unsafe {
                (*sin).sin_family = libc::AF_INET as libc::sa_family_t;
                (*sin).sin_port = a.port().to_be();
                (*sin).sin_addr.s_addr = u32::from_ne_bytes(a.ip().octets());
            }
            (s, std::mem::size_of::<libc::sockaddr_in>())
        },
        SocketAddr::V6(_) => unimplemented!("IPv4 loopback only"),
    };
    let mut iov = libc::iovec {
        iov_base: buf.as_ptr() as *mut libc::c_void,
        iov_len: buf.len(),
    };
    let mut cmsg = [0u8; 32];
    let mut msg: libc::msghdr = unsafe { std::mem::zeroed() };
    msg.msg_name = &addr as *const _ as *mut libc::c_void;
    msg.msg_namelen = addr_len as libc::socklen_t;
    msg.msg_iov = &mut iov;
    msg.msg_iovlen = 1;
    msg.msg_control = cmsg.as_mut_ptr() as *mut libc::c_void;
    msg.msg_controllen = unsafe { libc::CMSG_SPACE(2) } as _;
    unsafe {
        let hdr = libc::CMSG_FIRSTHDR(&msg);
        (*hdr).cmsg_level = libc::SOL_UDP;
        (*hdr).cmsg_type = libc::UDP_SEGMENT;
        (*hdr).cmsg_len = libc::CMSG_LEN(2) as _;
        std::ptr::write_unaligned(libc::CMSG_DATA(hdr) as *mut u16, seg as u16);
        let n = libc::sendmsg(socket.as_raw_fd(), &msg, 0);
        if n < 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(n as usize)
    }
}

struct Io {
    socket: mio::net::UdpSocket,
    gso: bool,
    out: Vec<u8>,
}

impl Io {
    /// Send everything the connection has ready.
    fn flush(&mut self, conn: &mut quiche::Connection) {
        loop {
            // A batch is packets of one size, a shorter one closing it.
            let max_seg = conn.max_send_udp_payload_size();
            let budget = if self.gso {
                conn.send_quantum().min(self.out.len()).min(max_seg * 64)
            } else {
                max_seg
            };
            let mut total = 0;
            let mut seg = 0;
            let mut to = None;
            while total + max_seg <= budget.max(max_seg) {
                match conn.send(&mut self.out[total..total + max_seg]) {
                    Ok((n, info)) => {
                        total += n;
                        to = Some(info.to);
                        if seg == 0 {
                            seg = n;
                        }
                        if n != seg {
                            break;
                        }
                    },
                    Err(quiche::Error::Done) => break,
                    Err(e) => panic!("send failed: {e:?}"),
                }
            }
            let Some(to) = to else { return };
            #[cfg(target_os = "linux")]
            let res = if self.gso && total > seg {
                send_gso(&self.socket, &self.out[..total], &to, seg)
            } else {
                self.socket.send_to(&self.out[..total], to)
            };
            #[cfg(not(target_os = "linux"))]
            let res = self.socket.send_to(&self.out[..total], to);
            match res {
                Ok(_) => {},
                Err(e) if e.kind() == WouldBlock => return,
                Err(e) => panic!("send() failed: {e:?}"),
            }
        }
    }
}

fn new_io(bind: SocketAddr, poll: &mio::Poll) -> Io {
    let mut socket = mio::net::UdpSocket::bind(bind).unwrap();
    poll.registry()
        .register(&mut socket, mio::Token(0), mio::Interest::READABLE)
        .unwrap();
    #[cfg(target_os = "linux")]
    let gso = enable_gso(&socket);
    #[cfg(not(target_os = "linux"))]
    let gso = false;
    Io { socket, gso, out: vec![0; 65535] }
}

#[derive(Default)]
struct Request {
    hdr: [u8; 8],
    have: usize,
    /// Response bytes still to queue, once the request has ended.
    left: Option<u64>,
}

struct Peer {
    conn: quiche::Connection,
    requests: HashMap<u64, Request>,
}

impl Peer {
    fn feed(&mut self, id: u64) {
        let req = self.requests.get_mut(&id).unwrap();
        let Some(mut left) = req.left else { return };
        loop {
            let n = left.min(CHUNK.len() as u64) as usize;
            match self.conn.stream_send(id, &CHUNK[..n], n as u64 == left) {
                Ok(w) => {
                    left -= w as u64;
                    if w < n {
                        break;
                    }
                    if left == 0 {
                        self.requests.remove(&id);
                        return;
                    }
                },
                Err(quiche::Error::Done) => break,
                Err(_) => {
                    self.requests.remove(&id);
                    return;
                },
            }
        }
        req.left = Some(left);
    }
}

fn serve(addr: SocketAddr, cert: &str, key: &str) {
    let mut poll = mio::Poll::new().unwrap();
    let mut events = mio::Events::with_capacity(1024);
    let mut io = new_io(addr, &poll);
    let mut config = config();
    config.load_cert_chain_from_pem_file(cert).unwrap();
    config.load_priv_key_from_pem_file(key).unwrap();

    let seed = ring::hmac::Key::generate(ring::hmac::HMAC_SHA256, &SystemRandom::new()).unwrap();
    let mut peers: HashMap<quiche::ConnectionId<'static>, Peer> = HashMap::new();
    let mut buf = vec![0; 65535];
    eprintln!("listening on {addr}");

    loop {
        let timeout = peers.values().filter_map(|p| p.conn.timeout()).min();
        match poll.poll(&mut events, timeout) {
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            r => r.unwrap(),
        }
        if events.is_empty() {
            peers.values_mut().for_each(|p| p.conn.on_timeout());
        }
        loop {
            let (len, from) = match io.socket.recv_from(&mut buf) {
                Ok(v) => v,
                Err(e) if e.kind() == WouldBlock => break,
                Err(e) => panic!("recv() failed: {e:?}"),
            };
            let Ok(hdr) = quiche::Header::from_slice(&mut buf[..len], quiche::MAX_CONN_ID_LEN) else {
                continue;
            };
            let derived = ring::hmac::sign(&seed, &hdr.dcid);
            let derived: quiche::ConnectionId<'static> =
                derived.as_ref()[..quiche::MAX_CONN_ID_LEN].to_vec().into();
            let key = if peers.contains_key(&hdr.dcid) {
                hdr.dcid.clone().into_owned()
            } else {
                if !peers.contains_key(&derived) {
                    if hdr.ty != quiche::Type::Initial {
                        continue;
                    }
                    let conn = quiche::accept(&derived, None, addr, from, &mut config).unwrap();
                    peers.insert(derived.clone(), Peer { conn, requests: HashMap::new() });
                }
                derived
            };
            let peer = peers.get_mut(&key).unwrap();
            if peer.conn.recv(&mut buf[..len], quiche::RecvInfo { to: addr, from }).is_err() {
                continue;
            }
            if !peer.conn.is_established() {
                continue;
            }
            let readable: Vec<u64> = peer.conn.readable().collect();
            for id in readable {
                loop {
                    match peer.conn.stream_recv(id, &mut buf) {
                        Ok((n, fin)) => {
                            let req = peer.requests.entry(id).or_default();
                            let take = (8 - req.have).min(n);
                            req.hdr[req.have..req.have + take].copy_from_slice(&buf[..take]);
                            req.have += take;
                            if fin {
                                req.left = Some(if req.have == 8 { u64::from_be_bytes(req.hdr) } else { 0 });
                                peer.feed(id);
                                break;
                            }
                        },
                        Err(_) => break,
                    }
                }
            }
            let writable: Vec<u64> = peer.conn.writable().collect();
            for id in writable {
                if peer.requests.contains_key(&id) {
                    peer.feed(id);
                }
            }
        }
        for peer in peers.values_mut() {
            io.flush(&mut peer.conn);
        }
        peers.retain(|_, p| {
            if p.conn.is_closed() && (p.conn.is_timed_out() || p.conn.local_error().is_some()) {
                eprintln!(
                    "closed: timed_out={} local={:?} peer={:?} {:?}",
                    p.conn.is_timed_out(),
                    p.conn.local_error(),
                    p.conn.peer_error(),
                    p.conn.stats()
                );
            }
            !p.conn.is_closed()
        });
    }
}

struct Opts {
    workload: String,
    mb: u64,
    count: usize,
    resp: u64,
    dump: Option<String>,
}

// The wildcard address, as quiche's own client app, quic-go's Dial and
// quic-zig's client bind: on macOS it costs more than a loopback bind.
const CLIENT_BIND: &str = "0.0.0.0:0";

/// One connection from socket to established, in nanoseconds.
fn handshake_once(addr: SocketAddr, config: &mut quiche::Config) -> u64 {
    let t0 = Instant::now();
    let mut poll = mio::Poll::new().unwrap();
    let mut events = mio::Events::with_capacity(64);
    let mut io = new_io(CLIENT_BIND.parse().unwrap(), &poll);
    let local = io.socket.local_addr().unwrap();
    let mut scid = [0; quiche::MAX_CONN_ID_LEN];
    SystemRandom::new().fill(&mut scid).unwrap();
    let scid = quiche::ConnectionId::from_ref(&scid);
    let mut conn = quiche::connect(Some("localhost"), &scid, local, addr, config).unwrap();
    let mut buf = vec![0; 65535];
    io.flush(&mut conn);
    while !conn.is_established() {
        poll.poll(&mut events, conn.timeout()).unwrap();
        if events.is_empty() {
            conn.on_timeout();
        }
        loop {
            let (len, from) = match io.socket.recv_from(&mut buf) {
                Ok(v) => v,
                Err(e) if e.kind() == WouldBlock => break,
                Err(e) => panic!("recv() failed: {e:?}"),
            };
            let _ = conn.recv(&mut buf[..len], quiche::RecvInfo { to: local, from });
        }
        if conn.is_closed() {
            panic!("connection ended before the handshake did");
        }
        io.flush(&mut conn);
    }
    let ns = t0.elapsed().as_nanos() as u64;
    conn.close(true, 0, b"").ok();
    io.flush(&mut conn);
    ns
}

fn report(workload: &str, samples: &mut Vec<u64>, secs: f64, hs_us: u128) {
    samples.sort();
    let n = samples.len() as f64;
    let sum: u64 = samples.iter().sum();
    let p = |q: f64| samples[((samples.len() - 1) as f64 * q) as usize] as f64 / 1000.0;
    println!(
        "{{\"impl\":\"quiche\",\"workload\":\"{}\",\"count\":{},\"rps\":{:.0},\"mean_us\":{:.1},\"p50_us\":{:.1},\"p90_us\":{:.1},\"p99_us\":{:.1},\"handshake_us\":{}}}",
        workload, samples.len(), n / secs, sum as f64 / n / 1000.0, p(0.5), p(0.9), p(0.99), hs_us
    );
}

fn client(addr: SocketAddr, o: Opts) {
    let mut poll = mio::Poll::new().unwrap();
    let mut events = mio::Events::with_capacity(1024);
    let mut config = config();
    config.verify_peer(false);
    if o.workload == "handshake" {
        let mut samples: Vec<u64> = (0..o.count).map(|_| handshake_once(addr, &mut config)).collect();
        let secs = samples.iter().sum::<u64>() as f64 / 1e9;
        return report("handshake", &mut samples, secs, 0);
    }
    // The clock starts with the socket, as quic-go's Dial and quic-zig's
    // Client.init do; the TLS context is reusable and stays outside.
    let t0 = Instant::now();
    let mut io = new_io(CLIENT_BIND.parse().unwrap(), &poll);
    let local = io.socket.local_addr().unwrap();

    let mut scid = [0; quiche::MAX_CONN_ID_LEN];
    SystemRandom::new().fill(&mut scid).unwrap();
    let scid = quiche::ConnectionId::from_ref(&scid);
    let mut conn = quiche::connect(Some("localhost"), &scid, local, addr, &mut config).unwrap();
    io.flush(&mut conn);

    let bytes = o.mb << 20;
    let (want, upload) = match o.workload.as_str() {
        "download" => (bytes, 0),
        "upload" => (0, bytes),
        "rr" => (o.resp, 0),
        _ => panic!("--workload download|upload|rr|handshake"),
    };
    let rounds = if o.workload == "rr" { o.count } else { 1 };
    let mut samples: Vec<u64> = Vec::with_capacity(rounds);
    let mut buf = vec![0; 65535];
    let mut hs_us = 0;
    let mut first = Instant::now();
    let mut start = first;
    let mut next_id = 0;
    // The request in flight: its stream, header sent, upload left, bytes back.
    let mut cur: Option<(u64, bool, u64, u64)> = None;

    'outer: loop {
        poll.poll(&mut events, conn.timeout()).unwrap();
        if events.is_empty() {
            conn.on_timeout();
        }
        loop {
            let (len, from) = match io.socket.recv_from(&mut buf) {
                Ok(v) => v,
                Err(e) if e.kind() == WouldBlock => break,
                Err(e) => panic!("recv() failed: {e:?}"),
            };
            let _ = conn.recv(&mut buf[..len], quiche::RecvInfo { to: local, from });
        }
        if conn.is_closed() {
            panic!("connection ended before the workload did");
        }
        if conn.is_established() {
            if hs_us == 0 {
                hs_us = t0.elapsed().as_micros().max(1);
                first = Instant::now();
            }
            loop {
                if cur.is_none() {
                    if conn.peer_streams_left_bidi() == 0 {
                        break;
                    }
                    start = Instant::now();
                    cur = Some((next_id, false, upload, 0));
                    next_id += 4;
                }
                let (id, hdr_sent, left, got) = cur.as_mut().unwrap();
                if !*hdr_sent {
                    conn.stream_send(*id, &want.to_be_bytes(), upload == 0).unwrap();
                    *hdr_sent = true;
                }
                while *left > 0 {
                    let n = (*left).min(CHUNK.len() as u64) as usize;
                    match conn.stream_send(*id, &CHUNK[..n], n as u64 == *left) {
                        Ok(w) => {
                            *left -= w as u64;
                            if w < n {
                                break;
                            }
                        },
                        Err(quiche::Error::Done) => break,
                        Err(e) => panic!("stream_send: {e:?}"),
                    }
                }
                let mut done = false;
                loop {
                    match conn.stream_recv(*id, &mut buf) {
                        Ok((n, fin)) => {
                            *got += n as u64;
                            if fin {
                                done = true;
                                break;
                            }
                        },
                        Err(_) => break,
                    }
                }
                if !done {
                    break;
                }
                if *got != want {
                    panic!("got {got} of {want} bytes");
                }
                samples.push(start.elapsed().as_nanos() as u64);
                cur = None;
                if samples.len() == rounds {
                    break 'outer;
                }
            }
        }
        io.flush(&mut conn);
    }
    let secs = first.elapsed().as_secs_f64();
    conn.close(true, 0, b"").ok();
    io.flush(&mut conn);

    if o.workload == "rr" {
        if let Some(path) = &o.dump {
            let text: String = samples.iter().map(|v| format!("{v}\n")).collect();
            std::fs::write(path, text).unwrap();
        }
        report("rr", &mut samples, secs, hs_us);
    } else {
        println!(
            "{{\"impl\":\"quiche\",\"workload\":\"{}\",\"mb\":{},\"secs\":{:.4},\"mbps\":{:.1},\"handshake_us\":{}}}",
            o.workload, o.mb, secs, bytes as f64 * 8.0 / 1e6 / secs, hs_us
        );
    }
}

fn main() {
    let mut args = std::env::args().skip(1);
    let role = args.next().expect("perf server|client");
    let mut host = "127.0.0.1".to_string();
    let mut port = 4433u16;
    let mut cert = "interop/certs/server.crt".to_string();
    let mut key = "interop/certs/server.key".to_string();
    let mut o = Opts { workload: "download".into(), mb: 256, count: 10_000, resp: 64, dump: None };
    while let Some(a) = args.next() {
        let v = args.next().unwrap_or_else(|| panic!("{a} needs a value"));
        match a.as_str() {
            "--addr" => host = v,
            "--port" => port = v.parse().unwrap(),
            "--cert" => cert = v,
            "--key" => key = v,
            "--workload" => o.workload = v,
            "--mb" => o.mb = v.parse().unwrap(),
            "--count" => o.count = v.parse().unwrap(),
            "--resp" => o.resp = v.parse().unwrap(),
            "--dump" => o.dump = Some(v),
            _ => panic!("unknown option {a}"),
        }
    }
    let addr: SocketAddr = format!("{host}:{port}").parse().unwrap();
    match role.as_str() {
        "server" => serve(addr, &cert, &key),
        "client" => client(addr, o),
        _ => panic!("perf server|client"),
    }
}
