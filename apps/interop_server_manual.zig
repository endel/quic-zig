// QUIC Interop Runner - Server Endpoint
//
// Reads environment variables set by the interop runner:
//   TESTCASE    - which test to run (handshake, transfer, retry, etc.)
//   SSLKEYLOGFILE - path to write TLS key log
//   QLOGDIR     - path to write qlog files (.sqlog JSON-SEQ format)
//
// Serves files from /www/ using HTTP/0.9 (hq-interop) or HTTP/3.
// Listens on 0.0.0.0:443.
// Loads certs from /certs/cert.pem and /certs/priv.key.

const std = @import("std");
const posix = std.posix;
const assert = std.debug.assert;

const lib = @import("quic");
const sys = lib.sys;
const net = lib.sockaddr;
const connection = lib.connection;
const connection_manager = lib.connection_manager;
const quic_crypto = lib.crypto;
const tls13 = lib.tls13;
const ecn_socket = lib.ecn_socket;
const h3 = lib.h3;
const h0 = lib.h0;
const qpack = lib.qpack;
const transport_params = lib.transport_params;

const MAX_DATAGRAM_SIZE: usize = 1500;

comptime {
    assert(MAX_DATAGRAM_SIZE >= 1200); // an Initial datagram is padded to 1200 bytes
}

const TestCase = enum {
    handshake,
    transfer,
    multiconnect,
    retry,
    resumption,
    zerortt,
    http3,
    keyupdate,
    ecn,
    connectionmigration,
    chacha20,
    v2,
    unsupported,
};

fn parseTestCase(name: []const u8) TestCase {
    if (std.mem.eql(u8, name, "handshake")) return .handshake;
    if (std.mem.eql(u8, name, "transfer")) return .transfer;
    if (std.mem.eql(u8, name, "multiconnect")) return .multiconnect;
    if (std.mem.eql(u8, name, "retry")) return .retry;
    if (std.mem.eql(u8, name, "resumption")) return .resumption;
    if (std.mem.eql(u8, name, "zerortt")) return .zerortt;
    if (std.mem.eql(u8, name, "http3")) return .http3;
    if (std.mem.eql(u8, name, "keyupdate")) return .keyupdate;
    if (std.mem.eql(u8, name, "ecn")) return .ecn;
    if (std.mem.eql(u8, name, "connectionmigration")) return .connectionmigration;
    if (std.mem.eql(u8, name, "chacha20")) return .chacha20;
    if (std.mem.eql(u8, name, "v2")) return .v2;
    return .unsupported;
}

// One QPACK decode buffer for every connection this process serves: the
// header slices it hands back live only until the next decode.
var qpack_scratch: [qpack.SCRATCH_SIZE]u8 = undefined;

pub fn main() !void {
    // A server outlives its streams, so it needs an allocator that reuses what
    // they give back — an arena would grow for as long as the process runs.
    const alloc = std.heap.smp_allocator;

    // Read environment variables
    const testcase_str = sys.getenv("TESTCASE") orelse "handshake";
    const testcase = parseTestCase(testcase_str);
    const sslkeylogfile_path = sys.getenv("SSLKEYLOGFILE");
    const qlog_dir = sys.getenv("QLOGDIR");
    const www_dir = sys.getenv("WWW") orelse "/www";
    const certs_dir = sys.getenv("CERTS") orelse "/certs";
    const port_str = sys.getenv("PORT") orelse "443";

    std.log.info("interop server: testcase={s}", .{testcase_str});

    if (testcase == .unsupported) {
        std.log.err("unsupported test case: {s}", .{testcase_str});
        std.process.exit(127);
    }

    // Open SSLKEYLOGFILE if requested
    const keylog_file: ?sys.File = if (sslkeylogfile_path) |path|
        sys.createFile(path) catch null // the key log is optional
    else
        null;
    defer if (keylog_file) |f| f.close();

    const use_h3 = (testcase == .http3);
    const alpn = try alloc.alloc([]const u8, 1);
    alpn[0] = if (use_h3) "h3" else "hq-interop";

    var key_der_buf: [4096]u8 = undefined;
    var tls_config = try mainLoadTlsConfig(alloc, certs_dir, &key_der_buf);
    tls_config.alpn = alpn;
    tls_config.keylog_file = keylog_file;
    tls_config.cipher_suite_only = if (testcase == .chacha20) .chacha20_poly1305_sha256 else null;

    const listen_port: u16 = std.fmt.parseInt(u16, port_str, 10) catch 443;
    try mainServe(alloc, testcase, tls_config, listen_port, qlog_dir, www_dir);
}

/// Binds the socket and serves on it until the process is killed.
fn mainServe(
    alloc: std.mem.Allocator,
    testcase: TestCase,
    tls_config: tls13.TlsConfig,
    listen_port: u16,
    qlog_dir: ?[]const u8,
    www_dir: []const u8,
) !void {
    assert(tls_config.alpn.len == 1);
    var retry_token_key: [16]u8 = undefined;
    sys.randomBytes(&retry_token_key);

    var static_reset_key: [16]u8 = undefined;
    sys.randomBytes(&static_reset_key);

    const sockfd, const local_addr = try mainBindSocket(listen_port);
    defer sys.close(sockfd);
    ecn_socket.enableEcnRecv(sockfd) catch {}; // ECN is optional
    std.log.info("interop server listening on [::]:{d} (ALPN={s})", .{ listen_port, tls_config.alpn[0] });

    // Build preferred_address for connectionmigration test case
    var preferred_addr: ?transport_params.PreferredAddress = null;
    if (testcase == .connectionmigration) {
        preferred_addr = mainPreferredAddress(static_reset_key, listen_port);
    }

    var conn_mgr = connection_manager.ConnectionManager.init(
        alloc,
        tls_config,
        .{
            .token_key = retry_token_key,
            .enable_v2 = (testcase == .v2),
            .disable_pmtud = true,
            .preferred_address = preferred_addr,
            .qlog_dir = qlog_dir,
        },
        retry_token_key,
        static_reset_key,
    );
    conn_mgr.require_retry = (testcase == .retry);
    defer conn_mgr.deinit();

    // Track H0 connections per entry (keyed by conn pointer)
    var h0_conns = std.AutoHashMap(usize, *h0.H0Connection).init(alloc);
    defer h0_conns.deinit();

    const srv: Serving = .{
        .alloc = alloc,
        .sockfd = sockfd,
        .local_addr = local_addr,
        .conn_mgr = &conn_mgr,
        .h0_conns = &h0_conns,
        .use_h3 = (testcase == .http3),
        .www_dir = www_dir,
    };

    // Serves until the process is killed.
    while (true) {
        const packets_received = mainRecvPackets(&srv);

        // Per-connection processing
        var i: usize = 0;
        while (i < conn_mgr.entries.items.len) {
            if (mainServeEntry(&srv, conn_mgr.entries.items[i])) i += 1;
        }

        // Only sleep when idle (no packets received and no sends happened)
        if (packets_received == 0) sys.sleepNs(200 * std.time.ns_per_us);
    }
}

/// What the serving loop's steps share.
const Serving = struct {
    alloc: std.mem.Allocator,
    sockfd: posix.fd_t,
    local_addr: net.Address,
    conn_mgr: *connection_manager.ConnectionManager,
    h0_conns: *std.AutoHashMap(usize, *h0.H0Connection),
    use_h3: bool,
    www_dir: []const u8,
};

/// Loads cert.pem and priv.key from `certs_dir` into a server TLS config with
/// a fresh ticket key. The private key bytes live in `key_der_buf`.
fn mainLoadTlsConfig(
    alloc: std.mem.Allocator,
    certs_dir: []const u8,
    key_der_buf: *[4096]u8,
) !tls13.TlsConfig {
    // Load certificates
    var cert_path_buf: [256]u8 = undefined;
    const cert_path = std.fmt.bufPrint(&cert_path_buf, "{s}/cert.pem", .{certs_dir}) catch "/certs/cert.pem";
    var key_path_buf: [256]u8 = undefined;
    const key_path = std.fmt.bufPrint(&key_path_buf, "{s}/priv.key", .{certs_dir}) catch "/certs/priv.key";

    const cert_pem = loadFile(alloc, cert_path) catch |err| {
        std.log.err("failed to load {s}: {any}", .{ cert_path, err });
        return err;
    };
    const key_pem = loadFile(alloc, key_path) catch |err| {
        std.log.err("failed to load {s}: {any}", .{ key_path, err });
        return err;
    };

    const cert_chain = try tls13.parsePemCertChain(alloc, cert_pem);
    std.log.info("loaded {d} certificate(s)", .{cert_chain.len});

    const key_der = try tls13.parsePemPrivateKey(key_pem, key_der_buf);
    const ec_private_key = try tls13.extractEcPrivateKey(key_der);

    var ticket_key: [16]u8 = undefined;
    sys.randomBytes(&ticket_key);

    return .{
        .cert_chain_der = cert_chain,
        .private_key_bytes = ec_private_key,
        .alpn = &.{},
        .ticket_key = ticket_key,
    };
}

fn mainBindSocket(listen_port: u16) !struct { posix.fd_t, net.Address } {
    // Create UDP socket (dual-stack: try IPv6 first, fall back to IPv4)
    for ([_]net.Address{
        try net.Address.parseIp6("::", listen_port),
        try net.Address.parseIp4("0.0.0.0", listen_port),
    }) |addr| {
        const fd = sys.udpSocket(addr.any.family, .{}) catch continue;
        sys.bind(fd, &addr.any, addr.getOsSockLen()) catch {
            sys.close(fd);
            continue;
        };
        return .{ fd, addr };
    }
    return error.BindFailed;
}

/// The preferred_address to advertise on `listen_port`, or null when this
/// host has no usable address.
fn mainPreferredAddress(
    static_reset_key: [16]u8,
    listen_port: u16,
) ?transport_params.PreferredAddress {
    const addrs = getServerAddresses();
    if (addrs.ipv4 == null and addrs.ipv6 == null) {
        std.log.warn("connectionmigration: could not determine server addresses for preferred_address", .{});
        return null;
    }
    var pref = transport_params.PreferredAddress{};
    if (addrs.ipv4) |v4| {
        pref.ipv4_addr = v4;
        pref.ipv4_port = listen_port;
    }
    if (addrs.ipv6) |v6| {
        pref.ipv6_addr = v6;
        pref.ipv6_port = listen_port;
    }
    // Generate a CID for the preferred address
    pref.cid_len = 8;
    sys.randomBytes(pref.cid_buf[0..8]);
    // Generate stateless reset token for this CID
    const stateless_reset = lib.stateless_reset;
    pref.stateless_reset_token = stateless_reset.computeToken(static_reset_key, pref.cid_buf[0..8]);
    std.log.info("connectionmigration: preferred_address ipv4={any} ipv6={any} cid_len={d}", .{
        addrs.ipv4, addrs.ipv6, pref.cid_len,
    });
    return pref;
}

/// Read loop: process all available UDP packets. Returns how many there were.
fn mainRecvPackets(srv: *const Serving) usize {
    const sockfd = srv.sockfd;
    var out: [MAX_DATAGRAM_SIZE]u8 = undefined;
    var packets_received: usize = 0;
    // Ends when the socket has nothing more to read.
    while (true) {
        var bytes: [MAX_DATAGRAM_SIZE]u8 = undefined;
        const recv_result = ecn_socket.recvmsgEcn(sockfd, &bytes) catch |err| {
            if (err == error.WouldBlock) break;
            std.log.err("recvmsg error: {any}", .{err});
            break;
        };
        packets_received += 1;
        const remote_addr = recv_result.from_addr;

        switch (srv.conn_mgr.recvDatagram(bytes[0..recv_result.bytes_read], remote_addr, connection.sockaddrToStorage(&srv.local_addr.any), recv_result.ecn, &out)) {
            .processed => |entry| {
                // Send response packets
                const bytes_written = entry.conn.send(&out) catch continue;
                if (bytes_written > 0) {
                    // ECN is optional
                    ecn_socket.setEcnMark(sockfd, entry.conn.getEcnMark()) catch {};
                    const send_addr = entry.conn.peerAddress();
                    // a failed sendto is a lost packet
                    _ = sys.sendto(sockfd, out[0..bytes_written], 0, @ptrCast(send_addr), connection.sockaddrLen(send_addr)) catch {};
                }
            },
            .send_response => |data| {
                // a failed sendto is a lost packet
                _ = sys.sendto(sockfd, data, 0, @ptrCast(&remote_addr), recv_result.addr_len) catch {};
            },
            .dropped, .foreign => {},
        }
    }
    return packets_received;
}

/// One pass over a connection. Returns false when the entry was removed from
/// the manager, so the caller's index already names the next one.
fn mainServeEntry(srv: *const Serving, entry: *connection_manager.ConnEntry) bool {
    const conn = entry.conn;
    const conn_key = @intFromPtr(conn);

    if (conn.isEstablished() and !entry.h3_initialized) {
        if (!mainServeEntryInit(srv, entry)) return true;
        entry.h3_initialized = true;
        std.log.info("connection established (total: {d})", .{srv.conn_mgr.connectionCount()});
    }

    // Poll for protocol events
    if (srv.use_h3) {
        if (entry.h3_conn != null) {
            pollH3Server(entry.h3_conn.?, srv.alloc, srv.www_dir);
        }
    } else {
        if (srv.h0_conns.get(conn_key)) |h0c| {
            pollH0Server(h0c, srv.www_dir);
        }
    }

    // Reclaim the streams that finished during this poll, in the same
    // order the event loop does: protocol layer first, QUIC last.
    if (entry.h3_conn) |h3c| h3c.drainDisposalQueue();
    conn.streams.drainDisposalQueue();

    // Timeouts + close check
    if (!srv.conn_mgr.tickEntry(entry)) {
        _ = srv.h0_conns.remove(conn_key);
        return false;
    }

    // Burst send — drain queued data up to congestion/pacer limits
    var out: [MAX_DATAGRAM_SIZE]u8 = undefined;
    var send_count: u32 = 0;
    while (send_count < 100) : (send_count += 1) {
        const bytes_written = conn.send(&out) catch break;
        if (bytes_written == 0) break;
        assert(bytes_written <= out.len);
        ecn_socket.setEcnMark(srv.sockfd, conn.getEcnMark()) catch {}; // ECN is optional
        const send_addr = conn.peerAddress();
        // a failed sendto is a lost packet
        _ = sys.sendto(srv.sockfd, out[0..bytes_written], 0, @ptrCast(send_addr), connection.sockaddrLen(send_addr)) catch {};
    }
    return true;
}

/// Attaches the protocol layer to a newly established connection. Returns
/// false when it could not, leaving the entry to be retried on a later pass.
fn mainServeEntryInit(srv: *const Serving, entry: *connection_manager.ConnEntry) bool {
    const conn = entry.conn;
    if (srv.use_h3) {
        // HTTP/3 mode
        const h3c = srv.alloc.create(h3.H3Connection) catch return false;
        h3c.* = h3.H3Connection.init(srv.alloc, conn, true);
        h3c.qpack_scratch = &qpack_scratch;
        entry.h3_conn = h3c;
        h3c.initConnection() catch |err| {
            std.log.err("H3 init error: {any}", .{err});
            return false;
        };
    } else {
        // HTTP/0.9 mode
        const h0c = srv.alloc.create(h0.H0Connection) catch return false;
        h0c.* = h0.H0Connection.init(srv.alloc, conn, true);
        srv.h0_conns.put(@intFromPtr(conn), h0c) catch {};
    }
    return true;
}

fn pollH3Server(h3c: *h3.H3Connection, alloc: std.mem.Allocator, www_dir: []const u8) void {
    while (h3c.poll() catch null) |event| {
        switch (event) {
            .headers => |hdr| {
                var path: []const u8 = "/";
                for (hdr.headers) |h_item| {
                    if (std.mem.eql(u8, h_item.name, ":path")) path = h_item.value;
                }

                // Read file and send response
                const file_data = readFileFromWww(alloc, www_dir, path) catch {
                    // Send 404
                    const resp_headers = [_]qpack.Header{
                        .{ .name = ":status", .value = "404" },
                    };
                    // no way to answer
                    h3c.sendResponse(hdr.stream_id, &resp_headers, "Not Found\n") catch {};
                    continue;
                };
                defer alloc.free(file_data);

                const resp_headers = [_]qpack.Header{
                    .{ .name = ":status", .value = "200" },
                };
                // no way to answer
                h3c.sendResponse(hdr.stream_id, &resp_headers, file_data) catch {};
            },
            .data => {
                // Drain body to clear pending state
                var sink: [4096]u8 = undefined;
                while (h3c.recvBody(&sink) > 0) {}
            },
            .settings, .finished, .goaway, .connect_request, .shutdown_complete, .request_cancelled, .writable => {},
        }
    }
}

fn pollH0Server(h0c: *h0.H0Connection, www_dir: []const u8) void {
    while (h0c.poll() catch null) |event| {
        switch (event) {
            .request => |req| {
                std.log.info("H0: request for {s} on stream {d}", .{ req.path, req.stream_id });
                h0c.serveFile(req.stream_id, www_dir, req.path) catch |err| {
                    std.log.err("H0: serveFile error: {any}", .{err});
                };
            },
            .data, .finished => {},
        }
    }
}

fn readFileFromWww(alloc: std.mem.Allocator, www_dir: []const u8, path: []const u8) ![]u8 {
    var full_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const full_path = lib.h0.resolvePath(&full_path_buf, www_dir, path) orelse return error.BadPathName;
    return sys.readFileAlloc(alloc, full_path, 10 * 1024 * 1024);
}

fn loadFile(alloc: std.mem.Allocator, path: []const u8) ![]u8 {
    return sys.readFileAlloc(alloc, path, 65536);
}

/// Discover the server's non-loopback IPv4 and IPv6 addresses from network interfaces.
/// Uses C getifaddrs() which works on Linux (Docker containers). Elsewhere it
/// finds nothing: getifaddrs is POSIX, and the interop runner never runs this
/// on Windows.
fn getServerAddresses() struct { ipv4: ?[4]u8, ipv6: ?[16]u8 } {
    if (@import("builtin").os.tag == .windows) return .{ .ipv4 = null, .ipv6 = null };

    const IfAddrs = extern struct {
        ifa_next: ?*@This(),
        ifa_name: [*:0]const u8,
        ifa_flags: c_uint,
        ifa_addr: ?*posix.sockaddr.storage,
        ifa_netmask: ?*posix.sockaddr.storage,
        ifa_ifu: ?*posix.sockaddr.storage,
        ifa_data: ?*anyopaque,
    };

    const getifaddrs_c = struct {
        extern "c" fn getifaddrs(ifap: *?*IfAddrs) c_int;
        extern "c" fn freeifaddrs(ifa: *IfAddrs) void;
    };

    var ifap: ?*IfAddrs = null;
    if (getifaddrs_c.getifaddrs(&ifap) != 0) return .{ .ipv4 = null, .ipv6 = null };
    defer if (ifap) |p| getifaddrs_c.freeifaddrs(p);

    var ipv4: ?[4]u8 = null;
    var ipv6: ?[16]u8 = null;

    var ifa = ifap;
    while (ifa) |a| {
        defer ifa = a.ifa_next;
        const addr = a.ifa_addr orelse continue;
        if (addr.family == posix.AF.INET) {
            const in_addr: *const posix.sockaddr.in = @ptrCast(@alignCast(addr));
            const bytes: [4]u8 = @bitCast(in_addr.addr);
            if (bytes[0] != 127) { // skip loopback
                ipv4 = bytes;
            }
        } else if (addr.family == posix.AF.INET6) {
            const in6_addr: *const posix.sockaddr.in6 = @ptrCast(@alignCast(addr));
            // Skip loopback (::1) and link-local (fe80::)
            if (in6_addr.addr[0] == 0 and in6_addr.addr[1] == 0 and
                in6_addr.addr[2] == 0 and in6_addr.addr[3] == 0 and
                in6_addr.addr[4] == 0 and in6_addr.addr[5] == 0 and
                in6_addr.addr[6] == 0 and in6_addr.addr[7] == 0 and
                in6_addr.addr[8] == 0 and in6_addr.addr[9] == 0 and
                in6_addr.addr[10] == 0 and in6_addr.addr[11] == 0 and
                in6_addr.addr[12] == 0 and in6_addr.addr[13] == 0 and
                in6_addr.addr[14] == 0)
            {
                continue; // ::0 or ::1
            }
            if (in6_addr.addr[0] == 0xfe and (in6_addr.addr[1] & 0xc0) == 0x80) {
                continue; // link-local fe80::
            }
            ipv6 = in6_addr.addr;
        }
    }

    return .{ .ipv4 = ipv4, .ipv6 = ipv6 };
}
