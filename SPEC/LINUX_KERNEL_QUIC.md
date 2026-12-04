# Linux in-kernel QUIC (`IPPROTO_QUIC`)

Status: **experimental groundwork**. Our TLS 1.3 can run a handshake over a
kernel QUIC socket; nothing above the handshake (HTTP/3, WebTransport, MoQ)
runs over one yet.

## What the kernel has

net-next merged the first half of Xin Long's series on 30 Nov 2026
([02e8a63b4685](https://git.kernel.org/pub/scm/linux/kernel/git/netdev/net-next.git/commit/?id=02e8a63b4685a4321c60d562edabecc097f4a0d9)):
the `IPPROTO_QUIC` (261) and `SOL_QUIC` (288) numbers, the userspace header
`include/uapi/linux/quic.h`, the socket skeleton and the internal
subcomponents (streams, connection IDs, paths, congestion control, packet
number spaces, crypto, timers, packet builder and parser). It is `CONFIG_IP_QUIC`,
off by default and labelled experimental.

Not merged yet: frames, the send and receive queues, and every socket call
that matters (`sendmsg`, `recvmsg`, `accept`, `connect`, the socket options).
In that tree `setsockopt` and `getsockopt` return `EOPNOTSUPP`. The whole
thing exists out of tree as a module, [lxin/quic](https://github.com/lxin/quic),
whose header matches the merged one (it adds `QUIC_CONG_ALG_CUBIC`). That
module is what the code here was run against.

The socket API follows
[draft-lxin-quic-socket-apis](https://datatracker.ietf.org/doc/html/draft-lxin-quic-socket-apis).

## Who does what

The kernel runs the transport: packets, loss recovery, congestion control,
streams, flow control, connection IDs, migration, Retry. It has no TLS.
Userspace owns the handshake and hands the results over:

| Step | Call |
|------|------|
| Our transport parameters, as the kernel encoded them | `getsockopt(TRANSPORT_PARAM_EXT)`, sent verbatim in ClientHello / EncryptedExtensions |
| The peer's transport parameters, as received | `setsockopt(TRANSPORT_PARAM_EXT)` |
| TLS handshake messages, each way | `sendmsg` / `recvmsg` with a `QUIC_HANDSHAKE_INFO` control message naming the encryption level |
| Handshake and 1-RTT traffic secrets, each direction | `setsockopt(CRYPTO_SECRET)`; the kernel derives the keys, and Initial keys on its own |

After that, streams and datagrams are `sendmsg` / `recvmsg` with a
`QUIC_STREAM_INFO` control message or the `MSG_QUIC_DATAGRAM` flag.

So of this library, a kernel connection would use `quic/tls13.zig` and
everything from HTTP/3 up, and none of `quic/connection.zig`, the packet
packer, the ACK handler or the congestion controller.

## What is here

- `src/sys/linux_quic.zig`: the ABI (constants, structs with their sizes
  asserted at compile time) and the syscalls: `open`, `available`, `setOpt`,
  `getOpt`, `connect`, `accept`, `sendHandshake`, `sendStream`,
  `sendDatagram`, `recv`, `openStream`. Off Linux they return
  `error.ProtocolNotSupported`.
- `src/quic/kernel.zig` (`quic.kernel_quic`): `Handshake`, which drives a
  `Tls13Handshake` over such a socket, blocking or not.
- `Tls13Handshake.setRawTransportParams` and `peer_tp_sink`: transport
  parameters pass through TLS as opaque bytes, so a parameter we do not know
  still reaches the kernel.
- `apps/kernel_quic_echo.zig` (`zig build kernel-quic-echo`): a loopback
  check, exit 77 where the kernel has no QUIC.

Two rules the kernel imposes, both covered by tests in `kernel.zig`:

- **The 1-RTT receive secret goes in last.** With both 1-RTT secrets in,
  the kernel takes the handshake as finished: a server discards its
  Handshake keys and sends HANDSHAKE_DONE. Our TLS reports both 1-RTT
  secrets together, before the last Finished has crossed, so `Handshake`
  installs the send one then and holds the other until TLS completes.
- **The peer's parameters go in before any 1-RTT secret**, and exactly as
  received: the kernel checks them against the connection IDs it saw.

## Verified

2 Dec 2026, lxin/quic a944c26 built as a module for Ubuntu 24.04's
6.8.0-100 kernel (arm64 VM), `kernel-quic-echo` with both ends on kernel
sockets over loopback:

- Handshake with our TLS on both sides, TLS_CHACHA20_POLY1305_SHA256 and
  (`--aes`) TLS_AES_128_GCM_SHA256: 20 runs of 20.
- A bidirectional stream opened with `STREAM_OPEN`, written with FIN and
  echoed back; a DATAGRAM echoed back.
- With the receive secret installed early instead, the same run fails: the
  client's handshake ends in `EINVAL`.

3 Dec 2026, the same check on the in-tree code: Xin Long's full series as a
kernel tree ([lxin/net-next](https://github.com/lxin/net-next), branch
`quic`, 31c2769, 7.4-rc3) built with `CONFIG_IP_QUIC=m` and booted in the
same VM. Both suites, stream and datagram: 20 runs of 20. Its header is the
module's minus `QUIC_CONG_ALG_CUBIC`.

Not run: against another QUIC stack over the network, IPv6, a non-blocking
socket on the real kernel (the pipe tests cover `want_read` / `want_write`),
or net-next itself, which cannot open a connection yet.

## Benchmark against our own transport

`apps/kernel_quic_bench.zig` (`zig build kernel-quic-bench`) runs one
workload over kernel sockets (`--mode kernel`) or our transport
(`--mode user`), a server thread and a client in one process on loopback.

3 Dec 2026, the 7.4-rc3 VM above (4 vCPUs of an M1 Pro), ReleaseFast with
`-Dcpu=apple_m1`, AES-128-GCM, the same flow control windows on both, stock
sysctls, three runs each:

| Workload | Loopback MTU | Kernel | Ours |
|----------|--------------|--------|------|
| 1 GiB up one stream | 65536 | 15.3–17.2 Gbit/s, 0.8 s CPU | 4.1–4.2 Gbit/s, 2.5 s CPU |
| 1 GiB up one stream | 1500 | 3.1 Gbit/s, 3.6 s CPU; one run of three fell to 0.1 Gbit/s | 3.8–4.1 Gbit/s, 2.8 s CPU |
| 64-byte echo, 20000 in turn | either | p50 50–52 us, p99 93–144 us | p50 53–54 us, p99 97–107 us |
| Handshake, 50 in turn | either | p50 0.42–0.49 ms | p50 1.8–1.9 ms |

CPU is the whole machine's busy time, both ends. How to read it:

- At 65536 the kernel fills the loopback's MTU with packets our transport
  caps at 1452 bytes. No real path carries those, so the 1500 row is the one
  that says something about a network.
- At 1500 the kernel sends a packet per `sendmsg` with no GSO, and costs more
  CPU than we do. Its slow runs come with retransmissions and no drops at the
  UDP socket or the loopback backlog; raising both limits did not stop them,
  and the cause was not found. Reno with no pacing is a guess.
- The handshake figure includes each side's setup, which for ours is an event
  loop and a socket per client. It was not broken down further.

The first runs at MTU 1500 found a bug of ours, fixed in `packet_packer.zig`:
a 1-RTT packet coalesced after a Handshake packet was sized as if it had the
datagram to itself, so a client with a full packet of stream data ready at
handshake completion sent its Finished in a 1484-byte datagram, which a
1500-byte path refuses. 10 of 12 uploads stalled there; 0 of 12 after.

## What the kernel does not have

Checked against lxin/quic a944c26 (2 Dec 2026). Each of these is something
our own transport does and a kernel connection would lose:

| Missing | Consequence |
|---------|-------------|
| RESET_STREAM_AT | webtransport-go and xquic refuse a WebTransport server without it |
| ACK_FREQUENCY | none for browsers, which do not negotiate it |
| Stream priorities | RFC 9218 urgency would have nothing to act on |
| Our connection IDs | the kernel issues its own, so QUIC-LB routing (QUIC-LB.md) and server handover do not apply |
| qlog | the kernel has tracepoints instead |
| GSO, `sendmmsg` batching | its authors measure 2.3–8 Gbit/s against kTLS's 3.3–11 on the same link |
| CUBIC in the merged half | Reno only; CUBIC is in the out-of-tree module |
| Limits | `max_streams_*` are 16-bit, a close reason is 64 bytes |

TLS stays ours, so certificate selection by SNI, client certificates, JA4
filtering and `serverCertificateHashes` are unaffected.

## Not done

- **HTTP/3 and WebTransport over a kernel socket.** `H3Connection` and the
  WebTransport session hold a `*quic.connection.Connection` and reach into
  its stream map directly (about 120 and 220 call sites). They need a stream
  transport interface between them and the connection before a second
  transport can exist; that is a refactor of the hot path and should be
  measured, not slipped in.
- **Event loop.** `event_loop.Server` owns one UDP socket and demultiplexes
  itself. Kernel QUIC is a listener plus one socket per connection, which is
  the shape `http1.Server` already has.
- **Resumption and 0-RTT.** The kernel keeps the ticket and the address
  validation token (`SESSION_TICKET`, `TOKEN`) and reports a new ticket as an
  event; `Handshake` installs no early-data secret and reads no ticket.
- **Key update, connection close with an error code, stream reset and
  STOP_SENDING**: socket options the ABI file names but nothing calls.
- **ALPN dispatch.** A listener with `QUIC_SOCKOPT_ALPN` set only gets the
  connections offering that protocol, so several processes can share a port.
  Unused so far.

Re-check the ABI file against `include/uapi/linux/quic.h` when the second
half of the series merges: until then the socket calls can still change.

## Running the check

Any Linux VM with kernel headers; nothing here needs the host's kernel.

```bash
# in the VM
sudo apt-get install -y gcc make libc6-dev linux-headers-$(uname -r)
git clone https://github.com/lxin/quic
# The module's own ./configure wants autotools and gnutls; this does its
# kernel-version probes in shell and builds quic.ko alone.
sh /path/to/quic-zig/tools/build-kernel-quic-module.sh $PWD/quic
cd quic/modules
sudo modprobe udp_tunnel && sudo modprobe ip6_udp_tunnel
sudo insmod net/quic/quic.ko

# on the build machine, then run the binary in the VM from the repo root
zig build kernel-quic-echo -Dtarget=aarch64-linux-gnu
zig-out/bin/kernel-quic-echo
```
