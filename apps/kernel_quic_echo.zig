// Loopback check of the Linux kernel's QUIC sockets against our TLS 1.3:
// a server and a client in one process, both on IPPROTO_QUIC sockets, each
// handshake driven by quic.kernel_quic.Handshake. The client then sends on
// a stream and as a datagram, and the server echoes both.
//
//   zig build kernel-quic-echo && zig-out/bin/kernel-quic-echo
//
// --aes pins TLS_AES_128_GCM_SHA256, which a CPU without AES would not pick.
//
// Exits 0 on success, 1 on a failure, 77 where the kernel has no QUIC
// (anything but Linux with the module loaded; SPEC/LINUX_KERNEL_QUIC.md).

const std = @import("std");
const posix = std.posix;
const quic = @import("quic");
const sys = quic.sys;
const tls13 = quic.tls13;
const kernel = quic.kernel_quic;
const abi = kernel.abi;

const alpn = "kquic-echo";
const stream_msg = "hello over a kernel stream";
const dgram_msg = "hello in a kernel datagram";

fn fail(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("FAIL: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

/// Blocking calls give up after this, so a wedged handshake fails the run.
fn setTimeout(fd: sys.socket_t) void {
    const tv: posix.timeval = .{ .sec = 5, .usec = 0 };
    sys.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};
    sys.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};
}

fn configure(fd: sys.socket_t) !void {
    try abi.setOpt(fd, .alpn, alpn);
    // Zero fields keep the kernel's defaults.
    const tp: abi.TransportParam = .{ .max_datagram_frame_size = 1200 };
    try abi.setOpt(fd, .transport_param, std.mem.asBytes(&tp));
}

fn handshake(fd: sys.socket_t, tls: *tls13.Tls13Handshake, who: []const u8) void {
    kernel.handshakeBlocking(fd, tls) catch |err| fail("{s} handshake: {t}", .{ who, err });
}

const Server = struct {
    listener: sys.socket_t,
    config: tls13.TlsConfig,

    fn run(self: *Server) void {
        const fd = abi.accept(self.listener) catch |err| fail("accept: {t}", .{err});
        defer sys.close(fd);
        setTimeout(fd);

        var tls: tls13.Tls13Handshake = undefined;
        tls13.Tls13Handshake.initServerInto(&tls, self.config, .{});
        defer tls.deinit();
        handshake(fd, &tls, "server");

        // Echo one stream and one datagram, whichever order they come in.
        var buf: [2048]u8 = undefined;
        var echoed_stream = false;
        var echoed_dgram = false;
        while (!(echoed_stream and echoed_dgram)) {
            const got = abi.recv(fd, &buf, 0) catch |err| fail("server recv: {t}", .{err});
            switch (got.kind) {
                .stream => |s| {
                    if (!s.fin) fail("server: stream {d} came without FIN", .{s.id});
                    _ = abi.sendStream(fd, s.id, abi.MSG.STREAM_FIN, buf[0..got.len]) catch |err| fail("server sendStream: {t}", .{err});
                    echoed_stream = true;
                },
                .datagram => {
                    abi.sendDatagram(fd, buf[0..got.len]) catch |err| fail("server sendDatagram: {t}", .{err});
                    echoed_dgram = true;
                },
                .event => {},
                else => fail("server: unexpected {t} ({d} bytes)", .{ got.kind, got.len }),
            }
        }
        // Stay until the client has read both and closed.
        while (true) {
            const got = abi.recv(fd, &buf, 0) catch break;
            if (got.len == 0) break;
        }
    }
};

pub fn main(init: std.process.Init.Minimal) !void {
    const gpa = std.heap.smp_allocator;

    // Any free port: a fixed one stays taken while the kernel closes the
    // previous run's connection.
    var port: u16 = 0;
    var cert_path: []const u8 = "interop/certs/server.crt";
    var key_path: []const u8 = "interop/certs/server.key";
    var suite: ?quic.crypto.CipherSuite = null;
    var args = sys.argsIterator(init.args);
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |v| port = try std.fmt.parseInt(u16, v, 10);
        } else if (std.mem.eql(u8, arg, "--cert")) {
            if (args.next()) |v| cert_path = v;
        } else if (std.mem.eql(u8, arg, "--key")) {
            if (args.next()) |v| key_path = v;
        } else if (std.mem.eql(u8, arg, "--aes")) {
            suite = .aes_128_gcm_sha256;
        }
    }

    if (!abi.available()) {
        std.debug.print("SKIP: this kernel has no IPPROTO_QUIC\n", .{});
        std.process.exit(77);
    }

    const chain = try tls13.parsePemCertChain(gpa, try sys.readFileAlloc(gpa, cert_path, 1 << 20));
    var key_der_buf: [4096]u8 = undefined;
    const key = try tls13.extractPrivateKey(try tls13.parsePemPrivateKey(try sys.readFileAlloc(gpa, key_path, 1 << 20), &key_der_buf));

    var addr = try quic.sockaddr.Address.parseIp4("127.0.0.1", port);
    const listener = try abi.open(posix.AF.INET);
    defer sys.close(listener);
    try sys.bind(listener, &addr.any, addr.getOsSockLen());
    var addr_len = addr.getOsSockLen();
    try sys.getsockname(listener, &addr.any, &addr_len);
    try configure(listener);
    try sys.listen(listener, 1);
    setTimeout(listener);

    var server: Server = .{ .listener = listener, .config = .{
        .cert_chain_der = chain,
        .private_key_bytes = key.bytes,
        .private_key_algorithm = key.algorithm,
        .alpn = &.{alpn},
    } };
    const server_thread = try std.Thread.spawn(.{}, Server.run, .{&server});

    const fd = try abi.open(posix.AF.INET);
    setTimeout(fd);
    try configure(fd);
    abi.connect(fd, &addr.any, addr.getOsSockLen()) catch |err| fail("connect: {t}", .{err});

    var tls: tls13.Tls13Handshake = undefined;
    tls13.Tls13Handshake.initClientInto(&tls, .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &.{alpn},
        .server_name = "localhost",
        .skip_cert_verify = true,
        .cipher_suite_only = suite,
    }, .{});
    defer tls.deinit();
    handshake(fd, &tls, "client");
    std.debug.print("handshake: ok ({t}, alpn {s})\n", .{ tls.negotiated_cipher_suite, tls.negotiatedAlpn() });

    const stream_id = abi.openStream(fd, 0) catch |err| fail("openStream: {t}", .{err});
    const sent = abi.sendStream(fd, stream_id, abi.MSG.STREAM_FIN, stream_msg) catch |err| fail("sendStream: {t}", .{err});
    if (sent != stream_msg.len) fail("sendStream took {d} of {d} bytes", .{ sent, stream_msg.len });
    abi.sendDatagram(fd, dgram_msg) catch |err| fail("sendDatagram: {t}", .{err});

    var buf: [2048]u8 = undefined;
    var got_stream = false;
    var got_dgram = false;
    while (!(got_stream and got_dgram)) {
        const got = abi.recv(fd, &buf, 0) catch |err| fail("client recv: {t}", .{err});
        switch (got.kind) {
            .stream => |s| {
                if (s.id != stream_id or !s.fin or !std.mem.eql(u8, buf[0..got.len], stream_msg)) {
                    fail("stream echo: id {d} fin {} \"{s}\"", .{ s.id, s.fin, buf[0..got.len] });
                }
                std.debug.print("stream {d}: ok\n", .{s.id});
                got_stream = true;
            },
            .datagram => {
                if (!std.mem.eql(u8, buf[0..got.len], dgram_msg)) fail("datagram echo: \"{s}\"", .{buf[0..got.len]});
                std.debug.print("datagram: ok\n", .{});
                got_dgram = true;
            },
            .event => {},
            else => fail("client: unexpected {t} ({d} bytes)", .{ got.kind, got.len }),
        }
    }

    sys.close(fd);
    server_thread.join();
    std.debug.print("PASS\n", .{});
}
