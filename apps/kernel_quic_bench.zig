// The same loopback workloads over the Linux kernel's QUIC sockets and over
// our own transport, a server thread and a client in one process:
//
//   handshake  --count connections one after another, time to completion
//   bulk       --mb MiB up one stream, then a one-byte reply
//   ping       --count messages of --msg bytes echoed on one stream, in turn
//
//   kernel-quic-bench --mode kernel|user --workload handshake|bulk|ping
//
// CPU is the whole machine's busy time from /proc/stat, since the kernel's
// share of a kernel connection runs in softirq, outside the process. Run it
// on an idle machine. Exit 77 where --mode kernel has no kernel QUIC.

const std = @import("std");
const posix = std.posix;
const quic = @import("quic");
const sys = quic.sys;
const tls13 = quic.tls13;
const kernel = quic.kernel_quic;
const abi = kernel.abi;
const event_loop = quic.event_loop;

const alpn = "kquic-bench";
const Workload = enum { handshake, bulk, ping };
const Mode = enum { kernel, user };

var chunk: [64 * 1024]u8 = @splat(0x5a);

fn fail(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("FAIL: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

fn now() u64 {
    return @intCast(sys.nanoTimestamp());
}

/// Busy jiffies of every CPU: user, nice, system, irq, softirq.
fn busyJiffies(gpa: std.mem.Allocator) u64 {
    const text = sys.readFileAlloc(gpa, "/proc/stat", 1 << 16) catch return 0;
    defer gpa.free(text);
    const line = text[0 .. std.mem.indexOfScalar(u8, text, '\n') orelse text.len];
    var it = std.mem.tokenizeScalar(u8, line, ' ');
    _ = it.next();
    var total: u64 = 0;
    var i: usize = 0;
    while (it.next()) |tok| : (i += 1) {
        // Fields 3 and 4 are idle and iowait.
        if (i == 3 or i == 4 or i > 6) continue;
        total += std.fmt.parseInt(u64, tok, 10) catch 0;
    }
    return total;
}

const Result = struct {
    hs_ns: []u64 = &.{},
    bulk_ns: u64 = 0,
    ping_ns: []u64 = &.{},
    suite: ?quic.crypto.CipherSuite = null,
};

const Opts = struct {
    workload: Workload = .bulk,
    bytes: u64 = 256 << 20,
    count: usize = 1000,
    msg: usize = 64,
    port: u16 = 0,
    suite: ?quic.crypto.CipherSuite = null,
};

// ---- kernel sockets ----

fn kTimeout(fd: sys.socket_t) void {
    const tv: posix.timeval = .{ .sec = 10, .usec = 0 };
    sys.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVTIMEO, std.mem.asBytes(&tv)) catch {};
    sys.setsockopt(fd, posix.SOL.SOCKET, posix.SO.SNDTIMEO, std.mem.asBytes(&tv)) catch {};
}

fn kConfigure(fd: sys.socket_t) !void {
    try abi.setOpt(fd, .alpn, alpn);
    // Our own transport's default windows, so both sides of the comparison
    // get the same flow control.
    const tp: abi.TransportParam = .{
        .max_data = 16 << 20,
        .max_stream_data_bidi_local = 6 << 20,
        .max_stream_data_bidi_remote = 6 << 20,
        .max_stream_data_uni = 1 << 20,
    };
    try abi.setOpt(fd, .transport_param, std.mem.asBytes(&tp));
}

fn kSendAll(fd: sys.socket_t, id: i64, flags: u32, data: []const u8) void {
    var off: usize = 0;
    while (off < data.len) {
        off += abi.sendStream(fd, id, flags, data[off..]) catch |err| fail("sendStream: {t}", .{err});
    }
}

const KServer = struct {
    listener: sys.socket_t,
    config: tls13.TlsConfig,
    workload: Workload,

    fn run(self: *KServer) void {
        while (true) {
            const fd = abi.accept(self.listener) catch return;
            defer sys.close(fd);
            kTimeout(fd);
            var tls: tls13.Tls13Handshake = undefined;
            tls13.Tls13Handshake.initServerInto(&tls, self.config, .{});
            defer tls.deinit();
            // The handshake workload's client closes as soon as its own
            // side is done, which can be before ours.
            kernel.handshakeBlocking(fd, &tls) catch continue;

            var buf: [64 * 1024]u8 = undefined;
            while (true) {
                const got = abi.recv(fd, &buf, 0) catch break;
                switch (got.kind) {
                    .stream => |s| switch (self.workload) {
                        .bulk => if (s.fin) kSendAll(fd, s.id, abi.MSG.STREAM_FIN, "k"),
                        .ping => if (got.len > 0) kSendAll(fd, s.id, 0, buf[0..got.len]),
                        .handshake => {},
                    },
                    .event => {},
                    else => if (got.len == 0) break,
                }
            }
        }
    }
};

fn runKernel(gpa: std.mem.Allocator, o: Opts) !Result {
    if (!abi.available()) {
        std.debug.print("SKIP: this kernel has no IPPROTO_QUIC\n", .{});
        std.process.exit(77);
    }
    const chain = try tls13.parsePemCertChain(gpa, try sys.readFileAlloc(gpa, "interop/certs/server.crt", 1 << 20));
    var key_der_buf: [4096]u8 = undefined;
    const key = try tls13.extractPrivateKey(try tls13.parsePemPrivateKey(try sys.readFileAlloc(gpa, "interop/certs/server.key", 1 << 20), &key_der_buf));

    var addr = try quic.sockaddr.Address.parseIp4("127.0.0.1", o.port);
    const listener = try abi.open(posix.AF.INET);
    try sys.bind(listener, &addr.any, addr.getOsSockLen());
    var addr_len = addr.getOsSockLen();
    try sys.getsockname(listener, &addr.any, &addr_len);
    try kConfigure(listener);
    try sys.listen(listener, 64);

    const server = try gpa.create(KServer);
    server.* = .{ .listener = listener, .workload = o.workload, .config = .{
        .cert_chain_der = chain,
        .private_key_bytes = key.bytes,
        .private_key_algorithm = key.algorithm,
        .alpn = &.{alpn},
    } };
    (try std.Thread.spawn(.{}, KServer.run, .{server})).detach();

    var res: Result = .{};
    const conns: usize = if (o.workload == .handshake) o.count else 1;
    res.hs_ns = try gpa.alloc(u64, conns);
    var buf: [64 * 1024]u8 = undefined;

    for (res.hs_ns) |*hs_ns| {
        const t0 = now();
        const fd = try abi.open(posix.AF.INET);
        defer sys.close(fd);
        kTimeout(fd);
        try kConfigure(fd);
        abi.connect(fd, &addr.any, addr.getOsSockLen()) catch |err| fail("connect: {t}", .{err});
        var tls: tls13.Tls13Handshake = undefined;
        tls13.Tls13Handshake.initClientInto(&tls, .{
            .cert_chain_der = &.{},
            .private_key_bytes = &.{},
            .alpn = &.{alpn},
            .server_name = "localhost",
            .skip_cert_verify = true,
            .cipher_suite_only = o.suite,
        }, .{});
        defer tls.deinit();
        kernel.handshakeBlocking(fd, &tls) catch |err| fail("client handshake: {t}", .{err});
        hs_ns.* = now() - t0;
        res.suite = tls.negotiated_cipher_suite;

        switch (o.workload) {
            .handshake => {},
            .bulk => {
                const id = abi.openStream(fd, 0) catch |err| fail("openStream: {t}", .{err});
                const t = now();
                var left = o.bytes;
                while (left > 0) {
                    const n: usize = @intCast(@min(left, chunk.len));
                    left -= n;
                    kSendAll(fd, id, if (left == 0) abi.MSG.STREAM_FIN else 0, chunk[0..n]);
                }
                while (true) {
                    const got = abi.recv(fd, &buf, 0) catch |err| fail("client recv: {t}", .{err});
                    if (got.kind == .stream and got.len > 0) break;
                }
                res.bulk_ns = now() - t;
            },
            .ping => {
                const id = abi.openStream(fd, 0) catch |err| fail("openStream: {t}", .{err});
                res.ping_ns = try gpa.alloc(u64, o.count);
                for (res.ping_ns) |*sample| {
                    const t = now();
                    kSendAll(fd, id, 0, chunk[0..o.msg]);
                    var have: usize = 0;
                    while (have < o.msg) {
                        const got = abi.recv(fd, &buf, 0) catch |err| fail("client recv: {t}", .{err});
                        if (got.kind == .stream) have += got.len;
                    }
                    sample.* = now() - t;
                }
            },
        }
    }
    return res;
}

// ---- our transport ----

const UServer = struct {
    pub const protocol: event_loop.Protocol = .quic;
    workload: Workload,

    pub fn onStreamData(self: *UServer, session: *event_loop.Session, id: u64, data: []const u8, fin: bool) void {
        switch (self.workload) {
            .bulk => if (fin) {
                session.writeStream(id, "k") catch |err| fail("server writeStream: {t}", .{err});
                session.closeQuicStream(id);
            },
            .ping => if (data.len > 0) session.writeStream(id, data) catch |err| fail("server writeStream: {t}", .{err}),
            .handshake => {},
        }
    }
};

const UClient = struct {
    pub const protocol: event_loop.Protocol = .quic;
    o: Opts,
    /// Of the connection, then of the upload or the ping in flight.
    start: u64,
    hs_ns: u64 = 0,
    suite: ?quic.crypto.CipherSuite = null,
    bulk_ns: u64 = 0,
    id: ?u64 = null,
    sent: u64 = 0,
    fin_sent: bool = false,
    have: usize = 0,
    n: usize = 0,
    samples: []u64 = &.{},
    finished: bool = false,

    pub fn onConnected(self: *UClient, s: *event_loop.ClientSession) void {
        self.hs_ns = now() - self.start;
        if (s.conn.tls13_hs) |hs| self.suite = hs.negotiated_cipher_suite;
        if (self.o.workload == .handshake) return self.finish(s);
        self.id = s.openStream() catch |err| fail("openStream: {t}", .{err});
        self.start = now();
        if (self.o.workload == .ping) self.ping(s) else self.pump(s);
    }

    pub fn onPollComplete(self: *UClient, s: *event_loop.ClientSession) void {
        if (self.o.workload == .bulk and self.id != null) self.pump(s);
    }

    fn pump(self: *UClient, s: *event_loop.ClientSession) void {
        const id = self.id.?;
        // Keep a megabyte queued: the transport takes whatever it is given.
        while (self.sent < self.o.bytes and (s.conn.streamBufferedBytes(id) orelse 0) < 1 << 20) {
            const n: usize = @intCast(@min(self.o.bytes - self.sent, chunk.len));
            s.writeStream(id, chunk[0..n]) catch |err| fail("writeStream: {t}", .{err});
            self.sent += n;
        }
        if (self.sent == self.o.bytes and !self.fin_sent) {
            s.closeQuicStream(id);
            self.fin_sent = true;
        }
    }

    fn ping(self: *UClient, s: *event_loop.ClientSession) void {
        self.start = now();
        s.writeStream(self.id.?, chunk[0..self.o.msg]) catch |err| fail("writeStream: {t}", .{err});
    }

    fn finish(self: *UClient, s: *event_loop.ClientSession) void {
        self.finished = true;
        s.closeConnection();
    }

    pub fn onStreamData(self: *UClient, s: *event_loop.ClientSession, _: u64, data: []const u8, _: bool) void {
        if (self.finished or data.len == 0) return;
        switch (self.o.workload) {
            .bulk => {
                self.bulk_ns = now() - self.start;
                self.finish(s);
            },
            .ping => {
                self.have += data.len;
                if (self.have < self.o.msg) return;
                self.have = 0;
                self.samples[self.n] = now() - self.start;
                self.n += 1;
                if (self.n == self.samples.len) self.finish(s) else self.ping(s);
            },
            .handshake => {},
        }
    }
};

fn serve(server: *event_loop.Server(UServer)) void {
    server.run() catch |err| fail("server: {t}", .{err});
}

fn runUser(gpa: std.mem.Allocator, o: Opts) !Result {
    if (o.suite != null) fail("--aes and --chacha pin the suite in --mode kernel only", .{});
    const handler = try gpa.create(UServer);
    handler.* = .{ .workload = o.workload };
    const server = try gpa.create(event_loop.Server(UServer));
    server.* = try event_loop.Server(UServer).init(gpa, handler, .{
        .port = o.port,
        .cert_path = "interop/certs/server.crt",
        .key_path = "interop/certs/server.key",
    });
    const port = server.port();
    (try std.Thread.spawn(.{}, serve, .{server})).detach();

    var res: Result = .{};
    const conns: usize = if (o.workload == .handshake) o.count else 1;
    res.hs_ns = try gpa.alloc(u64, conns);
    if (o.workload == .ping) res.ping_ns = try gpa.alloc(u64, o.count);

    for (res.hs_ns) |*hs_ns| {
        var client_handler: UClient = .{ .o = o, .start = now(), .samples = res.ping_ns };
        var client = try event_loop.Client(UClient).init(gpa, &client_handler, .{ .port = port, .skip_cert_verify = true });
        defer client.deinit();
        try client.run();
        if (!client_handler.finished) fail("connection ended before the workload did", .{});
        hs_ns.* = client_handler.hs_ns;
        res.bulk_ns = client_handler.bulk_ns;
        res.suite = client_handler.suite;
    }
    return res;
}

fn percentile(sorted: []const u64, p: usize) u64 {
    return sorted[@min(sorted.len - 1, sorted.len * p / 100)];
}

pub fn main(init: std.process.Init.Minimal) !void {
    const gpa = std.heap.smp_allocator;
    var mode: Mode = .kernel;
    var o: Opts = .{};
    var args = sys.argsIterator(init.args);
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--mode")) {
            mode = std.meta.stringToEnum(Mode, args.next() orelse "") orelse fail("--mode kernel|user", .{});
        } else if (std.mem.eql(u8, arg, "--workload")) {
            o.workload = std.meta.stringToEnum(Workload, args.next() orelse "") orelse fail("--workload handshake|bulk|ping", .{});
        } else if (std.mem.eql(u8, arg, "--mb")) {
            o.bytes = try std.fmt.parseInt(u64, args.next() orelse "", 10) << 20;
        } else if (std.mem.eql(u8, arg, "--count")) {
            o.count = try std.fmt.parseInt(usize, args.next() orelse "", 10);
        } else if (std.mem.eql(u8, arg, "--msg")) {
            o.msg = @min(chunk.len, try std.fmt.parseInt(usize, args.next() orelse "", 10));
        } else if (std.mem.eql(u8, arg, "--port")) {
            o.port = try std.fmt.parseInt(u16, args.next() orelse "", 10);
        } else if (std.mem.eql(u8, arg, "--aes")) {
            o.suite = .aes_128_gcm_sha256;
        } else if (std.mem.eql(u8, arg, "--chacha")) {
            o.suite = .chacha20_poly1305_sha256;
        }
    }

    const cpu0 = busyJiffies(gpa);
    const t0 = now();
    const res = switch (mode) {
        .kernel => try runKernel(gpa, o),
        .user => try runUser(gpa, o),
    };
    const wall_s = @as(f64, @floatFromInt(now() - t0)) / 1e9;
    // USER_HZ is 100 on every Linux.
    const cpu_s = @as(f64, @floatFromInt(busyJiffies(gpa) - cpu0)) / 100.0;

    std.debug.print("{t} {t}", .{ mode, o.workload });
    if (res.suite) |s| std.debug.print(" {t}", .{s});
    switch (o.workload) {
        .handshake => {
            std.mem.sort(u64, res.hs_ns, {}, std.sort.asc(u64));
            std.debug.print(": {d} connections, handshake p50 {d} us, p99 {d} us", .{
                res.hs_ns.len, percentile(res.hs_ns, 50) / 1000, percentile(res.hs_ns, 99) / 1000,
            });
        },
        .bulk => {
            const s = @as(f64, @floatFromInt(res.bulk_ns)) / 1e9;
            const bytes: f64 = @floatFromInt(o.bytes);
            std.debug.print(": {d:.0} MiB in {d:.3} s, {d:.0} Mbit/s", .{ bytes / (1 << 20), s, bytes * 8 / 1e6 / s });
        },
        .ping => {
            var sum: u64 = 0;
            for (res.ping_ns) |v| sum += v;
            std.mem.sort(u64, res.ping_ns, {}, std.sort.asc(u64));
            std.debug.print(": {d} x {d} B, round trip p50 {d} us, p99 {d} us, {d:.0}/s", .{
                res.ping_ns.len,                                                               o.msg,
                percentile(res.ping_ns, 50) / 1000,                                            percentile(res.ping_ns, 99) / 1000,
                @as(f64, @floatFromInt(res.ping_ns.len)) * 1e9 / @as(f64, @floatFromInt(sum)),
            });
        },
    }
    std.debug.print(", machine CPU {d:.2} s over {d:.2} s\n", .{ cpu_s, wall_s });
    std.process.exit(0);
}
