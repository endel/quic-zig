//! A client and a server connection wired back to back through a simulated
//! link on a virtual clock, so loss recovery can be tested deterministically
//! and without real time passing.

const std = @import("std");
const posix = std.posix;
const testing = std.testing;
const sys = @import("../sys.zig");
const connection = @import("connection.zig");
const connection_manager = @import("connection_manager.zig");
const ack_handler = @import("ack_handler.zig");
const congestion = @import("congestion.zig");
const tls13 = @import("tls13.zig");
const mtu = @import("mtu.zig");
const transport_params = @import("transport_params.zig");
const stream_mod = @import("stream.zig");
const frame_mod = @import("frame.zig");
const h3_conn = @import("../h3/connection.zig");
const wt_session = @import("../webtransport/session.zig");

const EcdsaP256Sha256 = std.crypto.sign.ecdsa.EcdsaP256Sha256;

const MAX_DGRAM = 1500;

const Datagram = struct {
    arrive: i64,
    len: usize,
    bytes: [MAX_DGRAM]u8,
};

/// One direction of the link: fixed delay, and a drop decision per datagram.
const Link = struct {
    queue: std.ArrayList(Datagram) = .empty,
    delay_ns: i64,
    sent: u64 = 0,
    dropped: u64 = 0,
    loss: Loss,

    const Loss = union(enum) {
        none,
        /// Drop `burst` consecutive datagrams out of every `period`.
        periodic: struct { period: u64, burst: u64, phase: u64 = 0 },
        /// Gilbert-Elliott: enter a loss burst with `p_enter`, leave with
        /// `p_leave`; every datagram inside a burst is dropped.
        bursty: struct { prng: std.Random.DefaultPrng, p_enter: f64, p_leave: f64, in_burst: bool = false },
    };

    fn deinit(self: *Link) void {
        self.queue.deinit(testing.allocator);
    }

    fn drops(self: *Link) bool {
        const n = self.sent;
        self.sent += 1;
        return switch (self.loss) {
            .none => false,
            .periodic => |p| (n + p.phase) % p.period < p.burst,
            .bursty => |*b| blk: {
                const r = b.prng.random().float(f64);
                if (b.in_burst) {
                    if (r < b.p_leave) b.in_burst = false;
                } else if (r < b.p_enter) b.in_burst = true;
                break :blk b.in_burst;
            },
        };
    }

    fn push(self: *Link, now: i64, bytes: []const u8) !void {
        if (self.drops()) {
            self.dropped += 1;
            return;
        }
        var d: Datagram = .{ .arrive = now + self.delay_ns, .len = bytes.len, .bytes = undefined };
        @memcpy(d.bytes[0..bytes.len], bytes);
        try self.queue.append(testing.allocator, d);
    }

    fn nextArrival(self: *const Link) ?i64 {
        return if (self.queue.items.len > 0) self.queue.items[0].arrive else null;
    }
};

fn addr(port: u16) posix.sockaddr.storage {
    var st = std.mem.zeroes(posix.sockaddr.storage);
    const in: *posix.sockaddr.in = @ptrCast(@alignCast(&st));
    in.* = .{ .port = std.mem.nativeToBig(u16, port), .addr = std.mem.nativeToBig(u32, 0x7f000001) };
    return st;
}

fn serverTls() tls13.TlsConfig {
    const S = struct {
        var secret_key_bytes: [32]u8 = undefined;
        var pub_key_bytes: [65]u8 = undefined;
        var cert_chain: [1][]const u8 = undefined;
        var alpn: [1][]const u8 = .{"bulk"};
    };
    const kp = EcdsaP256Sha256.KeyPair.generate(testing.io);
    S.secret_key_bytes = kp.secret_key.toBytes();
    S.pub_key_bytes = kp.public_key.toUncompressedSec1();
    S.cert_chain = .{&S.pub_key_bytes};
    return .{ .cert_chain_der = &S.cert_chain, .private_key_bytes = &S.secret_key_bytes, .alpn = &S.alpn };
}

fn clientTls() tls13.TlsConfig {
    return .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &client_alpn,
        .server_name = "localhost",
        .skip_cert_verify = true,
    };
}

/// Point at a directory to get qlog traces of both ends when debugging.
var qlog_dir: ?[]const u8 = null;
const client_alpn = [_][]const u8{"bulk"};

const Result = struct {
    delivered: u64,
    finished: bool,
    elapsed_ns: i64,
    c2s_dropped: u64,
    c2s_sent: u64,
    s2c_dropped: u64,
    s2c_sent: u64,
    closed: bool,
    /// Longest stretch of virtual time in which the server read nothing new.
    max_stall_ns: i64,
    /// Datagram size each side ended up using.
    client_mtu: u16,
    server_mtu: u16,
};

/// Client uploads `total` bytes on one bidi stream; the server reads as it
/// arrives. Stops when the server has read the FIN, a connection closes, or
/// `limit_ns` of virtual time has passed.
fn runBulk(total: usize, c2s_loss: Link.Loss, s2c_loss: Link.Loss, one_way_ns: i64, limit_ns: i64) !Result {
    return runBulkWith(.{}, total, c2s_loss, s2c_loss, one_way_ns, limit_ns);
}

/// `runBulk` with the server's connection config.
fn runBulkWith(server_config: connection.ConnectionConfig, total: usize, c2s_loss: Link.Loss, s2c_loss: Link.Loss, one_way_ns: i64, limit_ns: i64) !Result {
    const alloc = testing.allocator;
    const start: i64 = 1_000 * std.time.ns_per_s;
    sys.test_clock = start;
    defer sys.test_clock = null;
    var now = start;

    var config = server_config;
    config.qlog_dir = qlog_dir;
    var mgr = connection_manager.ConnectionManager.init(alloc, serverTls(), config, @splat(1), @splat(2));
    defer mgr.deinit();

    const client = try alloc.create(connection.Connection);
    defer alloc.destroy(client);
    try connection.connectInto(client, alloc, "localhost", .{ .qlog_dir = qlog_dir }, .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &client_alpn,
        .server_name = "localhost",
        .skip_cert_verify = true,
    }, null);
    defer client.deinit();

    const c_addr = addr(40000);
    const s_addr = addr(4433);
    client.paths[0].peer_addr = s_addr;
    client.paths[0].local_addr = c_addr;

    var c2s: Link = .{ .delay_ns = one_way_ns, .loss = c2s_loss };
    defer c2s.deinit();
    var s2c: Link = .{ .delay_ns = one_way_ns, .loss = s2c_loss };
    defer s2c.deinit();

    const payload = try alloc.alloc(u8, total);
    defer alloc.free(payload);
    for (payload, 0..) |*b, k| b.* = @intCast(k % 251);

    var last_delivered: u64 = 0;
    var last_progress: i64 = start;
    var max_stall: i64 = 0;
    var stream_id: ?u64 = null;
    var delivered: u64 = 0;
    var finished = false;
    var buf: [MAX_DGRAM]u8 = undefined;
    var resp: [MAX_DGRAM]u8 = undefined;

    while (now - start < limit_ns and !finished) {
        // Timers due now.
        if (client.nextTimeoutNs()) |t| if (t <= now) client.onTimeout() catch {};
        for (mgr.entries.items) |e| if (e.conn.nextTimeoutNs()) |t| if (t <= now) e.conn.onTimeout() catch {};
        if (client.isClosed()) break;
        if (mgr.entries.items.len > 0 and mgr.entries.items[0].conn.isClosed()) break;

        // Application: open and fill the upload once connected.
        if (stream_id == null and client.isEstablished()) {
            const s = try client.openStream();
            try s.send.writeData(payload);
            s.send.close();
            stream_id = s.stream_id;
        }
        if (mgr.entries.items.len > 0) {
            const sconn = mgr.entries.items[0].conn;
            if (stream_id) |id| if (sconn.streams.getStream(id)) |s| {
                while (s.recv.read()) |d| {
                    for (d, delivered..) |v, k| try testing.expectEqual(@as(u8, @intCast(k % 251)), v);
                    delivered += d.len;
                    alloc.free(d);
                }
                if (s.recv.finished) finished = true;
            };
        }
        if (delivered != last_delivered) {
            max_stall = @max(max_stall, now - last_progress);
            last_delivered = delivered;
            last_progress = now;
        }

        // Send everything each side will send now.
        while (true) {
            const n = client.send(&buf) catch break;
            if (n == 0) break;
            try c2s.push(now, buf[0..n]);
        }
        for (mgr.entries.items) |e| while (true) {
            const n = e.conn.send(&buf) catch break;
            if (n == 0) break;
            try s2c.push(now, buf[0..n]);
        };

        // Deliver what has arrived.
        var delivered_any = false;
        while (c2s.queue.items.len > 0 and c2s.queue.items[0].arrive <= now) {
            var d = c2s.queue.orderedRemove(0);
            delivered_any = true;
            switch (mgr.recvDatagram(d.bytes[0..d.len], c_addr, s_addr, 0, &resp)) {
                .send_response => |r| try s2c.push(now, r),
                else => {},
            }
        }
        while (s2c.queue.items.len > 0 and s2c.queue.items[0].arrive <= now) {
            var d = s2c.queue.orderedRemove(0);
            client.handleDatagram(d.bytes[0..d.len], .{ .to = c_addr, .from = s_addr, .datagram_size = d.len });
            delivered_any = true;
        }
        if (delivered_any) continue;

        // Advance to the next event.
        var next: i64 = std.math.maxInt(i64);
        if (c2s.nextArrival()) |t| next = @min(next, t);
        if (s2c.nextArrival()) |t| next = @min(next, t);
        if (client.nextTimeoutNs()) |t| next = @min(next, t);
        for (mgr.entries.items) |e| if (e.conn.nextTimeoutNs()) |t| {
            next = @min(next, t);
        };
        // A timer already due that fired without effect must not spin.
        now = @max(now + std.time.ns_per_us, next);
        sys.test_clock = now;
    }

    const closed = client.isClosed() or (mgr.entries.items.len > 0 and mgr.entries.items[0].conn.isClosed());
    return .{
        .delivered = delivered,
        .finished = finished,
        .elapsed_ns = now - start,
        .c2s_dropped = c2s.dropped,
        .c2s_sent = c2s.sent,
        .s2c_dropped = s2c.dropped,
        .s2c_sent = s2c.sent,
        .closed = closed,
        .max_stall_ns = @max(max_stall, now - last_progress),
        .client_mtu = client.mtu_discoverer.current_mtu,
        .server_mtu = if (mgr.entries.items.len > 0) mgr.entries.items[0].conn.mtu_discoverer.current_mtu else 0,
    };
}

const ms = std.time.ns_per_ms;

test "lossy link: a clean 4 MiB upload finishes within a second" {
    const r = try runBulk(4 << 20, .none, .none, 10 * ms, 60 * std.time.ns_per_s);
    try testing.expect(r.finished);
    try testing.expect(r.elapsed_ns < std.time.ns_per_s);
}

test "lossy link: an upload past the stream window gets MAX_STREAM_DATA" {
    // 16 MiB against the 6 MiB initial stream window: without the server
    // re-granting credit as it reads, the upload stalls and never finishes.
    const r = try runBulk(16 << 20, .none, .none, 10 * ms, 60 * std.time.ns_per_s);
    try testing.expect(r.finished);
}

test "lossy link: an upload read as it comes goes through many stream and connection windows" {
    // Each read has to bring the next MAX_STREAM_DATA and MAX_DATA, or the
    // upload stalls at a window and never finishes.
    const r = try runBulkWith(.{
        .initial_max_data = 64 << 10,
        .initial_max_stream_data_bidi_remote = 16 << 10,
    }, 1 << 20, .none, .none, 10 * ms, 60 * std.time.ns_per_s);
    try testing.expect(r.finished);
}

test "lossy link: a busy connection still finds the path MTU" {
    // The probe used to sit below the pacer, where the only way to reach it was
    // a pass with nothing to send and no pacing due — which a connection
    // carrying data back to back never gets. Every datagram stayed at 1200.
    const r = try runBulk(4 << 20, .none, .none, 10 * ms, 60 * std.time.ns_per_s);
    try testing.expect(r.finished);
    try testing.expect(r.client_mtu > mtu.BASE_PLPMTU);
    try testing.expect(r.server_mtu > mtu.BASE_PLPMTU);
}

test "lossy link: an upload survives bursty loss on the data path" {
    // ~9.5% loss in bursts averaging 3.3 datagrams.
    const r = try runBulk(2 << 20, .{ .bursty = .{ .prng = .init(2), .p_enter = 0.03, .p_leave = 0.3 } }, .none, 10 * ms, 120 * std.time.ns_per_s);
    try testing.expect(r.finished);
    try testing.expect(r.c2s_dropped > r.c2s_sent / 20);
}

test "lossy link: an upload survives periodic loss bursts in both directions" {
    const burst: Link.Loss = .{ .periodic = .{ .period = 55, .burst = 5 } };
    const r = try runBulk(2 << 20, burst, burst, 10 * ms, 120 * std.time.ns_per_s);
    try testing.expect(r.finished);
}

test "lossy link: a paced upload's window doubles each round trip of slow start, with netcode's ACK settings too" {
    // 4 MiB over a 50 ms RTT: about 510 ms, and ~900 if waiting on the
    // pacer counts as application-limited.
    for ([_]connection.ConnectionConfig{ .{}, .{ .max_ack_delay = 60, .ack_bytes_threshold = 2000 } }) |config| {
        const r = try runBulkWith(config, 4 << 20, .none, .none, 25 * ms, 60 * std.time.ns_per_s);
        try testing.expect(r.finished);
        try testing.expect(r.elapsed_ns < 600 * ms);
    }
}

test "lossy link: with a byte threshold, a full-size upload still draws an ACK every two packets" {
    // It takes 2 ms either way; waiting for the alarm instead, ~120 ms.
    const r = try runBulkWith(.{ .max_ack_delay = 60, .ack_bytes_threshold = 2000 }, 4 << 20, .none, .none, 100 * std.time.ns_per_us, 60 * std.time.ns_per_s);
    try testing.expect(r.finished);
    try testing.expect(r.elapsed_ns < 10 * ms);
}

const stateless_reset = @import("stateless_reset.zig");

/// A connected client and server, handshake done and CIDs exchanged.
const Pair = struct {
    mgr: connection_manager.ConnectionManager,
    client: *connection.Connection,
    c_addr: posix.sockaddr.storage = addr(40000),
    s_addr: posix.sockaddr.storage = addr(4433),

    fn init(self: *Pair) !void {
        return self.initWith(.{}, .{});
    }

    fn initWith(self: *Pair, server_config: connection.ConnectionConfig, client_config: connection.ConnectionConfig) !void {
        return self.initTls(serverTls(), server_config, client_config, clientTls());
    }

    fn initTls(self: *Pair, server_tls: tls13.TlsConfig, server_config: connection.ConnectionConfig, client_config: connection.ConnectionConfig, client_tls: tls13.TlsConfig) !void {
        try self.meet(server_tls, server_config, client_config, client_tls);
        try testing.expect(self.client.handshake_confirmed);
        try testing.expectEqual(@as(usize, 1), self.mgr.entries.items.len);
    }

    /// `initTls` whose handshake need not work out.
    fn meet(self: *Pair, server_tls: tls13.TlsConfig, server_config: connection.ConnectionConfig, client_config: connection.ConnectionConfig, client_tls: tls13.TlsConfig) !void {
        return self.meetOn(testing.allocator, server_tls, server_config, client_config, client_tls);
    }

    /// `meet` with the server's memory coming from `server_alloc`.
    fn meetOn(self: *Pair, server_alloc: std.mem.Allocator, server_tls: tls13.TlsConfig, server_config: connection.ConnectionConfig, client_config: connection.ConnectionConfig, client_tls: tls13.TlsConfig) !void {
        try self.startOn(server_alloc, server_tls, server_config, client_config, client_tls);
        var i: usize = 0;
        while (i < 50 and self.exchange()) : (i += 1) {}
    }

    /// Both ends, with nothing sent yet: where a client writes its 0-RTT.
    fn start(self: *Pair, server_tls: tls13.TlsConfig, server_config: connection.ConnectionConfig, client_config: connection.ConnectionConfig, client_tls: tls13.TlsConfig) !void {
        return self.startOn(testing.allocator, server_tls, server_config, client_config, client_tls);
    }

    fn startOn(self: *Pair, server_alloc: std.mem.Allocator, server_tls: tls13.TlsConfig, server_config: connection.ConnectionConfig, client_config: connection.ConnectionConfig, client_tls: tls13.TlsConfig) !void {
        const alloc = testing.allocator;
        self.* = .{
            .mgr = connection_manager.ConnectionManager.init(server_alloc, server_tls, server_config, @splat(1), @splat(2)),
            .client = try alloc.create(connection.Connection),
        };
        errdefer {
            alloc.destroy(self.client);
            self.mgr.deinit();
        }
        try connection.connectInto(self.client, alloc, "localhost", client_config, client_tls, null);
        self.client.paths[0].peer_addr = self.s_addr;
        self.client.paths[0].local_addr = self.c_addr;
    }

    fn deinit(self: *Pair) void {
        self.client.deinit();
        testing.allocator.destroy(self.client);
        self.mgr.deinit();
    }

    /// One round of both sides sending what they have; false once quiet.
    fn exchange(self: *Pair) bool {
        var buf: [MAX_DGRAM]u8 = undefined;
        var resp: [MAX_DGRAM]u8 = undefined;
        var any = false;
        while (true) {
            const n = self.client.send(&buf) catch break;
            if (n == 0) break;
            any = true;
            _ = self.mgr.recvDatagram(buf[0..n], self.c_addr, self.s_addr, 0, &resp);
        }
        for (self.mgr.entries.items) |e| while (true) {
            const n = e.conn.send(&buf) catch break;
            if (n == 0) break;
            any = true;
            self.client.handleDatagram(buf[0..n], .{ .to = self.c_addr, .from = self.s_addr, .datagram_size = n });
        };
        return any;
    }

    /// The server gets what the client has to send, and answers none of it yet.
    fn clientSends(self: *Pair) !void {
        var buf: [MAX_DGRAM]u8 = undefined;
        var resp: [MAX_DGRAM]u8 = undefined;
        while (true) {
            const n = try self.client.send(&buf);
            if (n == 0) return;
            _ = self.mgr.recvDatagram(buf[0..n], self.c_addr, self.s_addr, 0, &resp);
        }
    }

    /// The client sends one datagram and the server answers into the void,
    /// so the client acknowledges nothing it sent. The server's datagram
    /// count, or null if the client had nothing to send.
    fn sendUnheard(self: *Pair) !?usize {
        var buf: [MAX_DGRAM]u8 = undefined;
        var resp: [MAX_DGRAM]u8 = undefined;
        const n = try self.client.send(&buf);
        if (n == 0) return null;
        _ = self.mgr.recvDatagram(buf[0..n], self.c_addr, self.s_addr, 0, &resp);
        var replies: usize = 0;
        for (self.mgr.entries.items) |e| while (true) {
            const m = e.conn.send(&buf) catch break;
            if (m == 0) break;
            replies += 1;
        };
        return replies;
    }
};

/// A Pair whose datagrams take time to arrive, and may be lost.
const Wire = struct {
    pair: Pair,
    c2s: Link,
    s2c: Link,

    fn init(self: *Wire, server_config: connection.ConnectionConfig, one_way_ns: i64, loss: Link.Loss) !void {
        self.* = .{
            .pair = undefined,
            .c2s = .{ .delay_ns = one_way_ns, .loss = loss },
            .s2c = .{ .delay_ns = one_way_ns, .loss = loss },
        };
        try self.pair.initWith(server_config, .{});
    }

    fn deinit(self: *Wire) void {
        self.c2s.deinit();
        self.s2c.deinit();
        self.pair.deinit();
    }

    fn server(self: *Wire) *connection.Connection {
        return self.pair.mgr.entries.items[0].conn;
    }

    /// Fires the timers due, sends, and takes in what has arrived. With
    /// nothing of that left, the clock moves on to whatever comes next.
    fn step(self: *Wire) !void {
        const p = &self.pair;
        const now = sys.test_clock.?;
        const ends = [_]*connection.Connection{ p.client, self.server() };
        const links = [_]*Link{ &self.c2s, &self.s2c };
        var buf: [MAX_DGRAM]u8 = undefined;
        for (ends, links) |c, link| {
            if (c.nextTimeoutNs()) |t| if (t <= now) try c.onTimeout();
            while (true) {
                const n = try c.send(&buf);
                if (n == 0) break;
                try link.push(now, buf[0..n]);
            }
        }
        var arrived = false;
        while (self.c2s.queue.items.len > 0 and self.c2s.queue.items[0].arrive <= now) {
            var d = self.c2s.queue.orderedRemove(0);
            _ = p.mgr.recvDatagram(d.bytes[0..d.len], p.c_addr, p.s_addr, 0, &buf);
            arrived = true;
        }
        while (self.s2c.queue.items.len > 0 and self.s2c.queue.items[0].arrive <= now) {
            var d = self.s2c.queue.orderedRemove(0);
            p.client.handleDatagram(d.bytes[0..d.len], .{ .to = p.c_addr, .from = p.s_addr, .datagram_size = d.len });
            arrived = true;
        }
        if (arrived) return;
        var next: i64 = std.math.maxInt(i64);
        for (ends, links) |c, link| {
            if (c.nextTimeoutNs()) |t| next = @min(next, t);
            if (link.nextArrival()) |t| next = @min(next, t);
        }
        // A timer already due that fired without effect must not spin.
        sys.test_clock = @max(now + std.time.ns_per_us, next);
    }
};

test "a server takes the NEW_TOKENs it issues, whatever its connection config says" {
    // A config without a token_key had them made with a key of zeros.
    for ([_]?[16]u8{ null, @splat(9) }) |key| {
        var p: Pair = undefined;
        try p.initWith(.{ .token_key = key }, .{});
        defer p.deinit();
        const token = p.client.getNewToken() orelse return error.NoToken;
        try testing.expect(packet.validateNewToken(token, p.c_addr, p.mgr.retry_token_key));
    }
}

test "uni streams: one a message gets through a lossy link, no more held than the window" {
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    const window = 10;
    const total = 300;
    var w: Wire = undefined;
    try w.init(.{ .initial_max_streams_uni = window }, 10 * ms, .{ .periodic = .{ .period = 20, .burst = 2 } });
    defer w.deinit();
    const client = w.pair.client;
    const server = w.server();
    const deadline = sys.test_clock.? + 60 * std.time.ns_per_s;

    var opened: usize = 0;
    var read: usize = 0;
    while (read < total) {
        try testing.expect(sys.test_clock.? < deadline);
        while (opened < total) : (opened += 1) {
            const s = client.openUniStream() catch break;
            // A few packets, so that a FIN gets ahead of what it follows.
            try s.writeData(&@as([3000]u8, @splat('m')));
            s.close();
        }
        try testing.expect(server.streams.recv_streams.count() <= window);
        var it = server.streams.recv_streams.valueIterator();
        while (it.next()) |rs| {
            while (rs.*.read()) |d| testing.allocator.free(d);
            if (!rs.*.finished) continue;
            read += 1;
            server.streams.releaseRecvStream(rs.*.stream_id);
        }
        for ([_]*connection.Connection{ client, server }) |c| c.streams.drainDisposalQueue();
        try w.step();
    }
}

fn unsentByStream(c: *const connection.Connection) u64 {
    var total: u64 = 0;
    var bidi = c.streams.streams.valueIterator();
    while (bidi.next()) |s| total += s.*.send.unsent();
    var uni = c.streams.send_streams.valueIterator();
    while (uni.next()) |ss| total += ss.*.unsent();
    return total;
}

test "sendBufferedBytes: its counters agree with the streams through loss, resets and stops" {
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var w: Wire = undefined;
    // Small windows, so that there is always something held back.
    try w.init(.{ .initial_max_data = 32 << 10, .initial_max_stream_data_uni = 8 << 10, .initial_max_stream_data_bidi_remote = 8 << 10 }, 10 * ms, .{ .periodic = .{ .period = 20, .burst = 3 } });
    defer w.deinit();
    const client = w.pair.client;
    const server = w.server();
    var prng = std.Random.DefaultPrng.init(36);
    const rand = prng.random();

    var most: u64 = 0;
    for (0..3000) |_| {
        const id: ?u64 = switch (rand.uintLessThan(u8, 8)) {
            0 => if (client.openUniStream()) |ss| ss.stream_id else |_| null,
            1 => if (client.openStream()) |s| s.stream_id else |_| null,
            else => null,
        };
        if (id) |new| {
            const ss = client.streams.getSendStream(new).?;
            try ss.writeData((&@as([20_000]u8, @splat('m')))[0..rand.uintLessThan(usize, 20_000)]);
            switch (rand.uintLessThan(u8, 4)) {
                0 => ss.reset(1),
                1 => ss.resetAt(1, rand.uintLessThan(u64, 20_000)),
                2 => {},
                else => ss.close(),
            }
        }
        var uni = server.streams.recv_streams.valueIterator();
        while (uni.next()) |rs| {
            while (rs.*.read()) |d| testing.allocator.free(d);
            if (rand.uintLessThan(u8, 200) == 0) rs.*.stopSending(2);
            if (rs.*.finished or rs.*.reset_err != null) server.streams.releaseRecvStream(rs.*.stream_id);
        }
        var bidi = server.streams.streams.valueIterator();
        while (bidi.next()) |s| {
            while (s.*.recv.read()) |d| testing.allocator.free(d);
            if (!s.*.send.fin_queued) {
                try s.*.send.writeData("answer");
                s.*.send.close();
            }
        }
        for ([_]*connection.Connection{ client, server }) |c| c.streams.drainDisposalQueue();
        try w.step();
        for ([_]*connection.Connection{ client, server }) |c| try testing.expectEqual(unsentByStream(c), c.sendBufferedBytes());
        most = @max(most, client.sendBufferedBytes());
    }
    try testing.expect(most > 100_000);
}

/// Answers each request that is all in, and reads the answers.
fn serveRequests(client: *connection.Connection, server: *connection.Connection) !usize {
    var answered: usize = 0;
    var requests = server.streams.streams.valueIterator();
    while (requests.next()) |s| {
        while (s.*.recv.read()) |d| testing.allocator.free(d);
        if (!s.*.recv.finished or s.*.send.fin_queued) continue;
        try s.*.send.writeData("answer");
        s.*.send.close();
    }
    var answers = client.streams.streams.valueIterator();
    while (answers.next()) |s| {
        const before = s.*.recv.finished;
        while (s.*.recv.read()) |d| testing.allocator.free(d);
        if (s.*.recv.finished and !before) answered += 1;
    }
    for ([_]*connection.Connection{ client, server }) |c| c.streams.drainDisposalQueue();
    return answered;
}

/// testing.allocator, but for one allocation: the one `left` others away. With
/// `rest`, those after it fail too, until `end` is called.
const FailOne = struct {
    left: ?usize = null,
    rest: bool = false,
    failed: bool = false,

    fn allocator(self: *FailOne) std.mem.Allocator {
        return .{ .ptr = self, .vtable = &.{ .alloc = alloc, .resize = resize, .remap = remap, .free = free } };
    }

    fn end(self: *FailOne) void {
        if (self.failed) self.left = null;
    }

    fn alloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
        const self: *FailOne = @ptrCast(@alignCast(ctx));
        if (self.left) |n| {
            if (n > 0) {
                self.left = n - 1;
            } else {
                self.failed = true;
                if (!self.rest) self.left = null;
                return null;
            }
        }
        return testing.allocator.rawAlloc(len, alignment, ra);
    }

    fn resize(_: *anyopaque, mem: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) bool {
        return testing.allocator.rawResize(mem, alignment, len, ra);
    }

    fn remap(_: *anyopaque, mem: []u8, alignment: std.mem.Alignment, len: usize, ra: usize) ?[*]u8 {
        return testing.allocator.rawRemap(mem, alignment, len, ra);
    }

    fn free(_: *anyopaque, mem: []u8, alignment: std.mem.Alignment, ra: usize) void {
        testing.allocator.rawFree(mem, alignment, ra);
    }
};

test "out of memory: a handshake completes, or its client hears that it won't" {
    var refused: usize = 0;
    var k: usize = 0;
    while (true) : (k += 1) {
        errdefer std.debug.print("allocation {d} failed\n", .{k});
        sys.test_clock = 1_000 * std.time.ns_per_s;
        defer sys.test_clock = null;
        var memory: FailOne = .{ .left = k };
        var p: Pair = undefined;
        try p.meetOn(memory.allocator(), serverTls(), .{}, .{}, clientTls());
        defer p.deinit();
        const began = sys.test_clock.?;
        while (!p.client.handshake_confirmed and !p.client.isDraining()) {
            try testing.expect(sys.test_clock.? - began < 5 * std.time.ns_per_s);
            if (p.exchange()) continue;
            sys.test_clock.? += 50 * ms;
            try p.client.onTimeout();
            for (p.mgr.entries.items) |e| e.conn.onTimeout() catch {};
        }
        if (!p.client.handshake_confirmed) refused += 1;
        if (!memory.failed) break;
    }
    try testing.expect(k > 15 and refused > 5);
}

test "out of memory: what a client sends arrives, or its connection is closed" {
    // Taken for success, a failed allocation acknowledges what it lost. Each
    // of the server's is failed in turn, alone and with those that follow it.
    var data: [6000]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @truncate(i *% 31);
    for ([_]bool{ false, true }) |rest| {
        var closed: usize = 0;
        var k: usize = 0;
        while (true) : (k += 1) {
            errdefer std.debug.print("allocation {d} failed, others too: {}\n", .{ k, rest });
            sys.test_clock = 1_000 * std.time.ns_per_s;
            defer sys.test_clock = null;
            var memory: FailOne = .{ .rest = rest };
            var p: Pair = undefined;
            try p.meetOn(memory.allocator(), serverTls(), .{}, .{}, clientTls());
            defer p.deinit();
            const client = p.client;
            const server = p.mgr.entries.items[0].conn;
            memory.left = k;

            // The last upload first: it opens the others at the server. And
            // more streams it wants stopped than it queues without memory.
            var up: [3]*stream_mod.Stream = undefined;
            for (&up) |*s| s.* = try client.openStream();
            var unwanted: [20]*stream_mod.SendStream = undefined;
            for (&unwanted) |*s| {
                s.* = try client.openUniStream();
                try s.*.writeData("x");
            }
            try up[2].send.writeData(&data);
            up[2].send.close();

            var got: [3]usize = @splat(0);
            var seen: u64 = 0;
            var rounds: usize = 0;
            const done = while (server.local_err == null) : (rounds += 1) {
                try testing.expect(rounds < 200);
                if (!p.exchange()) {
                    sys.test_clock.? += 50 * ms;
                    try client.onTimeout();
                    server.onTimeout() catch {};
                }
                // As our layers do, it looks again only once something arrived.
                const arrivals = server.streams.arrivals();
                defer seen = arrivals;
                if (arrivals != seen) for (&got, 0..) |*n, i| {
                    const s = server.streams.getStream(4 * i) orelse continue;
                    while (s.recv.read()) |d| {
                        defer server.allocator.free(d);
                        try testing.expectEqualSlices(u8, data[n.*..][0..d.len], d);
                        n.* += d.len;
                    }
                    if (!s.recv.finished or s.send.fin_queued) continue;
                    try testing.expectEqual(data.len, n.*);
                    s.send.writeData("answer") catch server.close(1, "its handler heard of it");
                    s.send.close();
                };
                var it = server.streams.recv_streams.valueIterator();
                while (it.next()) |r| if (r.*.stop_sending_err == null) r.*.stopSending(7);
                for (up) |s| while (s.recv.read()) |d| testing.allocator.free(d);
                if (rounds == 2) for (up[0..2]) |s| {
                    try s.send.writeData(&data);
                    s.send.close();
                };
                memory.end();
                for (up) |s| {
                    if (!s.recv.finished) break;
                } else for (unwanted) |s| {
                    if (s.peer_stop_sending == null) break;
                } else break true;
            } else false;
            if (!done) {
                closed += 1;
                const e = server.local_err.?;
                if (!e.is_app) try testing.expectEqual(@backingInt(frame_mod.TransportError.internal_error), e.code);
                while (p.exchange()) {}
                try testing.expect(client.isDraining());
            }
            if (!memory.failed) break;
        }
        try testing.expect(k > 50 and closed > 25);
    }
}

/// HTTP/3 and WebTransport on one end of a `Pair`.
const WtEnd = struct {
    h3: h3_conn.H3Connection,
    wt: wt_session.WebTransportConnection,

    fn init(self: *WtEnd, gpa: std.mem.Allocator, conn: *connection.Connection) !void {
        self.h3 = .init(gpa, conn, conn.is_server);
        errdefer self.h3.deinit();
        self.h3.local_settings = .{
            .enable_connect_protocol = true,
            .h3_datagram = true,
            .enable_webtransport = true,
            .webtransport_max_sessions = 4,
            .wt_max_sessions_v13 = 4,
        };
        try self.h3.initConnection();
        self.wt = .init(gpa, &self.h3, conn, conn.is_server);
    }

    fn deinit(self: *WtEnd) void {
        self.wt.deinit();
        self.h3.deinit();
    }
};

test "out of memory: a WebTransport session runs to its end, or its connection is closed" {
    const said = "what a client says";
    var closed: usize = 0;
    var k: usize = 0;
    while (true) : (k += 1) {
        errdefer std.debug.print("allocation {d} failed\n", .{k});
        sys.test_clock = 1_000 * std.time.ns_per_s;
        defer sys.test_clock = null;
        var memory: FailOne = .{};
        var p: Pair = undefined;
        try p.meetOn(memory.allocator(), serverTls(), .{}, .{}, clientTls());
        defer p.deinit();
        const server = p.mgr.entries.items[0].conn;
        var c: WtEnd = undefined;
        try c.init(testing.allocator, p.client);
        defer c.deinit();
        var s: WtEnd = undefined;
        try s.init(memory.allocator(), server);
        defer s.deinit();
        memory.left = k;

        var session: ?u64 = null;
        var heard: usize = 0; // by the client, of the server's four streams
        var got: [3]std.ArrayList(u8) = @splat(.empty);
        defer for (&got) |*g| g.deinit(testing.allocator);
        var polls: usize = 0;
        var rounds: usize = 0;
        const code = over: while (rounds < 200) : (rounds += 1) {
            if (!p.exchange()) {
                sys.test_clock.? += 50 * ms;
                try p.client.onTimeout();
                server.onTimeout() catch {};
            }
            if (p.client.isDraining()) break null;
            while (true) : (polls += 1) {
                try testing.expect(polls < 1000);
                const ev = s.wt.poll() catch continue orelse break;
                const failed = "its handler heard of it";
                switch (ev) {
                    .connect_request => |r| s.wt.acceptSession(r.session_id) catch server.close(1, failed),
                    .stream_data => |d| {
                        defer server.allocator.free(d.data);
                        const n = if (d.stream_id & 2 != 0) 2 else d.stream_id / 4 - 1;
                        try got[n].appendSlice(testing.allocator, d.data);
                        if (!d.fin) continue;
                        try testing.expectEqualStrings(said, got[n].items);
                        got[n].clearRetainingCapacity();
                        if (n < 2) {
                            s.wt.sendStreamData(d.stream_id, "answer") catch server.close(1, failed);
                            s.wt.closeStream(d.stream_id);
                            continue;
                        }
                        _ = s.wt.sendUniMessage(session.?, null, "more") catch server.close(1, failed);
                        if (s.wt.openBidiStream(session.?, null)) |id| s.wt.closeStream(id) else |_| server.close(1, failed);
                    },
                    .session_closed => |end| break :over if (end.abrupt) null else end.error_code,
                    else => {},
                }
            }
            while (try c.wt.poll()) |ev| switch (ev) {
                .session_ready => |r| {
                    for (0..2) |_| {
                        const id = try c.wt.openBidiStream(r.session_id, null);
                        try c.wt.sendStreamData(id, said);
                        c.wt.closeStream(id);
                    }
                    _ = try c.wt.sendUniMessage(r.session_id, null, said);
                },
                .stream_data => |d| {
                    testing.allocator.free(d.data);
                    if (d.fin) heard += 1;
                    if (heard == 4) try c.wt.closeSessionWithError(session.?, 7, "bye");
                },
                else => {},
            };
            if (session == null and c.h3.peer_settings_received) session = try c.wt.connect("localhost", "/");
        } else return error.TestUnexpectedResult;
        if (code) |n| {
            try testing.expectEqual(@as(u32, 7), n);
        } else {
            closed += 1;
            while (p.exchange()) {}
            try testing.expect(server.local_err != null and p.client.isDraining());
        }
        if (!memory.failed) break;
    }
    std.debug.print("\nk={d} closed={d}\n", .{ k, closed });
    try testing.expect(k > 30 and closed > 20);
}

test "requests: a client at its stream limit gets a window of them answered each round trip" {
    const window = 10;
    const total = 300;
    for ([_]Link.Loss{ .none, .{ .periodic = .{ .period = 20, .burst = 2 } } }) |loss| {
        sys.test_clock = 1_000 * std.time.ns_per_s;
        defer sys.test_clock = null;
        var w: Wire = undefined;
        try w.init(.{ .initial_max_streams_bidi = window }, 10 * ms, loss);
        defer w.deinit();
        const client = w.pair.client;
        const start = sys.test_clock.?;

        var opened: usize = 0;
        var answered: usize = 0;
        var limit: u64 = 0;
        while (answered < total) {
            try testing.expect(sys.test_clock.? - start < 60 * std.time.ns_per_s);
            while (opened < total) : (opened += 1) {
                const s = client.openStream() catch break;
                try s.send.writeData("request");
                s.send.close();
            }
            answered += try serveRequests(client, w.server());
            try testing.expect(w.server().streams.streams.count() <= 4 * window);
            try testing.expect(client.streams.max_bidi_streams >= limit);
            limit = client.streams.max_bidi_streams;
            try w.step();
        }
        // Crediting a stream only once our FIN is acknowledged takes twice this.
        if (loss == .none) try testing.expect(sys.test_clock.? - start < (total / window + 5) * 20 * ms);
    }
}

test "datagrams: one as large as the path's packets arrives, each way" {
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    const config: connection.ConnectionConfig = .{ .max_datagram_frame_size = 65536 };
    var p: Pair = undefined;
    try p.initWith(config, config);
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    // Each end's MTU probes, and the ACKs held for them.
    for (0..10) |_| {
        sys.test_clock.? += 250 * std.time.ns_per_ms;
        while (p.exchange()) {}
    }

    var payload: [MAX_DGRAM]u8 = undefined;
    for (&payload, 0..) |*b, i| b.* = @truncate(i *% 31);
    for ([_][2]*connection.Connection{ .{ p.client, sconn }, .{ sconn, p.client } }) |ends| {
        const from, const to = ends;
        const max = from.maxDatagramPayloadSize().?;
        try testing.expect(max > 1350);
        try testing.expectError(error.DatagramTooLarge, from.sendDatagram(payload[0 .. max + 1]));
        try from.sendDatagram(payload[0..max]);
        while (p.exchange()) {}
        var buf: [MAX_DGRAM]u8 = undefined;
        const n = to.recvDatagram(&buf) orelse return error.Dropped;
        try testing.expectEqualSlices(u8, payload[0..max], buf[0..n]);
    }
}

test "datagrams: an end that takes them hears from one that doesn't" {
    // RFC 9221 §3: each end's parameter is about what it receives.
    const takes: connection.ConnectionConfig = .{ .max_datagram_frame_size = 65536 };
    for ([_]bool{ true, false }) |server_takes| {
        var p: Pair = undefined;
        try p.initWith(if (server_takes) takes else .{}, if (server_takes) .{} else takes);
        defer p.deinit();
        const sconn = p.mgr.entries.items[0].conn;
        const taker = if (server_takes) sconn else p.client;
        const other = if (server_takes) p.client else sconn;

        try testing.expectError(error.DatagramsNotEnabled, taker.sendDatagram("x"));
        try other.sendDatagram("one way");
        while (p.exchange()) {}
        var buf: [16]u8 = undefined;
        const n = taker.recvDatagram(&buf) orelse return error.Dropped;
        try testing.expectEqualStrings("one way", buf[0..n]);
        try testing.expect(!taker.isDraining() and !other.isDraining());
    }
}

test "ACK-only packets: a peer that never acknowledges them costs the server nothing" {
    // Every packet sent was recorded for loss detection, which only reaches
    // the largest packet acknowledged: a peer sending PINGs and never
    // acknowledging the ACKs they earned grew the server's records until it
    // ran out of memory.
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    const tracker = &sconn.pkt_handler.sent[@backingInt(ack_handler.EncLevel.application)];
    const held = tracker.sent_packets.count();

    var replies: usize = 0;
    for (0..1000) |_| {
        p.client.pending_frames.push(.ping);
        // Its own PINGs go unacknowledged too, so its window fills.
        replies += try p.sendUnheard() orelse break;
    }
    try testing.expect(replies >= 100);
    // The PINGs acknowledge what the server sent past the handshake.
    try testing.expect(tracker.sent_packets.count() <= held);
}

test "ACK-only packets: a one-way flow of datagrams draws one per two packets" {
    // RFC 9000 13.2.2. The server is visited after every packet, as its
    // event loop does, and has nothing to send back.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    const config: connection.ConnectionConfig = .{ .max_datagram_frame_size = 1200, .disable_pmtud = true };
    var p: Pair = undefined;
    try p.initWith(config, config);
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    const sent = sconn.total_packets_sent;

    var buf: [MAX_DGRAM]u8 = undefined;
    var resp: [MAX_DGRAM]u8 = undefined;
    const inputs = 20;
    for (0..inputs) |_| {
        sys.test_clock.? += std.time.ns_per_ms;
        try p.client.sendDatagram("input");
        const n = try p.client.send(&buf);
        try testing.expect(n > 0);
        _ = p.mgr.recvDatagram(buf[0..n], p.c_addr, p.s_addr, 0, &resp);
        while (true) {
            const m = try sconn.send(&buf);
            if (m == 0) break;
            p.client.handleDatagram(buf[0..m], .{ .to = p.c_addr, .from = p.s_addr, .datagram_size = m });
        }
    }
    // One more for the packet number the client skips (RFC 9000 21.4):
    // a gap is acknowledged at once.
    try testing.expect(sconn.total_packets_sent - sent <= inputs / 2 + 1);
    try testing.expectEqual(@as(u32, 0), p.client.pkt_handler.sent[2].ack_eliciting_in_flight);
}

test "ACK-only packets: with a byte threshold, small datagrams wait for the alarm" {
    // The server has nothing to send back, so the ACK goes alone, once.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    const config: connection.ConnectionConfig = .{ .max_datagram_frame_size = 1200, .disable_pmtud = true };
    var server_config = config;
    server_config.max_ack_delay = 60;
    server_config.ack_bytes_threshold = 2000;
    var p: Pair = undefined;
    try p.initWith(server_config, config);
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    for (0..3) |_| {
        sys.test_clock.? += 70 * std.time.ns_per_ms;
        while (p.exchange()) {}
    }
    // A gap would be acknowledged at once.
    p.client.pkt_handler.skip_pn = std.math.maxInt(u64);
    const sent = sconn.total_packets_sent;

    var buf: [MAX_DGRAM]u8 = undefined;
    var resp: [MAX_DGRAM]u8 = undefined;
    const first = sys.test_clock.? + std.time.ns_per_ms;
    for (0..20) |_| {
        sys.test_clock.? += std.time.ns_per_ms;
        try p.client.sendDatagram("input");
        const n = try p.client.send(&buf);
        _ = p.mgr.recvDatagram(buf[0..n], p.c_addr, p.s_addr, 0, &resp);
        try testing.expectEqual(@as(usize, 0), try sconn.send(&buf));
    }
    try testing.expectEqual(sent, sconn.total_packets_sent);
    // Set by the first, 1 ms short of the 60 advertised.
    const alarm = sconn.pkt_handler.recv[2].ack_alarm.?;
    try testing.expectEqual(first + 59 * std.time.ns_per_ms, alarm);

    sys.test_clock = alarm;
    _ = try sconn.fireTimers();
    try testing.expect(try sconn.send(&buf) > 0);
    try testing.expectEqual(@as(u64, 0), sconn.pkt_handler.recv[2].ack_eliciting_bytes);
    try testing.expectEqual(sent + 1, sconn.total_packets_sent);
}

test "transport parameters: each end advertises its max_ack_delay, min_ack_delay never above it" {
    var p: Pair = undefined;
    // Without the server's ACK_FREQUENCY, which would replace the client's own.
    try p.initWith(.{ .max_ack_delay = 60, .request_ack_frequency = false }, .{ .max_ack_delay = 0 });
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    const ms_ns: i64 = std.time.ns_per_ms;

    try testing.expectEqual(@as(u64, 60), p.client.peer_params.?.max_ack_delay);
    try testing.expectEqual(60 * ms_ns, p.client.pkt_handler.rtt_stats.max_ack_delay);
    try testing.expectEqual(60 * ms_ns, sconn.pkt_handler.recv[2].max_ack_delay_ns);

    const from_client = sconn.peer_params.?;
    try testing.expectEqual(@as(u64, 0), from_client.max_ack_delay);
    try testing.expectEqual(@as(i64, 0), p.client.pkt_handler.recv[2].max_ack_delay_ns);
    // draft-ietf-quic-ack-frequency forbids a min_ack_delay over max_ack_delay.
    try testing.expect(from_client.min_ack_delay.? <= from_client.max_ack_delay * 1000);
}

test "ACK_FREQUENCY: a server asks its client for fewer ACKs; a client never asks" {
    // draft-ietf-quic-ack-frequency. quic-zig advertises min_ack_delay at
    // both ends, so either could ask: a client asking would replace the
    // server's own ACK policy.
    for ([_]bool{ true, false }) |request| {
        var p: Pair = undefined;
        try p.initWith(.{ .request_ack_frequency = request }, .{});
        defer p.deinit();
        const sconn = p.mgr.entries.items[0].conn;
        const client_acks = &p.client.pkt_handler.recv[2];
        try testing.expectEqual(@as(u32, if (request) 11 else 2), client_acks.ack_eliciting_threshold);
        try testing.expectEqual(25 * std.time.ns_per_ms, client_acks.max_ack_delay_ns);
        try testing.expectEqual(@as(u32, 2), sconn.pkt_handler.recv[2].ack_eliciting_threshold);
    }
}

/// A Pair whose handshake's last packets were acknowledged, numbering
/// without the skips that read as gaps, on the virtual clock.
fn settledPair(p: *Pair, server_config: connection.ConnectionConfig, client_config: connection.ConnectionConfig) !*connection.Connection {
    try p.initWith(server_config, client_config);
    errdefer p.deinit();
    sys.test_clock.? += @as(i64, @intCast(@max(server_config.max_ack_delay, client_config.max_ack_delay))) * std.time.ns_per_ms;
    while (p.exchange()) {}
    const sconn = p.mgr.entries.items[0].conn;
    sconn.pkt_handler.skip_pn = std.math.maxInt(u64);
    try testing.expectEqual(@as(u64, 0), sconn.pkt_handler.bytes_in_flight);
    return sconn;
}

test "ACK_FREQUENCY: the packet that fills the server's window asks for its ACK at once" {
    // draft-ietf-quic-ack-frequency 8.1.1. The client waits for 11 packets,
    // more than the window holds: without IMMEDIATE_ACK the transfer would
    // stall until its max_ack_delay. Only the packet crossing the window
    // asks, full-size (its frame still fits) or small, also when it crosses
    // inside its AEAD tag; without our request, none.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    const Case = struct { request: bool = true, small: bool = true, in_tag: bool = false };
    for ([_]Case{ .{ .small = false }, .{}, .{ .in_tag = true }, .{ .request = false } }) |c| {
        const config: connection.ConnectionConfig = .{ .max_datagram_frame_size = 1200, .request_ack_frequency = c.request };
        var p: Pair = undefined;
        const sconn = try settledPair(&p, config, config);
        defer p.deinit();
        sconn.cc.congestion_window = 8 * sconn.cc.max_datagram_size; // below the pacer's burst
        // Only an IMMEDIATE_ACK could draw an ACK here.
        p.client.pkt_handler.recv[2].ack_eliciting_threshold = 100;

        if (!c.small) {
            const s = try sconn.openStream();
            try s.send.writeData(&@as([16 << 10]u8, @splat('x')));
        }
        var buf: [MAX_DGRAM]u8 = undefined;
        var full = false;
        while (!full) {
            if (c.small) try sconn.sendDatagram(&@as([100]u8, @splat('x')));
            const n = try sconn.send(&buf);
            try testing.expect(n > 0 and n <= sconn.packer.max_packet_size);
            full = sconn.pkt_handler.bytes_in_flight >= sconn.cc.sendWindow();
            p.client.handleDatagram(buf[0..n], .{ .to = p.c_addr, .from = p.s_addr, .datagram_size = n });
            try testing.expectEqual(full and c.request, p.client.pkt_handler.recv[2].ack_queued);
            // The next packet, as large, crosses 8 bytes before its end.
            if (c.in_tag and !full) sconn.cc.congestion_window = sconn.pkt_handler.bytes_in_flight + n - 8;
        }
    }
}

test "ACK_FREQUENCY: a PTO probe asks for its ACK at once" {
    // draft-ietf-quic-ack-frequency 7. The client got the packet and its ACK
    // was lost: the probe adds no gap to answer, so without IMMEDIATE_ACK it
    // waits out the client's max_ack_delay on top of the PTO.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    const sconn = try settledPair(&p, .{}, .{});
    defer p.deinit();

    const s = try sconn.openStream();
    try s.send.writeData("hello");
    var buf: [MAX_DGRAM]u8 = undefined;
    var n = try sconn.send(&buf);
    p.client.handleDatagram(buf[0..n], .{ .to = p.c_addr, .from = p.s_addr, .datagram_size = n });
    sys.test_clock = p.client.pkt_handler.recv[2].ack_alarm.?;
    try testing.expect(try p.client.send(&buf) > 0); // the ACK, lost

    sys.test_clock = sconn.nextTimeoutNs().?;
    _ = try sconn.fireTimers();
    try testing.expect(sconn.pto_probe_pending > 0);
    n = try sconn.send(&buf);
    p.client.handleDatagram(buf[0..n], .{ .to = p.c_addr, .from = p.s_addr, .datagram_size = n });
    try testing.expect(p.client.pkt_handler.recv[2].ack_queued);
}

test "PATH_CHALLENGE: a peer that never acknowledges the responses can't grow the server's records" {
    // PATH_RESPONSE goes out even when congestion-limited, so a peer
    // challenging in every packet and acknowledging nothing kept the server
    // sending, and recording, past its window.
    defer sys.test_clock = null;
    for ([_]u64{ 0, 1000 }) |window_packets| {
        sys.test_clock = 1_000 * std.time.ns_per_s;
        var p: Pair = undefined;
        try p.init();
        defer p.deinit();
        const sconn = p.mgr.entries.items[0].conn;
        const mds = sconn.cc.max_datagram_size;
        if (window_packets > 0) sconn.cc.congestion_window = window_packets * mds;
        const tracker = &sconn.pkt_handler.sent[@backingInt(ack_handler.EncLevel.application)];

        var replies: usize = 0;
        for (0..5000) |i| {
            var data: [8]u8 = undefined;
            std.mem.writeInt(u64, &data, i, .little);
            p.client.pending_frames.push(.{ .path_challenge = data });
            // It ignores its own window and pace, as an attacker would.
            p.client.pkt_handler.bytes_in_flight = 0;
            p.client.pacer = .init();
            sys.test_clock.? += std.time.ns_per_ms; // the server keeps to its own
            replies += try p.sendUnheard() orelse continue;
        }
        const window = sconn.cc.sendWindow();
        try testing.expect(replies >= window / mds);
        // Two datagrams of slack, and the packet that crossed it.
        try testing.expect(sconn.pkt_handler.bytes_in_flight >= window);
        try testing.expect(sconn.pkt_handler.bytes_in_flight <= window + 3 * MAX_DGRAM);
        try testing.expect(tracker.sent_packets.count() <= ack_handler.maxTrackedPackets(window, mds));
    }
}

test "PTO: probes a peer never acknowledges stop at the record limit" {
    // A peer that kept the connection alive and acknowledged nothing got up
    // to two more probes every PTO, and nothing ever released one.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    // An idle timeout of days stands in for the peer's packets keeping the
    // connection open.
    var p: Pair = undefined;
    const days = 30 * std.time.ms_per_day;
    try p.initWith(.{ .max_idle_timeout = days }, .{ .max_idle_timeout = days });
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    var buf: [MAX_DGRAM]u8 = undefined;
    sconn.pending_frames.push(.ping);
    for (0..20_000) |_| {
        while (try sconn.send(&buf) > 0) {}
        // A timer already due that fired without effect must not spin.
        const now = sys.test_clock.?;
        sys.test_clock = @max(now + std.time.ns_per_us, sconn.nextTimeoutNs() orelse break);
        try sconn.onTimeout();
    }
    const held = sconn.pkt_handler.trackedPackets();
    try testing.expect(held > 100);
    try testing.expect(held <= ack_handler.maxTrackedPackets(sconn.cc.sendWindow(), sconn.cc.max_datagram_size));

    // A probe still goes out at the limit, or a peer whose packets were lost
    // would get nothing to answer; its ACK of that probe frees the rest.
    sys.test_clock = @max(sys.test_clock.? + std.time.ns_per_us, sconn.nextTimeoutNs().?);
    try sconn.onTimeout();
    const m = try sconn.send(&buf);
    try testing.expect(m > 0);
    p.client.handleDatagram(buf[0..m], .{ .to = p.c_addr, .from = p.s_addr, .datagram_size = m });
    sys.test_clock.? += 30 * std.time.ns_per_ms;
    try p.client.onTimeout();
    var resp: [MAX_DGRAM]u8 = undefined;
    while (true) {
        const n = try p.client.send(&buf);
        if (n == 0) break;
        _ = p.mgr.recvDatagram(buf[0..n], p.c_addr, p.s_addr, 0, &resp);
    }
    try testing.expect(sconn.pkt_handler.trackedPackets() < held);
}

/// A server connection opened by one client Initial, from a client never
/// heard from again.
const HalfOpen = struct {
    mgr: connection_manager.ConnectionManager,
    client: *connection.Connection,

    fn init(self: *HalfOpen, server_tls: tls13.TlsConfig) !void {
        const alloc = testing.allocator;
        self.* = .{
            .mgr = connection_manager.ConnectionManager.init(alloc, server_tls, .{}, @splat(1), @splat(2)),
            .client = try alloc.create(connection.Connection),
        };
        errdefer {
            alloc.destroy(self.client);
            self.mgr.deinit();
        }
        try connection.connectInto(self.client, alloc, "localhost", .{}, clientTls(), null);
        self.client.paths[0].peer_addr = addr(4433);
        self.client.paths[0].local_addr = addr(40000);
        var buf: [MAX_DGRAM]u8 = undefined;
        var resp: [MAX_DGRAM]u8 = undefined;
        const n = try self.client.send(&buf);
        _ = self.mgr.recvDatagram(buf[0..n], addr(40000), addr(4433), 0, &resp);
    }

    fn deinit(self: *HalfOpen) void {
        self.client.deinit();
        testing.allocator.destroy(self.client);
        self.mgr.deinit();
    }

    fn server(self: *HalfOpen) *connection.Connection {
        return self.mgr.entries.items[0].conn;
    }
};

test "timers: an ACK alarm due alone takes one onTimeout call" {
    // The alarm stays due until a send carries the ACK: firing timers until
    // no deadline at all has passed would run onTimeout 8 times for it.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    const config: connection.ConnectionConfig = .{ .max_datagram_frame_size = 1200, .disable_pmtud = true };
    var p: Pair = undefined;
    try p.initWith(config, config);
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    // Everything from the handshake acknowledged, so no PTO is armed.
    for (0..3) |_| {
        sys.test_clock.? += 30 * std.time.ns_per_ms;
        while (p.exchange()) {}
    }
    // A gap would be acknowledged at once, with no alarm.
    p.client.pkt_handler.skip_pn = std.math.maxInt(u64);

    var buf: [MAX_DGRAM]u8 = undefined;
    var resp: [MAX_DGRAM]u8 = undefined;
    try p.client.sendDatagram("input");
    const n = try p.client.send(&buf);
    _ = p.mgr.recvDatagram(buf[0..n], p.c_addr, p.s_addr, 0, &resp);
    try testing.expectEqual(@as(usize, 0), try sconn.send(&buf));
    const alarm = sconn.pkt_handler.recv[2].ack_alarm.?;
    try testing.expectEqual(alarm, sconn.nextTimeoutNsAt(sys.test_clock.?).?);
    try testing.expect(sconn.nextOnTimeoutNs().? > alarm);

    sys.test_clock = alarm;
    try testing.expectEqual(@as(usize, 1), try sconn.fireTimers());
    try testing.expect(try sconn.send(&buf) > 0);
    try testing.expectEqual(@as(?i64, null), sconn.pkt_handler.recv[2].ack_alarm);
}

test "timers: a closing connection waits for its drain, not for an ACK it owes" {
    // Nothing sends that ACK while closing, so the alarm would stay due.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    const config: connection.ConnectionConfig = .{ .max_datagram_frame_size = 1200, .disable_pmtud = true };
    var p: Pair = undefined;
    try p.initWith(config, config);
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    p.client.pkt_handler.skip_pn = std.math.maxInt(u64);

    var buf: [MAX_DGRAM]u8 = undefined;
    var resp: [MAX_DGRAM]u8 = undefined;
    try p.client.sendDatagram("input");
    const n = try p.client.send(&buf);
    _ = p.mgr.recvDatagram(buf[0..n], p.c_addr, p.s_addr, 0, &resp);
    const alarm = sconn.pkt_handler.recv[2].ack_alarm.?;
    sconn.close(0, "");
    const drained = sconn.closing_start_time + 3 * sconn.pkt_handler.rtt_stats.pto();
    try testing.expect(drained > alarm);
    try testing.expectEqual(drained, sconn.nextTimeoutNsAt(sys.test_clock.?).?);
}

test "PTO: an expiry at the backoff cap fires each handshake space once" {
    // At the cap a fire no longer moved its space's deadline, so one expiry
    // fired up to 8 times and pto_count ran ahead of the probes sent.
    const start: i64 = 1_000 * std.time.ns_per_s;
    sys.test_clock = start;
    defer sys.test_clock = null;
    var h: HalfOpen = undefined;
    try h.init(serverTls());
    defer h.deinit();
    const sconn = h.server();
    var buf: [MAX_DGRAM]u8 = undefined;
    // The server's replies are all lost; past 6 s its probes are at the cap.
    var fires: usize = 0;
    var most: usize = 0;
    while (sys.test_clock.? - start < 9 * std.time.ns_per_s) {
        while (try sconn.send(&buf) > 0) {}
        const now = sconn.nextTimeoutNs() orelse break;
        sys.test_clock = now;
        const before = sconn.pkt_handler.pto_count;
        _ = try sconn.fireTimers();
        try testing.expect(sconn.pkt_handler.pto_count - before <= 2);
        fires += sconn.pkt_handler.pto_count - before;
        most = @max(most, sconn.pkt_handler.pto_count - before);
    }
    try testing.expect(fires >= 10);
    // Both spaces expiring together fire in one pass.
    try testing.expectEqual(@as(usize, 2), most);
}

test "PTO: a server out of amplification budget waits instead of spinning" {
    // Its flight is over 3x the client's Initial, so probes can't go out, and
    // the deadline, counted from the last packet sent, stayed in the past once
    // backed off to the cap: every pass fired again, a busy loop until the
    // handshake timeout. One spoofed Initial was enough.
    const S = struct {
        var secret_key_bytes: [32]u8 = undefined;
        var pub_key_bytes: [65]u8 = undefined;
        var intermediate: [6000]u8 = @splat(0x30);
        var cert_chain: [2][]const u8 = undefined;
        var alpn: [1][]const u8 = .{"bulk"};
    };
    const kp = EcdsaP256Sha256.KeyPair.generate(testing.io);
    S.secret_key_bytes = kp.secret_key.toBytes();
    S.pub_key_bytes = kp.public_key.toUncompressedSec1();
    S.cert_chain = .{ &S.pub_key_bytes, &S.intermediate };

    const start: i64 = 1_000 * std.time.ns_per_s;
    sys.test_clock = start;
    defer sys.test_clock = null;
    var h: HalfOpen = undefined;
    try h.init(.{ .cert_chain_der = &S.cert_chain, .private_key_bytes = &S.secret_key_bytes, .alpn = &S.alpn });
    defer h.deinit();
    const sconn = h.server();
    const budget = 3 * sconn.paths[0].bytes_received;
    var buf: [MAX_DGRAM]u8 = undefined;
    var passes: usize = 0;
    while (!sconn.isClosed()) : (passes += 1) {
        try testing.expect(passes < 100);
        while (try sconn.send(&buf) > 0) {}
        const now = @max(sconn.nextTimeoutNs() orelse break, sys.test_clock.? + std.time.ns_per_us);
        sys.test_clock = now;
        _ = try sconn.fireTimers();
    }
    try testing.expect(sconn.paths[0].bytes_sent > budget - 100 and sconn.paths[0].bytes_sent <= budget);
    try testing.expect(sys.test_clock.? - start >= 10 * std.time.ns_per_s);
}

test "PTO: a client sends no Application Data probe before the handshake is confirmed" {
    // RFC 9002 6.2.1. Its 1-RTT data goes out with its Finished, and until
    // HANDSHAKE_DONE it is the Handshake PTO that probes, resending both.
    const alloc = testing.allocator;
    const start: i64 = 1_000 * std.time.ns_per_s;
    sys.test_clock = start;
    defer sys.test_clock = null;
    var mgr = connection_manager.ConnectionManager.init(alloc, serverTls(), .{}, @splat(1), @splat(2));
    defer mgr.deinit();
    const client = try alloc.create(connection.Connection);
    defer alloc.destroy(client);
    try connection.connectInto(client, alloc, "localhost", .{}, clientTls(), null);
    defer client.deinit();
    client.paths[0].peer_addr = addr(4433);
    client.paths[0].local_addr = addr(40000);

    var buf: [MAX_DGRAM]u8 = undefined;
    var resp: [MAX_DGRAM]u8 = undefined;
    const n = try client.send(&buf);
    _ = mgr.recvDatagram(buf[0..n], addr(40000), addr(4433), 0, &resp);
    while (true) {
        const m = try mgr.entries.items[0].conn.send(&buf);
        if (m == 0) break;
        client.handleDatagram(buf[0..m], .{ .to = addr(40000), .from = addr(4433), .datagram_size = m });
    }
    try testing.expect(client.isEstablished() and !client.handshake_confirmed);
    const s = try client.openStream();
    try s.send.writeData("sent with the Finished");

    // Everything the client sends from here on is lost.
    const app = @backingInt(ack_handler.EncLevel.application);
    while (sys.test_clock.? - start < 3 * std.time.ns_per_s) {
        while (try client.send(&buf) > 0) {}
        sys.test_clock = client.nextTimeoutNs() orelse break;
        try client.onTimeout();
    }
    try testing.expect(client.pkt_handler.sent[app].ack_eliciting_in_flight > 0);
    try testing.expectEqual(@as(u32, 0), client.pkt_handler.sent[app].pto_count);
    try testing.expect(client.pkt_handler.sent[@backingInt(ack_handler.EncLevel.handshake)].pto_count > 0);
}

test "idle timeout: a peer gone with a packet in flight is waited out, not spun on" {
    // While a packet is unacknowledged, onTimeout() stretches the idle timeout
    // to cover the probes' backoff. The deadline handed to the loop didn't, so
    // from the plain timeout on every pass was due and did nothing.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    try p.initWith(.{ .max_idle_timeout = 200 }, .{ .max_idle_timeout = 200 });
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    sconn.pending_frames.push(.ping);
    var buf: [MAX_DGRAM]u8 = undefined;
    var passes: usize = 0;
    while (!sconn.isClosed()) : (passes += 1) {
        try testing.expect(passes < 100);
        while (try sconn.send(&buf) > 0) {} // the peer is gone
        const now = @max(sconn.nextTimeoutNs() orelse break, sys.test_clock.? + std.time.ns_per_us);
        sys.test_clock = now;
        _ = try sconn.fireTimers();
    }
    try testing.expect(sconn.isClosed());
}

test "PTO: a server's probes carry its ServerHello" {
    // Both probes of a PTO resend the server's in-flight CRYPTO. The first
    // left the ServerHello out, as a client with Handshake keys may; a server
    // has them before its client has seen any. Losing the second then cost a
    // round trip. The client's own retransmissions are lost too, so only the
    // server's probes can help.
    const c2s: Link.Loss = .{ .periodic = .{ .period = 1 << 60, .burst = 3, .phase = (1 << 60) - 1 } };
    const r = try runBulk(1000, c2s, .{ .periodic = .{ .period = 2, .burst = 1 } }, 50 * ms, 10 * std.time.ns_per_s);
    try testing.expect(r.finished);
    try testing.expect(r.elapsed_ns <= 400 * ms);
}

test "migration: a client moves to a connection ID it hasn't used" {
    // RFC 9000 §9.5. The handshake's, which a server gives a reset token too,
    // is not one.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const before = p.client.dcid;
    try testing.expect(p.client.initiateClientMigration());
    try testing.expect(!std.mem.eql(u8, &before, &p.client.dcid));
}

test "migration: a new address gets its PATH_CHALLENGE with the old path's packets still held" {
    // An IP change resets the window, and the old path's packets still
    // filled it, and the record limit sized from it: the challenge waited,
    // and the server's first packet to the new address carried only an ACK.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    const mds = sconn.cc.max_datagram_size;
    sconn.cc.congestion_window = 2000 * mds;
    var buf: [MAX_DGRAM]u8 = undefined;
    for (0..1100) |_| {
        sconn.pending_frames.push(.ping);
        while (try sconn.send(&buf) > 0) {}
        sys.test_clock.? += std.time.ns_per_ms;
    }
    const fresh = congestion.Cubic.init().sendWindow();
    try testing.expect(sconn.pkt_handler.bytes_in_flight > fresh + 2 * mds);
    try testing.expect(sconn.pkt_handler.trackedPackets() > ack_handler.maxTrackedPackets(fresh, mds));

    var moved = addr(40000);
    const in: *posix.sockaddr.in = @ptrCast(@alignCast(&moved));
    in.addr = std.mem.nativeToBig(u32, 0x7f000002);
    p.client.pending_frames.push(.ping);
    const n = try p.client.send(&buf);
    var resp: [MAX_DGRAM]u8 = undefined;
    _ = p.mgr.recvDatagram(buf[0..n], moved, p.s_addr, 0, &resp);

    const m = try sconn.send(&buf);
    try testing.expect(m > 0);
    p.client.handleDatagram(buf[0..m], .{ .to = moved, .from = p.s_addr, .datagram_size = m });
    var answered = false;
    for (p.client.pending_frames.queued()) |f| answered = answered or f == .path_response;
    try testing.expect(answered);
}

/// A network with addresses between a Pair's ends: a datagram arrives where
/// it is sent to, if the other end is there, and comes from where it was sent.
const Net = struct {
    p: *Pair,
    /// Where the client is, as the server sees it.
    client: posix.sockaddr.storage,
    /// Where the server can be reached.
    server: []const posix.sockaddr.storage,
    /// What the server sent somewhere the client isn't.
    astray: usize = 0,
    astray_bytes: usize = 0,
    /// The same of the client's.
    unreached: usize = 0,
    /// Bytes the server was sent from where the client isn't.
    copied_bytes: usize = 0,

    fn serverConn(self: *Net) *connection.Connection {
        return self.p.mgr.entries.items[0].conn;
    }

    /// One datagram from the client, or null if it has none.
    fn fromClient(self: *Net, buf: *[MAX_DGRAM]u8) !?[]u8 {
        const n = try self.p.client.send(buf);
        return if (n == 0) null else buf[0..n];
    }

    fn deliver(self: *Net, bytes: []u8, from: posix.sockaddr.storage, to: posix.sockaddr.storage) void {
        var resp: [MAX_DGRAM]u8 = undefined;
        _ = self.p.mgr.recvDatagram(bytes, from, to, 0, &resp);
    }

    /// The client's PING, sent to where it takes the server to be.
    fn ping(self: *Net) !void {
        var buf: [MAX_DGRAM]u8 = undefined;
        self.p.client.pending_frames.push(.ping);
        while (try self.fromClient(&buf)) |d| self.deliver(d, self.client, self.p.client.peerAddress().*);
    }

    /// A packet of the client's from `from`, `frame` alone in it: it doesn't
    /// move the connection.
    fn probe(self: *Net, frame: frame_mod.Frame, from: posix.sockaddr.storage) !void {
        const c = self.p.client;
        var buf: [MAX_DGRAM]u8 = undefined;
        const seal = &c.pkt_num_spaces[2].crypto_seal.?;
        const n = try c.packer.packPathProbe(&buf, 1200, c.dcid[0..c.dcid_len], &.{frame}, &c.pkt_handler, seal, sys.test_clock.?);
        self.deliver(buf[0..n], from, self.p.s_addr);
    }

    /// Its PING, and a copy that somebody at `from` sent on and that came first.
    fn pingCopied(self: *Net, from: posix.sockaddr.storage) !void {
        var buf: [MAX_DGRAM]u8 = undefined;
        self.p.client.pending_frames.push(.ping);
        while (try self.fromClient(&buf)) |d| {
            var copy: [MAX_DGRAM]u8 = undefined;
            @memcpy(copy[0..d.len], d);
            self.copied_bytes += d.len;
            self.deliver(copy[0..d.len], from, self.p.client.peerAddress().*);
            self.deliver(d, self.client, self.p.client.peerAddress().*);
        }
    }

    /// Both ends send all they have. False once neither had anything.
    fn round(self: *Net) !bool {
        var buf: [MAX_DGRAM]u8 = undefined;
        var any = false;
        while (try self.fromClient(&buf)) |d| {
            any = true;
            const to = self.p.client.peerAddress().*;
            for (self.server) |at| {
                if (connection.sockaddrEql(&at, &to)) break self.deliver(d, self.client, to);
            } else self.unreached += 1;
        }
        const s = self.serverConn();
        while (true) {
            const n = try s.send(&buf);
            if (n == 0) break;
            any = true;
            if (connection.sockaddrEql(s.peerAddress(), &self.client)) {
                self.p.client.handleDatagram(buf[0..n], .{ .to = self.client, .from = s.localAddress().*, .datagram_size = n });
            } else {
                self.astray += 1;
                self.astray_bytes += n;
            }
        }
        return any;
    }

    fn settle(self: *Net) !void {
        var rounds: usize = 0;
        while (try self.round()) : (rounds += 1) try testing.expect(rounds < 5000);
    }

    /// `settle`, with the clock going on from timer to timer for `ns`.
    fn run(self: *Net, ns: i64) !void {
        const end = sys.test_clock.? + ns;
        while (true) {
            try self.settle();
            var next = end;
            for ([_]*connection.Connection{ self.p.client, self.serverConn() }) |c| {
                if (c.nextTimeoutNs()) |t| next = @min(next, t);
            }
            // A timer already due that fired without effect must not spin.
            sys.test_clock = @max(sys.test_clock.? + std.time.ns_per_us, next);
            if (sys.test_clock.? >= end) return;
            for ([_]*connection.Connection{ self.p.client, self.serverConn() }) |c| {
                if (c.nextTimeoutNs()) |t| if (t <= sys.test_clock.?) try c.onTimeout();
            }
        }
    }
};

fn addrAt(ip: u32, port: u16) posix.sockaddr.storage {
    var st = addr(port);
    const in: *posix.sockaddr.in = @ptrCast(@alignCast(&st));
    in.addr = std.mem.nativeToBig(u32, ip);
    return st;
}

/// Has the server send `len` bytes on a stream of its own.
fn serverStream(net: *Net, len: usize) !u64 {
    const s = try net.serverConn().openUniStream();
    const data = try testing.allocator.alloc(u8, len);
    defer testing.allocator.free(data);
    @memset(data, 'x');
    try s.writeData(data);
    s.close();
    return s.stream_id;
}

/// How much of stream `id` the client has, once it has it all.
fn clientHas(net: *Net, id: u64) usize {
    const rs = net.p.client.streams.recv_streams.get(id) orelse return 0;
    var n: usize = 0;
    while (rs.read()) |d| {
        n += d.len;
        testing.allocator.free(d);
    }
    return n;
}

test "migration: a client's packet sent on from elsewhere doesn't take its connection away" {
    // RFC 9000 §9.3.3. One copy that came before the packet itself moved the
    // server there for good, whether or not anyone answered: the client heard
    // nothing more.
    for ([_]u32{ 0x7f000001, 0x7f000009 }) |ip| {
        sys.test_clock = 1_000 * std.time.ns_per_s;
        defer sys.test_clock = null;
        var p: Pair = undefined;
        _ = try settledPair(&p, .{}, .{});
        defer p.deinit();
        var net: Net = .{ .p = &p, .client = p.c_addr, .server = &.{p.s_addr} };
        const s = net.serverConn();

        const elsewhere = addrAt(ip, 6000);
        try net.pingCopied(elsewhere);
        const id = try serverStream(&net, 200 << 10);
        try net.run(std.time.ns_per_s);
        try testing.expectEqual(@as(usize, 200 << 10), clientHas(&net, id));
        try testing.expect(connection.sockaddrEql(&net.client, s.peerAddress()));

        // Nobody answers there, and it isn't asked for ever.
        try net.run(20 * std.time.ns_per_s);
        try testing.expect(connection.sockaddrEql(&net.client, s.peerAddress()));
        try testing.expect(net.astray > 1 and net.astray < 10);
        try testing.expect(net.astray_bytes <= 3 * net.copied_bytes);
        const before = net.astray;
        try net.run(5 * std.time.ns_per_s);
        try testing.expectEqual(before, net.astray);
        const more = try serverStream(&net, 5000);
        try net.run(std.time.ns_per_s);
        try testing.expectEqual(@as(usize, 5000), clientHas(&net, more));
    }
}

test "migration: only the address asked can answer for itself" {
    // RFC 9000 §8.2. The question for the address left behind went to where
    // the client was, and its answer lifted the 3x limit for the other: bytes
    // for whoever is there.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    _ = try settledPair(&p, .{}, .{});
    defer p.deinit();
    var net: Net = .{ .p = &p, .client = p.c_addr, .server = &.{p.s_addr} };
    const s = net.serverConn();
    const victim = addrAt(0xc6336409, 6000);
    try net.pingCopied(victim);
    for (0..10) |_| {
        try net.ping();
        try net.run(500 * ms);
        try s.onTimeout();
    }
    for (&s.paths) |*path| try testing.expect(!path.is_validated or !connection.sockaddrEql(&victim, &path.peer_addr));
}

test "migration: an address that has the client answer for it gets nothing" {
    // RFC 9000 §9.3.3. The answer comes from where the client is, and with it
    // goes the claim that it has moved.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    const s = try settledPair(&p, .{}, .{});
    defer p.deinit();
    var net: Net = .{ .p = &p, .client = p.c_addr, .server = &.{p.s_addr} };
    const elsewhere = addrAt(0x7f000009, 6000);
    try net.pingCopied(elsewhere);
    var buf: [MAX_DGRAM]u8 = undefined;
    const n = try s.send(&buf);
    try testing.expect(connection.sockaddrEql(&elsewhere, s.peerAddress()));
    p.client.handleDatagram(buf[0..n], .{ .to = p.c_addr, .from = p.s_addr, .datagram_size = n });
    try net.run(5 * std.time.ns_per_s);
    try testing.expect(s.paths[1 - s.active_path_idx].is_validated);
    try testing.expect(connection.sockaddrEql(&net.client, s.peerAddress()));
    try testing.expectEqual(@as(usize, 0), net.astray);
}

test "migration: packets sent on from many addresses leave connection IDs for a real move" {
    // RFC 9000 §5.1.2, §9.5. Every address asked takes one of the few IDs the
    // client has given us, which has to go back to it for others to come.
    for ([_]i64{ 0, 10 * ms }) |gap| {
        errdefer std.debug.print("gap={d}\n", .{gap});
        sys.test_clock = 1_000 * std.time.ns_per_s;
        defer sys.test_clock = null;
        var p: Pair = undefined;
        const s = try settledPair(&p, .{}, .{});
        defer p.deinit();
        var net: Net = .{ .p = &p, .client = p.c_addr, .server = &.{p.s_addr} };
        for (0..100) |i| {
            try net.pingCopied(addrAt(0x0a000000 + @as(u32, @intCast(i)), 6000));
            if (gap > 0) try net.run(gap);
        }
        try net.run(5 * std.time.ns_per_s);
        try testing.expect(s.isEstablished() and p.client.isEstablished());
        try testing.expect(connection.sockaddrEql(&net.client, s.peerAddress()));

        const before = s.dcid_seq;
        net.client = addrAt(0x7f000009, 6000);
        try net.ping();
        try net.run(std.time.ns_per_s);
        try testing.expect(connection.sockaddrEql(&net.client, s.peerAddress()));
        try testing.expect(s.dcid_seq != before);
        try testing.expectEqual(@as(usize, 0), s.retiring_cids.items.len);
    }
}

test "migration: a client that only asks is answered and asked, and goes there later at once" {
    // RFC 9000 §9.1, §9.5: with an ID of that path's own, and nothing moves.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    const s = try settledPair(&p, .{}, .{});
    defer p.deinit();
    var net: Net = .{ .p = &p, .client = p.c_addr, .server = &.{p.s_addr} };
    const elsewhere = addrAt(0x7f000009, 6000);
    const asking = &p.client.paths[1 - p.client.active_path_idx].validator;
    asking.* = .{ .state = .pending, .challenge_data = "question".* };

    try net.probe(.{ .path_challenge = "question".* }, elsewhere);
    var buf: [MAX_DGRAM]u8 = undefined;
    const n = try s.send(&buf);
    try testing.expect(connection.sockaddrEql(&elsewhere, s.peerAddress()));
    try testing.expectEqual(@as(usize, 1200), n);
    var id: [20]u8 = undefined;
    @memcpy(id[0..s.dcid_len], buf[1..][0..s.dcid_len]);
    try testing.expect(!std.mem.eql(u8, id[0..s.dcid_len], s.dcid[0..s.dcid_len]));
    p.client.handleDatagram(buf[0..n], .{ .to = elsewhere, .from = p.s_addr, .datagram_size = n });
    try testing.expectEqual(connection.PathValidationState.validated, asking.state);
    const answer = for (p.client.pending_frames.queued()) |f| {
        if (f == .path_response) break f.path_response;
    } else return error.NotAsked;

    try net.probe(.{ .path_response = answer }, elsewhere);
    try testing.expect(s.paths[1 - s.active_path_idx].is_validated);
    try net.run(std.time.ns_per_s);
    try testing.expect(connection.sockaddrEql(&p.c_addr, s.peerAddress()));

    net.client = elsewhere;
    try net.ping();
    try testing.expect(connection.sockaddrEql(&elsewhere, s.peerAddress()));
    try testing.expectEqualSlices(u8, id[0..s.dcid_len], s.dcid[0..s.dcid_len]);
}

test "migration: a client that moved is followed once it has answered from there" {
    // RFC 9000 §9.3. What was in flight to where it was is sent again at once,
    // not when a PTO finds it missing.
    for ([_]u32{ 0x7f000001, 0x7f000009 }) |ip| {
        sys.test_clock = 1_000 * std.time.ns_per_s;
        defer sys.test_clock = null;
        var p: Pair = undefined;
        const s = try settledPair(&p, .{}, .{ .max_ack_delay = 60 });
        defer p.deinit();
        var net: Net = .{ .p = &p, .client = p.c_addr, .server = &.{p.s_addr} };
        s.pkt_handler.rtt_stats.updateRtt(40 * ms, 0, true);
        const window = 20_000;
        s.cc.congestion_window = window;

        net.client = addrAt(ip, 6000);
        const id = try serverStream(&net, 20_000);
        _ = try net.round();
        try testing.expect(net.astray_bytes > 10_000); // the server knows of no move yet
        const pto = s.pkt_handler.rtt_stats.pto();

        // The question comes first, and nothing else goes there before the answer.
        try net.ping();
        var buf: [MAX_DGRAM]u8 = undefined;
        const n = try s.send(&buf);
        try testing.expect(n > 0);
        try testing.expect(connection.sockaddrEql(&net.client, s.peerAddress()));
        var rest: [MAX_DGRAM]u8 = undefined;
        while (try s.send(&rest) > 0) try testing.expect(connection.sockaddrEql(&p.c_addr, s.peerAddress()));
        p.client.handleDatagram(buf[0..n], .{ .to = net.client, .from = p.s_addr, .datagram_size = n });
        while (try net.fromClient(&buf)) |d| net.deliver(d, net.client, p.s_addr);

        try testing.expect(connection.sockaddrEql(&net.client, s.peerAddress()));
        // Another port of the same host is the same path, for all that is known of it (§9.4).
        const same_host = ip == 0x7f000001;
        try testing.expectEqual(same_host, s.pkt_handler.rtt_stats.has_measurement);
        try testing.expectEqual(if (same_host) window else congestion.Cubic.init().sendWindow(), s.cc.sendWindow());
        try testing.expectEqual(60 * ms, s.pkt_handler.rtt_stats.max_ack_delay); // the peer's, not the path's

        try net.run(pto - ms);
        try testing.expectEqual(@as(usize, 20_000), clientHas(&net, id));
    }
}

test "migration: a client goes to the server's preferred address once that has answered" {
    // RFC 9000 §9.6.2. It went there as soon as it had the address: with a
    // firewall in between, that was the end of the connection.
    for ([_]bool{ true, false }) |reachable| {
        sys.test_clock = 1_000 * std.time.ns_per_s;
        defer sys.test_clock = null;
        var p: Pair = undefined;
        try p.start(serverTls(), .{ .max_ack_delay = 60, .preferred_address = .{ .ipv4_addr = .{ 127, 0, 0, 2 }, .ipv4_port = 4434 } }, .{}, clientTls());
        defer p.deinit();
        const preferred = addrAt(0x7f000002, 4434);
        var net: Net = .{ .p = &p, .client = p.c_addr, .server = if (reachable) &.{ p.s_addr, preferred } else &.{p.s_addr} };
        try net.run(20 * std.time.ns_per_s);

        errdefer std.debug.print("reachable: {any}\n", .{reachable});
        const at: *const posix.sockaddr.storage = if (reachable) &preferred else &p.s_addr;
        try testing.expect(connection.sockaddrEql(at, p.client.peerAddress()));
        try testing.expect(connection.sockaddrEql(at, net.serverConn().localAddress()));
        try testing.expectEqual(@as(u64, @intFromBool(reachable)), p.client.dcid_seq);
        try testing.expectEqual(60 * ms, p.client.pkt_handler.rtt_stats.max_ack_delay);
        if (!reachable) try testing.expect(net.unreached > 1 and net.unreached < 10);

        const id = try serverStream(&net, 100 << 10);
        try net.run(std.time.ns_per_s);
        try testing.expectEqual(@as(usize, 100 << 10), clientHas(&net, id));
    }
}

test "qlog: every packet the server sends is traced once, as its own type" {
    // One event per datagram, numbered after the highest space with keys:
    // coalesced packets went untraced, a Handshake packet sent once 1-RTT
    // keys existed was logged as the last 1-RTT one, and a CONNECTION_CLOSE
    // never appeared.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [64]u8 = undefined;
    const dir = try std.fmt.bufPrint(&dir_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    var p: Pair = undefined;
    try p.initWith(.{ .qlog_dir = dir }, .{});
    defer p.deinit();
    for (0..10) |_| {
        p.client.pending_frames.push(.ping);
        _ = p.exchange();
    }
    const sconn = p.mgr.entries.items[0].conn;
    sconn.close(0, "");
    var buf: [MAX_DGRAM]u8 = undefined;
    _ = try sconn.send(&buf);

    // Written as it happens, so readable before the connection closes.
    var path_buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "{s}/{x}_server.sqlog", .{ dir, p.client.odcid_buf[0..p.client.odcid_len] });
    const trace = try sys.readFileAlloc(testing.allocator, path, 1 << 20);
    defer testing.allocator.free(trace);
    const sent = "\"transport:packet_sent\",\"data\":{\"header\":{\"packet_type\":";
    const handler = &sconn.pkt_handler;
    var skipped: u64 = 0;
    for (handler.skipped_pns) |pn| skipped += @intFromBool(pn != null);
    try testing.expectEqual(handler.next_pn[0], std.mem.count(u8, trace, sent ++ "\"initial\""));
    try testing.expectEqual(handler.next_pn[1], std.mem.count(u8, trace, sent ++ "\"handshake\""));
    try testing.expectEqual(handler.next_pn[2] - skipped, std.mem.count(u8, trace, sent ++ "\"1RTT\""));
}

test "qlog: a client has its file, the start of its log in it, once its address is proven" {
    // Opened for every Initial accepted, files were anyone's to make: a
    // packet each, from an address that needn't exist.
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var dir_buf: [64]u8 = undefined;
    const dir = try std.fmt.bufPrint(&dir_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    var p: Pair = undefined;
    try p.initWith(.{ .qlog_dir = dir }, .{});
    defer p.deinit();

    const c = try testing.allocator.create(connection.Connection);
    defer testing.allocator.destroy(c);
    try connection.connectInto(c, testing.allocator, "localhost", .{}, clientTls(), null);
    defer c.deinit();
    const from = addr(40001);
    c.paths[0].peer_addr = p.s_addr;
    c.paths[0].local_addr = from;
    var path_buf: [128]u8 = undefined;
    const path = try std.fmt.bufPrint(&path_buf, "{s}/{x}_server.sqlog", .{ dir, c.odcid_buf[0..c.odcid_len] });

    var buf: [MAX_DGRAM]u8 = undefined;
    var resp: [MAX_DGRAM]u8 = undefined;
    for (0..10) |round| {
        while (true) {
            const n = try c.send(&buf);
            if (n == 0) break;
            _ = p.mgr.recvDatagram(buf[0..n], from, p.s_addr, 0, &resp);
        }
        try testing.expectEqual(@as(usize, 2), p.mgr.entries.items.len);
        const server = p.mgr.entries.items[1].conn;
        while (true) {
            const n = try server.send(&buf);
            if (n == 0) break;
            c.handleDatagram(buf[0..n], .{ .to = from, .from = p.s_addr, .datagram_size = n });
        }
        if (round > 0) continue;
        if (sys.openFileRead(path)) |file| {
            file.close();
            return error.FileForAnyone;
        } else |err| try testing.expectEqual(error.FileNotFound, err);
    }
    try testing.expect(c.handshake_confirmed);
    const trace = try sys.readFileAlloc(testing.allocator, path, 1 << 20);
    defer testing.allocator.free(trace);
    try testing.expect(std.mem.startsWith(u8, trace, "{\"qlog_version\""));
    const started = std.mem.indexOf(u8, trace, "transport:connection_started").?;
    const initial = std.mem.indexOf(u8, trace, "\"transport:packet_received\",\"data\":{\"header\":{\"packet_type\":\"initial\"").?;
    const handshake = std.mem.indexOf(u8, trace, "\"transport:packet_received\",\"data\":{\"header\":{\"packet_type\":\"handshake\"").?;
    try testing.expect(started < initial and initial < handshake);
}

test "stateless reset: a client whose server lost the connection drains" {
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();

    p.mgr.removeConnection(p.mgr.entries.items[0]);

    const s = try p.client.openStream();
    try s.send.writeData(&@as([64]u8, @splat('x')));
    var buf: [MAX_DGRAM]u8 = undefined;
    var resp: [MAX_DGRAM]u8 = undefined;
    const n = try p.client.send(&buf);
    const reset = switch (p.mgr.recvDatagram(buf[0..n], p.c_addr, p.s_addr, 0, &resp)) {
        .send_response => |r| r,
        else => return error.TestUnexpectedResult,
    };
    p.client.handleDatagram(@constCast(reset), .{ .to = p.c_addr, .from = p.s_addr, .datagram_size = reset.len });
    try testing.expect(p.client.isDraining());
    try testing.expect(p.client.received_stateless_reset);
    try testing.expectEqual(@as(usize, 0), try p.client.send(&buf));
}

test "stateless reset: the server drains a connection its client reset" {
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();

    // A client's first connection ID comes without a token, so the server has
    // to be using a later one. The reset's own DCID is random.
    const entry = p.mgr.entries.items[0];
    const sconn = entry.conn;
    try testing.expect(p.client.rotateLocalCids(null));
    while (p.exchange()) {}
    const token = for (&p.client.local_cid_pool.entries) |*e| {
        if (e.occupied and e.seq_num == sconn.dcid_seq) break e.stateless_reset_token;
    } else return error.TestUnexpectedResult;
    var reset: [48]u8 = undefined;
    sys.randomBytes(&reset);
    reset[0] = 0x40 | (reset[0] & 0x3f);
    @memcpy(reset[reset.len - stateless_reset.TOKEN_LEN ..], &token);

    var resp: [MAX_DGRAM]u8 = undefined;
    // As a pass leaves it, with nothing to look at.
    entry.needs_visit = false;
    entry.needs_poll = false;
    p.mgr.settleVisits();
    try testing.expect(p.mgr.recvDatagram(&reset, p.c_addr, p.s_addr, 0, &resp) == .processed);
    try testing.expect(sconn.isDraining());
    try testing.expect(sconn.received_stateless_reset);
    // Draining ends on a deadline only a visit puts in the timers.
    try testing.expect(entry.queued and entry.needs_visit);
}

test "connection IDs: a peer may retire only one it was sent" {
    // RFC 9000 19.16. Allowed as soon as it was issued, each retirement queued
    // the next CID to retire: 96 bytes held for 3 on the wire, without end.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    const newest = sconn.local_cid_pool.next_seq_num - 1;

    // The first is the peer's to retire. The second is what replaces it.
    for ([_]u64{ newest, newest + 1 }) |seq| p.client.pending_frames.push(.{ .retire_connection_id = seq });
    var buf: [MAX_DGRAM]u8 = undefined;
    var resp: [MAX_DGRAM]u8 = undefined;
    const n = try p.client.send(&buf);
    _ = p.mgr.recvDatagram(buf[0..n], p.c_addr, p.s_addr, 0, &resp);
    try testing.expectEqual(newest + 1, sconn.local_cid_pool.next_seq_num - 1);
    try testing.expectEqual(@as(?u64, 0x0a), if (sconn.local_err) |e| e.code else null);
}

test "connection IDs: a replacement routes before the peer hears of it, the frame queue full or not" {
    // Routing is synced after a received packet: one issued while sending
    // would leave a peer that switched to it at once cut off.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    for ([_]bool{ false, true }) |full| {
        var p: Pair = undefined;
        try p.init();
        defer p.deinit();
        const e = p.mgr.entries.items[0];
        const pool = &e.conn.local_cid_pool;
        const newest = pool.next_seq_num - 1;
        var id: u64 = 1; // none merge
        while (full and e.conn.pending_frames.tryPush(.{ .max_stream_data = .{ .stream_id = id, .max = 1 } })) id += 4;

        p.client.pending_frames.push(.{ .retire_connection_id = newest });
        var buf: [MAX_DGRAM]u8 = undefined;
        var resp: [MAX_DGRAM]u8 = undefined;
        const n = try p.client.send(&buf);
        _ = p.mgr.recvDatagram(buf[0..n], p.c_addr, p.s_addr, 0, &resp);
        while (try e.conn.send(&buf) > 0) {}
        try testing.expectEqual(newest + 1, e.conn.packer.cid_seq_sent);
        for (&pool.entries) |*c| {
            if (c.occupied) try testing.expect(p.mgr.findByDcid(c.getCid()) == e);
        }
    }
}

const packet = @import("packet.zig");
const io = @import("../io_compat.zig");

/// Where the first short-header packet of a datagram starts: its length if
/// it has none.
fn shortHeaderStart(bytes: []u8) !usize {
    var pos: usize = 0;
    while (pos < bytes.len and bytes[pos] & 0x80 != 0) {
        var r = io.fixedBufferStream(bytes[pos..]);
        const h = try packet.Header.parse(&r, 0);
        pos += r.seek + h.remainder_len;
    }
    return pos;
}

test "handshake: the server holds 1-RTT packets until the client's Finished" {
    // RFC 9001 5.7: before it, the client is not authenticated. Held, they
    // are stamped when they are read in the end, not when they arrived.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    const alloc = testing.allocator;
    var mgr = connection_manager.ConnectionManager.init(alloc, serverTls(), .{}, @splat(1), @splat(2));
    defer mgr.deinit();
    const client = try alloc.create(connection.Connection);
    defer alloc.destroy(client);
    try connection.connectInto(client, alloc, "localhost", .{}, .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &client_alpn,
        .server_name = "localhost",
        .skip_cert_verify = true,
    }, null);
    defer client.deinit();
    const c_addr = addr(40000);
    const s_addr = addr(4433);
    client.paths[0].peer_addr = s_addr;
    client.paths[0].local_addr = c_addr;

    var buf: [MAX_DGRAM]u8 = undefined;
    var resp: [MAX_DGRAM]u8 = undefined;
    var i: usize = 0;
    while (!client.isEstablished() and i < 20) : (i += 1) {
        while (true) {
            const n = client.send(&buf) catch break;
            if (n == 0) break;
            _ = mgr.recvDatagram(buf[0..n], c_addr, s_addr, 0, &resp);
        }
        for (mgr.entries.items) |e| while (true) {
            const n = e.conn.send(&buf) catch break;
            if (n == 0) break;
            client.handleDatagram(buf[0..n], .{ .to = c_addr, .from = s_addr, .datagram_size = n });
        };
    }
    const sconn = mgr.entries.items[0].conn;
    try testing.expect(client.isEstablished() and !sconn.isEstablished());

    const s = try client.openStream();
    try s.send.writeData("before Finished");
    var dgrams: [4][MAX_DGRAM]u8 = undefined;
    var lens: [4]usize = undefined;
    var count: usize = 0;
    while (count < dgrams.len) : (count += 1) {
        lens[count] = try client.send(&dgrams[count]);
        if (lens[count] == 0) break;
    }
    // 1-RTT parts first: the server must not act on them yet.
    mgr.recv_time = sys.test_clock.?;
    for (dgrams[0..count], lens[0..count]) |*d, n| {
        const at = try shortHeaderStart(d[0..n]);
        if (at < n) _ = mgr.recvDatagram(d[at..n], c_addr, s_addr, 0, &resp);
    }
    try testing.expect(sconn.streams.getStream(s.stream_id) == null);

    // The Finished completes the handshake, and what was held is read then.
    sys.test_clock.? += std.time.ns_per_s;
    mgr.recv_time = sys.test_clock.? - 2 * std.time.ns_per_ms;
    for (dgrams[0..count], lens[0..count]) |*d, n| {
        const at = try shortHeaderStart(d[0..n]);
        if (at > 0) _ = mgr.recvDatagram(d[0..at], c_addr, s_addr, 0, &resp);
    }
    try testing.expect(sconn.isEstablished());
    try testing.expect(sconn.streams.getStream(s.stream_id) != null);
    try testing.expectEqual(sys.test_clock.?, sconn.last_packet_received_time);

    // Read at a time its reader gives, a packet is stamped with that.
    try s.send.writeData("after");
    const n = try client.send(&buf);
    mgr.recv_time = sys.test_clock.? - std.time.ns_per_ms;
    _ = mgr.recvDatagram(buf[0..n], c_addr, s_addr, 0, &resp);
    try testing.expectEqual(mgr.recv_time.?, sconn.last_packet_received_time);
}

test "handshake: with no protocol agreed on, it ends in no_application_protocol" {
    // RFC 9001 §8.1, which has a client say so too.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    for ([_]bool{ true, false }) |client_offers| {
        var server_tls = serverTls();
        var client_tls = clientTls();
        if (client_offers) server_tls.alpn = &.{} else client_tls.alpn = &.{};
        var p: Pair = undefined;
        try p.meet(server_tls, .{}, .{}, client_tls);
        defer p.deinit();
        for ([_]*connection.Connection{ p.client, p.mgr.entries.items[0].conn }) |conn| {
            const err = conn.local_err orelse return error.TestUnexpectedResult;
            try testing.expect(!err.is_app);
            try testing.expectEqual(0x178, err.code);
        }
    }
}

test "handshake: a server's stream data leaves with its first flight, its control frames after the Finished" {
    // 0.5-RTT (RFC 9001 5.7): HTTP/3's SETTINGS reach a client waiting on
    // them for its CONNECT with the handshake, not a round trip later. A
    // 1-RTT PING then would draw a 1-RTT ACK the server cannot read yet.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var h: HalfOpen = undefined;
    try h.init(serverTls());
    defer h.deinit();
    const sconn = h.server();
    const s = try sconn.openUniStream();
    try s.writeData("settings");
    var buf: [MAX_DGRAM]u8 = undefined;
    while (true) {
        const m = try sconn.send(&buf);
        if (m == 0) break;
        h.client.handleDatagram(buf[0..m], .{ .to = addr(40000), .from = addr(4433), .datagram_size = m });
    }
    try testing.expect(h.client.isEstablished() and !sconn.isEstablished());

    const r = h.client.streams.getRecvStream(s.stream_id) orelse return error.TestUnexpectedResult;
    const got = r.read() orelse return error.TestUnexpectedResult;
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("settings", got);

    // The client's ACKs are lost. Its PTO resends the handshake, which
    // leaves the PING pushed with it no room below 1-RTT, so it waits.
    while (sconn.pkt_handler.pto_count == 0) {
        sys.test_clock = sconn.nextTimeoutNs() orelse return error.TestUnexpectedResult;
        _ = try sconn.fireTimers();
    }
    while (try sconn.send(&buf) > 0) {}
    var pings: usize = 0;
    for (sconn.pending_frames.queued()) |f| pings += @intFromBool(f == .ping);
    try testing.expectEqual(@as(usize, 1), pings);
}

test "handshake: a client that closes as it finishes leaves no connected server" {
    // Its Handshake packet holds both the Finished and the CONNECTION_CLOSE.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var h: HalfOpen = undefined;
    try h.init(serverTls());
    defer h.deinit();
    const sconn = h.server();
    var buf: [MAX_DGRAM]u8 = undefined;
    while (true) {
        const m = try sconn.send(&buf);
        if (m == 0) break;
        h.client.handleDatagram(buf[0..m], .{ .to = addr(40000), .from = addr(4433), .datagram_size = m });
    }
    try testing.expect(h.client.isEstablished() and !sconn.isEstablished());

    h.client.close(0, "");
    const n = try h.client.send(&buf);
    var resp: [MAX_DGRAM]u8 = undefined;
    _ = h.mgr.recvDatagram(buf[0..try shortHeaderStart(buf[0..n])], addr(40000), addr(4433), 0, &resp);
    try testing.expectEqual(connection.State.draining, sconn.state);
}

test "handshake: a client that closes before HANDSHAKE_DONE has reached it is heard" {
    // The server, done, has no Handshake keys left: it reads the close in 1-RTT
    // or not at all, and would keep the connection until its idle timeout.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var h: HalfOpen = undefined;
    try h.init(serverTls());
    defer h.deinit();
    const sconn = h.server();
    var buf: [MAX_DGRAM]u8 = undefined;
    var resp: [MAX_DGRAM]u8 = undefined;
    while (true) {
        const m = try sconn.send(&buf);
        if (m == 0) break;
        h.client.handleDatagram(buf[0..m], .{ .to = addr(40000), .from = addr(4433), .datagram_size = m });
    }
    while (true) {
        const n = try h.client.send(&buf);
        if (n == 0) break;
        _ = h.mgr.recvDatagram(buf[0..n], addr(40000), addr(4433), 0, &resp);
    }
    while (try sconn.send(&buf) > 0) {} // on its way
    try testing.expect(sconn.handshake_confirmed and !h.client.handshake_confirmed);

    h.client.close(7, "");
    const n = try h.client.send(&buf);
    _ = h.mgr.recvDatagram(buf[0..n], addr(40000), addr(4433), 0, &resp);
    try testing.expectEqual(connection.State.draining, sconn.state);
    try testing.expectEqual(7, sconn.local_err.?.code);
}

test "handshake: HANDSHAKE_DONE is sent no more once it is acknowledged" {
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    sys.test_clock.? += 25 * std.time.ns_per_ms; // the client acknowledges it by now
    while (p.exchange()) {}

    // The server's next packet is lost, and it probes.
    const s = try sconn.openStream();
    try s.send.writeData("x");
    var buf: [MAX_DGRAM]u8 = undefined;
    while (try sconn.send(&buf) > 0) {}
    while (sconn.pkt_handler.pto_count == 0) {
        sys.test_clock = sconn.nextTimeoutNs() orelse return error.TestUnexpectedResult;
        _ = try sconn.fireTimers();
    }
    try testing.expect(!sconn.packer.send_handshake_done);
}

test "stream data in the packet that closes the connection still arrives" {
    // Our packer puts it behind the CONNECTION_CLOSE.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const s = try p.client.openStream();
    try s.send.writeData("bye");
    p.client.close(0, "");
    _ = p.exchange();
    const sconn = p.mgr.entries.items[0].conn;
    try testing.expectEqual(connection.State.draining, sconn.state);
    const got = (sconn.streams.getStream(s.stream_id) orelse return error.TestUnexpectedResult).recv.read() orelse return error.TestUnexpectedResult;
    defer testing.allocator.free(got);
    try testing.expectEqualStrings("bye", got);
}

/// Sends `data` on a new stream from `sender`, runs the pair until quiet, and
/// says whether `receiver` read all of it.
fn sendAndRead(p: *Pair, sender: *connection.Connection, receiver: *connection.Connection, data: []const u8) !bool {
    const s = try sender.openStream();
    try s.send.writeData(data);
    s.send.close();
    var i: usize = 0;
    while (i < 50 and p.exchange()) : (i += 1) {}
    // A lone packet is acknowledged once max_ack_delay is up.
    sys.test_clock.? += 25 * std.time.ns_per_ms;
    while (i < 50 and p.exchange()) : (i += 1) {}
    const r = receiver.streams.getStream(s.stream_id) orelse return false;
    var got: usize = 0;
    while (r.recv.read()) |d| {
        got += d.len;
        testing.allocator.free(d);
    }
    return got == data.len and r.recv.finished;
}

test "key update: a peer's second update right after its first is still read" {
    // OpenSSL updates again as soon as its first update is acknowledged: the
    // flipped phase then comes from the next keys, not from stragglers on the
    // previous ones, and has to be read.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    for ([_]bool{ true, false }) |client_initiates| {
        var p: Pair = undefined;
        try p.init();
        defer p.deinit();
        const sconn = p.mgr.entries.items[0].conn;
        const initiator = if (client_initiates) p.client else sconn;
        const responder = if (client_initiates) sconn else p.client;
        // An update waits for an ACK, which the handshake's last packets
        // get from the alarm.
        sys.test_clock.? += 25 * std.time.ns_per_ms;
        while (p.exchange()) {}
        try testing.expect(initiator.initiateKeyUpdate());
        try testing.expect(try sendAndRead(&p, initiator, responder, "first"));
        try testing.expect(initiator.initiateKeyUpdate());
        try testing.expect(try sendAndRead(&p, initiator, responder, "second"));
    }
}

test "key update: a peer's next update after a quiet spell is still read" {
    // The previous keys are long expired, but nothing arrived to discard them.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    for ([_]bool{ true, false }) |client_initiates| {
        var p: Pair = undefined;
        try p.init();
        defer p.deinit();
        const sconn = p.mgr.entries.items[0].conn;
        const initiator = if (client_initiates) p.client else sconn;
        const responder = if (client_initiates) sconn else p.client;
        // An update waits for an ACK, which the handshake's last packets
        // get from the alarm.
        sys.test_clock.? += 25 * std.time.ns_per_ms;
        while (p.exchange()) {}
        try testing.expect(initiator.initiateKeyUpdate());
        try testing.expect(try sendAndRead(&p, initiator, responder, "first"));
        sys.test_clock.? += 10 * std.time.ns_per_s;
        try testing.expect(initiator.initiateKeyUpdate());
        try testing.expect(try sendAndRead(&p, initiator, responder, "second"));
    }
}

test "key update: a packet sent before an update and delivered after it still opens" {
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;

    const early = try p.client.openStream();
    try early.send.writeData("early");
    early.send.close();
    var held: [MAX_DGRAM]u8 = undefined;
    const n = try p.client.send(&held);
    try testing.expect(n > 0);

    try testing.expect(p.client.initiateKeyUpdate());
    try testing.expect(try sendAndRead(&p, p.client, sconn, "late"));

    var resp: [MAX_DGRAM]u8 = undefined;
    _ = p.mgr.recvDatagram(held[0..n], p.c_addr, p.s_addr, 0, &resp);
    const r = sconn.streams.getStream(early.stream_id) orelse return error.TestUnexpectedResult;
    const d = r.recv.read() orelse return error.TestUnexpectedResult;
    defer testing.allocator.free(d);
    try testing.expectEqualStrings("early", d);
}

/// How many packets `conn`'s current keys protect.
fn packetsUnderKeys(conn: *const connection.Connection) u64 {
    return conn.pkt_handler.next_pn[@backingInt(ack_handler.EncLevel.application)] - conn.key_update.?.first_sent_with_current;
}

test "key update: an end with only ACKs to send changes its keys in time too" {
    // RFC 9001 §6.6. Nobody acknowledges an ACK, and without one for the last
    // keys it may not change them again: it has to ask.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    try p.initWith(.{ .max_datagram_frame_size = 1200 }, .{ .max_datagram_frame_size = 1200 });
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    sconn.key_update.?.limit = 24; // the client's alone would change both
    var changes: usize = 0;
    var phase = sconn.key_update.?.key_phase;
    for (0..400) |_| {
        try p.client.sendDatagram("x");
        sys.test_clock.? += 30 * std.time.ns_per_ms;
        while (p.exchange()) {}
        try testing.expect(sconn.isEstablished() and p.client.isEstablished());
        try testing.expect(packetsUnderKeys(sconn) <= 24);
        changes += @intFromBool(sconn.key_update.?.key_phase != phase);
        phase = sconn.key_update.?.key_phase;
    }
    try testing.expect(changes > 10);
}

test "key update: keys that can't be changed in time end the connection" {
    // Nothing the server sends is acknowledged, so it may not update.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    sys.test_clock.? += 25 * std.time.ns_per_ms;
    while (p.exchange()) {}
    try testing.expect(sconn.initiateKeyUpdate());
    sconn.key_update.?.limit = 8;
    const s = try sconn.openStream();
    try s.send.writeData(&@as([32 * 1024]u8, @splat('x')));

    var buf: [MAX_DGRAM]u8 = undefined;
    var packets: usize = 0;
    while (true) : (packets += 1) {
        const n = try sconn.send(&buf);
        if (n == 0) break;
        p.client.handleDatagram(buf[0..n], .{ .to = p.c_addr, .from = p.s_addr, .datagram_size = n });
    }
    try testing.expectEqual(@as(usize, 8), packets); // the last says why
    try testing.expectEqual(@backingInt(frame_mod.TransportError.aead_limit_reached), p.client.local_err.?.code);
}

test "key update: a peer that updates again before it can have an ACK is closed" {
    // Each update costs the one who follows it a key derivation (RFC 9001 §6.2).
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    sys.test_clock.? += 25 * std.time.ns_per_ms;
    while (p.exchange()) {}
    var buf: [MAX_DGRAM]u8 = undefined;
    var resp: [MAX_DGRAM]u8 = undefined;
    for (0..2) |i| {
        try testing.expect(sconn.isEstablished());
        p.client.key_update.?.first_acked_with_current = true; // it isn't
        try testing.expect(p.client.initiateKeyUpdate());
        p.client.sendKeepAlive();
        const n = try p.client.send(&buf);
        try testing.expect(n > 0);
        _ = p.mgr.recvDatagram(buf[0..n], p.c_addr, p.s_addr, 0, &resp);
        try testing.expectEqual(i == 1, sconn.local_err != null);
    }
    try testing.expectEqual(@backingInt(frame_mod.TransportError.key_update_error), sconn.local_err.?.code);
}

test "key update: a peer's first may come before we sent anything with the handshake's keys" {
    // It takes a confirmed handshake, not an ACK (RFC 9001 §6.1).
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    sys.test_clock.? += 25 * std.time.ns_per_ms;
    while (p.exchange()) {}
    p.client.key_update.?.first_sent_with_current += packetsUnderKeys(p.client); // as if it had not
    try testing.expect(sconn.initiateKeyUpdate());
    try testing.expect(try sendAndRead(&p, sconn, p.client, "on"));
    try testing.expect(p.client.local_err == null and p.client.key_update.?.key_phase);
}

test "a connection ends once as many packets as may have failed to open" {
    // RFC 9001 §6.6: each is a try at a forgery.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    try p.init();
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    sconn.unopened_packets = sconn.key_update.?.cipher_suite.integrityLimit() - 2;
    var buf: [MAX_DGRAM]u8 = undefined;
    var resp: [MAX_DGRAM]u8 = undefined;
    for (0..2) |_| {
        try testing.expect(sconn.local_err == null);
        p.client.sendKeepAlive();
        const n = try p.client.send(&buf);
        try testing.expect(n > 0);
        buf[n - 1] ^= 1;
        _ = p.mgr.recvDatagram(buf[0..n], p.c_addr, p.s_addr, 0, &resp);
    }
    try testing.expectEqual(@backingInt(frame_mod.TransportError.aead_limit_reached), sconn.local_err.?.code);
}

test "handshake: a client that sends no key share is asked for one, and connects" {
    // RFC 8446 4.1.4 over QUIC: the HelloRetryRequest and the second
    // ClientHello both travel in Initial packets.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var client_tls = clientTls();
    client_tls.key_share_groups = &.{};
    var p: Pair = undefined;
    try p.initTls(serverTls(), .{}, .{}, client_tls);
    defer p.deinit();
    const sconn = p.mgr.entries.items[0].conn;
    try testing.expect(p.client.tls13_hs.?.hrr_seen);
    try testing.expect(sconn.isEstablished()); // a server lets its handshake state go
    try testing.expect(try sendAndRead(&p, p.client, sconn, "after a retry"));
}

/// What a client got from a server with `server_tls`, to come back with.
fn ticketFrom(server_tls: tls13.TlsConfig) !tls13.SessionTicket {
    return ticketUnder(server_tls, .{});
}

fn ticketUnder(server_tls: tls13.TlsConfig, server_config: connection.ConnectionConfig) !tls13.SessionTicket {
    var p: Pair = undefined;
    try p.initTls(server_tls, server_config, .{}, clientTls());
    defer p.deinit();
    var i: usize = 0;
    while (i < 10 and p.exchange()) : (i += 1) {}
    return p.client.session_ticket orelse error.TestUnexpectedResult;
}

test "handshake: 0-RTT sent before a HelloRetryRequest still arrives, as 1-RTT" {
    // The retry rejects 0-RTT (RFC 8446 4.2.10), so the client stops sending
    // it and resends what it had sent once the handshake completes.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var server_tls = serverTls();
    server_tls.ticket_key = @splat(7);
    server_tls.enable_early_data = true;
    const ticket = try ticketFrom(server_tls);
    var client_tls = clientTls();
    client_tls.session_ticket = &ticket;
    client_tls.enable_early_data = true;
    client_tls.key_share_groups = &.{};
    var p: Pair = undefined;
    try p.start(server_tls, .{}, .{}, client_tls);
    defer p.deinit();
    try testing.expect(p.client.early_data_seal != null);

    const s = try p.client.openStream();
    try s.send.writeData("sent as 0-RTT");
    s.send.close();
    // One round: the first ClientHello and the 0-RTT out, the retry back.
    try testing.expect(p.exchange());
    try testing.expect(p.client.tls13_hs.?.hrr_seen and !p.client.isEstablished());
    try testing.expect(p.client.early_data_seal == null);
    var i: usize = 0;
    while (i < 50 and p.exchange()) : (i += 1) {}
    try testing.expect(p.client.tls13_hs.?.using_psk);
    const r = p.mgr.entries.items[0].conn.streams.getStream(s.stream_id) orelse return error.TestUnexpectedResult;
    const d = r.recv.read() orelse return error.TestUnexpectedResult;
    defer testing.allocator.free(d);
    try testing.expectEqualStrings("sent as 0-RTT", d);
    try testing.expect(r.recv.read() == null and r.recv.finished);
}

/// A NewSessionTicket as another server might send it.
fn newSessionTicket(max_early_data: u32) [26]u8 {
    return [_]u8{ 4, 0, 0, 22 } ++
        [_]u8{ 0, 0, 0, 60, 0, 0, 0, 0 } ++ // lifetime, age_add
        [_]u8{ 0, 0, 1, 'T' } ++ // nonce, ticket
        [_]u8{ 0, 8, 0, 42, 0, 4 } ++ // extensions: early_data
        std.mem.toBytes(std.mem.nativeToBig(u32, max_early_data));
}

test "handshake: a ticket that comes before HANDSHAKE_DONE is kept too" {
    // BoringSSL's servers, having taken 0-RTT, don't wait for the client's Finished.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var p: Pair = undefined;
    try p.start(serverTls(), .{}, .{}, clientTls());
    defer p.deinit();
    _ = p.exchange();
    const sconn = p.mgr.entries.items[0].conn;
    try testing.expect(p.client.isEstablished() and !sconn.isEstablished());
    try sconn.crypto_streams.getStream(3).writeData(&newSessionTicket(0xffffffff));
    var buf: [MAX_DGRAM]u8 = undefined;
    const n = try sconn.send(&buf);
    p.client.handleDatagram(buf[0..n], .{ .to = p.c_addr, .from = p.s_addr, .datagram_size = n });
    try testing.expect(!p.client.handshake_confirmed);
    try testing.expectEqualStrings("T", if (p.client.session_ticket) |*t| t.getTicket() else "");
}

test "handshake: a ticket with a limit of its own for 0-RTT is a PROTOCOL_VIOLATION" {
    // RFC 9001 §4.6.1: in QUIC, flow control is the limit.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    const T = struct { max: u32, code: ?u64 };
    for ([_]T{
        .{ .max = 0xffffffff, .code = null },
        .{ .max = 16384, .code = 0x0a },
    }) |t| {
        var p: Pair = undefined;
        try p.init();
        defer p.deinit();
        try p.mgr.entries.items[0].conn.crypto_streams.getStream(3).writeData(&newSessionTicket(t.max));
        _ = p.exchange();
        try testing.expectEqual(t.code, if (p.client.local_err) |e| e.code else null);
        try testing.expectEqual(t.code == null, p.client.session_ticket != null);
    }
}

test "handshake: 0-RTT is sent in the cipher suite of its ticket" {
    // RFC 8446 §4.2.10: the server opens it with no other.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    for ([_]@import("crypto.zig").CipherSuite{ .aes_128_gcm_sha256, .chacha20_poly1305_sha256 }) |suite| {
        var server_tls = serverTls();
        server_tls.ticket_key = @splat(7);
        server_tls.enable_early_data = true;
        server_tls.cipher_suite_only = suite;
        const ticket = try ticketFrom(server_tls);
        var client_tls = clientTls();
        client_tls.session_ticket = &ticket;
        client_tls.enable_early_data = true;
        var p: Pair = undefined;
        try p.start(server_tls, .{}, .{}, client_tls);
        defer p.deinit();
        const s = try p.client.openStream();
        try s.send.writeData("early");
        try p.clientSends();
        const r = p.mgr.entries.items[0].conn.streams.getStream(s.stream_id) orelse return error.TestUnexpectedResult;
        const d = r.recv.read() orelse return error.TestUnexpectedResult;
        defer testing.allocator.free(d);
        try testing.expectEqualStrings("early", d);

        // An ACK for those packets says nothing of the 1-RTT keys.
        while (p.exchange()) {}
        try testing.expect(p.client.key_update.?.first_sent_with_current > 0);
    }
}

test "handshake: 0-RTT stays in the version the connection began with" {
    // RFC 9369 §4.1. The ticket is from before the server knew QUIC v2.
    const v2 = @import("protocol.zig").QUIC_V2;
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var server_tls = serverTls();
    server_tls.ticket_key = @splat(7);
    server_tls.enable_early_data = true;
    const ticket = try ticketFrom(server_tls);
    var client_tls = clientTls();
    client_tls.session_ticket = &ticket;
    client_tls.enable_early_data = true;
    var p: Pair = undefined;
    try p.start(server_tls, .{ .enable_v2 = true }, .{ .enable_v2 = true }, client_tls);
    defer p.deinit();

    const s = try p.client.openStream();
    try s.send.writeData("as v1");
    try p.clientSends();
    const sconn = p.mgr.entries.items[0].conn;
    try testing.expectEqual(v2, sconn.version);
    try testing.expectEqual(5, sconn.conn_flow_ctrl.base.highest_received);

    // The server's Initial moves the client to v2 ahead of its handshake keys.
    var buf: [MAX_DGRAM]u8 = undefined;
    const n = try sconn.send(&buf);
    var r = io.fixedBufferStream(buf[0..n]);
    const initial = try packet.Header.parse(&r, 0);
    const end = r.seek + initial.remainder_len;
    p.client.handleDatagram(buf[0..end], .{ .to = p.c_addr, .from = p.s_addr, .datagram_size = end });
    try testing.expect(p.client.version == v2 and p.client.state == .handshake);
    try s.send.writeData(", then as v2");
    var out: [MAX_DGRAM]u8 = undefined;
    while (true) {
        const m = try p.client.send(&out);
        if (m == 0) break;
        var pos: usize = 0;
        while (pos < m) {
            r = io.fixedBufferStream(out[pos..m]);
            const h = try packet.Header.parse(&r, 0);
            try testing.expect(h.packet_type != .zero_rtt);
            pos += r.seek + h.remainder_len;
        }
    }
    p.client.handleDatagram(buf[end..n], .{ .to = p.c_addr, .from = p.s_addr, .datagram_size = n - end });
    try p.clientSends();
    const d = sconn.streams.getStream(s.stream_id).?.recv.read() orelse return error.TestUnexpectedResult;
    defer testing.allocator.free(d);
    try testing.expectEqualStrings("as v1, then as v2", d);
}

test "handshake: 0-RTT that a server refuses arrives as 1-RTT, whatever it allows now" {
    // A restarted server has another ticket key, and may allow less than the
    // one the ticket is from, whose limits the client went by so far.
    var server_tls = serverTls();
    server_tls.ticket_key = @splat(7);
    server_tls.enable_early_data = true;
    const ticket = try ticketFrom(server_tls);
    var client_tls = clientTls();
    client_tls.session_ticket = &ticket;
    client_tls.enable_early_data = true;
    const less: connection.ConnectionConfig = .{
        .initial_max_data = 2000,
        .initial_max_stream_data_bidi_remote = 1000,
        .initial_max_streams_bidi = 1,
    };
    const T = struct { key: u8, config: connection.ConnectionConfig = .{}, early: bool = true };
    for ([_]T{
        .{ .key = 8 },
        .{ .key = 8, .config = less },
        .{ .key = 7, .config = less }, // resumed, without its 0-RTT
        .{ .key = 7, .early = false },
    }) |t| {
        sys.test_clock = 1_000 * std.time.ns_per_s;
        defer sys.test_clock = null;
        server_tls.ticket_key = @splat(t.key);
        server_tls.enable_early_data = t.early;
        var p: Pair = undefined;
        try p.start(server_tls, t.config, .{}, client_tls);
        defer p.deinit();
        const request: [1500]u8 = @splat('r');
        var sent: [4]*@import("stream.zig").Stream = undefined;
        for (&sent) |*s| {
            s.* = try p.client.openStream();
            try s.*.send.writeData(&request);
            s.*.send.close();
        }
        try p.clientSends();
        try testing.expectEqual(4 * request.len, p.client.conn_flow_ctrl.base.bytes_sent);
        const sconn = p.mgr.entries.items[0].conn;
        try testing.expect(sconn.conn_flow_ctrl.base.highest_received == 0 and sconn.undecryptable.held == null);
        sent[3].send.reset(7);

        var answered: usize = 0;
        for (0..100) |_| {
            _ = p.exchange();
            answered += try serveRequests(p.client, p.mgr.entries.items[0].conn);
            try testing.expectEqual(unsentByStream(p.client), p.client.sendBufferedBytes());
            sys.test_clock.? += 25 * ms;
        }
        try testing.expectEqual(3, answered);
        try testing.expect(!p.client.isClosed());
        try testing.expectEqual(t.key == 7, p.client.tls13_hs.?.using_psk);
        try testing.expectEqual(0, p.client.getStats().packets_lost);
    }
}

test "handshake: streams opened in 0-RTT go on under what the server allows now" {
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var server_tls = serverTls();
    server_tls.ticket_key = @splat(7);
    server_tls.enable_early_data = true;
    const ticket = try ticketUnder(server_tls, .{ .initial_max_stream_data_bidi_remote = 1000, .initial_max_stream_data_uni = 500 });
    var client_tls = clientTls();
    client_tls.session_ticket = &ticket;
    client_tls.enable_early_data = true;
    var p: Pair = undefined;
    try p.start(server_tls, .{ .initial_max_stream_data_bidi_remote = 5000, .initial_max_stream_data_uni = 3000 }, .{}, client_tls);
    defer p.deinit();

    const upload: [6000]u8 = @splat('u');
    try (try p.client.openStream()).send.writeData(&upload);
    try (try p.client.openUniStream()).writeData(&upload);
    try p.clientSends();
    try testing.expectEqual(1000 + 500, p.client.conn_flow_ctrl.base.bytes_sent);
    try testing.expect(p.exchange());
    try testing.expect(p.client.isEstablished() and p.client.tls13_hs.?.zero_rtt_accepted);
    // No waiting for MAX_STREAM_DATA: few servers send it for STREAM_DATA_BLOCKED,
    // and the others think there is most of a window left.
    try p.clientSends();
    try testing.expectEqual(5000 + 3000, p.mgr.entries.items[0].conn.conn_flow_ctrl.base.highest_received);
}

test "handshake: what was sent as 0-RTT for one protocol isn't sent again for another" {
    // RFC 8446 §4.2.10. The server has gone on to a protocol the client knows
    // too, so they connect, and the client hears that its requests are over.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    var server_tls = serverTls();
    server_tls.ticket_key = @splat(7);
    server_tls.enable_early_data = true;
    const ticket = try ticketFrom(server_tls);
    server_tls.alpn = &.{"bulk2"};
    var client_tls = clientTls();
    client_tls.alpn = &.{ "bulk", "bulk2" };
    client_tls.session_ticket = &ticket;
    client_tls.enable_early_data = true;
    var p: Pair = undefined;
    try p.start(server_tls, .{}, .{}, client_tls);
    defer p.deinit();

    const request = try p.client.openStream();
    const id = request.stream_id;
    try request.send.writeData("for bulk");
    request.send.close();
    const uni = try p.client.openUniStream();
    try uni.writeData("for bulk");
    try p.clientSends();
    try testing.expect(p.exchange());
    try testing.expect(p.client.isEstablished());
    try testing.expectEqualStrings("bulk2", p.client.tls13_hs.?.negotiatedAlpn());
    if (p.client.streams.getStream(id)) |s| try testing.expect(s.recv.reset_err != null);

    for (0..20) |_| {
        _ = p.exchange();
        sys.test_clock.? += 25 * ms;
    }
    const sconn = p.mgr.entries.items[0].conn;
    try testing.expectEqual(0, sconn.conn_flow_ctrl.base.highest_received);
    p.client.streams.drainDisposalQueue();
    try testing.expect(p.client.streams.getStream(id) == null);
    try testing.expect(try sendAndRead(&p, p.client, sconn, "for bulk2"));
}

/// A client whose server never answers, driven like an application loop
/// that calls onTimeout() every `tick_ns` whether or not a timer is due.
/// Returns how many datagrams it sent in [from_ns, to_ns), and when it
/// closed (null if it never did before `to_ns`).
fn silentServer(config: connection.ConnectionConfig, tick_ns: i64, from_ns: i64, to_ns: i64) !struct { sent: usize, closed_at: ?i64 } {
    const alloc = testing.allocator;
    const start: i64 = 1_000 * std.time.ns_per_s;
    sys.test_clock = start;
    defer sys.test_clock = null;

    // The idle timer and the probes are under test, not a handshake deadline.
    var cfg = config;
    if (@hasField(connection.ConnectionConfig, "handshake_timeout")) cfg.handshake_timeout = 0;

    const client = try alloc.create(connection.Connection);
    defer alloc.destroy(client);
    try connection.connectInto(client, alloc, "localhost", cfg, .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &client_alpn,
        .server_name = "localhost",
        .skip_cert_verify = true,
    }, null);
    defer client.deinit();
    client.paths[0].peer_addr = addr(4433);
    client.paths[0].local_addr = addr(40000);

    var buf: [MAX_DGRAM]u8 = undefined;
    var sent: usize = 0;
    var now = start;
    while (now - start < to_ns) {
        client.onTimeout() catch {};
        if (client.isClosed()) return .{ .sent = sent, .closed_at = now - start };
        while (true) {
            const n = client.send(&buf) catch break;
            if (n == 0) break;
            if (now - start >= from_ns) sent += 1;
        }
        now += if (tick_ns > 0) tick_ns else @max(std.time.ns_per_us, (client.nextTimeoutNs() orelse now) - now);
        sys.test_clock = now;
    }
    return .{ .sent = sent, .closed_at = null };
}

test "handshake: a client that hears nothing gives up at its idle timeout" {
    // RFC 9000 10.1: only the first ack-eliciting packet after one received
    // restarts the idle timer. Restarting it on every probe would keep a
    // client facing silence alive forever.
    const r = try silentServer(.{}, 0, 0, 120 * std.time.ns_per_s);
    try testing.expect(r.closed_at != null);
    try testing.expect(r.closed_at.? <= 31 * std.time.ns_per_s);
}

test "handshake: a client polled every millisecond through a stalled handshake does not flood" {
    // Probes back off however old the handshake is. A deadline counted from
    // the connection's creation, its backoff capped at 60 s, would probe on
    // every onTimeout() from then on: ~38,000 datagrams a second.
    const r = try silentServer(.{ .max_idle_timeout = 300_000 }, std.time.ns_per_ms, 60 * std.time.ns_per_s, 75 * std.time.ns_per_s);
    try testing.expect(r.closed_at == null);
    try testing.expect(r.sent <= 20);
}

test "idle timeout: a peer's value too large for nanoseconds is capped" {
    // With ours disabled (0) the peer's is used alone.
    sys.test_clock = 1_000 * std.time.ns_per_s;
    defer sys.test_clock = null;
    for ([_]u64{ std.math.maxInt(i64) / std.time.ns_per_ms, (1 << 62) - 1 }) |peer_ms| {
        var p: Pair = undefined;
        try p.initWith(.{ .max_idle_timeout = 0 }, .{ .max_idle_timeout = peer_ms });
        defer p.deinit();
        const sconn = p.mgr.entries.items[0].conn;
        try testing.expect(sconn.nextTimeoutNs() != null);
        try sconn.onTimeout();
        try testing.expect(!sconn.isClosed());
    }
}
