//! A live connection moving between two servers on two threads:
//! `Session.handOver`, `Server.adopt`, the CID rotation that follows and the
//! steering that carries its packets meanwhile. Each server listens on a
//! port of its own here, and a relay stands in for the kernel's choice of
//! socket, so a test decides which server a client's packets reach. By
//! default that is the server the connection began on, as with a 4-tuple
//! hash: after a handover every packet has to be forwarded.

const std = @import("std");
const posix = std.posix;
const testing = std.testing;
const sys = @import("sys.zig");
const net = @import("sockaddr.zig");
const event_loop = @import("event_loop.zig");
const connection = @import("quic/connection.zig");
const quic_lb = @import("quic/quic_lb.zig");
const tls13 = @import("quic/tls13.zig");
const h3 = @import("h3/connection.zig");

const xev = event_loop.Xev;
const Server = event_loop.Server;
const Client = event_loop.Client;
const Session = event_loop.Session;
const ClientSession = event_loop.ClientSession;
const Exchange = event_loop.Exchange;
const Handover = event_loop.Handover;
const ForeignDatagram = event_loop.ForeignDatagram;
const MovedCids = event_loop.MovedCids;

const gpa = testing.allocator;

fn lbConfig(id: u8) quic_lb.Config {
    var cfg: quic_lb.Config = .{ .config_id = 0, .server_id_len = 1, .nonce_len = 6 };
    cfg.server_id[0] = id;
    return cfg;
}

/// The QUIC-LB server id a CID carries.
fn serverIdOf(cid: []const u8) u8 {
    var id: [1]u8 = undefined;
    if (!quic_lb.extractServerId(&lbConfig(0), cid, &id)) return 0;
    return id[0];
}

fn testTlsConfig() tls13.TlsConfig {
    const S = struct {
        var secret_key_bytes: [32]u8 = undefined;
        var pub_key_bytes: [65]u8 = undefined;
        var cert_chain: [1][]const u8 = undefined;
        var alpn: [1][]const u8 = .{"h3"};
        var ticket_key: [16]u8 = @splat(7);
    };
    const kp = std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.generate(testing.io);
    S.secret_key_bytes = kp.secret_key.toBytes();
    S.pub_key_bytes = kp.public_key.toUncompressedSec1();
    S.cert_chain = .{&S.pub_key_bytes};
    return .{
        .cert_chain_der = &S.cert_chain,
        .private_key_bytes = &S.secret_key_bytes,
        .alpn = &S.alpn,
        .ticket_key = S.ticket_key,
    };
}

const SpinLock = struct {
    held: std.atomic.Value(bool) = .init(false),

    fn lock(self: *SpinLock) void {
        while (self.held.cmpxchgWeak(false, true, .acquire, .monotonic) != null) std.atomic.spinLoopHint();
    }

    fn unlock(self: *SpinLock) void {
        self.held.store(false, .release);
    }
};

/// Echoes stream data and datagrams. "move" on a stream hands the
/// connection to the other server; "move+close" hands it over and closes it
/// in the same breath.
const EchoServer = struct {
    pub const protocol: event_loop.Protocol = .webtransport;

    worker: *Worker = undefined,
    session: ?Session = null,
    handed: std.atomic.Value(u32) = .init(0),
    closed: std.atomic.Value(u32) = .init(0),
    /// The connection asked to move, and events delivered for it after.
    leaving: ?*event_loop.ConnEntry = null,
    late: std.atomic.Value(u32) = .init(0),

    pub fn onConnectRequest(self: *EchoServer, session: *Session, session_id: u64, _: []const u8) void {
        session.acceptSession(session_id) catch unreachable;
        self.session = session.*;
    }

    pub fn onStreamData(self: *EchoServer, session: *Session, stream_id: u64, data: []const u8, fin: bool) void {
        if (self.isLate(session)) return;
        if (std.mem.startsWith(u8, data, "move")) {
            session.handOver(&.{self.worker.other()}) catch unreachable;
            self.leaving = session.entry;
            self.session = null;
            if (std.mem.eql(u8, data, "move+close")) session.closeConnection();
            return;
        }
        if (data.len > 0) session.sendStreamData(stream_id, data) catch {};
        if (fin) session.closeStream(stream_id);
    }

    pub fn onDatagram(self: *EchoServer, session: *Session, session_id: u64, data: []const u8) void {
        if (self.isLate(session)) return;
        // Read as the packet is: whatever came with it is polled after.
        if (std.mem.eql(u8, data, "move")) {
            session.handOver(&.{self.worker.other()}) catch unreachable;
            self.leaving = session.entry;
            self.session = null;
            return;
        }
        session.sendDatagram(session_id, data) catch {};
    }

    pub fn onHandover(self: *EchoServer, h: Handover) void {
        self.leaving = null;
        self.worker.group.workers[self.worker.other() - 1].push(.{ .handover = h });
        // Queued before counted: whoever sees the count finds it in the queue.
        _ = self.handed.fetchAdd(1, .release);
    }

    /// Delivered here after the handover was asked for: lost to the new server.
    fn isLate(self: *EchoServer, session: *Session) bool {
        if (self.leaving != session.entry) return false;
        _ = self.late.fetchAdd(1, .monotonic);
        return true;
    }

    pub fn onConnectionClosed(self: *EchoServer, _: *Session) void {
        _ = self.closed.fetchAdd(1, .monotonic);
        self.session = null;
    }
};

/// Work for a worker's thread, in the order it was queued: a connection's
/// handover always comes before the datagrams forwarded to it after.
const Item = union(enum) {
    datagram: struct { bytes: []u8, peer: posix.sockaddr.storage, local: posix.sockaddr.storage, ecn: u2 },
    handover: Handover,
    call: *const fn (*Worker) void,
};

/// A server on its own thread and loop, and the queue its sibling and the
/// test hand it work through.
const Worker = struct {
    id: u8,
    group: *Group,
    handler: EchoServer = .{},
    server: Server(EchoServer) = undefined,
    wakeup: xev.Async = undefined,
    wakeup_c: xev.Completion = .{},
    thread: std.Thread = undefined,

    lock: SpinLock = .{},
    queue: std.ArrayList(Item) = .empty,
    /// Leave the queue be: a handover waits in it.
    held: std.atomic.Value(bool) = .init(false),
    quit: std.atomic.Value(bool) = .init(false),
    adopted: std.atomic.Value(u32) = .init(0),
    injected: std.atomic.Value(u32) = .init(0),
    /// Set by `call`s, read by the test.
    connections: std.atomic.Value(usize) = .init(0),
    peer_port: std.atomic.Value(u16) = .init(0),
    /// The connection's wakeups, header buffers and datagrams are this
    /// server's, not the one it came from.
    owns_hooks: std.atomic.Value(bool) = .init(false),

    fn other(self: *const Worker) u8 {
        return 3 - self.id;
    }

    /// Any thread.
    fn push(self: *Worker, item: Item) void {
        self.lock.lock();
        self.queue.append(gpa, item) catch unreachable;
        self.lock.unlock();
        self.wakeup.notify() catch {};
    }

    fn run(self: *Worker) void {
        self.server.start();
        self.wakeup.wait(self.server.eventLoop(), &self.wakeup_c, Worker, self, onWakeup);
        self.server.eventLoop().run(.until_done) catch {};
    }

    fn onWakeup(self_opt: ?*Worker, _: *xev.Loop, _: *xev.Completion, r: xev.Async.WaitError!void) xev.CallbackAction {
        const self = self_opt.?;
        _ = r catch return .rearm;
        if (self.quit.load(.acquire)) {
            self.server.stop();
            return .disarm;
        }
        if (self.held.load(.acquire)) return .rearm;
        var items: std.ArrayList(Item) = .empty;
        defer items.deinit(gpa);
        self.lock.lock();
        std.mem.swap(std.ArrayList(Item), &items, &self.queue);
        self.lock.unlock();
        for (items.items) |item| switch (item) {
            .datagram => |d| {
                self.server.injectDatagram(d.bytes, d.peer, d.local, d.ecn);
                gpa.free(d.bytes);
                _ = self.injected.fetchAdd(1, .monotonic);
            },
            .handover => |h| {
                self.handler.session = self.server.adopt(h) catch continue;
                _ = self.adopted.fetchAdd(1, .monotonic);
            },
            .call => |f| f(self),
        };
        return .rearm;
    }

    /// What the test reads off this worker, from its own thread.
    fn record(self: *Worker) void {
        self.connections.store(self.server.conn_mgr.connectionCount(), .release);
        const s = self.handler.session orelse return;
        self.peer_port.store(std.mem.bigToNative(u16, @as(*const posix.sockaddr.in, @ptrCast(s.entry.conn.peerAddress())).port), .release);
        const e = s.entry;
        self.owns_hooks.store(e.wake_ctx == @as(*anyopaque, @ptrCast(&self.server)) and
            e.datagram_handler_ctx == @as(*anyopaque, @ptrCast(&self.handler)) and
            e.h3_conn.?.qpack_scratch.ptr == &self.server.qpack_scratch, .release);
    }

    /// Drop the connection without a word, as a server that lost its state.
    fn forget(self: *Worker) void {
        const s = self.handler.session orelse return;
        self.server.conn_mgr.removeConnection(s.entry);
        self.handler.session = null;
    }
};

/// Two servers sharing QUIC-LB, reset key, TLS and the moved-CID map.
const Group = struct {
    moved: MovedCids,
    workers: [2]*Worker,
    forwarded: std.atomic.Value(usize) = .init(0),

    fn init(self: *Group, ports: [2]u16) !void {
        self.* = .{ .moved = .init(gpa), .workers = undefined };
        const tls = testTlsConfig();
        for (&self.workers, ports, 1..) |*slot, port, id| {
            const w = try gpa.create(Worker);
            w.* = .{ .id = @intCast(id), .group = self };
            w.handler.worker = w;
            w.server = try Server(EchoServer).init(gpa, &w.handler, .{
                .port = port,
                .tls_config = tls,
                .quic_lb = lbConfig(@intCast(id)),
                .foreign_datagram = .{ .ctx = self, .func = onForeign },
                .moved_cids = &self.moved,
                .static_reset_key = @splat(0x42),
                .retry_token_key = @splat(0x43),
                .id_base = @as(u64, id) << 48,
            });
            w.wakeup = try xev.Async.init();
            slot.* = w;
        }
        for (self.workers) |w| w.thread = try std.Thread.spawn(.{}, Worker.run, .{w});
    }

    fn deinit(self: *Group) void {
        for (self.workers) |w| {
            w.quit.store(true, .release);
            w.wakeup.notify() catch {};
        }
        for (self.workers) |w| w.thread.join();
        for (self.workers) |w| {
            for (w.queue.items) |item| switch (item) {
                .datagram => |d| gpa.free(d.bytes),
                .handover => |h| h.discard(),
                .call => {},
            };
            w.queue.deinit(gpa);
            w.wakeup.deinit();
            w.server.deinit();
            gpa.destroy(w);
        }
        self.moved.deinit();
    }

    fn onForeign(ctx: ?*anyopaque, dg: *const ForeignDatagram) void {
        const self: *Group = @ptrCast(@alignCast(ctx.?));
        const id = dg.server_id[0];
        if (id < 1 or id > self.workers.len) return;
        _ = self.forwarded.fetchAdd(1, .monotonic);
        const copy = gpa.dupe(u8, dg.bytes) catch return;
        self.workers[id - 1].push(.{ .datagram = .{ .bytes = copy, .peer = dg.peer, .local = dg.local, .ecn = dg.ecn } });
    }

    /// Run `f` on worker `id`'s thread and wait for it.
    fn call(self: *Group, id: u8, comptime f: fn (*Worker) void) void {
        const Done = struct {
            var flag: std.atomic.Value(bool) = .init(false);
            fn run(w: *Worker) void {
                f(w);
                flag.store(true, .release);
            }
        };
        Done.flag.store(false, .release);
        self.workers[id - 1].push(.{ .call = Done.run });
        while (!Done.flag.load(.acquire)) sys.sleepNs(100 * std.time.ns_per_us);
    }

    fn connections(self: *Group, id: u8) usize {
        self.call(id, Worker.record);
        return self.workers[id - 1].connections.load(.acquire);
    }
};

/// The network between the client and the servers: relays the client's
/// datagrams to `target`'s port through an upstream socket, and the
/// answers back. `rebind` moves to a fresh upstream socket, as a NAT that
/// picked a new port; `loss_per_mille` drops datagrams both ways.
const Relay = struct {
    front: posix.socket_t,
    up: [2]posix.socket_t,
    ports: [2]u16,
    target: std.atomic.Value(u8) = .init(0),
    upstream: std.atomic.Value(u8) = .init(0),
    loss_per_mille: u32 = 0,
    prng: std.Random.DefaultPrng = .init(0x5eed),
    quit: std.atomic.Value(bool) = .init(false),
    client: posix.sockaddr.storage = undefined,
    client_len: posix.socklen_t = 0,
    thread: std.Thread = undefined,

    fn udp(port: u16) !posix.socket_t {
        const fd = try sys.udpSocket(posix.AF.INET, .{});
        errdefer sys.close(fd);
        const addr = try net.Address.parseIp4("127.0.0.1", port);
        try sys.bind(fd, &addr.any, addr.getOsSockLen());
        return fd;
    }

    fn init(self: *Relay, port: u16, ports: [2]u16, loss_per_mille: u32) !void {
        self.* = .{
            .front = try udp(port),
            .up = .{ try udp(0), try udp(0) },
            .ports = ports,
            .loss_per_mille = loss_per_mille,
        };
        self.thread = try std.Thread.spawn(.{}, run, .{self});
    }

    fn deinit(self: *Relay) void {
        self.quit.store(true, .release);
        self.thread.join();
        for ([_]posix.socket_t{ self.front, self.up[0], self.up[1] }) |fd| sys.close(fd);
    }

    fn lost(self: *Relay) bool {
        return self.loss_per_mille > 0 and self.prng.random().uintLessThan(u32, 1000) < self.loss_per_mille;
    }

    fn run(self: *Relay) void {
        var buf: [65536]u8 = undefined;
        while (!self.quit.load(.acquire)) {
            var idle = true;
            var from: posix.sockaddr.storage = undefined;
            var from_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
            if (sys.recvfrom(self.front, &buf, 0, @ptrCast(&from), &from_len)) |n| {
                idle = false;
                self.client = from;
                self.client_len = from_len;
                const to = net.Address.parseIp4("127.0.0.1", self.ports[self.target.load(.acquire)]) catch unreachable;
                if (!self.lost()) _ = sys.sendto(self.up[self.upstream.load(.acquire)], buf[0..n], 0, &to.any, to.getOsSockLen()) catch {};
            } else |_| {}
            for (self.up) |fd| {
                if (sys.recvfrom(fd, &buf, 0, null, null)) |n| {
                    idle = false;
                    if (self.client_len != 0 and !self.lost()) {
                        _ = sys.sendto(self.front, buf[0..n], 0, @ptrCast(&self.client), self.client_len) catch {};
                    }
                } else |_| {}
            }
            if (idle) sys.sleepNs(20 * std.time.ns_per_us);
        }
    }

    fn upstreamPort(self: *Relay, i: usize) u16 {
        var addr: posix.sockaddr.storage = undefined;
        var len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
        sys.getsockname(self.up[i], @ptrCast(&addr), &len) catch return 0;
        return std.mem.bigToNative(u16, @as(*const posix.sockaddr.in, @ptrCast(&addr)).port);
    }
};

fn pattern(offset: usize) u8 {
    return @intCast('A' + offset % 26);
}

/// Streams a patterned body on one bidi stream and a datagram per step,
/// and checks what comes back.
const MoveClient = struct {
    pub const protocol: event_loop.Protocol = .webtransport;

    session_id: ?u64 = null,
    data_stream: ?u64 = null,
    echoed: usize = 0,
    corrupt: bool = false,
    fin: bool = false,
    datagrams: u32 = 0,

    pub fn onSessionReady(self: *MoveClient, session: *ClientSession, session_id: u64) void {
        self.session_id = session_id;
        self.data_stream = session.openBidiStream(session_id, null) catch null;
    }

    pub fn onStreamData(self: *MoveClient, _: *ClientSession, stream_id: u64, data: []const u8, fin: bool) void {
        if (stream_id != self.data_stream) return;
        for (data, self.echoed..) |b, i| {
            if (b != pattern(i)) self.corrupt = true;
        }
        self.echoed += data.len;
        if (fin) self.fin = true;
    }

    pub fn onDatagram(self: *MoveClient, _: *ClientSession, _: u64, _: []const u8) void {
        self.datagrams += 1;
    }

    fn ready(self: *MoveClient) bool {
        return self.data_stream != null;
    }
};

const Fixture = struct {
    group: Group,
    relay: Relay,
    loop: xev.Loop,
    handler: MoveClient = .{},
    client: Client(MoveClient),

    fn init(self: *Fixture, base_port: u16, loss_per_mille: u32) !void {
        const ports = [2]u16{ base_port + 1, base_port + 2 };
        try self.group.init(ports);
        errdefer self.group.deinit();
        try self.relay.init(base_port, ports, loss_per_mille);
        errdefer self.relay.deinit();
        self.loop = try xev.Loop.init(.{});
        self.handler = .{};
        self.client = try Client(MoveClient).init(gpa, &self.handler, .{
            .port = base_port,
            .skip_cert_verify = true,
            .loop = &self.loop,
        });
        self.client.start();
        try self.runUntil(MoveClient.ready, &self.handler, 10_000);
    }

    fn deinit(self: *Fixture) void {
        self.client.stop();
        const deadline = sys.nanoTimestamp() + 3 * std.time.ns_per_s;
        while (!self.client.isStopped() and sys.nanoTimestamp() < deadline) self.step();
        self.client.deinit();
        self.loop.deinit();
        self.group.deinit();
        self.relay.deinit();
    }

    fn step(self: *Fixture) void {
        self.loop.run(.no_wait) catch {};
        sys.sleepNs(50 * std.time.ns_per_us);
    }

    fn runUntil(self: *Fixture, comptime done: anytype, ctx: anytype, timeout_ms: i64) !void {
        const deadline = sys.nanoTimestamp() + timeout_ms * std.time.ns_per_ms;
        while (!done(ctx)) {
            if (sys.nanoTimestamp() > deadline) return error.Timeout;
            self.step();
        }
    }

    fn session(self: *Fixture) ClientSession {
        return self.client.clientSession();
    }

    /// Ask the server holding the connection to hand it to the other.
    fn move(self: *Fixture, how: []const u8) !void {
        var cs = self.session();
        const control = try cs.openBidiStream(self.handler.session_id.?, null);
        try cs.sendStreamData(control, how);
    }

    /// The server id the client's packets now carry.
    fn dcidServer(self: *Fixture) u8 {
        const conn = self.client.conn;
        return serverIdOf(conn.dcid[0..conn.dcid_len]);
    }

    /// Streams `total` bytes and a datagram per step, asking for the
    /// handover once `move_at` bytes are out; true once all came back.
    fn stream(self: *Fixture, total: usize, move_at: usize, timeout_ms: i64) !void {
        return self.streamMoving(total, move_at, .stream, timeout_ms);
    }

    fn streamMoving(self: *Fixture, total: usize, move_at: usize, how: enum { stream, datagram }, timeout_ms: i64) !void {
        var cs = self.session();
        const id = self.handler.data_stream.?;
        var sent: usize = 0;
        var moved = false;
        var chunk: [4096]u8 = undefined;
        var seq: u32 = 0;
        const deadline = sys.nanoTimestamp() + timeout_ms * std.time.ns_per_ms;
        while (!(self.handler.fin and self.handler.echoed == total)) {
            if (sys.nanoTimestamp() > deadline) return error.Timeout;
            // Keep a window in flight, as a game's traffic would be.
            while (sent < total and sent - self.handler.echoed < 64 * 1024) {
                const n = @min(chunk.len, total - sent);
                for (chunk[0..n], sent..) |*b, i| b.* = pattern(i);
                try cs.sendStreamData(id, chunk[0..n]);
                sent += n;
                if (sent == total) cs.closeStream(id);
            }
            if (!moved and sent >= move_at) {
                moved = switch (how) {
                    .stream => blk: {
                        try self.move("move");
                        break :blk true;
                    },
                    // Queued behind the per-step datagrams on a busy host: next step.
                    .datagram => if (cs.sendDatagram(self.handler.session_id.?, "move")) |_| true else |err| switch (err) {
                        error.DatagramQueueFull => false,
                        else => return err,
                    },
                };
            }
            var dg: [16]u8 = undefined;
            std.mem.writeInt(u32, dg[0..4], seq, .little);
            seq += 1;
            cs.sendDatagram(self.handler.session_id.?, &dg) catch {};
            self.step();
        }
    }
};

fn handedOnce(f: *Fixture) bool {
    return f.group.workers[1].adopted.load(.monotonic) == 1;
}

fn onServerTwo(f: *Fixture) bool {
    return f.dcidServer() == 2;
}

fn movedEmpty(f: *Fixture) bool {
    return f.group.moved.count() == 0;
}

test "handover: streams and datagrams carry on across it, and the client moves to the new server's CIDs" {
    var f: Fixture = undefined;
    try f.init(29600, 0);
    defer f.deinit();
    try testing.expectEqual(@as(u8, 1), f.dcidServer());

    try f.streamMoving(512 * 1024, 128 * 1024, .datagram, 20_000);
    try testing.expect(!f.handler.corrupt);
    try f.runUntil(handedOnce, &f, 5_000);
    try f.runUntil(onServerTwo, &f, 5_000);

    // Datagrams keep coming back from the new server.
    const before = f.handler.datagrams;
    var cs = f.session();
    for (0..20) |_| {
        cs.sendDatagram(f.handler.session_id.?, "ping") catch {};
        f.step();
    }
    const MoreDatagrams = struct {
        before: u32,
        h: *MoveClient,
        fn done(self: *const @This()) bool {
            return self.h.datagrams > self.before;
        }
    };
    try f.runUntil(MoreDatagrams.done, &MoreDatagrams{ .before = before, .h = &f.handler }, 5_000);

    // The client has retired the first server's CIDs, so nothing is left to steer by.
    try f.runUntil(movedEmpty, &f, 5_000);
    try testing.expectEqual(@as(usize, 0), f.group.connections(1));
    try testing.expectEqual(@as(usize, 1), f.group.connections(2));
    try testing.expectEqual(@as(u32, 1), f.group.workers[0].handler.handed.load(.monotonic));
    try testing.expect(f.group.workers[1].owns_hooks.load(.acquire));
    // Nothing the first server polled after the request went missing.
    try testing.expectEqual(@as(u32, 0), f.group.workers[0].handler.late.load(.monotonic));
    // Everything after the handover reached the first server's socket.
    try testing.expect(f.group.forwarded.load(.monotonic) > 0);
}

test "handover: under 5% loss both ways the stream still comes back whole" {
    var f: Fixture = undefined;
    try f.init(29610, 50);
    defer f.deinit();

    try f.stream(256 * 1024, 64 * 1024, 30_000);
    try testing.expect(!f.handler.corrupt);
    try f.runUntil(onServerTwo, &f, 10_000);
    try testing.expectEqual(@as(usize, 1), f.group.connections(2));
    try testing.expectEqual(@as(usize, 0), f.group.connections(1));
}

fn closedOnTwo(f: *Fixture) bool {
    return f.group.workers[1].handler.closed.load(.monotonic) == 1;
}

fn handedByOne(f: *Fixture) bool {
    return f.group.workers[0].handler.handed.load(.acquire) == 1;
}

test "handover: a client that closes while its connection is between servers is closed on the new one" {
    var f: Fixture = undefined;
    try f.init(29620, 0);
    defer f.deinit();

    // The handover waits in the second server's queue while the client closes.
    f.group.workers[1].held.store(true, .release);
    try f.move("move");
    try f.runUntil(handedByOne, &f, 5_000);
    f.client.stop();
    const deadline = sys.nanoTimestamp() + 200 * std.time.ns_per_ms;
    while (sys.nanoTimestamp() < deadline) f.step();
    f.group.workers[1].held.store(false, .release);
    f.group.workers[1].wakeup.notify() catch {};

    try f.runUntil(closedOnTwo, &f, 5_000);
    try f.runUntil(movedEmpty, &f, 5_000);
    try testing.expectEqual(@as(u32, 1), f.group.workers[1].adopted.load(.monotonic));
    try testing.expectEqual(@as(usize, 0), f.group.connections(2));
}

fn closedOnOne(f: *Fixture) bool {
    return f.group.workers[0].handler.closed.load(.monotonic) == 1;
}

test "handover: a connection that starts closing before its pass ends stays and closes where it is" {
    var f: Fixture = undefined;
    try f.init(29630, 0);
    defer f.deinit();

    try f.move("move+close");
    try f.runUntil(closedOnOne, &f, 5_000);
    try testing.expectEqual(@as(u32, 0), f.group.workers[0].handler.handed.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), f.group.workers[1].adopted.load(.monotonic));
    try testing.expectEqual(@as(usize, 0), f.group.moved.count());
}

fn followedByTwo(f: *Fixture) bool {
    f.group.call(2, Worker.record);
    return f.relay.upstreamPort(1) == f.group.workers[1].peer_port.load(.acquire);
}

test "handover: after a NAT rebinding onto the old server, the new one validates the path and carries on" {
    var f: Fixture = undefined;
    try f.init(29640, 0);
    defer f.deinit();

    try f.stream(64 * 1024, 16 * 1024, 20_000);
    try f.runUntil(onServerTwo, &f, 5_000);

    // A new source port, still landing on the first server.
    f.relay.upstream.store(1, .release);
    f.handler.echoed = 0;
    f.handler.fin = false;
    var cs = f.session();
    f.handler.data_stream = try cs.openBidiStream(f.handler.session_id.?, null);
    try f.stream(64 * 1024, std.math.maxInt(usize), 20_000);
    try testing.expect(!f.handler.corrupt);

    try f.runUntil(followedByTwo, &f, 5_000); // the port has to answer first
    try testing.expectEqual(@as(usize, 0), f.group.connections(1));
}

fn resetReceived(f: *Fixture) bool {
    return f.client.conn.received_stateless_reset;
}

test "handover: a connection the new server lost draws a stateless reset the client accepts" {
    var f: Fixture = undefined;
    try f.init(29650, 0);
    defer f.deinit();

    try f.stream(16 * 1024, 0, 20_000);
    try f.runUntil(onServerTwo, &f, 5_000);
    try f.runUntil(movedEmpty, &f, 5_000);
    f.group.call(2, Worker.forget);

    // Through the first server, which steers it by the CID to the second,
    // which answers with the token it issued for that CID.
    var cs = f.session();
    try cs.sendDatagram(f.handler.session_id.?, "anyone there? anyone there? anyone there? anyone there?");
    const t0 = sys.nanoTimestamp();
    try f.runUntil(resetReceived, &f, 5_000);
    try testing.expect(sys.nanoTimestamp() - t0 < 2 * std.time.ns_per_s);
}

test "handover: a packet the old server gets back while its connection is on the way is passed on" {
    var f: Fixture = undefined;
    try f.init(29660, 0);
    defer f.deinit();

    f.group.workers[1].held.store(true, .release);
    try f.move("move");
    try f.runUntil(handedByOne, &f, 5_000);
    // The client's packets, still on the first server's CIDs, now land on
    // the second, which steers them to the first by their id, which passes
    // them on to where the connection went.
    f.relay.target.store(1, .release);
    var cs = f.session();
    const deadline = sys.nanoTimestamp() + 200 * std.time.ns_per_ms;
    while (sys.nanoTimestamp() < deadline) {
        cs.sendDatagram(f.handler.session_id.?, "still there?") catch {};
        f.step();
    }
    try testing.expectEqual(@as(u32, 0), f.group.workers[1].injected.load(.monotonic));
    f.group.workers[1].held.store(false, .release);
    f.group.workers[1].wakeup.notify() catch {};

    try f.stream(16 * 1024, std.math.maxInt(usize), 10_000);
    try testing.expect(f.group.workers[1].injected.load(.monotonic) > 0);
    try testing.expectEqual(@as(usize, 1), f.group.connections(2));
}

test "handover: one discarded on the way takes its CIDs out of MovedCids, so the client is reset" {
    var f: Fixture = undefined;
    try f.init(29670, 0);
    defer f.deinit();

    f.group.workers[1].held.store(true, .release);
    try f.move("move");
    try f.runUntil(handedByOne, &f, 5_000);
    try testing.expect(f.group.moved.count() > 0);
    // As a server that stops with it still queued.
    const w = f.group.workers[1];
    w.lock.lock();
    var items = w.queue;
    w.queue = .empty;
    w.lock.unlock();
    defer items.deinit(gpa);
    for (items.items) |item| switch (item) {
        .datagram => |d| gpa.free(d.bytes),
        .handover => |h| h.discard(),
        .call => {},
    };
    try testing.expectEqual(@as(usize, 0), f.group.moved.count());
    w.held.store(false, .release);

    // Its CIDs name the first server, which no longer knows them.
    var cs = f.session();
    try cs.sendDatagram(f.handler.session_id.?, "anyone there? anyone there? anyone there? anyone there?");
    const t0 = sys.nanoTimestamp();
    try f.runUntil(resetReceived, &f, 5_000);
    try testing.expect(sys.nanoTimestamp() - t0 < 2 * std.time.ns_per_s);
}

/// Counts datagrams, and what comes on streams: its own half of one ends as
/// the first bytes do. "move" hands the connection to the second server.
fn CountingServer(comptime proto: event_loop.Protocol) type {
    return struct {
        const Self = @This();
        pub const protocol = proto;
        datagrams: u32 = 0,
        bytes: usize = 0,
        fins: u32 = 0,
        handover: ?Handover = null,

        pub fn onConnectRequest(_: *Self, session: *Session, session_id: u64, _: []const u8) void {
            session.acceptSession(session_id) catch unreachable;
        }

        pub fn onStreamData(self: *Self, session: *Session, stream_id: u64, data: []const u8, fin: bool) void {
            if (self.bytes == 0) session.closeQuicStream(stream_id);
            self.bytes += data.len;
            if (fin) self.fins += 1;
        }

        pub fn onDatagram(self: *Self, session: *Session, _: u64, data: []const u8) void {
            if (std.mem.eql(u8, data, "move")) return session.handOver(&.{2}) catch unreachable;
            self.datagrams += 1;
        }

        pub fn onHandover(self: *Self, h: Handover) void {
            self.handover = h;
        }
    };
}

fn ReadyClient(comptime proto: event_loop.Protocol) type {
    return struct {
        pub const protocol = proto;
        /// The WebTransport session's id, 0 on raw QUIC.
        ready: ?u64 = null,

        pub fn onConnected(self: *@This(), _: *ClientSession) void {
            if (proto == .quic) self.ready = 0;
        }

        pub fn onSessionReady(self: *@This(), _: *ClientSession, session_id: u64) void {
            self.ready = session_id;
        }
    };
}

/// Two servers and a client of the first, on this thread.
fn PairFixture(comptime Handler: type, comptime ClientHandler: type) type {
    return struct {
        const Self = @This();

        loop: xev.Loop,
        moved: MovedCids,
        handlers: [2]Handler = .{ .{}, .{} },
        servers: [2]Server(Handler),
        /// One each: what the first made for a connection goes back to it.
        memory: [2]std.heap.DebugAllocator(.{}) = .{ .init, .init },
        client_handler: ClientHandler = .{},
        client: Client(ClientHandler),
        /// The second server's packets that came to the first's socket.
        steered: std.ArrayList(ForeignDatagram) = .empty,

        fn init(self: *Self, port: u16) !void {
            return self.initVia(port, port);
        }

        /// With the client's packets going to `client_port`, for a relay.
        fn initVia(self: *Self, port: u16, client_port: u16) !void {
            self.* = .{ .loop = try .init(.{}), .moved = .init(gpa), .servers = undefined, .client = undefined };
            const tls = testTlsConfig();
            for (&self.servers, &self.handlers, &self.memory, 0..) |*s, *h, *m, i| {
                s.* = try Server(Handler).init(m.allocator(), h, .{
                    .port = port + @as(u16, @intCast(i)),
                    .tls_config = tls,
                    .quic_lb = lbConfig(@intCast(i + 1)),
                    .foreign_datagram = .{ .ctx = self, .func = onForeign },
                    .moved_cids = &self.moved,
                    .static_reset_key = @splat(0x42),
                    .retry_token_key = @splat(0x43),
                    .id_base = (i + 1) << 48,
                    .loop = &self.loop,
                });
                s.start();
            }
            self.client = try Client(ClientHandler).init(gpa, &self.client_handler, .{
                .port = client_port,
                .skip_cert_verify = true,
                .conn_config = if (@hasDecl(ClientHandler, "conn_config")) ClientHandler.conn_config else null,
                .loop = &self.loop,
            });
            self.client.start();
        }

        fn deinit(self: *Self) void {
            self.client.stop();
            for (&self.servers) |*s| s.stop();
            self.runUntil(stopped, 5000) catch @panic("did not stop");
            self.client.deinit();
            for (&self.servers) |*s| s.deinit();
            for (&self.memory) |*m| if (m.deinit() != .ok) @panic("leaked");
            for (self.steered.items) |dg| gpa.free(dg.bytes);
            self.steered.deinit(gpa);
            self.moved.deinit();
            self.loop.deinit();
        }

        fn stopped(self: *Self) bool {
            return self.client.isStopped() and self.servers[0].isStopped() and self.servers[1].isStopped();
        }
        fn ready(self: *Self) bool {
            return self.client_handler.ready != null;
        }
        fn cancelled(self: *Self) bool {
            return self.client_handler.cancelled != null;
        }
        fn first(self: *Self) bool {
            return self.handlers[0].datagrams == 1;
        }
        fn handed(self: *Self) bool {
            return self.handlers[0].handover != null;
        }
        fn rest(self: *Self) bool {
            return self.handlers[1].datagrams == 20;
        }
        fn burst(self: *Self) bool {
            return self.handlers[1].datagrams == 120;
        }
        fn halfDone(self: *Self) bool {
            const s = self.client.conn.streams.getStream(0) orelse return false;
            return s.recv.allReceived();
        }
        fn streamEnded(self: *Self) bool {
            return self.handlers[1].fins == 1;
        }
        fn asked(self: *Self) bool {
            return self.handlers[0].heads == 1;
        }
        fn askedThere(self: *Self) bool {
            return self.handlers[1].heads == 1;
        }
        fn goneThere(self: *Self) bool {
            return self.handlers[1].gone == 1;
        }
        fn gone(self: *Self) bool {
            return self.handlers[0].gone == 1;
        }
        fn closed(self: *Self) bool {
            return self.handlers[0].closed == 1;
        }
        fn nothingUnsent(self: *Self) bool {
            return self.servers[1].conn_mgr.entries.items[0].conn.sendBufferedBytes() == 0;
        }

        fn onForeign(ctx: ?*anyopaque, dg: *const ForeignDatagram) void {
            const self: *Self = @ptrCast(@alignCast(ctx.?));
            var copy = dg.*;
            copy.bytes = gpa.dupe(u8, dg.bytes) catch unreachable;
            self.steered.append(gpa, copy) catch unreachable;
        }

        fn runUntil(self: *Self, comptime done: fn (*Self) bool, timeout_ms: i64) !void {
            const deadline = sys.nanoTimestamp() + timeout_ms * std.time.ns_per_ms;
            while (!done(self)) {
                if (sys.nanoTimestamp() > deadline) return error.Timeout;
                try self.loop.run(.no_wait);
                for (self.steered.items) |dg| {
                    self.servers[1].injectDatagram(@constCast(dg.bytes), dg.peer, dg.local, dg.ecn); // our own copy
                    gpa.free(dg.bytes);
                }
                self.steered.clearRetainingCapacity();
                sys.sleepNs(50 * std.time.ns_per_us);
            }
        }
    };
}

fn datagramsGoAlong(comptime proto: event_loop.Protocol, port: u16) !void {
    const F = PairFixture(CountingServer(proto), ReadyClient(proto));
    var f: F = undefined;
    try f.init(port);
    defer f.deinit();
    try f.runUntil(F.ready, 10_000);
    const id = f.client_handler.ready.?;
    var cs = f.client.clientSession();
    try cs.sendDatagram(id, "first");
    try f.runUntil(F.first, 3000);

    // In one packet, so the 20 arrive once the first server has let go.
    cs.conn.setOutgoingDatagramHighWaterMark(100);
    try cs.sendDatagram(id, "move");
    for (0..20) |_| try cs.sendDatagram(id, "tick");
    try f.runUntil(F.handed, 3000);
    _ = try f.servers[1].adopt(f.handlers[0].handover.?);
    try f.runUntil(F.rest, 3000);

    // More than the receive queue holds.
    for (0..100) |_| try cs.sendDatagram(id, "tick");
    try f.runUntil(F.burst, 3000);
    try testing.expectEqual(@as(u32, 1), f.handlers[0].datagrams);
}

test "handover: a raw-QUIC connection's datagrams go along with it, then to the new server's handler" {
    try datagramsGoAlong(.quic, 29710);
}

test "handover: a WebTransport session's datagrams go along with it, then to the new server's handler" {
    try datagramsGoAlong(.webtransport, 29712);
}

test "handover: what came with the move on a stream our half of was over is the new server's to deliver" {
    const F = PairFixture(CountingServer(.quic), ReadyClient(.quic));
    var f: F = undefined;
    try f.init(29714);
    defer f.deinit();
    try f.runUntil(F.ready, 10_000);
    var cs = f.client.clientSession();
    const id = try cs.openStream();
    try cs.writeStream(id, "first ");
    try f.runUntil(F.halfDone, 3000);

    // In one packet, with the ACK that leaves the first server's half over.
    try cs.sendDatagram(0, "move");
    try cs.writeStream(id, "last");
    cs.closeQuicStream(id);
    try f.runUntil(F.handed, 3000);
    _ = try f.servers[1].adopt(f.handlers[0].handover.?);
    try f.runUntil(F.streamEnded, 3000);
    try testing.expectEqual(@as(usize, 4), f.handlers[1].bytes);
}

/// Takes requests at their head, and answers with `body`, or not at all.
const HeadServer = struct {
    pub const protocol: event_loop.Protocol = .h3;
    body: ?[]const u8 = null,
    heads: u32 = 0,
    gone: u32 = 0,
    closed: u32 = 0,
    /// Closed in `onHttpGone`.
    closes: ?Session = null,
    handover: ?Handover = null,

    pub fn onHttpHead(self: *HeadServer, ex: *Exchange) void {
        self.heads += 1;
        if (self.body) |b| ex.respond(200, &.{}, b);
    }
    pub fn onHttpBody(_: *HeadServer, _: *Exchange, _: []const u8) void {}
    pub fn onHttpEnd(_: *HeadServer, _: *Exchange) void {}
    pub fn onHttpGone(self: *HeadServer, _: *Exchange) void {
        self.gone += 1;
        if (self.closes) |*s| s.closeConnection();
    }
    pub fn onConnectionClosed(self: *HeadServer, _: *Session) void {
        self.closed += 1;
    }
    pub fn onHandover(self: *HeadServer, h: Handover) void {
        self.handover = h;
    }
};

/// Asks for one thing, and never reads its body.
const AskingClient = struct {
    pub const protocol: event_loop.Protocol = .h3;
    const conn_config: connection.ConnectionConfig = .{ .initial_max_stream_data_bidi_local = 64 * 1024 };
    /// The code its request was given up with.
    cancelled: ?u64 = null,

    pub fn onRequestCancelled(self: *AskingClient, _: *ClientSession, _: u64, code: u64) void {
        self.cancelled = code;
    }

    pub fn onConnected(_: *AskingClient, session: *ClientSession) void {
        ask(session);
    }
    fn ask(session: *ClientSession) void {
        _ = session.sendRequest(&.{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":authority", .value = "localhost" },
            .{ .name = ":path", .value = "/" },
        }, null) catch unreachable;
    }
    pub fn onData(_: *AskingClient, _: *ClientSession, _: u64, _: usize) void {}
};

test "handover: a finished answer its client doesn't read is let go where the connection went" {
    const body = try gpa.alloc(u8, 256 * 1024);
    defer gpa.free(body);
    @memset(body, 'w');
    const F = PairFixture(HeadServer, AskingClient);
    var f: F = undefined;
    try f.init(29587);
    defer f.deinit();
    f.handlers[0].body = body;
    f.servers[1].stall_timeout_ms = 300;
    try f.runUntil(F.asked, 10_000);

    var s: Session = .{ .entry = f.servers[0].conn_mgr.entries.items[0] };
    try s.handOver(&.{2});
    try f.runUntil(F.handed, 3000);
    _ = try f.servers[1].adopt(f.handlers[0].handover.?);
    try testing.expect(!f.nothingUnsent());
    try f.runUntil(F.nothingUnsent, 5000);
    for (f.handlers) |h| try testing.expectEqual(@as(u32, 0), h.gone);
}

test "handover: a request ends with the server it came to, and only that one hears it is gone" {
    const F = PairFixture(HeadServer, AskingClient);
    var f: F = undefined;
    try f.init(29588);
    defer f.deinit();
    try f.runUntil(F.asked, 10_000);
    var s: Session = .{ .entry = f.servers[0].conn_mgr.entries.items[0] };
    try s.handOver(&.{2});
    try f.runUntil(F.handed, 3000);
    _ = try f.servers[1].adopt(f.handlers[0].handover.?);

    // Reset: its client waits for no answer, and no drain for the client.
    try testing.expect(!f.servers[1].conn_mgr.entries.items[0].h3_conn.?.hasOpenRequests());

    var c = f.client.clientSession();
    AskingClient.ask(&c);
    try f.runUntil(F.askedThere, 3000);
    f.client.stop();
    try f.runUntil(F.goneThere, 5000);
    try testing.expectEqual(@as(u32, 1), f.handlers[0].gone);
}

test "handover: a request in flight is reset for its client, by the new server" {
    const F = PairFixture(HeadServer, AskingClient);
    var relay: Relay = undefined;
    try relay.init(29827, .{ 29828, 29829 }, 0);
    defer relay.deinit();
    var f: F = undefined;
    try f.initVia(29828, 29827);
    defer f.deinit();
    try f.runUntil(F.asked, 10_000);
    var s: Session = .{ .entry = f.servers[0].conn_mgr.entries.items[0] };
    try s.handOver(&.{2});
    try f.runUntil(F.handed, 3000);
    _ = try f.servers[1].adopt(f.handlers[0].handover.?);
    try f.runUntil(F.cancelled, 3000);
    try testing.expectEqual(@as(?u64, @backingInt(h3.H3Error.request_cancelled)), f.client_handler.cancelled);
}

test "handover: a connection closed on hearing its requests are gone stays and closes where it is" {
    const F = PairFixture(HeadServer, AskingClient);
    var f: F = undefined;
    try f.init(29583);
    defer f.deinit();
    try f.runUntil(F.asked, 10_000);

    var s: Session = .{ .entry = f.servers[0].conn_mgr.entries.items[0] };
    f.handlers[0].closes = s;
    try s.handOver(&.{2});
    try f.runUntil(F.gone, 3000);
    try testing.expect(f.handlers[0].handover == null);
    try testing.expectEqual(@as(usize, 0), f.moved.count());
    try f.runUntil(F.closed, 5000);
}
