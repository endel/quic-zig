//! A UDP socket per connection, beside the one its server's port is served
//! on: bound to that port under SO_REUSEPORT and connected to the
//! connection's peer. The kernel gives a connected socket its peer's
//! datagrams ahead of any socket that is only bound, so they arrive on the
//! loop of the server that has the connection, whichever of a port's
//! sockets the kernel would have picked otherwise (macOS: the one bound
//! last, for everybody), and nothing has to pass them between threads.
//!
//! A hint to the kernel and nothing more: what a socket here receives is
//! routed by connection id like any other datagram, because it isn't all
//! its peer's. Between `bind` and `connect` the socket is one more of the
//! port's, and on macOS the last bound, so it takes whatever arrives then;
//! and a peer that moves is heard on the shared socket again until its
//! connection's socket follows it.
//!
//! One file descriptor a connection. A socket that can't be had (the
//! descriptors ran out, or the peer's last connection still holds one for
//! the same address) leaves its connection on the shared socket, and
//! `Set.open` tries again later.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const sys = @import("sys.zig");
const xev_backend = @import("xev_backend.zig");
const xev = xev_backend.xev;
const connection = @import("quic/connection.zig");
const ecn_socket = @import("quic/ecn_socket.zig");

const log = std.log.scoped(.event_loop);

/// After one couldn't be opened, how long before another is tried.
const retry_ns: i64 = 100 * std.time.ns_per_ms;
const warn_every_ns: i64 = 10 * std.time.ns_per_s;

pub const Socket = struct {
    node: std.DoublyLinkedList.Node = .{},
    set: *Set,
    fd: posix.socket_t,
    /// Whom it is connected to, as its connection names them.
    peer: posix.sockaddr.storage,
    /// The local port it is bound to: one server may serve two.
    port: u16,
    /// What `Set.open` was given; null once released.
    owner: ?*anyopaque,
    /// The ECN mark its packets leave with, a socket option.
    ecn: u2 = 0,
    state: enum { open, closing, done } = .open,
    /// A cancel is queued for `poll_c`.
    cancelling: bool = false,
    /// `poll_c`'s callback is running.
    reading: bool = false,
    poll_c: xev.Completion = .{},
    cancel_c: xev.Completion = .{},

    /// Mark what is sent next with `mark`. Packets queued for this socket
    /// with another mark must have left already.
    pub fn setEcn(self: *Socket, mark: u2) void {
        if (mark == self.ecn) return;
        self.ecn = mark;
        ecn_socket.setEcnMark(self.fd, mark) catch {};
    }
};

pub const Options = struct {
    recv_buffer_size: ?u32 = null,
    send_buffer_size: ?u32 = null,
    /// Stamp arrivals, as the server's own socket is stamped for a qlog run.
    rx_timestamps: bool = false,
};

/// Called on the loop when `socket` has datagrams to read.
pub const Sink = struct {
    ctx: *anyopaque,
    func: *const fn (ctx: *anyopaque, socket: *Socket) void,
};

/// One server's sockets, all on its loop.
pub const Set = struct {
    alloc: std.mem.Allocator,
    sink: Sink,
    options: Options,
    /// Set by `start`.
    loop: *xev.Loop = undefined,
    /// Open, or on their way off the loop.
    live: std.DoublyLinkedList = .{},
    /// Off the loop: closed and freed on its next turn, when no callback of
    /// theirs can still be queued.
    done: std.DoublyLinkedList = .{},
    timer: xev.Timer,
    reap_c: xev.Completion = .{},
    reap_armed: bool = false,
    /// Open now.
    count: usize = 0,
    /// Opened, ever.
    opened: u64 = 0,
    /// Datagrams read from them, as their reader counts.
    received: u64 = 0,
    /// Could not be opened, ever.
    failed: u64 = 0,
    retry_at: i64 = 0,
    warned_at: ?i64 = null,
    /// The port can't be shared: no more are tried.
    off: bool = false,

    pub fn init(alloc: std.mem.Allocator, sink: Sink, options: Options) !Set {
        return .{ .alloc = alloc, .sink = sink, .options = options, .timer = try .init() };
    }

    /// `self` and its sink's context have stopped moving.
    pub fn start(self: *Set, loop: *xev.Loop) void {
        self.loop = loop;
    }

    /// The loop runs no more: closes and frees every socket.
    pub fn deinit(self: *Set) void {
        for ([_]*std.DoublyLinkedList{ &self.live, &self.done }) |list| {
            while (list.popFirst()) |node| self.free(@fieldParentPtr("node", node));
        }
        self.timer.deinit();
    }

    fn free(self: *Set, s: *Socket) void {
        sys.close(s.fd);
        self.alloc.destroy(s);
    }

    /// Nothing of this set is on the loop.
    pub fn idle(self: *const Set) bool {
        return self.live.first == null and self.done.first == null and self.reap_c.state() == .dead;
    }

    /// A socket on `bind`'s port, which the server's own socket is bound
    /// to, connected to `peer`. Null when there is none to be had now.
    pub fn open(self: *Set, owner: *anyopaque, bind: *const posix.sockaddr.storage, peer: *const posix.sockaddr.storage, now: i64) ?*Socket {
        if (self.off or now < self.retry_at) return null;
        return self.tryOpen(owner, bind, peer) catch |err| {
            self.failed += 1;
            if (err == error.Unshareable) {
                self.off = true;
                log.warn("connected sockets are off: the UDP port can't be bound again (its socket needs SO_REUSEPORT)", .{});
                return null;
            }
            self.retry_at = now + retry_ns;
            if (self.warned_at == null or now - self.warned_at.? >= warn_every_ns) {
                self.warned_at = now;
                log.warn("no connected socket for a connection ({t}; {d} so far): it stays on the shared socket", .{ err, self.failed });
            }
            return null;
        };
    }

    fn tryOpen(self: *Set, owner: *anyopaque, bind: *const posix.sockaddr.storage, peer: *const posix.sockaddr.storage) !*Socket {
        const s = try self.alloc.create(Socket);
        errdefer self.alloc.destroy(s);
        const fd = try sys.udpSocket(bind.family, .{ .reuse_addr = true });
        errdefer sys.close(fd);
        sys.setReusePort(fd) catch return error.Unshareable;
        inline for (.{ .{ self.options.recv_buffer_size, posix.SO.RCVBUF }, .{ self.options.send_buffer_size, posix.SO.SNDBUF } }) |opt| {
            if (opt[0]) |n| {
                const v: c_int = @intCast(@min(n, std.math.maxInt(c_int)));
                sys.setsockopt(fd, posix.SOL.SOCKET, opt[1], std.mem.asBytes(&v)) catch {};
            }
        }
        ecn_socket.enableEcnRecv(fd) catch {};
        ecn_socket.setDontFragment(fd);
        if (self.options.rx_timestamps) ecn_socket.enableRxTimestamps(fd);

        var to = peer.*;
        if (bind.family == posix.AF.INET6) ecn_socket.mapV4ToV6(&to);
        // Nothing between these two: bound and unconnected, it takes other peers' datagrams.
        sys.bind(fd, @ptrCast(bind), connection.sockaddrLen(bind)) catch |err| return switch (err) {
            error.AddressInUse => error.Unshareable,
            else => err,
        };
        // Refused where the peer's last connection still has one (macOS).
        if (!sys.connect(fd, @ptrCast(&to), connection.sockaddrLen(&to))) return error.ConnectFailed;

        s.* = .{ .set = self, .fd = fd, .peer = peer.*, .port = connection.sockaddrPort(bind), .owner = owner };
        self.live.append(&s.node);
        self.count += 1;
        self.opened += 1;
        xev.File.initFd(fd).poll(self.loop, &s.poll_c, .read, Socket, s, onReadable);
        return s;
    }

    /// Take `s` off the loop and close it. Its owner hears no more of it,
    /// and must not use it again.
    pub fn release(self: *Set, s: *Socket) void {
        if (s.state != .open) return;
        s.state = .closing;
        s.owner = null;
        self.count -= 1;
        // From its own callback, which then leaves the loop by returning.
        if (s.reading) return;
        s.cancelling = xev_backend.cancelCompletionThen(self.loop, &s.poll_c, &s.cancel_c, s, onCancelled);
        self.settle(s);
    }

    /// Release every socket: for a server leaving a loop that goes on.
    pub fn halt(self: *Set) void {
        var it = self.live.first;
        while (it) |node| {
            it = node.next;
            self.release(@fieldParentPtr("node", node));
        }
    }

    /// Moves `s` to `done` once neither of its completions is on the loop.
    fn settle(self: *Set, s: *Socket) void {
        if (s.state != .closing) return;
        if (s.poll_c.state() != .dead or s.cancel_c.state() != .dead) return;
        s.state = .done;
        self.live.remove(&s.node);
        self.done.append(&s.node);
        if (self.reap_armed) return;
        self.reap_armed = true;
        self.timer.run(self.loop, &self.reap_c, 0, Set, self, onReap);
    }

    fn onReap(self_opt: ?*Set, _: *xev.Loop, _: *xev.Completion, _: xev.Timer.RunError!void) xev.CallbackAction {
        const self = self_opt.?;
        self.reap_armed = false;
        while (self.done.popFirst()) |node| self.free(@fieldParentPtr("node", node));
        return .disarm;
    }

    fn onReadable(s_opt: ?*Socket, _: *xev.Loop, c: *xev.Completion, _: xev.File, r: xev.PollError!xev.PollEvent) xev.CallbackAction {
        xev_backend.forgetPollResult(c);
        const s = s_opt.?;
        const self = s.set;
        if (s.state == .open) {
            _ = r catch return .rearm;
            s.reading = true;
            self.sink.func(self.sink.ctx, s);
            s.reading = false;
            if (s.state == .open) return .rearm;
            // Released while it read.
            self.settle(s);
            return .disarm;
        }
        // With its cancel on the way, as a server's own watch leaves.
        if (s.cancelling and xev_backend.halted_poll_action == .rearm) return .rearm;
        self.settle(s);
        return .disarm;
    }

    fn onCancelled(ud: ?*anyopaque, _: *xev.Loop, _: *xev.Completion, _: xev.Result) xev.CallbackAction {
        const s: *Socket = @ptrCast(@alignCast(ud.?));
        s.set.settle(s);
        return .disarm;
    }
};

const testing = std.testing;
const net = @import("sockaddr.zig");

const TestSink = struct {
    set: Set = undefined,
    loop: xev.Loop,
    /// What each socket read, by its owner's index.
    got: [4]usize = @splat(0),
    strays: usize = 0,
    release_on_read: bool = false,

    fn onReadable(ctx: *anyopaque, s: *Socket) void {
        const self: *TestSink = @ptrCast(@alignCast(ctx));
        var buf: [64]u8 = undefined;
        while (true) {
            const r = ecn_socket.recvmsgEcn(s.fd, &buf) catch break;
            if (connection.sockaddrEql(&r.from_addr, &s.peer)) {
                const i = @intFromPtr(s.owner.?) - 1;
                self.got[i] += 1;
            } else self.strays += 1;
        }
        if (self.release_on_read) self.set.release(s);
    }

    fn turn(self: *TestSink, times: usize) !void {
        for (0..times) |_| {
            try self.loop.run(.no_wait);
            sys.sleepNs(std.time.ns_per_ms);
        }
    }
};

fn testUdp(port: u16) !posix.socket_t {
    const fd = try sys.udpSocket(posix.AF.INET, .{ .reuse_addr = true });
    errdefer sys.close(fd);
    try sys.setReusePort(fd);
    const at = try net.Address.parseIp4("127.0.0.1", port);
    try sys.bind(fd, &at.any, at.getOsSockLen());
    return fd;
}

fn testAddr(fd: posix.socket_t) !posix.sockaddr.storage {
    var addr: net.Address = undefined;
    var len: posix.socklen_t = @sizeOf(net.Address);
    try sys.getsockname(fd, &addr.any, &len);
    return connection.sockaddrToStorage(&addr.any);
}

fn testSend(fd: posix.socket_t, to: *const posix.sockaddr.storage) void {
    _ = sys.sendto(fd, "x", 0, @ptrCast(to), connection.sockaddrLen(to)) catch {};
}

fn testQueued(fd: posix.socket_t) usize {
    var n: usize = 0;
    var buf: [64]u8 = undefined;
    while (true) : (n += 1) _ = ecn_socket.recvmsgEcn(fd, &buf) catch return n;
}

test "a connected socket takes its peer's datagrams, the shared one everybody else's, and a released one gives them back" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest; // no SO_REUSEPORT
    const shared = try testUdp(0);
    defer sys.close(shared);
    const at = try testAddr(shared);

    var clients: [3]posix.socket_t = undefined;
    var peers: [3]posix.sockaddr.storage = undefined;
    for (&clients, &peers) |*c, *p| {
        c.* = try testUdp(0);
        p.* = try testAddr(c.*);
    }
    defer for (clients) |c| sys.close(c);

    var sink: TestSink = .{ .loop = try .init(.{}) };
    defer sink.loop.deinit();
    sink.set = try .init(testing.allocator, .{ .ctx = &sink, .func = TestSink.onReadable }, .{});
    defer sink.set.deinit();
    sink.set.start(&sink.loop);

    const first = sink.set.open(@ptrFromInt(1), &at, &peers[0], 0).?;
    const second = sink.set.open(@ptrFromInt(2), &at, &peers[1], 0).?;
    try testing.expectEqual(@as(usize, 2), sink.set.count);
    for (0..5) |_| for (clients) |c| testSend(c, &at);
    try sink.turn(20);
    try testing.expectEqual(@as(usize, 5), sink.got[0]);
    try testing.expectEqual(@as(usize, 5), sink.got[1]);
    try testing.expectEqual(@as(usize, 5), testQueued(shared));

    // What it sends comes from the shared port.
    try testing.expect(std.c.send(first.fd, "y", 1, 0) == 1);
    try sink.turn(5);
    var buf: [64]u8 = undefined;
    const reply = try ecn_socket.recvmsgEcn(clients[0], &buf);
    try testing.expect(connection.sockaddrEql(&reply.from_addr, &at));

    sink.set.release(first);
    try testing.expectEqual(@as(usize, 1), sink.set.count);
    try sink.turn(5);
    for (0..5) |_| for (clients) |c| testSend(c, &at);
    try sink.turn(20);
    try testing.expectEqual(@as(usize, 5), sink.got[0]);
    try testing.expectEqual(@as(usize, 10), sink.got[1]);
    try testing.expectEqual(@as(usize, 10), testQueued(shared));

    // Released from its own callback, with datagrams still coming.
    sink.release_on_read = true;
    for (0..5) |_| testSend(clients[1], &at);
    try sink.turn(20);
    _ = second;
    try testing.expectEqual(@as(usize, 0), sink.set.count);
    try testing.expect(sink.set.idle());
    try testing.expectEqual(@as(usize, 0), sink.strays);
}

test "a socket opened and released before the loop turns leaves nothing on it" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    const shared = try testUdp(0);
    defer sys.close(shared);
    const at = try testAddr(shared);
    const client = try testUdp(0);
    defer sys.close(client);
    const peer = try testAddr(client);

    var sink: TestSink = .{ .loop = try .init(.{}) };
    defer sink.loop.deinit();
    sink.set = try .init(testing.allocator, .{ .ctx = &sink, .func = TestSink.onReadable }, .{});
    defer sink.set.deinit();
    sink.set.start(&sink.loop);

    for (0..3) |round| {
        const s = sink.set.open(@ptrFromInt(1), &at, &peer, 0).?;
        // Never on the loop, on it and idle, on it with a datagram waiting.
        if (round > 0) try sink.turn(2);
        if (round == 2) testSend(client, &at);
        sink.set.release(s);
        sink.set.release(s);
        try sink.turn(10);
        try testing.expect(sink.set.idle());
    }
    try testing.expectEqual(@as(usize, 0), sink.got[0]);
}

test "a socket that can't be opened is tried again later, and never once the port can't be shared" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    var sink: TestSink = .{ .loop = try .init(.{}) };
    defer sink.loop.deinit();
    sink.set = try .init(testing.allocator, .{ .ctx = &sink, .func = TestSink.onReadable }, .{});
    defer sink.set.deinit();
    sink.set.start(&sink.loop);

    const client = try testUdp(0);
    defer sys.close(client);
    const peer = try testAddr(client);

    // A peer of a family the port's socket can't reach.
    const shared = try testUdp(0);
    defer sys.close(shared);
    const at = try testAddr(shared);
    const six = try net.Address.parseIp6("::1", 9);
    const unreachable_peer = connection.sockaddrToStorage(&six.any);
    try testing.expect(sink.set.open(@ptrFromInt(1), &at, &unreachable_peer, 1000) == null);
    try testing.expectEqual(@as(u64, 1), sink.set.failed);
    // Not at once, not even one that would open.
    try testing.expect(sink.set.open(@ptrFromInt(1), &at, &peer, 1000 + retry_ns - 1) == null);
    try testing.expectEqual(@as(u64, 1), sink.set.failed);
    const s = sink.set.open(@ptrFromInt(1), &at, &peer, 1000 + retry_ns).?;
    sink.set.release(s);
    try sink.turn(5);

    // A port whose socket was bound without SO_REUSEPORT.
    const alone = try sys.udpSocket(posix.AF.INET, .{});
    defer sys.close(alone);
    const any = try net.Address.parseIp4("127.0.0.1", 0);
    try sys.bind(alone, &any.any, any.getOsSockLen());
    const alone_at = try testAddr(alone);
    try testing.expect(sink.set.open(@ptrFromInt(1), &alone_at, &peer, 1 << 40) == null);
    try testing.expect(sink.set.off);
    try testing.expect(sink.set.open(@ptrFromInt(1), &at, &peer, 1 << 41) == null);
    try testing.expect(sink.set.idle());
}
