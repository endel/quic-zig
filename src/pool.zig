//! Several QUIC servers on one UDP port, each on an event loop and thread of
//! its own, so connections spread over the machine's cores. A connection
//! stays with the server that took it; each server has a handler of its own,
//! called only on that server's thread.
//!
//! Every server's connection ids carry its number (QUIC-LB), so a datagram
//! that reaches the wrong socket, because its peer moved or because the
//! kernel doesn't spread a port's peers at all, is passed to its owner's
//! loop: copied into a ring between the two threads, which wakes the owner
//! only when it had gone to sleep.
//!
//! How new connections reach the servers is `Options.balance`. Linux picks
//! a socket of the port's `reuse_port` group by a hash of the peer's address
//! and port, and there (`kernel`) each server opens what lands on it, and
//! the group is told to deliver by connection id where it can
//! (`quic_lb.steerReuseportGroup`). macOS gives every datagram to the socket
//! bound last, so elsewhere (`deal`) whichever server reads a new
//! connection's datagrams passes them on by a hash of the peer's address,
//! keeping its own share: a hop between threads for every datagram of the
//! other servers' connections.
//!
//! Where they are dealt, each connection also gets a socket of its own once
//! its handshake is done (`Config.connected_sockets`), and from then on the
//! kernel delivers its datagrams to its server; what still passes between
//! threads is a handshake's datagrams and those of a peer that has just
//! moved.
//!
//! An HTTP/1.1 listener (`Config.http1`) is spread the same way: a listener
//! per server where the kernel spreads, else one that deals what it accepts
//! (`http1.Server.share`).

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const sys = @import("sys.zig");
const xev_backend = @import("xev_backend.zig");
const xev = xev_backend.xev;
const event_loop = @import("event_loop.zig");
const quic_lb = @import("quic/quic_lb.zig");
const http1 = @import("http1/server.zig");
const net = @import("sockaddr.zig");
const connection = @import("quic/connection.zig");

const Config = event_loop.Config;
const ForeignDatagram = event_loop.ForeignDatagram;

const log = std.log.scoped(.event_loop);

/// Datagrams taken from the rings before the loop's other work gets a turn.
const max_per_wake: usize = if (builtin.is_test) 64 else 1024;

/// Datagrams from one thread to another: one gives, one takes, neither
/// waits. A record is a header and its datagram, never split over the
/// buffer's end, so the taker reads (and decrypts) it where it lies.
pub const Ring = struct {
    buf: []align(8) u8,
    /// Taken up to here.
    head: std.atomic.Value(usize) align(std.atomic.cache_line) = .init(0),
    /// Given up to here.
    tail: std.atomic.Value(usize) align(std.atomic.cache_line) = .init(0),

    const addr_max = @sizeOf(posix.sockaddr.in6);
    /// A `Record.len` that says the buffer's end is unused: go on from its start.
    const wrap = std.math.maxInt(u32);

    pub const Record = extern struct {
        len: u32,
        ecn: u8,
        peer_len: u8,
        local_len: u8,
        peer: [addr_max]u8,
        local: [addr_max]u8,

        pub fn bytes(self: *Record) []u8 {
            const base: [*]u8 = @ptrCast(self);
            return base[@sizeOf(Record)..][0..self.len];
        }

        pub fn peerAddr(self: *const Record) posix.sockaddr.storage {
            return unpack(&self.peer, self.peer_len);
        }

        pub fn localAddr(self: *const Record) posix.sockaddr.storage {
            return unpack(&self.local, self.local_len);
        }

        fn size(len: usize) usize {
            return std.mem.alignForward(usize, @sizeOf(Record) + len, 8);
        }
    };

    fn pack(addr: *const posix.sockaddr.storage, out: *[addr_max]u8) u8 {
        const len: usize = if (addr.family == posix.AF.INET6) addr_max else @sizeOf(posix.sockaddr.in);
        @memcpy(out[0..len], std.mem.asBytes(addr)[0..len]);
        return @intCast(len);
    }

    fn unpack(in: *const [addr_max]u8, len: u8) posix.sockaddr.storage {
        var addr = std.mem.zeroes(posix.sockaddr.storage);
        @memcpy(std.mem.asBytes(&addr)[0..len], in[0..len]);
        return addr;
    }

    /// `bytes` is rounded up to a power of two.
    pub fn create(alloc: std.mem.Allocator, bytes: usize) !*Ring {
        const self = try alloc.create(Ring);
        errdefer alloc.destroy(self);
        const cap = try std.math.ceilPowerOfTwo(usize, @max(bytes, 4096));
        self.* = .{ .buf = try alloc.alignedAlloc(u8, .@"8", cap) };
        return self;
    }

    pub fn destroy(self: *Ring, alloc: std.mem.Allocator) void {
        alloc.free(self.buf);
        alloc.destroy(self);
    }

    /// The giving thread. False when there's no room: the datagram is lost,
    /// as it would be to a full socket buffer.
    pub fn push(self: *Ring, dg: *const ForeignDatagram) bool {
        const cap = self.buf.len;
        const need = Record.size(dg.bytes.len);
        var t = self.tail.load(.monotonic);
        var at = t & (cap - 1);
        // A record that would cross the end starts over, the end marked.
        const skip = if (cap - at < need) cap - at else 0;
        if (skip + need > cap - (t -% self.head.load(.acquire))) return false;
        if (skip > 0) {
            @as(*Record, @ptrCast(@alignCast(self.buf[at..].ptr))).len = wrap;
            t +%= skip;
            at = 0;
        }
        const rec: *Record = @ptrCast(@alignCast(self.buf[at..].ptr));
        rec.len = @intCast(dg.bytes.len);
        rec.ecn = dg.ecn;
        rec.peer_len = pack(&dg.peer, &rec.peer);
        rec.local_len = pack(&dg.local, &rec.local);
        @memcpy(rec.bytes(), dg.bytes);
        // seq_cst: ordered against the taker's `idle`; see `Inbox`.
        self.tail.store(t +% need, .seq_cst);
        return true;
    }

    /// The taking thread: the oldest datagram, where it lies. `advance`
    /// once done with it.
    pub fn peek(self: *Ring) ?*Record {
        const cap = self.buf.len;
        var h = self.head.load(.monotonic);
        while (h != self.tail.load(.seq_cst)) {
            const at = h & (cap - 1);
            const rec: *Record = @ptrCast(@alignCast(self.buf[at..].ptr));
            if (rec.len != wrap) return rec;
            h +%= cap - at;
            self.head.store(h, .release);
        }
        return null;
    }

    pub fn advance(self: *Ring, rec: *const Record) void {
        self.head.store(self.head.load(.monotonic) +% Record.size(rec.len), .release);
    }

    pub fn isEmpty(self: *const Ring) bool {
        return self.head.load(.monotonic) == self.tail.load(.seq_cst);
    }
};

/// What a server's siblings pass it: a ring from each, and the wake-up that
/// brings its loop to them.
///
/// A giver wakes the loop only if it finds `idle` set, after its datagram
/// is in; the taker sets `idle` and then looks once more. Whichever of the
/// two came second sees the other, so nothing is left in a ring with nobody
/// due to take it, and a burst costs one wake-up.
pub const Inbox = struct {
    alloc: std.mem.Allocator,
    ring_bytes: usize,
    /// By the giver's index; each made when its giver first gives.
    rings: []std.atomic.Value(?*Ring),
    /// Where `take` begins, so no giver's ring is always last.
    next: usize = 0,
    /// Nothing is taking: whoever gives next wakes the loop.
    idle: std.atomic.Value(bool) = .init(true),
    dropped: std.atomic.Value(u64) = .init(0),
    wake: xev.Async,

    pub fn init(alloc: std.mem.Allocator, givers: usize, ring_bytes: usize) !Inbox {
        const rings = try alloc.alloc(std.atomic.Value(?*Ring), givers);
        errdefer alloc.free(rings);
        @memset(rings, .init(null));
        return .{ .alloc = alloc, .ring_bytes = ring_bytes, .rings = rings, .wake = try .init() };
    }

    pub fn deinit(self: *Inbox) void {
        self.wake.deinit();
        for (self.rings) |*slot| if (slot.load(.acquire)) |ring| ring.destroy(self.alloc);
        self.alloc.free(self.rings);
    }

    /// Giver `from`'s thread, and only it for that index. False when the
    /// datagram was dropped for want of room.
    pub fn give(self: *Inbox, from: usize, dg: *const ForeignDatagram) bool {
        const slot = &self.rings[from];
        const ring = slot.load(.acquire) orelse made: {
            const r = Ring.create(self.alloc, self.ring_bytes) catch return self.drop();
            slot.store(r, .seq_cst);
            break :made r;
        };
        if (!ring.push(dg)) return self.drop();
        if (self.idle.swap(false, .seq_cst)) self.wake.notify() catch {};
        return true;
    }

    fn drop(self: *Inbox) bool {
        _ = self.dropped.fetchAdd(1, .monotonic);
        return false;
    }

    /// The taker's loop, when `wake` fires: `deliver` gets everything the
    /// rings hold, up to `max_per_wake`, past which the loop's other work
    /// gets a turn first.
    pub fn take(self: *Inbox, ctx: anytype, comptime deliver: fn (@TypeOf(ctx), *Ring.Record) void) void {
        var left: usize = max_per_wake;
        while (true) {
            for (0..self.rings.len) |_| {
                const ring = self.rings[self.next].load(.seq_cst);
                self.next = (self.next + 1) % self.rings.len;
                const from = ring orelse continue;
                while (from.peek()) |rec| {
                    if (left == 0) {
                        // `idle` stays clear, so this is the one wake-up owed.
                        self.wake.notify() catch {};
                        return;
                    }
                    left -= 1;
                    deliver(ctx, rec);
                    from.advance(rec);
                }
            }
            self.idle.store(true, .seq_cst);
            if (!self.waiting()) return;
            self.idle.store(false, .seq_cst);
        }
    }

    fn waiting(self: *Inbox) bool {
        for (self.rings) |*slot| {
            const ring = slot.load(.seq_cst) orelse continue;
            if (!ring.isEmpty()) return true;
        }
        return false;
    }
};

/// Where a peer's new connections go, of `n` servers.
fn dealTo(seed: u64, peer: *const posix.sockaddr.storage, n: usize) usize {
    var h = std.hash.Wyhash.init(seed);
    if (peer.family == posix.AF.INET6) {
        const in6: *const posix.sockaddr.in6 = @ptrCast(@alignCast(peer));
        h.update(&in6.addr);
        h.update(std.mem.asBytes(&in6.port));
    } else {
        const in4: *const posix.sockaddr.in = @ptrCast(@alignCast(peer));
        h.update(std.mem.asBytes(&in4.addr));
        h.update(std.mem.asBytes(&in4.port));
    }
    return @intCast(h.final() % n);
}

/// Bytes of each ring in a pool of `servers`: together those of one server's
/// siblings make 4 MiB, but one holds a burst of 40 full-size datagrams
/// however many there are, and 1 MiB is plenty however few.
fn ringBytes(servers: usize) usize {
    const share = (4 << 20) / @max(servers - 1, 1);
    return std.math.clamp(std.math.floorPowerOfTwo(usize, share), 64 << 10, 1 << 20);
}

pub fn Pool(comptime Handler: type) type {
    return struct {
        const Self = @This();
        pub const Server = event_loop.Server(Handler);

        alloc: std.mem.Allocator,
        workers: []Worker,
        /// The servers' QUIC-LB config, but for the last byte of its server id.
        lb: quic_lb.Config,
        /// For `dealTo`: drawn here, so nobody outside picks a peer's server.
        seed: u64,
        owned_tls: ?event_loop.OwnedTlsMaterial = null,
        draining: std.atomic.Value(bool) = .init(false),
        /// The latest a drain may run to, in nanoseconds; 0 before one.
        drain_until: std.atomic.Value(i64) = .init(0),
        /// Of the calls to `drain`, one joins the threads.
        threads: std.atomic.Value(enum(u8) { none, running, joining }) = .init(.none),

        pub const Balance = enum {
            /// `kernel` on Linux, `deal` elsewhere.
            auto,
            /// Each server opens the connections whose datagrams the kernel
            /// gives its socket.
            kernel,
            /// Whichever server reads a new connection's datagrams passes
            /// them on by a hash of the peer's address.
            deal,
        };

        pub const Options = struct {
            /// Servers, each with its thread; at most 256. 0: one per core.
            workers: u32 = 0,
            balance: Balance = .auto,
            /// Bytes a server holds for the datagrams one sibling passes it
            /// and it hasn't taken yet; past it they are dropped
            /// (`dropped`). Allocated when a sibling first passes one, and
            /// kept. Null: 4 MiB divided among its siblings, though never
            /// more than 1 MiB nor less than 64 KiB each.
            ring_bytes: ?usize = null,
        };

        const Worker = struct {
            pool: *Self,
            index: usize,
            server: Server,
            /// What siblings pass this one; its wake-up carries a drain too.
            inbox: Inbox,
            wake_c: xev.Completion = .{},
            /// Checks a drain until it's done.
            timer: xev.Timer,
            timer_c: xev.Completion = .{},
            drain_begun: bool = false,
            /// `Server.isDrained`, as its thread last saw it.
            drained: std.atomic.Value(bool) = .init(false),
            thread: ?std.Thread = null,

            fn run(w: *Worker) void {
                xev_backend.runInPool(log, &w.server, &w.pool.drain_until);
            }

            fn onWake(w_opt: ?*Worker, loop: *xev.Loop, _: *xev.Completion, r: xev.Async.WaitError!void) xev.CallbackAction {
                const w = w_opt orelse return .disarm;
                _ = r catch {};
                if (!w.drain_begun and w.pool.draining.load(.acquire)) {
                    w.drain_begun = true;
                    w.server.drain(.{});
                    w.check(loop);
                }
                w.inbox.take(w, deliver);
                return .rearm; // a stopped loop ends armed or not
            }

            fn deliver(w: *Worker, rec: *Ring.Record) void {
                w.server.injectDatagram(rec.bytes(), rec.peerAddr(), rec.localAddr(), @intCast(rec.ecn));
            }

            /// Stops once every server's drain is done, or past its time;
            /// else looks again soon. Not when its own is done: a sibling's
            /// connections may be reaching it through this one's socket.
            fn check(w: *Worker, loop: *xev.Loop) void {
                w.drained.store(w.server.isDrained(), .release);
                if (w.pool.allDrained() or sys.nanoTimestamp() >= w.pool.drain_until.load(.acquire)) return w.server.stop();
                w.timer.run(loop, &w.timer_c, 20, Worker, w, onTimer);
            }

            fn onTimer(w_opt: ?*Worker, loop: *xev.Loop, _: *xev.Completion, r: xev.Timer.RunError!void) xev.CallbackAction {
                _ = r catch {};
                w_opt.?.check(loop);
                return .disarm;
            }

            /// A datagram of a connection a sibling owns.
            fn onForeign(ctx: ?*anyopaque, dg: *const ForeignDatagram) void {
                const w: *Worker = @ptrCast(@alignCast(ctx.?));
                const pool = w.pool;
                const last = pool.lb.server_id_len - 1;
                // Another process's, behind a balancer that should have kept it.
                if (!std.mem.eql(u8, dg.server_id[0..last], pool.lb.server_id[0..last])) return;
                const to = dg.server_id[last];
                if (to >= pool.workers.len or to == w.index) return;
                _ = pool.workers[to].inbox.give(w.index, dg);
            }

            /// A new connection's datagram: true when it's a sibling's to open.
            fn onNew(ctx: ?*anyopaque, dg: *const ForeignDatagram) bool {
                const w: *Worker = @ptrCast(@alignCast(ctx.?));
                const pool = w.pool;
                const to = dealTo(pool.seed, &dg.peer, pool.workers.len);
                if (to == w.index) return false;
                _ = pool.workers[to].inbox.give(w.index, dg);
                return true;
            }

            fn close(w: *Worker) void {
                w.server.deinit();
                w.timer.deinit();
                w.inbox.deinit();
            }
        };

        /// Binds; nothing runs until `start`. `alloc` is used from every
        /// server's thread. `config` is each server's, `max_connections`
        /// included, with these the pool's to set: `reuse_port`, `id_base`,
        /// the steering hooks, `connected_sockets` where `config` leaves it
        /// null (on where connections are dealt), and the keys the servers must share where
        /// `config` names none (`retry_token_key`, a reset key, the TLS
        /// ticket key, the HTTP/1.1 listener's).
        ///
        /// `config.quic_lb`, if set, is the servers' with the last byte of
        /// its server id replaced by each server's number, so the bytes
        /// before it can name this process to a balancer in front; without
        /// one, connection ids are 10 bytes with the number in the clear.
        pub fn create(alloc: std.mem.Allocator, config: Config, opts: Options) !*Self {
            if (config.socket != null) return error.PoolOpensItsSockets;
            if (config.loop != null) return error.PoolRunsItsLoops;
            if (config.foreign_datagram != null or config.new_while_draining != null or config.deal_new != null) return error.PoolSteersItself;
            const n: usize = if (opts.workers > 0) opts.workers else std.Thread.getCpuCount() catch 1;
            if (n > 256) return error.TooManyWorkers;
            const deal = n > 1 and switch (opts.balance) {
                // Connected sockets in the port's group skew the kernel's choice.
                .auto => builtin.target.os.tag != .linux or config.connected_sockets == true,
                .kernel => false,
                .deal => true,
            };
            if (n > 1 and !deal and config.connected_sockets == true) return error.ConnectedSocketsNeedDealing;

            const self = try alloc.create(Self);
            errdefer alloc.destroy(self);
            self.* = .{
                .alloc = alloc,
                .workers = &.{},
                .lb = config.quic_lb orelse .{ .config_id = 0, .server_id_len = 1, .nonce_len = 8 },
                .seed = undefined,
            };
            try quic_lb.validate(&self.lb);
            sys.randomBytes(std.mem.asBytes(&self.seed));

            var cfg = config;
            cfg.reuse_port = true;
            // Not on Linux unless asked: before 6.13 it scans the port's sockets per datagram.
            if (cfg.connected_sockets == null) cfg.connected_sockets = deal and builtin.target.os.tag != .linux;
            if (cfg.tls_config == null) {
                self.owned_tls, cfg.tls_config = try event_loop.OwnedTlsMaterial.load(alloc, &config);
            }
            errdefer if (self.owned_tls) |*o| o.deinit(alloc);
            if (cfg.retry_token_key == null) {
                cfg.retry_token_key = @as([16]u8, undefined);
                sys.randomBytes(&cfg.retry_token_key.?);
            }
            if (cfg.static_reset_key == null and !cfg.derive_reset_key) {
                cfg.static_reset_key = @as([16]u8, undefined);
                sys.randomBytes(&cfg.static_reset_key.?);
            }
            // A Unix socket has one listener, whoever spreads the rest.
            var deal_tcp = false;
            if (cfg.http1) |*h1| {
                deal_tcp = n > 1 and (deal or h1.unix_path != null);
                if (h1.ticket_key == null) {
                    h1.ticket_key = @as([16]u8, undefined);
                    sys.randomBytes(&h1.ticket_key.?);
                }
            }

            self.workers = try alloc.alloc(Worker, n);
            errdefer alloc.free(self.workers);
            var made: usize = 0;
            errdefer for (self.workers[0..made]) |*w| w.close();
            for (self.workers, 0..) |*w, i| {
                // The port the first was given, when it asked for any.
                if (i > 0) cfg.port = self.workers[0].server.port();
                cfg.quic_lb = self.lb;
                cfg.quic_lb.?.server_id[self.lb.server_id_len - 1] = @intCast(i);
                cfg.id_base = @as(u64, i) << 48;
                cfg.foreign_datagram = .{ .ctx = w, .func = Worker.onForeign };
                cfg.deal_new = if (deal) .{ .ctx = w, .func = Worker.onNew } else null;
                cfg.http1_listen = !deal_tcp or i == 0;

                w.* = .{ .pool = self, .index = i, .server = undefined, .inbox = undefined, .timer = undefined };
                w.inbox = try .init(alloc, n, opts.ring_bytes orelse ringBytes(n));
                errdefer w.inbox.deinit();
                w.timer = try .init();
                errdefer w.timer.deinit();
                // Its handler comes with `start`.
                w.server = try .init(alloc, undefined, cfg);
                made += 1;
            }

            if (deal_tcp) {
                const peers = try alloc.alloc(*http1.Server, n - 1);
                defer alloc.free(peers);
                for (peers, self.workers[1..]) |*p, *w| p.* = &w.server.http1_server.?;
                try self.workers[0].server.http1_server.?.share(peers);
            }
            // Sockets bound in the servers' order, as the program counts them.
            if (builtin.target.os.tag == .linux and n > 1) {
                quic_lb.steerReuseportGroup(self.workers[0].server.sockfd, &self.lb, n) catch |err| switch (err) {
                    error.Unsteerable => {}, // encrypted ids: the servers pass on what strays
                    else => log.debug("pool: reuse_port group not steered by connection id: {t}", .{err}),
                };
            }
            return self;
        }

        pub fn count(self: *const Self) usize {
            return self.workers.len;
        }

        /// The UDP port the servers share.
        pub fn port(self: *const Self) u16 {
            return self.workers[0].server.port();
        }

        /// Server `i`, for what `Server` reports. Once started, its state is
        /// its own thread's.
        pub fn server(self: *Self, i: usize) *Server {
            return &self.workers[i].server;
        }

        /// Datagrams passed between the servers and lost to a full ring.
        pub fn dropped(self: *const Self) u64 {
            var total: u64 = 0;
            for (self.workers) |*w| total += w.inbox.dropped.load(.monotonic);
            return total;
        }

        fn allDrained(self: *const Self) bool {
            for (self.workers) |*w| if (!w.drained.load(.acquire)) return false;
            return true;
        }

        /// Starts every server on a thread of its own: `handlers[i]` is
        /// server `i`'s, called on that thread only. One per server (`count`).
        pub fn start(self: *Self, handlers: []const *Handler) !void {
            std.debug.assert(handlers.len == self.workers.len);
            for (self.workers, handlers) |*w, h| {
                w.server.handler = h;
                // Before its thread starts: the loop is this thread's till then.
                w.server.start();
                w.inbox.wake.wait(w.server.eventLoop(), &w.wake_c, Worker, w, Worker.onWake);
            }
            self.threads.store(.running, .release);
            errdefer self.drain(0);
            for (self.workers) |*w| w.thread = try std.Thread.spawn(.{}, Worker.run, .{w});
        }

        /// Any thread, several at once too: every server stops taking
        /// connections (`Server.drain`), and all stop once the connections
        /// of every one are done, or `grace_ms` of the latest call has
        /// passed. Returns when all have stopped. Then `destroy`.
        pub fn drain(self: *Self, grace_ms: u32) void {
            self.drain_until.store(sys.nanoTimestamp() + @as(i64, grace_ms) * std.time.ns_per_ms, .release);
            self.draining.store(true, .release);
            for (self.workers) |*w| if (w.thread != null) w.inbox.wake.notify() catch {};
            if (self.threads.cmpxchgStrong(.running, .joining, .acq_rel, .acquire) != null) {
                while (self.threads.load(.acquire) != .none) sys.sleepNs(std.time.ns_per_ms);
                return;
            }
            for (self.workers) |*w| if (w.thread) |t| t.join();
            self.threads.store(.none, .release);
        }

        /// Any thread, as the last use of the pool: stops now, unless
        /// drained already, and frees everything.
        pub fn destroy(self: *Self) void {
            self.drain(0);
            // Once every thread is done: each gives to the others until then.
            for (self.workers) |*w| w.close();
            self.alloc.free(self.workers);
            // Last: live connections held slices into this material.
            if (self.owned_tls) |*o| o.deinit(self.alloc);
            self.alloc.destroy(self);
        }
    };
}

fn testDatagram(bytes: []const u8, port: u16) ForeignDatagram {
    const peer = net.Address.initIp4(.{ 127, 0, 0, 1 }, port);
    const local = net.Address.parseIp6("::1", 443) catch unreachable;
    return .{
        .bytes = bytes,
        .peer = connection.sockaddrToStorage(&peer.any),
        .local = connection.sockaddrToStorage(&local.any),
        .ecn = 2,
        .server_id = &.{},
    };
}

test "Ring: datagrams come out as they went in, across the buffer's end, and a full ring refuses" {
    const ring = try Ring.create(std.testing.allocator, 4096);
    defer ring.destroy(std.testing.allocator);
    try std.testing.expect(ring.peek() == null);

    var payload: [1300]u8 = undefined;
    var given: u16 = 0;
    var taken: u16 = 0;
    // Sizes that never divide the buffer, so records meet its end at every offset.
    for (0..2000) |round| {
        while (true) {
            const len = 1 + (given *% 37) % 1300;
            @memset(payload[0..len], @truncate(given));
            if (!ring.push(&testDatagram(payload[0..len], given))) break;
            given +%= 1;
        }
        try std.testing.expect(given != taken);
        const take: usize = if (round % 3 == 0) 1 else 1000;
        for (0..take) |_| {
            const rec = ring.peek() orelse break;
            const len = 1 + (taken *% 37) % 1300;
            try std.testing.expectEqual(len, rec.len);
            for (rec.bytes()) |b| try std.testing.expectEqual(@as(u8, @truncate(taken)), b);
            try std.testing.expectEqual(@as(u8, 2), rec.ecn);
            const peer = rec.peerAddr();
            try std.testing.expectEqual(taken, connection.sockaddrPort(&peer));
            const local = rec.localAddr();
            try std.testing.expectEqual(@as(u16, posix.AF.INET6), local.family);
            try std.testing.expectEqual(@as(u16, 443), connection.sockaddrPort(&local));
            ring.advance(rec);
            taken +%= 1;
        }
    }
    while (ring.peek()) |rec| : (taken +%= 1) ring.advance(rec);
    try std.testing.expectEqual(given, taken);
    try std.testing.expect(ring.isEmpty());

    // More than it could ever hold.
    var huge: [8192]u8 = undefined;
    try std.testing.expect(!ring.push(&testDatagram(&huge, 1)));
}

test "rings: what a pool may hold grows with its servers, not with their square" {
    for ([_]usize{ 2, 3, 5, 8, 12, 64, 256 }) |n| {
        const ring = ringBytes(n);
        try std.testing.expect(std.math.isPowerOfTwo(ring)); // as `Ring.create` rounds up
        // Never less than a turn's reads from one giver, of full size.
        try std.testing.expect(ring >= 40 * 1500 and ring <= 1 << 20);
        if (n <= 64) try std.testing.expect((n - 1) * ring <= 4 << 20);
    }
    try std.testing.expectEqual(1 << 20, ringBytes(5));
}

test "dealTo: one peer, one server; many peers, every server" {
    var counts: [8]usize = @splat(0);
    for (0..4000) |i| {
        const a = net.Address.initIp4(.{ 10, 0, @intCast(i / 256), @intCast(i % 256) }, @intCast(1024 + i));
        const peer = connection.sockaddrToStorage(&a.any);
        const to = dealTo(0x1234, &peer, counts.len);
        try std.testing.expectEqual(to, dealTo(0x1234, &peer, counts.len));
        counts[to] += 1;
    }
    for (counts) |c| try std.testing.expect(c > 350 and c < 650);

    // The port alone tells peers behind one address apart, IPv6 too.
    var seen: [8]bool = @splat(false);
    for (0..200) |i| {
        const a = try net.Address.parseIp6("2001:db8::1", @intCast(2000 + i));
        const peer = connection.sockaddrToStorage(&a.any);
        seen[dealTo(7, &peer, seen.len)] = true;
    }
    for (seen) |s| try std.testing.expect(s);
}

/// Takes on a loop of its own what givers on other threads pass an `Inbox`.
const InboxTaker = struct {
    inbox: Inbox,
    loop: xev.Loop,
    wake_c: xev.Completion = .{},
    quit: std.atomic.Value(bool) = .init(false),
    taken: std.atomic.Value(usize) = .init(0),
    /// The taker's thread only; read after join.
    wakes: usize = 0,
    out_of_order: usize = 0,
    next_seq: [3]u32 = @splat(0),

    fn run(self: *InboxTaker) void {
        self.inbox.wake.wait(&self.loop, &self.wake_c, InboxTaker, self, onWake);
        self.loop.run(.until_done) catch {};
    }

    fn onWake(self_opt: ?*InboxTaker, _: *xev.Loop, _: *xev.Completion, r: xev.Async.WaitError!void) xev.CallbackAction {
        const self = self_opt.?;
        _ = r catch {};
        self.wakes += 1;
        self.inbox.take(self, deliver);
        return if (self.quit.load(.acquire)) .disarm else .rearm;
    }

    fn deliver(self: *InboxTaker, rec: *Ring.Record) void {
        const peer = rec.peerAddr();
        const from = connection.sockaddrPort(&peer);
        const seq = std.mem.readInt(u32, rec.bytes()[0..4], .little);
        if (seq != self.next_seq[from]) self.out_of_order += 1;
        self.next_seq[from] = seq + 1;
        _ = self.taken.fetchAdd(1, .release);
    }

    fn giveAll(self: *InboxTaker, from: u16, count: u32) void {
        var prng = std.Random.DefaultPrng.init(from);
        const random = prng.random();
        var payload: [1200]u8 = undefined;
        var seq: u32 = 0;
        while (seq < count) {
            std.mem.writeInt(u32, payload[0..4], seq, .little);
            const len = 4 + random.uintLessThan(usize, 1196);
            // A full ring drops, as it should; a test wants every one through.
            if (self.inbox.give(from, &testDatagram(payload[0..len], from))) seq += 1 else std.atomic.spinLoopHint();
            // Pauses of every length, so the taker is caught going idle at every point.
            switch (random.uintLessThan(u32, 4000)) {
                0 => sys.sleepNs(200 * std.time.ns_per_us),
                1...40 => for (0..random.uintLessThan(usize, 2000)) |_| std.atomic.spinLoopHint(),
                else => {},
            }
        }
    }
};

test "Inbox: givers on several threads, a taker that sleeps between bursts, and nothing left waiting" {
    const per_giver: u32 = 100_000;
    var taker: InboxTaker = .{ .inbox = try .init(std.testing.allocator, 3, 64 * 1024), .loop = try .init(.{}) };
    defer taker.loop.deinit();
    defer taker.inbox.deinit();

    const thread = try std.Thread.spawn(.{}, InboxTaker.run, .{&taker});
    var givers: [3]std.Thread = undefined;
    for (&givers, 0..) |*g, i| g.* = try std.Thread.spawn(.{}, InboxTaker.giveAll, .{ &taker, @as(u16, @intCast(i)), per_giver });
    for (givers) |g| g.join();

    // Everything was given: a taker left asleep on a ring that isn't empty never gets there.
    const deadline = sys.nanoTimestamp() + 20 * std.time.ns_per_s;
    while (taker.taken.load(.acquire) < 3 * per_giver and sys.nanoTimestamp() < deadline) sys.sleepNs(std.time.ns_per_ms);
    taker.quit.store(true, .release);
    taker.inbox.wake.notify() catch {};
    thread.join();

    try std.testing.expectEqual(@as(usize, 3 * per_giver), taker.taken.load(.acquire));
    try std.testing.expectEqual(@as(usize, 0), taker.out_of_order);
    // A wake-up for a burst, not for each datagram.
    try std.testing.expect(taker.wakes < 3 * per_giver / 2);
}
