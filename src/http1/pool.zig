//! Several HTTP/1.1 servers on one port, each on an event loop and thread
//! of its own, so a handler's work spreads over the machine's cores. A
//! connection stays with the server that took it; each server has a handler
//! of its own, called only on that server's thread.
//!
//! How connections reach the servers is `Options.balance`. The kernel's
//! spread (`reuse_port`) costs nothing per connection, but only Linux
//! spreads: it picks a listener by a hash of the peer's address and port,
//! so 64 connections over 8 listeners leave about 4 on the quietest and 12
//! on the busiest, and with fewer connections than a few per listener some
//! get none. macOS gives every connection to one listener. Dealing takes
//! turns exactly, on any system, for a hop between threads per connection:
//! about 6% fewer requests per second when every request opens its own.
//!
//! `shared` keeps no connection on a thread at all (`shared.zig`): its
//! workers wait on one queue of every socket, and a request goes to
//! whichever is free. A server per thread leaves a request waiting behind
//! the work of its own loop while others idle; this doesn't, for a wake-up
//! of some thread per request rather than of the one that has the
//! connection in its cache. What needs a thread to itself, a WebSocket
//! above all, still gets a server on a loop: `Options.loops` of them.
//! Its workers are woken in turn, so more of them waiting than the load
//! keeps warm cost it cache and latency: those it parks.

const std = @import("std");
const builtin = @import("builtin");
const sys = @import("../sys.zig");
const xev_backend = @import("../xev_backend.zig");
const xev = xev_backend.xev;
const server_mod = @import("server.zig");
const Server = server_mod.Server;
const Shared = @import("shared.zig").Shared;

const log = std.log.scoped(.http1);

pub const Pool = struct {
    alloc: std.mem.Allocator,
    /// The servers on loops: all of them, or beside a shared queue those
    /// that take what it can't serve.
    workers: []Worker,
    shared: ?*Shared = null,
    /// The servers, as the queue is given them.
    loops: []*Server = &.{},
    /// The queue's workers have stopped, or there is none: nothing more
    /// reaches the loops.
    queue_done: std.atomic.Value(bool) = .init(true),
    /// The latest a drain may run to, in nanoseconds; 0 before one.
    drain_until: std.atomic.Value(i64) = .init(0),
    /// Of the calls to `drain`, one joins the threads.
    threads: std.atomic.Value(enum(u8) { none, running, joining }) = .init(.none),

    pub const Balance = enum {
        /// `kernel` on Linux, `deal` elsewhere.
        auto,
        /// A listener per server under `reuse_port`.
        kernel,
        /// One listener, its connections dealt to the servers in turn
        /// (`Server.share`).
        deal,
        /// One queue of every connection, each request to whichever
        /// worker is free. Not on Windows.
        shared,

        /// What serves handlers that keep to `shared`'s contract best
        /// here: the queue on macOS, where a loop a thread leaves requests
        /// waiting behind a loop the scheduler hasn't run yet; a listener
        /// each on Linux, which costs less a request and has no such tail.
        pub const preferred: Balance = if (builtin.target.os.tag.isDarwin()) .shared else .auto;
    };

    pub const Options = struct {
        /// Servers, each with its thread. 0: one per core.
        workers: u32 = 0,
        balance: Balance = .auto,
        /// With `shared`: servers on loops, each with its thread, for
        /// WebSockets and for handlers with `onHttpExchange` or
        /// `onRawOpen`. Null: as many as workers. 0 only for handlers
        /// that take none of those.
        loops: ?u32 = null,
        /// With `shared`: park the workers the load doesn't need. Every
        /// waiting worker is woken in its turn, cold if there are more
        /// than the work keeps warm; parked ones come back within about
        /// 10 ms of being needed.
        follow_load: bool = true,
    };

    const Worker = struct {
        pool: *Pool,
        loop: xev.Loop,
        server: Server,
        /// Carries a drain to the loop's thread.
        wake: xev.Async,
        wake_c: xev.Completion = .{},
        /// Checks a drain until it's done.
        timer: xev.Timer,
        timer_c: xev.Completion = .{},
        /// `timer` runs from then on: a second drain mustn't start it again.
        drain_begun: bool = false,
        thread: ?std.Thread = null,

        fn run(w: *Worker) void {
            xev_backend.runInPool(log, &w.server, &w.pool.drain_until);
        }

        fn onWake(w_opt: ?*Worker, loop: *xev.Loop, _: *xev.Completion, r: xev.Async.WaitError!void) xev.CallbackAction {
            const w = w_opt orelse return .disarm;
            _ = r catch {};
            if (!w.drain_begun) {
                w.drain_begun = true;
                w.server.drain();
                w.check(loop);
            }
            return .rearm; // a stopped loop ends armed or not
        }

        /// Stops a drain that's done, or past its time; else looks again soon.
        fn check(w: *Worker, loop: *xev.Loop) void {
            const drained = w.server.isDrained() and w.pool.queue_done.load(.acquire);
            if (drained or sys.nanoTimestamp() >= w.pool.drain_until.load(.acquire)) return w.server.stop();
            w.timer.run(loop, &w.timer_c, 20, Worker, w, onTimer);
        }

        fn onTimer(w_opt: ?*Worker, loop: *xev.Loop, _: *xev.Completion, r: xev.Timer.RunError!void) xev.CallbackAction {
            _ = r catch {};
            w_opt.?.check(loop);
            return .disarm;
        }
    };

    /// Binds; nothing runs until `start`. `config.max_connections` is each
    /// server's, and each worker's share of what a shared queue holds. A Unix
    /// socket is dealt, whatever `opts.balance`, unless shared. Without a
    /// `config.ticket_key` the servers share one drawn here, so a TLS session
    /// resumes on whichever takes the client next. `alloc` is used from every
    /// thread.
    pub fn create(alloc: std.mem.Allocator, config: server_mod.Config, listen: server_mod.ListenOptions, opts: Options) !*Pool {
        const threads: usize = if (opts.workers > 0) opts.workers else std.Thread.getCpuCount() catch 1;
        const shared = opts.balance == .shared;
        const n: usize = if (shared) opts.loops orelse threads else threads;
        const kernel = n > 1 and config.unix_path == null and switch (opts.balance) {
            .auto => builtin.target.os.tag == .linux,
            .kernel => true,
            .deal, .shared => false,
        };
        var cfg = config;
        if (cfg.ticket_key == null) {
            cfg.ticket_key = @as([16]u8, undefined);
            sys.randomBytes(&cfg.ticket_key.?);
        }

        const self = try alloc.create(Pool);
        errdefer alloc.destroy(self);
        self.* = .{ .alloc = alloc, .workers = try alloc.alloc(Worker, n) };
        errdefer alloc.free(self.workers);
        if (shared) self.shared = try .create(alloc, cfg, listen, threads);
        if (self.shared) |q| q.follows_load = opts.follow_load;
        errdefer if (self.shared) |s| s.destroy();
        // The queue has the port, and the path of a Unix socket.
        if (shared) cfg.unix_path = null;
        var made: usize = 0;
        errdefer for (self.workers[0..made]) |*w| close(w);
        for (self.workers, 0..) |*w, i| {
            var lo = listen;
            lo.reuse_port = listen.reuse_port or kernel;
            lo.listen = !shared and (kernel or i == 0);
            if (i > 0 and kernel) {
                // The port the first was given, when it asked for any.
                cfg.port = self.workers[0].server.port();
            }
            w.* = .{ .pool = self, .loop = try .init(.{}), .server = undefined, .wake = undefined, .timer = undefined };
            errdefer w.loop.deinit();
            w.wake = try .init();
            errdefer w.wake.deinit();
            w.timer = try .init();
            errdefer w.timer.deinit();
            w.server = try .init(alloc, cfg, lo);
            errdefer w.server.deinit();
            if (shared) try w.server.takeArrivals();
            made += 1;
        }
        if (!shared and !kernel and n > 1) {
            const peers = try alloc.alloc(*Server, n - 1);
            defer alloc.free(peers);
            for (peers, self.workers[1..]) |*p, *w| p.* = &w.server;
            try self.workers[0].server.share(peers);
        }
        return self;
    }

    /// Threads that call a handler, and handlers `start` takes: the
    /// servers, and with `shared` the queue's workers before them.
    pub fn count(self: *const Pool) usize {
        return self.workers.len + self.queued();
    }

    /// Any thread: how many of a shared queue's workers are awake, the
    /// rest parked until the load needs them (`Options.follow_load`).
    pub fn awake(self: *const Pool) usize {
        return if (self.shared) |s| s.awakeWorkers() else 0;
    }

    /// How many of `count` are a shared queue's workers: the first ones.
    pub fn queued(self: *const Pool) usize {
        return if (self.shared) |s| s.count() else 0;
    }

    /// The TCP port the servers share; 0 on a Unix socket.
    pub fn port(self: *const Pool) u16 {
        if (self.shared) |s| return s.port();
        return self.workers[0].server.port();
    }

    /// Server `i` of those on loops, for what `Server` reports. Once
    /// started, its state is its own thread's.
    pub fn server(self: *Pool, i: usize) *Server {
        return &self.workers[i].server;
    }

    /// Server `i`'s loop, to put on it what must be there before its
    /// thread starts. From `start` on it is that thread's.
    pub fn eventLoop(self: *Pool, i: usize) *xev.Loop {
        return &self.workers[i].loop;
    }

    /// Starts every thread: `handlers[i]` is called on thread `i` only,
    /// one per thread (`count`). A shared queue's workers have no loop,
    /// and no `Handlers.turn`. With `shared`, a connection's callbacks
    /// come from whichever of the first `queued` has it, a different one
    /// each time (`shared.zig` says what that asks of a handler).
    pub fn start(self: *Pool, handlers: []const server_mod.Handlers) !void {
        std.debug.assert(handlers.len == self.count());
        const q = self.queued();
        for (self.workers, handlers[q..]) |*w, h| {
            try w.server.start(&w.loop, h, null);
            // Before its thread starts: the loop is this thread's till then.
            w.wake.wait(&w.loop, &w.wake_c, Worker, w, Worker.onWake);
        }
        self.threads.store(.running, .release);
        errdefer self.drain(0);
        for (self.workers) |*w| w.thread = try std.Thread.spawn(.{}, Worker.run, .{w});
        if (self.shared) |s| {
            if (self.loops.len == 0) self.loops = try self.alloc.alloc(*Server, self.workers.len);
            for (self.loops, self.workers) |*l, *w| l.* = &w.server;
            self.queue_done.store(false, .release);
            errdefer self.queue_done.store(true, .release);
            try s.start(handlers[0..q], self.loops);
        }
    }

    /// Any thread, several at once too: every server stops taking
    /// connections, and stops once those it has are done (`Server.drain`),
    /// or `grace_ms` of the latest call has passed. Returns when all have
    /// stopped. Then `destroy`.
    pub fn drain(self: *Pool, grace_ms: u32) void {
        self.drain_until.store(sys.nanoTimestamp() + @as(i64, grace_ms) * std.time.ns_per_ms, .release);
        for (self.workers) |*w| if (w.thread != null) w.wake.notify() catch {};
        if (self.threads.cmpxchgStrong(.running, .joining, .acq_rel, .acquire) != null) {
            while (self.threads.load(.acquire) != .none) sys.sleepNs(std.time.ns_per_ms);
            return;
        }
        if (self.shared) |s| if (!self.queue_done.load(.acquire)) {
            s.drain();
            while (sys.nanoTimestamp() < self.drain_until.load(.acquire) and !s.isDrained()) sys.sleepNs(2 * std.time.ns_per_ms);
            s.stop();
            s.join();
            // The loops stop once what it passed them is done too.
            self.queue_done.store(true, .release);
        };
        for (self.workers) |*w| if (w.thread) |t| t.join();
        self.threads.store(.none, .release);
    }

    /// Any thread, as the last use of the pool: stops now, unless drained
    /// already, and frees everything.
    pub fn destroy(self: *Pool) void {
        self.drain(0);
        // Once every thread is done: the first deals to the rest until then.
        if (self.shared) |s| s.destroy();
        for (self.workers) |*w| close(w);
        self.alloc.free(self.loops);
        self.alloc.free(self.workers);
        self.alloc.destroy(self);
    }
};

fn close(w: *Pool.Worker) void {
    w.server.deinit();
    w.timer.deinit();
    w.wake.deinit();
    w.loop.deinit();
}
