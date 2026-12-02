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

const std = @import("std");
const builtin = @import("builtin");
const sys = @import("../sys.zig");
const xev = @import("../xev_backend.zig").xev;
const server_mod = @import("server.zig");
const Server = server_mod.Server;

const log = std.log.scoped(.http1);

pub const Pool = struct {
    alloc: std.mem.Allocator,
    workers: []Worker,
    /// The latest a drain may run to, in nanoseconds.
    drain_until: std.atomic.Value(i64) = .init(0),

    pub const Balance = enum {
        /// `kernel` on Linux, `deal` elsewhere.
        auto,
        /// A listener per server under `reuse_port`.
        kernel,
        /// One listener, its connections dealt to the servers in turn
        /// (`Server.share`).
        deal,
    };

    pub const Options = struct {
        /// Servers, each with its thread. 0: one per core.
        workers: u32 = 0,
        balance: Balance = .auto,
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
        thread: ?std.Thread = null,

        fn run(w: *Worker) void {
            while (!w.server.isStopped()) w.loop.run(.once) catch |err| {
                log.err("pool: {t}", .{err});
                break;
            };
        }

        fn onWake(w_opt: ?*Worker, loop: *xev.Loop, _: *xev.Completion, r: xev.Async.WaitError!void) xev.CallbackAction {
            const w = w_opt orelse return .disarm;
            _ = r catch {};
            w.server.drain();
            w.check(loop);
            return .rearm; // a stopped loop ends armed or not
        }

        /// Stops a drain that's done, or past its time; else looks again soon.
        fn check(w: *Worker, loop: *xev.Loop) void {
            if (w.server.isDrained() or sys.nanoTimestamp() >= w.pool.drain_until.load(.acquire)) return w.server.stop();
            w.timer.run(loop, &w.timer_c, 20, Worker, w, onTimer);
        }

        fn onTimer(w_opt: ?*Worker, loop: *xev.Loop, _: *xev.Completion, r: xev.Timer.RunError!void) xev.CallbackAction {
            _ = r catch {};
            w_opt.?.check(loop);
            return .disarm;
        }
    };

    /// Binds; nothing runs until `start`. `config.max_connections` is each
    /// server's. A Unix socket is dealt, whatever `opts.balance`. Without a
    /// `config.ticket_key` the servers share one drawn here, so a TLS
    /// session resumes on whichever takes the client next.
    pub fn create(alloc: std.mem.Allocator, config: server_mod.Config, listen: server_mod.ListenOptions, opts: Options) !*Pool {
        const n: usize = if (opts.workers > 0) opts.workers else std.Thread.getCpuCount() catch 1;
        const kernel = n > 1 and config.unix_path == null and switch (opts.balance) {
            .auto => builtin.target.os.tag == .linux,
            .kernel => true,
            .deal => false,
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
        var made: usize = 0;
        errdefer for (self.workers[0..made]) |*w| close(w);
        for (self.workers, 0..) |*w, i| {
            var lo = listen;
            lo.reuse_port = listen.reuse_port or kernel;
            lo.listen = kernel or i == 0;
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
            made += 1;
        }
        if (!kernel and n > 1) {
            const peers = try alloc.alloc(*Server, n - 1);
            defer alloc.free(peers);
            for (peers, self.workers[1..]) |*p, *w| p.* = &w.server;
            try self.workers[0].server.share(peers);
        }
        return self;
    }

    pub fn count(self: *const Pool) usize {
        return self.workers.len;
    }

    /// The TCP port the servers share; 0 on a Unix socket.
    pub fn port(self: *const Pool) u16 {
        return self.workers[0].server.port();
    }

    /// Server `i`, for what `Server` reports. Once started, its state is
    /// its own thread's.
    pub fn server(self: *Pool, i: usize) *Server {
        return &self.workers[i].server;
    }

    /// Starts every server on a thread of its own: `handlers[i]` is server
    /// `i`'s, called on that thread only. One per server (`count`).
    pub fn start(self: *Pool, handlers: []const server_mod.Handlers) !void {
        std.debug.assert(handlers.len == self.workers.len);
        for (self.workers, handlers) |*w, h| {
            try w.server.start(&w.loop, h, null);
            // Before its thread starts: the loop is this thread's till then.
            w.wake.wait(&w.loop, &w.wake_c, Worker, w, Worker.onWake);
        }
        errdefer self.drain(0);
        for (self.workers) |*w| w.thread = try std.Thread.spawn(.{}, Worker.run, .{w});
    }

    /// Any thread: every server stops taking connections, and stops once
    /// those it has are done (`Server.drain`), or `grace_ms` has passed.
    /// Returns when all have stopped. Then `destroy`.
    pub fn drain(self: *Pool, grace_ms: u32) void {
        self.drain_until.store(sys.nanoTimestamp() + @as(i64, grace_ms) * std.time.ns_per_ms, .release);
        for (self.workers) |*w| if (w.thread != null) w.wake.notify() catch {};
        for (self.workers) |*w| if (w.thread) |t| {
            t.join();
            w.thread = null;
        };
    }

    /// Any thread: stops now, unless drained already, and frees everything.
    pub fn destroy(self: *Pool) void {
        self.drain(0);
        // Once every thread is done: the first deals to the rest until then.
        for (self.workers) |*w| close(w);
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
