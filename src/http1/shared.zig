//! HTTP/1.1 from several threads that share their connections: every
//! socket is watched on one queue (`queue.zig`), and a request goes to
//! whichever worker thread is waiting, where a server per thread
//! (`pool.zig`) keeps each connection on the thread that took it. A busy
//! thread then holds up only the request it is running, not the others its
//! loop would have had.
//!
//! What that asks of a handler: any worker may run a connection's next
//! callback, each through its own `Handlers`, so what a handler keeps
//! between the callbacks of one request must not be the thread's. Two
//! never run for one connection at once. Outside its callbacks an
//! `Exchange` is reached only by a post to its `mailbox`, which the queue
//! runs like any of them; there is no thread to call it from otherwise.
//!
//! So the queue serves `onHttpRequest`, `onHttpHead` and the static files.
//! A WebSocket upgrade, and any request of a handler with `onHttpExchange`
//! or `onRawOpen`, goes with its connection to a server on a loop
//! (`Server.give`), where one thread has it for good.
//!
//! Each connection has a `Seat`: its lock, its deadline and its mailbox, in
//! memory that is reused and never freed while the queue lives, so an
//! event, a post or the sweep that comes late finds a seat, if not the
//! connection it was for.

const std = @import("std");
const posix = std.posix;
const builtin = @import("builtin");
const sys = @import("../sys.zig");
const net = @import("../sockaddr.zig");
const Mailbox = @import("../mailbox.zig").Mailbox;
const queue = @import("queue.zig");
const socket = @import("socket.zig");
const timers = @import("timers.zig");
const server_mod = @import("server.zig");
const Server = server_mod.Server;
const Conn = @import("conn.zig").Conn;
const want = queue.want;

const closed_fd = sys.invalid_socket;
/// Connections accepted before the listener lets other events in.
const accept_burst = 64;
/// Reads and writes of one connection before it does: a peer that sends
/// as fast as it is read would keep its worker otherwise.
const serve_rounds = 16;
/// Kicked connections served before the queue's other events get a turn.
const kick_burst = 32;
/// How often the work done is weighed against the workers awake.
const window_ns = 10 * std.time.ns_per_ms;
/// The share of its time an awake worker may be busy before another is
/// woken: over it, a request waits for a thread too often. Higher on
/// macOS, where waking a thread that waits on the queue costs more than
/// the wait for a busy one: the fewer asleep between requests the better.
const busy_percent = if (builtin.os.tag.isDarwin()) 85 else 60;
/// Windows that needed fewer workers before one is parked.
const calm_windows = 5;

/// Set on the queue's own threads.
threadlocal var on_worker = false;
/// What this thread spent serving its own posts (`Seat.onDeliver`) in the
/// window that began at `guest_since`.
threadlocal var guest_since: i64 = 0;
threadlocal var guest_ns: i64 = 0;
const guest_window_ns = 10 * std.time.ns_per_ms;
/// The part of a window a poster may spend so: a quarter.
const guest_share = 4;

const Seat = struct {
    cell: queue.Cell,
    shared: *Shared,
    conn: ?*Conn = null,
    slot: timers.Slot = .{},
    /// Its connection's exchanges': posts run by whoever serves the seat.
    mailbox: Mailbox,
    /// Held by a connection, or by the posts one left owed.
    taken: bool = false,
    /// Counted in `Shared.owing`.
    owing: bool = false,
    free_next: ?*Seat = null,

    fn of(cell: *queue.Cell) *Seat {
        return @alignCast(@fieldParentPtr("cell", cell));
    }

    fn onPost(ctx: *anyopaque) void {
        const seat: *Seat = @ptrCast(@alignCast(ctx));
        _ = seat.cell.pending.fetchOr(want.post, .seq_cst);
        seat.shared.kick(&seat.cell);
    }

    /// The post served here, on a worker's context that worker isn't
    /// using: no thread is woken for it, and none has to come. Left to
    /// the workers when it comes from one, when the connection has other
    /// business waiting, or when every context is in use; and so is input
    /// that comes meanwhile (`Shared.serve`).
    fn onDeliver(ctx: *anyopaque) void {
        const seat: *Seat = @ptrCast(@alignCast(ctx));
        const s = seat.shared;
        const before = seat.cell.pending.fetchOr(want.post, .seq_cst);
        if (before == 0 and !on_worker) inline_serve: {
            // Up to a share of the poster's time: past it the workers are
            // busy enough to be awake, and they write side by side.
            const now = sys.nanoTimestamp();
            if (now - guest_since > guest_window_ns) {
                guest_since = now;
                guest_ns = 0;
            }
            if (guest_ns > guest_window_ns / guest_share) break :inline_serve;
            const w = s.borrow() orelse break :inline_serve;
            s.run(w, &seat.cell, 0);
            w.in_use.unlock();
            guest_ns += sys.nanoTimestamp() - now;
            return;
        }
        s.kick(&seat.cell);
    }
};

const Worker = struct {
    shared: *Shared,
    /// This thread's view: `Conn.server` while it has the connection.
    server: Server,
    /// Where it reads, unless the thread's reads share a buffer already.
    read_buf: []u8,
    thread: ?std.Thread = null,
    index: u32,
    /// Time spent off the queue, in all; and since when, if it is now.
    busy_ns: std.atomic.Value(u64) align(std.atomic.cache_line) = .init(0), // off its neighbour's line
    since: std.atomic.Value(i64) = .init(0),
    /// Held by whoever calls its server's handlers: its thread while it
    /// has an event, or one that borrowed it meanwhile (`Shared.borrow`).
    in_use: queue.Lock = .{},

    fn main(w: *Worker) void {
        on_worker = true;
        const s = w.shared;
        while (true) {
            if (s.follows_load) s.parkWhileSurplus(w);
            if (s.finished()) {
                // On to the next waiter.
                s.queue.wake();
                return;
            }
            const ev = s.queue.wait();
            const began = sys.nanoTimestamp();
            if (s.follows_load) {
                w.since.store(began, .seq_cst);
                s.rouse();
                s.weigh(began);
            }
            w.in_use.lock();
            switch (ev) {
                .cell => |e| s.run(w, e.cell, e.want),
                .wake => s.serveKicked(w),
                .tick => s.sweep(w),
                .none => {},
            }
            w.in_use.unlock();
            if (s.follows_load) {
                _ = w.busy_ns.fetchAdd(@intCast(@max(0, sys.nanoTimestamp() - began)), .monotonic);
                w.since.store(0, .seq_cst);
            }
        }
    }

    fn readBuf(w: *Worker) []u8 {
        return socket.sharedReadBuffer() orelse w.read_buf;
    }

    /// What the last callback deferred, and what that defers.
    fn settle(w: *Worker) void {
        while (w.server.timers.deferred_head != null) w.server.timers.runDeferred();
    }
};

pub const Shared = struct {
    pub const supported = queue.supported;

    alloc: std.mem.Allocator,
    queue: queue.Queue,
    listen_fd: posix.socket_t,
    unix_addr: ?posix.sockaddr.un,
    bound_port: u16,
    /// The listening socket's cell; it has no seat.
    listener: queue.Cell,
    workers: []Worker,
    /// Where connections that need a loop go, in turn.
    loops: []const *Server = &.{},
    loop_next: std.atomic.Value(usize) = .init(0),

    /// Every seat made, `seat_count` of them; its length is the most
    /// connections at once.
    seats: []*Seat,
    seat_count: std.atomic.Value(usize) = .init(0),
    free: ?*Seat = null,
    seats_lock: queue.Lock = .{},

    /// Cells to serve without an event: a post, a drain, a listener that
    /// yielded. One `wake` each, taken one at a time.
    kick_head: ?*queue.Cell = null,
    kick_tail: ?*queue.Cell = null,
    kick_lock: queue.Lock = .{},

    conn_count: std.atomic.Value(u32) = .init(0),
    /// Seats whose connection is gone with posts still to come.
    owing: std.atomic.Value(u32) = .init(0),
    next_id: std.atomic.Value(u64) = .init(1),
    draining: std.atomic.Value(bool) = .init(false),
    stopping: std.atomic.Value(bool) = .init(false),
    /// A sweep is on its way.
    ticking: std.atomic.Value(bool) = .init(false),
    /// Accept had no descriptor for a connection that waits: the next sweep
    /// tries again, as the queue tells of it once.
    refused: std.atomic.Value(bool) = .init(false),

    /// Whether the workers awake follow the work there is (`weigh`).
    follows_load: bool = true,
    /// How many workers wait on the queue, the first ones; the rest are
    /// parked. With `all_awake` every one is, and `dozing` says the first
    /// parked has stopped watching until a worker has something to do.
    awake: std.atomic.Value(u32),
    /// The last window: when it ended, the busy time counted by then, and
    /// how many in a row needed fewer workers. `weighing` guards them.
    weighing: queue.Lock = .{},
    window_at: std.atomic.Value(i64) = .init(0),
    window_busy: u64 = 0,
    calm: u32 = 0,

    /// One parked worker has the watch (`parkWhileSurplus`).
    watching: std.atomic.Value(bool) = .init(false),

    /// Flipped when the watch is given up, so no parked worker sleeps
    /// through it.
    const watch_free: u32 = 1 << 16;
    const all_awake: u32 = 1 << 30;
    const dozing: u32 = 1 << 31;
    const awake_mask: u32 = 0xffff;

    /// Binds; nothing runs until `start`. `config.max_connections` is a
    /// worker's share: the queue holds that many times `workers`.
    /// `config.ticket_key` must be set, and `alloc` safe to use from
    /// every thread.
    pub fn create(alloc: std.mem.Allocator, config: server_mod.Config, listen: server_mod.ListenOptions, workers: usize) !*Shared {
        if (comptime !queue.supported) return error.SharedQueueUnsupported;
        std.debug.assert(workers > 0);
        const unix_addr: ?posix.sockaddr.un = if (config.unix_path) |path| try server_mod.unixAddress(path) else null;
        const fd = if (unix_addr) |*addr|
            try server_mod.openUnixListener(addr)
        else
            try server_mod.openListener(listen, config.port orelse listen.quic_port);
        errdefer sys.close(fd);

        const self = try alloc.create(Shared);
        errdefer alloc.destroy(self);
        self.* = .{
            .alloc = alloc,
            .queue = try .init(),
            .listen_fd = fd,
            .unix_addr = unix_addr,
            .bound_port = if (unix_addr == null) server_mod.boundPort(fd) else 0,
            .listener = .{ .queue = &self.queue },
            .workers = &.{},
            .seats = &.{},
            .awake = .init(@intCast(workers)),
        };
        errdefer self.queue.deinit();
        self.seats = try alloc.alloc(*Seat, @as(usize, config.max_connections) *| workers);
        errdefer alloc.free(self.seats);
        self.workers = try alloc.alloc(Worker, workers);
        errdefer alloc.free(self.workers);
        var made: usize = 0;
        errdefer for (self.workers[0..made]) |*w| alloc.free(w.read_buf);
        for (self.workers, 0..) |*w, i| {
            const buf = try alloc.alloc(u8, if (socket.sharedReadBuffer() == null) 64 * 1024 else 0);
            errdefer alloc.free(buf);
            w.* = .{ .shared = self, .server = try .initWorker(alloc, config, listen, self), .read_buf = buf, .index = @intCast(i) };
            made += 1;
        }
        return self;
    }

    pub fn count(self: *const Shared) usize {
        return self.workers.len;
    }

    /// The TCP port it listens on; 0 on a Unix socket.
    pub fn port(self: *const Shared) u16 {
        return self.bound_port;
    }

    /// Starts a thread per worker: `handlers[i]` is worker `i`'s. `loops`
    /// are servers that take arrivals (`Server.takeArrivals`), started and
    /// stopped by the caller, and outlive the workers; with none, the
    /// handlers must need none (`needsLoops`).
    pub fn start(self: *Shared, handlers: []const server_mod.Handlers, loops: []const *Server) !void {
        std.debug.assert(handlers.len == self.workers.len);
        if (loops.len == 0) for (handlers) |h| {
            if (needsLoops(h)) return error.SharedQueueNeedsLoops;
        };
        self.loops = loops;
        for (self.workers, handlers) |*w, h| w.server.startWorker(h, .{ .ctx = self, .armed = onArmed });
        try self.queue.add(self.listen_fd, &self.listener);
        errdefer {
            self.stop();
            self.join();
        }
        for (self.workers) |*w| w.thread = try std.Thread.spawn(.{}, Worker.main, .{w});
    }

    /// Whether `h` takes requests the queue passes to a loop.
    fn needsLoops(h: server_mod.Handlers) bool {
        return h.upgrade != null or h.exchange != null or h.raw != null;
    }

    /// Any thread: stop taking connections, closing none in use; idle ones
    /// close, requests in flight are answered with `Connection: close`.
    pub fn drain(self: *Shared) void {
        if (self.draining.swap(true, .seq_cst)) return;
        self.kickAll(want.drain);
    }

    /// Any thread: whether no request is in flight, and every answer has
    /// left. It waits for each connection's callback to return.
    pub fn isDrained(self: *Shared) bool {
        for (self.seats[0..self.seat_count.load(.seq_cst)]) |seat| {
            seat.cell.lock.lock();
            const busy = if (seat.conn) |c| !c.isIdle() else false;
            seat.cell.lock.unlock();
            // What came for it meanwhile found the lock held.
            if (seat.cell.pending.load(.seq_cst) != 0) self.kick(&seat.cell);
            if (busy) return false;
        }
        return true;
    }

    /// Any thread: close the listener and every connection. The workers
    /// end once all are closed and no post is owed any; `join` waits.
    pub fn stop(self: *Shared) void {
        if (self.stopping.swap(true, .seq_cst)) return;
        // Each has to see the end to leave.
        _ = self.awake.fetchOr(all_awake, .seq_cst);
        queue.wakeAll(&self.awake);
        self.kickAll(want.stop);
        self.queue.wake();
    }

    pub fn join(self: *Shared) void {
        for (self.workers) |*w| if (w.thread) |t| {
            t.join();
            w.thread = null;
        };
    }

    /// Stops unless stopped, and frees everything.
    pub fn destroy(self: *Shared) void {
        self.stop();
        self.join();
        const seats = self.seats[0..self.seat_count.load(.seq_cst)];
        for (seats) |seat| {
            // Only where the workers never ran.
            if (seat.conn) |c| {
                const w = &self.workers[0];
                w.server.timers.queued.?.slot = &seat.slot;
                c.attach(&w.server);
                c.teardown();
            }
            seat.mailbox.deinit();
        }
        // Once no post is on its way to any: a late one kicks through here.
        for (seats) |seat| self.alloc.destroy(seat);
        self.closeListener();
        self.queue.deinit();
        for (self.workers) |*w| self.alloc.free(w.read_buf);
        self.alloc.free(self.workers);
        self.alloc.free(self.seats);
        self.alloc.destroy(self);
    }

    // ─── For connections ─────────────────────────────────────────────

    pub fn mailboxOf(cell: *queue.Cell) *Mailbox {
        return &Seat.of(cell).mailbox;
    }

    /// A worker's own mailbox, which nothing posts to.
    pub fn noWake(_: *anyopaque) void {}

    /// `Server.removeConn`: `c` is closed, and about to be freed.
    pub fn unlink(self: *Shared, c: *Conn) void {
        Seat.of(c.sock.cell.?).conn = null;
        _ = self.conn_count.fetchSub(1, .seq_cst);
    }

    pub fn hasLoops(self: *const Shared) bool {
        return self.loops.len != 0;
    }

    /// `c` is parked with a request that needs a loop: it goes to one,
    /// and is no longer this thread's to touch.
    pub fn toLoop(self: *Shared, c: *Conn) void {
        self.queue.remove(c.sock.fd());
        self.unlink(c);
        if (self.loops.len == 0) return c.discard();
        const i = self.loop_next.fetchAdd(1, .monotonic) % self.loops.len;
        self.loops[i].give(c);
    }

    // ─── Workers ─────────────────────────────────────────────────────

    /// Have `cell` served for `bits` and whatever else it is owed: here,
    /// unless another thread has it, which then sees to them.
    fn run(self: *Shared, w: *Worker, cell: *queue.Cell, bits: u8) void {
        if (bits != 0) _ = cell.pending.fetchOr(bits, .seq_cst);
        // Looked at again after the unlock: what a thread adds while the
        // lock is held, it leaves to the holder.
        while (cell.pending.load(.seq_cst) != 0) {
            if (!cell.lock.tryLock()) return;
            const yields = if (cell == &self.listener) self.accept(w) else self.serve(w, Seat.of(cell));
            cell.lock.unlock();
            if (yields) return self.kick(cell);
        }
    }

    /// True when it left the seat with more owed, for others' turn.
    ///
    /// Input is for the workers alone, not for a thread that delivers a
    /// post: with epoll what a thread reads goes to one buffer, and that
    /// one may be inside the callback for a message still in its own.
    fn serve(self: *Shared, w: *Worker, seat: *Seat) bool {
        const t = &w.server.timers;
        const outer = t.queued.?.slot;
        t.queued.?.slot = &seat.slot;
        defer t.queued.?.slot = outer;
        w.server.draining = self.draining.load(.seq_cst);
        w.server.stopping = self.stopping.load(.seq_cst);
        if (seat.conn) |c| c.attach(&w.server);
        const guest = !on_worker;
        var yields = false;
        var rounds: u32 = 0;
        // A callback may close the connection: it is looked up each time.
        while (true) : (rounds += 1) {
            if (rounds == serve_rounds) {
                yields = seat.cell.pending.load(.seq_cst) != 0;
                break;
            }
            const b = if (guest)
                seat.cell.pending.fetchAnd(want.read, .seq_cst) & ~want.read
            else
                seat.cell.pending.swap(0, .seq_cst);
            if (b == 0) {
                yields = guest and seat.cell.pending.load(.seq_cst) != 0;
                break;
            }
            if (b & want.write != 0) if (seat.conn) |c| {
                c.sock.onWriteReady();
                w.settle();
            };
            if (b & want.end != 0) if (seat.conn) |c| {
                c.sock.end_told = true;
            };
            if (b & want.read != 0) if (seat.conn) |c| {
                c.sock.onReadReady(w.readBuf());
                w.settle();
            };
            if (b & want.deadline != 0) {
                timers.Timers.fireSlot(&seat.slot, timers.nowMs());
                w.settle();
            }
            if (b & want.post != 0) {
                _ = seat.mailbox.drain();
                w.settle();
            }
            if (b & (want.drain | want.stop) != 0) if (seat.conn) |c| {
                if (b & want.stop != 0 or (c.isIdle() and c.phase == .head)) c.shutdown();
                w.settle();
            };
        }
        self.vacate(seat);
        return yields;
    }

    /// Frees a seat nothing holds any more.
    fn vacate(self: *Shared, seat: *Seat) void {
        if (!seat.taken or seat.conn != null) return;
        const owed = seat.mailbox.owed.load(.acquire) != 0;
        if (owed != seat.owing) {
            seat.owing = owed;
            if (owed) _ = self.owing.fetchAdd(1, .seq_cst) else _ = self.owing.fetchSub(1, .seq_cst);
        }
        if (owed) return;
        seat.taken = false;
        self.seats_lock.lock();
        defer self.seats_lock.unlock();
        seat.free_next = self.free;
        self.free = seat;
    }

    fn takeSeat(self: *Shared) ?*Seat {
        self.seats_lock.lock();
        defer self.seats_lock.unlock();
        if (self.free) |seat| {
            self.free = seat.free_next;
            return seat;
        }
        const n = self.seat_count.load(.seq_cst);
        if (n == self.seats.len) return null;
        const seat = self.alloc.create(Seat) catch return null;
        seat.* = .{
            .cell = .{ .queue = &self.queue },
            .shared = self,
            .mailbox = .initHooked(.{ .ctx = seat, .wake = Seat.onPost, .serve = Seat.onDeliver }),
        };
        self.seats[n] = seat;
        self.seat_count.store(n + 1, .seq_cst);
        return seat;
    }

    /// The listener is readable, or closing. True when it stopped at a
    /// burst with more to accept.
    fn accept(self: *Shared, w: *Worker) bool {
        const b = self.listener.pending.swap(0, .seq_cst);
        if (b & (want.drain | want.stop) != 0) self.closeListener();
        if (b & want.read == 0 or self.listen_fd == closed_fd) return false;
        var n: usize = 0;
        // To the end, now or in a while: the queue tells of a backlog once.
        while (socket.acceptNow(self.listen_fd)) |fd| {
            self.admit(w, fd);
            n += 1;
            if (n == accept_burst) {
                _ = self.listener.pending.fetchOr(want.read, .seq_cst);
                return true;
            }
        }
        if (socket.acceptRefused()) {
            self.refused.store(true, .seq_cst);
            onArmed(self);
        }
        return false;
    }

    fn admit(self: *Shared, w: *Worker, fd: posix.socket_t) void {
        if (self.draining.load(.seq_cst) or self.conn_count.load(.seq_cst) >= self.seats.len) return sys.close(fd);
        const seat = self.takeSeat() orelse return sys.close(fd);
        // Only against an event that came late for whoever sat here before.
        seat.cell.lock.lock();
        seat.taken = true;
        const t = &w.server.timers;
        const outer = t.queued.?.slot;
        t.queued.?.slot = &seat.slot;
        if (Conn.create(&w.server, fd, &seat.cell)) |c| {
            seat.conn = c;
            _ = self.conn_count.fetchAdd(1, .seq_cst);
            // A stop that began before the seat had it has missed it.
            const watched = if (self.queue.add(fd, &seat.cell)) true else |_| false;
            if (!watched or self.stopping.load(.seq_cst) or self.draining.load(.seq_cst)) {
                c.shutdown();
                w.settle();
            }
        } else |_| sys.close(fd);
        t.queued.?.slot = outer;
        self.vacate(seat);
        seat.cell.lock.unlock();
        self.run(w, &seat.cell, 0);
    }

    fn closeListener(self: *Shared) void {
        if (self.listen_fd == closed_fd) return;
        // Before the close: past it, the path may be a new server's.
        if (comptime builtin.target.os.tag != .windows) {
            if (self.unix_addr) |*addr| _ = std.c.unlink(@ptrCast(&addr.path));
        }
        sys.close(self.listen_fd);
        self.listen_fd = closed_fd;
    }

    fn onArmed(ctx: *anyopaque) void {
        const self: *Shared = @ptrCast(@alignCast(ctx));
        if (self.ticking.load(.seq_cst) or self.ticking.swap(true, .seq_cst)) return;
        self.queue.tickIn(timers.Timers.tick_ms);
    }

    /// Fires the deadlines that are due, each under its seat's lock, and
    /// comes back while any is set, or accept is refused.
    fn sweep(self: *Shared, w: *Worker) void {
        // Before the scan: one set behind it starts the next sweep itself.
        self.ticking.store(false, .seq_cst);
        const now = timers.nowMs();
        var armed = false;
        for (self.seats[0..self.seat_count.load(.seq_cst)]) |seat| {
            const at = seat.slot.at_ms.load(.seq_cst);
            if (at == 0) continue;
            if (at > now) armed = true else self.run(w, &seat.cell, want.deadline);
        }
        if (armed) onArmed(self);
        // Last: what a deadline closed gave its descriptor back.
        if (self.refused.swap(false, .seq_cst)) self.run(w, &self.listener, want.read);
    }

    // ─── Workers awake ───────────────────────────────────────────────
    //
    // Every worker waiting on the queue is woken in its turn, so with
    // more of them than the work needs each wakes cold. The work of the
    // last window says how many it needs; the rest are parked off the
    // queue, where no event reaches them and no connection is theirs.

    /// Any thread: how many workers wait on the queue now.
    pub fn awakeWorkers(self: *const Shared) usize {
        return self.awakeCount(self.awake.load(.seq_cst));
    }

    fn awakeCount(self: *const Shared, word: u32) u32 {
        return if (word & all_awake != 0) @intCast(self.workers.len) else word & awake_mask;
    }

    /// Returns once `w` is among the awake. One of the parked has the
    /// watch: it keeps the windows going while the awake are busy past
    /// one, which they can't see themselves. After a window with no work
    /// at all it dozes until `rouse`, so an idle server wakes nobody.
    fn parkWhileSurplus(self: *Shared, w: *Worker) void {
        var watch = false;
        defer if (watch) {
            self.watching.store(false, .seq_cst);
            _ = self.awake.fetchXor(watch_free, .seq_cst);
            queue.wakeAll(&self.awake);
        };
        var seen_busy: u64 = std.math.maxInt(u64);
        while (true) {
            var word = self.awake.load(.seq_cst);
            if (w.index < self.awakeCount(word)) return;
            if (!watch) watch = !self.watching.swap(true, .seq_cst);
            if (!watch) {
                queue.waitWhile(&self.awake, word, null);
                continue;
            }
            const busy = self.busyDone();
            const quiet = busy == seen_busy;
            seen_busy = busy;
            if (word & dozing == 0 and quiet and !self.anyRunning()) {
                // Set before the look: a worker that starts after it
                // sees the bit, one that started before is seen here.
                if (self.awake.cmpxchgStrong(word, word | dozing, .seq_cst, .seq_cst) != null) continue;
                word |= dozing;
                if (self.anyRunning()) {
                    self.rouse();
                    continue;
                }
            }
            queue.waitWhile(&self.awake, word, if (word & dozing != 0) null else window_ns / std.time.ns_per_ms);
            self.weigh(sys.nanoTimestamp());
        }
    }

    fn busyDone(self: *Shared) u64 {
        var busy: u64 = 0;
        for (self.workers) |*w| busy += w.busy_ns.load(.monotonic);
        return busy;
    }

    fn anyRunning(self: *Shared) bool {
        for (self.workers) |*w| if (w.since.load(.seq_cst) != 0) return true;
        return false;
    }

    /// A worker has something to do: the first parked watches again.
    fn rouse(self: *Shared) void {
        if (self.awake.load(.seq_cst) & dozing == 0) return;
        _ = self.awake.fetchAnd(~dozing, .seq_cst);
        queue.wakeAll(&self.awake);
    }

    /// Once a window: as many awake as would be `busy_percent` busy with
    /// the work it had, and one more. More at once, fewer one at a time
    /// and only after `calm_windows` agree.
    fn weigh(self: *Shared, now: i64) void {
        const at = self.window_at.load(.monotonic);
        if (now - at < window_ns or !self.weighing.tryLock()) return;
        defer self.weighing.unlock();
        if (self.window_at.load(.monotonic) != at) return;
        self.window_at.store(now, .monotonic);

        var busy: u64 = 0;
        for (self.workers) |*w| {
            busy += w.busy_ns.load(.monotonic);
            const since = w.since.load(.seq_cst);
            // What it is in the middle of counts as it goes.
            if (since != 0 and now > since) busy += @intCast(now - since);
        }
        // The two reads of a worker can catch a callback's end between
        // them and count it twice: never below the last total.
        const done = busy -| self.window_busy;
        self.window_busy = @max(busy, self.window_busy);
        const span: u64 = @intCast(@min(now - at, 100 * window_ns));
        const needed: u32 = @intCast(@min(self.workers.len, 1 + done * 100 / (span * busy_percent)));

        const word = self.awake.load(.seq_cst);
        if (word & all_awake != 0) return;
        const have = word & awake_mask;
        if (needed >= have) {
            self.calm = 0;
            if (needed == have) return;
        } else {
            self.calm += 1;
            if (self.calm < calm_windows) return;
            self.calm = 0;
        }
        const next = if (needed > have) needed else have - 1;
        // Lost to a stop or a doze: the next window decides again.
        if (self.awake.cmpxchgStrong(word, (word & ~awake_mask) | next, .seq_cst, .seq_cst) != null) return;
        queue.wakeAll(&self.awake);
    }

    /// A worker's context, locked, for a thread that isn't one: the last
    /// first, the likeliest parked.
    fn borrow(self: *Shared) ?*Worker {
        var i = self.workers.len;
        while (i > 0) {
            i -= 1;
            const w = &self.workers[i];
            if (w.thread != null and w.in_use.tryLock()) return w;
        }
        return null;
    }

    fn finished(self: *Shared) bool {
        return self.stopping.load(.seq_cst) and self.conn_count.load(.seq_cst) == 0 and self.owing.load(.seq_cst) == 0;
    }

    // ─── Kicks ───────────────────────────────────────────────────────

    /// Any thread: have a worker serve `cell` for what is pending on it.
    /// A wake only for the first on the list: whoever takes it serves
    /// those that join meanwhile, so a tick's posts to a thousand
    /// connections are one wake, not one each.
    fn kick(self: *Shared, cell: *queue.Cell) void {
        if (cell.kicked.swap(true, .seq_cst)) return;
        self.kick_lock.lock();
        cell.kick_next = null;
        const first = self.kick_head == null;
        if (self.kick_tail) |tail| tail.kick_next = cell else self.kick_head = cell;
        self.kick_tail = cell;
        self.kick_lock.unlock();
        if (first) self.queue.wake();
    }

    /// The kicked, until none is left or `kick_burst` were served: then
    /// the rest are the next waiter's, after the events that came since.
    fn serveKicked(self: *Shared, w: *Worker) void {
        var served: u32 = 0;
        while (served < kick_burst) : (served += 1) {
            // One wake as it starts, so another worker shares a long list.
            const cell = self.popKicked(served == 0) orelse return;
            self.run(w, cell, 0);
        }
        self.kick_lock.lock();
        const more = self.kick_head != null;
        self.kick_lock.unlock();
        if (more) self.queue.wake();
    }

    fn popKicked(self: *Shared, share: bool) ?*queue.Cell {
        self.kick_lock.lock();
        const cell = self.kick_head orelse {
            self.kick_lock.unlock();
            return null;
        };
        self.kick_head = cell.kick_next;
        if (self.kick_head == null) self.kick_tail = null;
        const more = self.kick_head != null;
        self.kick_lock.unlock();
        // Before it is served: a kick from here on queues it again.
        cell.kicked.store(false, .seq_cst);
        if (more and share) self.queue.wake();
        return cell;
    }

    fn kickAll(self: *Shared, bits: u8) void {
        _ = self.listener.pending.fetchOr(bits, .seq_cst);
        self.kick(&self.listener);
        for (self.seats[0..self.seat_count.load(.seq_cst)]) |seat| {
            _ = seat.cell.pending.fetchOr(bits, .seq_cst);
            self.kick(&seat.cell);
        }
    }
};
