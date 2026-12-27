//! The kernel's part of the shared ready queue (`shared.zig`): one kqueue
//! or epoll that every worker thread waits on, each event going to one of
//! them.
//!
//! Readiness is reported once per change (`EV_CLEAR`, `EPOLLET`), so a
//! socket costs nothing to keep watched and is never re-armed: whoever
//! takes the event reads what is there. The same event can still reach two
//! threads, or reach one after its socket is gone, so nothing here says who
//! may touch a connection. A `Cell` does: what a thread wants of it is
//! added to `pending`, and only the thread holding `lock` acts on it.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const c = std.c;
const linux = std.os.linux;
const sys = @import("../sys.zig");

const os = builtin.target.os.tag;
const is_linux = os == .linux;
/// No completion-port design yet: Windows serves from a loop per thread.
pub const supported = is_linux or os.isDarwin();

/// Held across a handler's callbacks, so a thread that can't have it now
/// leaves its request in `Cell.pending` and goes on; only threads outside
/// the workers ever wait for it.
///
/// That hand-off is two writes each read by the other side: one thread
/// adds to `pending` and then tries the lock, the holder unlocks and then
/// looks at `pending`. One of them must see the other's write, which only
/// `seq_cst` promises, so the cell's atomics all use it.
pub const Lock = struct {
    held: std.atomic.Value(bool) = .init(false),

    pub fn tryLock(l: *Lock) bool {
        return !l.held.swap(true, .seq_cst);
    }

    pub fn lock(l: *Lock) void {
        var tries: u32 = 0;
        while (!l.tryLock()) : (tries += 1) {
            if (tries < 100) std.atomic.spinLoopHint() else sys.sleepNs(20 * std.time.ns_per_us);
        }
    }

    pub fn unlock(l: *Lock) void {
        l.held.store(false, .seq_cst);
    }
};

fn timespecOf(ms: u32) linux.timespec {
    return .{ .sec = @intCast(ms / 1000), .nsec = @intCast(@as(u64, ms % 1000) * std.time.ns_per_ms) };
}

/// Sleeps while `word` is `seen`, until `wakeAll` or `ms` have passed;
/// null waits for the wake alone. It may return early: callers look
/// at the word again.
pub fn waitWhile(word: *const std.atomic.Value(u32), seen: u32, ms: ?u32) void {
    if (comptime is_linux) {
        const ts: linux.timespec = if (ms) |m| timespecOf(m) else undefined;
        _ = linux.futex_4arg(word, .{ .cmd = .WAIT, .private = true }, seen, if (ms != null) &ts else null);
        return;
    }
    if (comptime !supported) return;
    _ = c.__ulock_wait(.{ .op = .COMPARE_AND_WAIT, .NO_ERRNO = true }, word, seen, if (ms) |m| m * 1000 else 0);
}

/// Every thread in `waitWhile` on `word` returns.
pub fn wakeAll(word: *const std.atomic.Value(u32)) void {
    if (comptime is_linux) {
        _ = linux.futex_3arg(word, .{ .cmd = .WAKE, .private = true }, std.math.maxInt(i32));
        return;
    }
    if (comptime !supported) return;
    _ = c.__ulock_wake(.{ .op = .COMPARE_AND_WAIT, .WAKE_ALL = true, .NO_ERRNO = true }, word, 0);
}

/// Bits of `Cell.pending`.
pub const want = struct {
    pub const read: u8 = 1 << 0;
    pub const write: u8 = 1 << 1;
    pub const deadline: u8 = 1 << 2;
    pub const post: u8 = 1 << 3;
    pub const drain: u8 = 1 << 4;
    pub const stop: u8 = 1 << 5;
    /// The peer's end is behind the input `read` tells of.
    pub const end: u8 = 1 << 6;
};

/// What the queue's events name. It outlives what it stands for, so an
/// event that comes late finds memory that is still a cell, whoever's.
pub const Cell = struct {
    queue: *Queue,
    lock: Lock = .{},
    /// Set by any thread, taken by the one holding `lock`.
    pending: std.atomic.Value(u8) = .init(0),
    /// On the queue's list of cells to serve without an event.
    kicked: std.atomic.Value(bool) = .init(false),
    kick_next: ?*Cell = null,
};

pub const Event = union(enum) {
    /// A socket's readiness, as `want` bits.
    cell: struct { cell: *Cell, want: u8 },
    /// `wake` was called.
    wake,
    /// `tickIn`'s time has come.
    tick,
    /// Nothing to act on.
    none,
};

pub const Queue = struct {
    fd: Fd,
    /// epoll has no events of its own: an eventfd and a timerfd stand in.
    wake_fd: Fd = -1,
    timer_fd: Fd = -1,

    /// A handle isn't an fd where there is no queue.
    const Fd = if (supported) posix.fd_t else i32;

    /// A socket's input and its peer's end, once per change.
    const watch_in = linux.EPOLL.IN | linux.EPOLL.RDHUP | linux.EPOLL.ET;
    const wake_tag = 1;
    const tick_tag = 2;

    pub fn init() !Queue {
        if (comptime !supported) return error.SharedQueueUnsupported;
        if (comptime is_linux) {
            const fd = try checked(linux.epoll_create1(linux.EPOLL.CLOEXEC));
            errdefer sys.close(fd);
            const wake_fd = try checked(linux.eventfd(0, linux.EFD.CLOEXEC | linux.EFD.NONBLOCK));
            errdefer sys.close(wake_fd);
            const timer_fd = try checked(linux.timerfd_create(.MONOTONIC, .{ .CLOEXEC = true, .NONBLOCK = true }));
            errdefer sys.close(timer_fd);
            const q: Queue = .{ .fd = fd, .wake_fd = wake_fd, .timer_fd = timer_fd };
            try q.ctl(linux.EPOLL.CTL_ADD, wake_fd, linux.EPOLL.IN | linux.EPOLL.ET, wake_tag);
            try q.ctl(linux.EPOLL.CTL_ADD, timer_fd, linux.EPOLL.IN | linux.EPOLL.ET, tick_tag);
            return q;
        }
        const fd = c.kqueue();
        if (fd < 0) return error.SystemResources;
        const q: Queue = .{ .fd = fd };
        errdefer sys.close(fd);
        try q.change(wake_tag, c.EVFILT.USER, c.EV.ADD | c.EV.CLEAR, 0, 0, 0);
        return q;
    }

    pub fn deinit(q: *Queue) void {
        if (comptime !supported) return;
        if (comptime is_linux) {
            sys.close(q.wake_fd);
            sys.close(q.timer_fd);
        }
        sys.close(q.fd);
    }

    /// Watch `fd` for input, until it is closed or removed. What is
    /// already there is reported too.
    pub fn add(q: Queue, fd: posix.socket_t, cell: *Cell) !void {
        if (comptime !supported) return error.SharedQueueUnsupported;
        if (comptime is_linux) return q.ctl(linux.EPOLL.CTL_ADD, fd, watch_in, @intFromPtr(cell));
        return q.change(@intCast(fd), c.EVFILT.READ, c.EV.ADD | c.EV.CLEAR, 0, 0, @intFromPtr(cell));
    }

    /// Report once when `fd` takes output again, after a send it refused.
    pub fn armWrite(q: Queue, fd: posix.socket_t, cell: *Cell) !void {
        if (comptime !supported) return error.SharedQueueUnsupported;
        // The change itself reports a socket that has made room since.
        if (comptime is_linux) return q.ctl(linux.EPOLL.CTL_MOD, fd, watch_in | linux.EPOLL.OUT, @intFromPtr(cell));
        return q.change(@intCast(fd), c.EVFILT.WRITE, c.EV.ADD | c.EV.ONESHOT, 0, 0, @intFromPtr(cell));
    }

    /// Stop watching an fd that stays open. Events already taken still come.
    pub fn remove(q: Queue, fd: posix.socket_t) void {
        if (comptime !supported) return;
        if (comptime is_linux) {
            _ = linux.epoll_ctl(q.fd, linux.EPOLL.CTL_DEL, fd, null);
            return;
        }
        // One call each: a change that fails ends its call.
        q.change(@intCast(fd), c.EVFILT.READ, c.EV.DELETE, 0, 0, 0) catch {};
        q.change(@intCast(fd), c.EVFILT.WRITE, c.EV.DELETE, 0, 0, 0) catch {};
    }

    /// Any thread: one waiter gets `.wake`. Calls before it is taken count
    /// as one.
    pub fn wake(q: Queue) void {
        if (comptime !supported) return;
        if (comptime is_linux) {
            // Never read: each write is a new edge.
            const one: u64 = 1;
            _ = linux.write(q.wake_fd, std.mem.asBytes(&one), 8);
            return;
        }
        q.change(wake_tag, c.EVFILT.USER, 0, c.NOTE.TRIGGER, 0, 0) catch {};
    }

    /// Any thread: one waiter gets `.tick`, once, `ms` from now.
    pub fn tickIn(q: Queue, ms: u32) void {
        if (comptime !supported) return;
        if (comptime is_linux) {
            const spec: linux.itimerspec = .{
                .it_interval = .{ .sec = 0, .nsec = 0 },
                .it_value = timespecOf(ms),
            };
            _ = linux.timerfd_settime(q.timer_fd, .{ .ABSTIME = false }, &spec, null);
            return;
        }
        q.change(tick_tag, c.EVFILT.TIMER, c.EV.ADD | c.EV.ONESHOT, 0, ms, 0) catch {};
    }

    /// Blocks for one event.
    pub fn wait(q: Queue) Event {
        if (comptime !supported) return .none;
        if (comptime is_linux) {
            var evs: [1]linux.epoll_event = undefined;
            const n: isize = @bitCast(linux.epoll_wait(q.fd, &evs, 1, -1));
            if (n <= 0) return .none; // EINTR
            const e = evs[0];
            switch (e.data.ptr) {
                wake_tag => return .wake,
                tick_tag => return .tick,
                else => {},
            }
            var bits: u8 = 0;
            // An error or a hangup is found by reading, and ends a write.
            const failed = linux.EPOLL.ERR | linux.EPOLL.HUP;
            if (e.events & (linux.EPOLL.IN | linux.EPOLL.RDHUP | failed) != 0) bits |= want.read;
            if (e.events & (linux.EPOLL.OUT | failed) != 0) bits |= want.write;
            if (e.events & (linux.EPOLL.RDHUP | failed) != 0) bits |= want.end;
            return .{ .cell = .{ .cell = @ptrFromInt(e.data.ptr), .want = bits } };
        }
        var evs: [1]c.Kevent = undefined;
        const n = c.kevent(q.fd, &evs, 0, &evs, 1, null);
        if (n <= 0) return .none; // EINTR
        const e = evs[0];
        if (e.flags & c.EV.ERROR != 0) return .none;
        return switch (e.filter) {
            c.EVFILT.USER => .wake,
            c.EVFILT.TIMER => .tick,
            c.EVFILT.READ => .{ .cell = .{
                .cell = @ptrFromInt(e.udata),
                .want = want.read | if (e.flags & c.EV.EOF != 0) want.end else 0,
            } },
            c.EVFILT.WRITE => .{ .cell = .{ .cell = @ptrFromInt(e.udata), .want = want.write } },
            else => .none,
        };
    }

    fn ctl(q: Queue, op: u32, fd: posix.fd_t, events: u32, data: usize) !void {
        var e: linux.epoll_event = .{ .events = events, .data = .{ .ptr = data } };
        if (linux.errno(linux.epoll_ctl(q.fd, op, fd, &e)) != .SUCCESS) return error.SystemResources;
    }

    fn change(q: Queue, ident: usize, filter: i16, flags: u16, fflags: u32, data: isize, udata: usize) !void {
        var ch = [1]c.Kevent{.{ .ident = ident, .filter = filter, .flags = flags, .fflags = fflags, .data = data, .udata = udata }};
        if (c.kevent(q.fd, &ch, 1, &ch, 0, null) < 0) return error.SystemResources;
    }

    fn checked(rc: usize) !posix.fd_t {
        if (linux.errno(rc) != .SUCCESS) return error.SystemResources;
        return @intCast(rc);
    }
};

test "queue: a socket's input once, a wake as one however often, a tick in time" {
    if (comptime !supported) return error.SkipZigTest;
    var q = try Queue.init();
    defer q.deinit();

    var pair: [2]posix.fd_t = undefined;
    try std.testing.expectEqual(@as(c_int, 0), c.socketpair(posix.AF.UNIX, posix.SOCK.STREAM, 0, &pair));
    defer sys.close(pair[0]);
    defer sys.close(pair[1]);
    sys.setNonBlocking(pair[0]);

    var cell: Cell = .{ .queue = &q };
    try q.add(pair[0], &cell);
    _ = try sys.write(pair[1], "ab");
    const got = q.wait();
    try std.testing.expectEqual(&cell, got.cell.cell);
    try std.testing.expectEqual(want.read, got.cell.want);

    // Unread, it isn't reported again: the next event is the wake.
    q.wake();
    q.wake();
    try std.testing.expect(q.wait() == .wake);
    const before = sys.nanoTimestamp();
    q.tickIn(20);
    try std.testing.expect(q.wait() == .tick);
    try std.testing.expect(sys.nanoTimestamp() - before >= 15 * std.time.ns_per_ms);

    // A word that changed is not waited on; one that hasn't, for its time.
    var word: std.atomic.Value(u32) = .init(1);
    waitWhile(&word, 0, null);
    const slept = sys.nanoTimestamp();
    waitWhile(&word, 1, 20);
    try std.testing.expect(sys.nanoTimestamp() - slept >= 15 * std.time.ns_per_ms);
    wakeAll(&word);

    // More input is a new report; a send that would be taken, one of its own.
    _ = try sys.write(pair[1], "c");
    try std.testing.expectEqual(want.read, q.wait().cell.want);
    try q.armWrite(pair[0], &cell);
    var seen: u8 = 0;
    while (seen & want.write == 0) seen |= q.wait().cell.want;
}
