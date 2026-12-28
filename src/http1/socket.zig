//! An accepted TCP connection on the server's libxev loop.
//!
//! Wraps `xev.TCP` with what every connection needs: one re-armed read,
//! ordered writes with a double buffer (the in-flight slice must not move
//! while the kernel reads it), read pausing for backpressure, and a close
//! that waits for in-flight operations before releasing the fd.
//!
//! `Owner` receives events through these methods:
//!   - `onSocketData(owner, bytes)`: bytes are only valid during the call,
//!     and the owner may modify them in place.
//!   - `onSocketEof(owner)`: the peer finished sending, or the connection
//!     failed. The owner usually aborts.
//!   - `onSocketWritable(owner)`: output drained below `low_water`.
//!   - `onSocketSent(owner)`: the kernel took some of what was queued, the
//!     last of it perhaps. Not for a write it took at once.
//!   - `onSocketClosed(owner)`: the fd is closed and no callback will follow;
//!     the owner may free itself. Always called from a deferred callback,
//!     never from inside `write` or `abort`.
//!   - `onSocketParked(owner)`: after `park`, no read or write is left on
//!     the loop, so the socket may move to another (`rebind`). Deferred too.
//!
//! A trimmed port of routez's `net/socket.zig`: no connect, sendfile or
//! relay.
//!
//! On the shared ready queue (`initQueued`, `shared.zig`) there is no loop
//! and nothing is ever in flight: the worker that has the connection calls
//! `onReadReady` and `onWriteReady` when the queue reports them, and what a
//! loop would arm asks for one of the two instead, once the callback that
//! asked is done. Owners see the same events in the same order.

const std = @import("std");
const builtin = @import("builtin");
const xev_backend = @import("../xev_backend.zig");
const xev = xev_backend.xev;
const timers = @import("timers.zig");
const queue = @import("queue.zig");
const sys = @import("../sys.zig");

/// With epoll every socket on a thread reads into one buffer, so an idle
/// connection doesn't hold one: epoll reads only just before running that
/// read's callback. On IOCP a read completes into memory it was given when
/// it started, which an idle connection would hold for as long as it's
/// idle; there a socket waits for readiness instead (`polls_for_reads`) and
/// reads into the thread's buffer then, as uWS does on Windows. Kqueue can
/// read ahead and queue the callback, so there each socket keeps its own.
/// Either way, `onSocketData` bytes are gone once the call returns.
const polls_for_reads = xev.backend == .iocp;
const shared_read_buf = xev.backend == .epoll or polls_for_reads;
/// Shared, it can be large: a 64 KiB message arrives in one read rather than
/// four (uWS reads up to 512 KiB). Per socket, it is what an idle connection
/// costs, so it stays small.
///
/// Windows' is larger, so that a read takes all that waits: while some is
/// left behind, TCP copies what arrives into buffers it allocates and frees
/// for the purpose. Linux doesn't, and there 1 MiB costs a plain upload 12
/// to 15% more CPU than 256 KiB.
pub const read_buffer_size = if (polls_for_reads) 1024 * 1024 else if (shared_read_buf) 256 * 1024 else 16 * 1024;
/// Windows gives every thread of the process a DLL's static TLS, Node's
/// dozen and more: there the buffer is allocated by the first read on a
/// thread, and kept.
const lazy_read_buf = builtin.target.os.tag == .windows;
threadlocal var thread_read_buf: if (lazy_read_buf) ?*[read_buffer_size]u8 else [read_buffer_size]u8 = if (lazy_read_buf) null else undefined;

/// The buffer every socket on this thread reads into, or null where each
/// has its own (or where none has read on this thread yet). `onSocketData`
/// bytes inside it stay valid until the next read on the thread: a host can
/// hand them on without copying, as long as it is done with them by then.
pub fn sharedReadBuffer() ?[]u8 {
    if (comptime !shared_read_buf) return null;
    if (comptime lazy_read_buf) return if (thread_read_buf) |b| b else null;
    return &thread_read_buf;
}

fn threadReadBuf() ?*[read_buffer_size]u8 {
    if (comptime !lazy_read_buf) return &thread_read_buf;
    if (thread_read_buf == null) thread_read_buf = std.heap.page_allocator.create([read_buffer_size]u8) catch null;
    return thread_read_buf;
}
/// A library can't ignore SIGPIPE for its host process: MSG_NOSIGNAL on
/// Linux, SO_NOSIGPIPE on Darwin (`setNoSigpipe`).
const send_flags: c_int = if (builtin.target.os.tag == .linux) std.posix.MSG.NOSIGNAL else 0;
/// Owners stop producing output above this.
pub const high_water = 256 * 1024;
pub const low_water = 64 * 1024;
/// A send buffer that has all gone keeps up to this much capacity: what
/// output held at `high_water` grows it to, not what a large backlog does.
const keep_capacity = 2 * high_water;

pub fn Socket(comptime Owner: type) type {
    return struct {
        const Self = @This();

        tcp: xev.TCP,
        loop: *xev.Loop,
        timers: *timers.Timers,
        alloc: std.mem.Allocator,
        owner: *Owner,
        /// Set on the shared queue, where `loop` is none.
        cell: ?*queue.Cell = null,

        read_c: xev.Completion = .{},
        write_c: xev.Completion = .{},
        closed_cb: timers.Deferred = .{ .callback = onDeferredClose },
        parked_cb: timers.Deferred = .{ .callback = onDeferredParked },
        writable_cb: timers.Deferred = .{ .callback = onDeferredWritable },

        reading: bool = false,
        read_paused: bool = false,
        writing: bool = false,
        /// Leaving this loop: nothing more is armed on it while open.
        parked: bool = false,
        /// A queue's event told of the peer's end, and won't again: read on
        /// until it comes.
        end_told: bool = false,
        /// A read or a write failed: the peer is gone, not only at its end.
        broken: bool = false,
        /// Writes only queue until `uncork`, which sends them in one go.
        corked: bool = false,
        /// `batch`: the owner's own hold, apart from its user's `cork`.
        batched: bool = false,

        /// Slice being written by the kernel; never appended to while `writing`.
        active: std.ArrayList(u8) = .empty,
        active_off: usize = 0,
        pending: std.ArrayList(u8) = .empty,
        /// Bytes the kernel has taken off the queue: how an owner tells a
        /// slow reader from one that stopped.
        drained: u64 = 0,

        state: State = .open,
        fd_closed: bool = false,
        /// Allocated apart from the owner: inline, it would push the owner's
        /// fields onto a second page that every connection then touches.
        own_read_buf: if (shared_read_buf) void else ?*[read_buffer_size]u8 = if (shared_read_buf) {} else null,

        pub const State = enum {
            open,
            /// Write what is queued, then half-close and wait for the peer's FIN.
            flushing,
            /// Write side shut; reading and discarding until EOF.
            lingering,
            closing,
            closed,
        };

        pub fn init(self: *Self, owner: *Owner, loop: *xev.Loop, t: *timers.Timers, alloc: std.mem.Allocator, tcp: xev.TCP) !void {
            self.* = .{ .tcp = tcp, .loop = loop, .timers = t, .alloc = alloc, .owner = owner };
            if (!shared_read_buf) self.own_read_buf = try alloc.create([read_buffer_size]u8);
            // A response is often a head write then a body write; with Nagle
            // the second waits on the client's delayed ACK (~40 ms on Linux).
            setNoDelay(tcp.fd);
        }

        /// On a shared queue, which `cell` names it to: the caller watches
        /// the fd there, and reads nothing until the queue says to.
        pub fn initQueued(self: *Self, owner: *Owner, cell: *queue.Cell, t: *timers.Timers, alloc: std.mem.Allocator, sock: std.posix.socket_t) void {
            self.* = .{ .tcp = xev.TCP.initFd(sock), .loop = undefined, .timers = t, .alloc = alloc, .owner = owner, .cell = cell };
            setNoDelay(sock);
        }

        pub fn fd(self: *const Self) std.posix.socket_t {
            return self.tcp.fd;
        }

        pub fn isOpen(self: *const Self) bool {
            return self.state == .open;
        }

        pub fn startReading(self: *Self) void {
            if (self.reading or self.read_paused or self.held()) return;
            if (self.state == .closing or self.state == .closed) return;
            if (self.cell) |cell| {
                // The queue told of the input once, perhaps while reading
                // was held: look now.
                _ = cell.pending.fetchOr(queue.want.read, .seq_cst);
                return;
            }
            self.reading = true;
            if (comptime polls_for_reads) {
                self.tcp.poll(self.loop, &self.read_c, .read, Self, self, onReadable);
            } else {
                self.tcp.read(self.loop, &self.read_c, .{ .slice = self.readBuf() }, Self, self, onRead);
            }
        }

        fn readBuf(self: *Self) *[read_buffer_size]u8 {
            return if (shared_read_buf) threadReadBuf().? else self.own_read_buf.?;
        }

        pub fn pauseRead(self: *Self) void {
            self.read_paused = true;
        }

        fn onRead(ud: ?*Self, _: *xev.Loop, _: *xev.Completion, _: xev.TCP, _: xev.ReadBuffer, r: xev.ReadError!usize) xev.CallbackAction {
            const self = ud.?;
            const n = r catch |err| return if (err == error.EOF) self.readEnded() else self.readFailed();
            return self.afterRead(self.readBuf()[0..n]);
        }

        /// `polls_for_reads`: the socket is readable, or failed, or `abort`
        /// cancelled the poll. A closing socket isn't read: its fd may
        /// already be another socket's.
        fn onReadable(ud: ?*Self, _: *xev.Loop, _: *xev.Completion, _: xev.TCP, r: xev.PollError!xev.PollEvent) xev.CallbackAction {
            const self = ud.?;
            _ = r catch return self.readFailed();
            if (self.state == .closing or self.state == .closed or self.readHeld()) return self.afterRead(&.{});
            const buf = threadReadBuf() orelse return self.readEnded();
            const n = sys.recvfrom(self.tcp.fd, buf, 0, null, null) catch |err| switch (err) {
                // Readiness that a read before this took.
                error.WouldBlock => return self.afterRead(&.{}),
                else => return self.readFailed(),
            };
            if (n == 0) return self.readEnded();
            return self.afterRead(buf[0..n]);
        }

        /// The queue's: input came, or the peer's end. `buf` is the
        /// worker's, as an epoll thread's is.
        pub fn onReadReady(self: *Self, buf: []u8) void {
            if (self.state == .closing or self.state == .closed or self.readHeld()) return;
            const n = sys.recvfrom(self.tcp.fd, buf, 0, null, null) catch |err| {
                if (err != error.WouldBlock) _ = self.readFailed();
                return;
            };
            if (n == 0) {
                _ = self.readEnded();
                return;
            }
            _ = self.afterRead(buf[0..n]);
            // A full buffer may have left more, which no event will tell of.
            if (n == buf.len or self.end_told) self.startReading();
        }

        fn readFailed(self: *Self) xev.CallbackAction {
            self.broken = true;
            return self.readEnded();
        }

        fn readEnded(self: *Self) xev.CallbackAction {
            self.reading = false;
            switch (self.state) {
                .open, .flushing => Owner.onSocketEof(self.owner),
                .lingering => self.abort(),
                .closing, .closed => {},
            }
            self.maybeFinishClose();
            self.maybeParked();
            return .disarm;
        }

        fn afterRead(self: *Self, data: []u8) xev.CallbackAction {
            if (data.len > 0) switch (self.state) {
                .open, .flushing => Owner.onSocketData(self.owner, data),
                .lingering, .closing, .closed => {},
            };
            if (self.state == .closing or self.state == .closed) {
                self.reading = false;
                self.maybeFinishClose();
                return .disarm;
            }
            if (self.readHeld()) {
                self.reading = false;
                self.maybeParked();
                return .disarm;
            }
            return .rearm;
        }

        /// Paused, or leaving the loop: the bytes stay with the kernel,
        /// holding the peer back, until reading starts again.
        fn readHeld(self: *const Self) bool {
            return (self.read_paused or self.parked) and self.state != .lingering;
        }

        /// Queue bytes for sending. Dropped silently once the socket is
        /// closing; a failure closes it, reported through `onSocketClosed`.
        pub fn write(self: *Self, data_in: []const u8) void {
            if (self.state != .open) return;
            if (data_in.len == 0) return;
            var data = data_in;
            // Nothing queued: try the kernel directly. A write completion
            // costs an epoll registration round trip (and on epoll a dup of
            // the fd), which most writes to a healthy socket don't need.
            if (self.sendsNow(&.{data})) {
                const rc = sys.send(self.tcp.fd, data, send_flags);
                if (rc > 0) {
                    const n: usize = @intCast(rc);
                    if (n == data.len) return;
                    data = data[n..];
                }
                // An error (not EAGAIN) resurfaces on the queued write below.
            }
            self.enqueue(data) catch return self.abort();
            self.kickWrite();
        }

        fn enqueue(self: *Self, data: []const u8) !void {
            // The drained buffer's room, not a second one as large: the
            // two trade places at each send, so both would grow to it.
            if (!self.writing and self.pending.items.len == 0 and self.active_off >= self.active.items.len and
                self.active.capacity > self.pending.capacity)
            {
                self.active.clearRetainingCapacity();
                self.active_off = 0;
                std.mem.swap(std.ArrayList(u8), &self.active, &self.pending);
            }
            try self.pending.appendSlice(self.alloc, data);
        }

        /// `write` for several pieces: one `sendmsg` when the kernel takes
        /// them all, where writing them one by one costs a syscall each.
        pub fn writeVec(self: *Self, parts: []const []const u8) void {
            if (self.state != .open) return;
            var sent: usize = 0;
            if (self.sendsNow(parts)) {
                const rc = sys.sendVec(self.tcp.fd, parts, send_flags);
                // An error (not EAGAIN) resurfaces on the queued write below.
                if (rc > 0) sent = @intCast(rc);
            }
            var queued = false;
            for (parts) |part| {
                if (sent >= part.len) {
                    sent -= part.len;
                    continue;
                }
                self.enqueue(part[sent..]) catch return self.abort();
                sent = 0;
                queued = true;
            }
            if (queued) self.kickWrite();
        }

        /// Bytes queued and not yet accepted by the kernel.
        pub fn buffered(self: *const Self) usize {
            return (self.active.items.len - self.active_off) + self.pending.items.len;
        }

        /// Hold writes back until `uncork`, so what several writes queue
        /// leaves in one send: one syscall here, one segment for the peer.
        pub fn cork(self: *Self) void {
            self.corked = true;
        }

        /// Inside a batch, what was corked leaves as the batch ends.
        pub fn uncork(self: *Self) void {
            if (!self.corked) return;
            self.corked = false;
            if (!self.batched) self.flush();
        }

        /// `cork` for the owner itself, so what it answers a burst of input
        /// with leaves in one send; a user's cork outlives it. It holds no
        /// more than low water, so `buffered` past high water is all the
        /// kernel's refusal.
        pub fn batch(self: *Self, on: bool) void {
            if (self.batched == on) return;
            self.batched = on;
            if (!on) self.flush();
        }

        /// Sends what is queued unless corked; a batch goes on.
        pub fn flush(self: *Self) void {
            if (self.corked) return;
            if (self.state != .open and self.state != .flushing) return;
            // kickWrite holds back while batched.
            const batched = self.batched;
            self.batched = false;
            defer self.batched = batched;
            // Owners that stopped above low water wait for onSocketWritable,
            // which otherwise only a write completion gives them.
            const was_full = self.buffered() >= low_water;
            const before = self.drained;
            if (!self.writing and !self.held() and self.active_off >= self.active.items.len and self.pending.items.len > 0) {
                const rc = sys.send(self.tcp.fd, self.pending.items, send_flags);
                // An error (not EAGAIN) resurfaces on the queued write below.
                if (rc > 0) {
                    self.drained += @intCast(rc);
                    // The rest is written from where the kernel stopped, uncopied.
                    self.active.clearRetainingCapacity();
                    std.mem.swap(std.ArrayList(u8), &self.active, &self.pending);
                    self.active_off = @intCast(rc);
                }
            }
            self.kickWrite();
            if (self.drained != before) Owner.onSocketSent(self.owner);
            if (was_full and self.state == .open and self.buffered() < low_water) self.timers.defer_(&self.writable_cb);
        }

        /// Whether a write of `parts` goes to the kernel now. Past low
        /// water a batch sends what it holds first, and the write after it
        /// uncopied.
        fn sendsNow(self: *Self, parts: []const []const u8) bool {
            if (self.corked or self.writing) return false;
            if (self.batched) {
                var len = self.buffered();
                for (parts) |p| len += p.len;
                if (len <= low_water) return false;
                self.flush();
            }
            return !self.writing and self.buffered() == 0;
        }

        fn onDeferredWritable(d: *timers.Deferred) void {
            const self: *Self = @fieldParentPtr("writable_cb", d);
            if (self.state == .open and self.buffered() < low_water) Owner.onSocketWritable(self.owner);
        }

        fn kickWrite(self: *Self) void {
            if (self.writing or self.held() or self.corked or self.batched) return;
            if (self.state == .closing or self.state == .closed or self.state == .lingering) return;
            if (self.active_off >= self.active.items.len) {
                self.activeGone();
                if (self.pending.items.len == 0) {
                    if (self.state == .flushing) self.finishFlush();
                    return;
                }
                std.mem.swap(std.ArrayList(u8), &self.active, &self.pending);
            }
            self.writing = true;
            if (self.cell) |cell| {
                // Sent once this callback is done, as a completion would be.
                _ = cell.pending.fetchOr(queue.want.write, .seq_cst);
                return;
            }
            const rest = self.active.items[self.active_off..];
            self.tcp.write(self.loop, &self.write_c, .{ .slice = rest[0..@min(rest.len, sys.max_send)] }, Self, self, onWrite);
        }

        fn activeGone(self: *Self) void {
            if (self.active.capacity > keep_capacity) self.active.clearAndFree(self.alloc) else self.active.clearRetainingCapacity();
            self.active_off = 0;
        }

        /// Frees the send buffers of a connection gone quiet, if they hold
        /// nothing.
        pub fn releaseBuffers(self: *Self) void {
            if (self.buffered() == 0) self.dropOutput();
        }

        fn onWrite(ud: ?*Self, _: *xev.Loop, _: *xev.Completion, _: xev.TCP, _: xev.WriteBuffer, r: xev.WriteError!usize) xev.CallbackAction {
            ud.?.wrote(r);
            return .disarm;
        }

        /// The queue's: a write is owed, or the socket takes output again.
        pub fn onWriteReady(self: *Self) void {
            if (!self.writing) return;
            const rc = sys.send(self.tcp.fd, self.active.items[self.active_off..], send_flags);
            if (rc >= 0) return self.wrote(@as(usize, @intCast(rc)));
            if (std.posix.errno(rc) != .AGAIN) return self.wrote(error.Unexpected);
            self.cell.?.queue.armWrite(self.tcp.fd, self.cell.?) catch self.wrote(error.Unexpected);
        }

        fn wrote(self: *Self, r: anyerror!usize) void {
            self.writing = false;
            if (self.state == .closing or self.state == .closed) {
                if (comptime polls_for_reads) self.cancelRead();
                self.maybeFinishClose();
                return;
            }
            const n = r catch {
                self.broken = true;
                self.dropOutput();
                if (self.state == .open) Owner.onSocketEof(self.owner) else self.abort();
                self.maybeFinishClose();
                self.maybeParked();
                return;
            };
            self.active_off += n;
            self.drained += n;
            if (self.active_off >= self.active.items.len) self.activeGone();
            self.kickWrite();
            Owner.onSocketSent(self.owner);
            if (self.state == .open and self.buffered() < low_water) Owner.onSocketWritable(self.owner);
            self.maybeParked();
        }

        /// Arm nothing more on this loop, and have `onSocketParked` run once
        /// no read or write is in flight. Writes still queue meanwhile.
        pub fn park(self: *Self) void {
            self.parked = true;
            self.maybeParked();
        }

        fn held(self: *const Self) bool {
            return self.parked and self.state == .open;
        }

        fn maybeParked(self: *Self) void {
            if (!self.held() or self.reading or self.writing) return;
            self.timers.defer_(&self.parked_cb);
        }

        fn onDeferredParked(d: *timers.Deferred) void {
            const self: *Self = @fieldParentPtr("parked_cb", d);
            Owner.onSocketParked(self.owner);
        }

        /// Serve a parked socket from `loop`, on its thread, from now on:
        /// what is queued goes out. Reading waits for `startReading`.
        pub fn rebind(self: *Self, loop: *xev.Loop, t: *timers.Timers) void {
            self.loop = loop;
            self.timers = t;
            self.parked = false;
            self.kickWrite();
        }

        /// `rebind` for a socket parked on a shared queue, which the caller
        /// has stopped watching it.
        pub fn toLoop(self: *Self, loop: *xev.Loop, t: *timers.Timers) !void {
            if (!shared_read_buf and self.own_read_buf == null) self.own_read_buf = try self.alloc.create([read_buffer_size]u8);
            self.cell = null;
            self.rebind(loop, t);
        }

        /// Send what is queued, then close gracefully.
        pub fn closeAfterFlush(self: *Self) void {
            if (self.state != .open) return;
            self.state = .flushing;
            if (!self.writing) self.kickWrite();
        }

        fn finishFlush(self: *Self) void {
            // Half-close so the peer sees everything we sent before any RST
            // that closing with unread input would trigger.
            sys.shutdown(self.tcp.fd, .send);
            self.state = .lingering;
            self.read_paused = false;
            self.startReading();
        }

        /// Close now, discarding queued output. Idempotent.
        pub fn abort(self: *Self) void {
            switch (self.state) {
                .closing, .closed => return,
                else => {},
            }
            self.state = .closing;
            // On a queue it only waits for room: nothing is the kernel's.
            if (self.cell != null) self.writing = false;
            self.dropOutput();
            // Wakes any in-flight read or write so it completes promptly.
            sys.shutdown(self.tcp.fd, .both);
            if (comptime polls_for_reads) self.cancelRead();
            self.maybeFinishClose();
        }

        /// A shutdown ends a read in flight, but not a readiness poll: AFD
        /// reports the peer's FIN or reset, not our own. The cancel borrows
        /// `write_c`, which a closing socket doesn't write with again; with
        /// a write in flight, `onWrite` starts it once the write is done.
        /// A poll whose callback is running (dead) returns without rearming.
        fn cancelRead(self: *Self) void {
            if (self.writing) return;
            _ = xev_backend.cancelCompletionThen(self.loop, &self.read_c, &self.write_c, self, onReadCancelled);
        }

        fn onReadCancelled(ud: ?*anyopaque, _: *xev.Loop, _: *xev.Completion, _: xev.Result) xev.CallbackAction {
            const self: *Self = @ptrCast(@alignCast(ud.?));
            // Dropped without its callback: it was added this tick.
            if (self.read_c.state() == .dead) self.reading = false;
            self.maybeFinishClose();
            return .disarm;
        }

        fn dropOutput(self: *Self) void {
            if (!self.writing) {
                self.active.clearAndFree(self.alloc);
                self.active_off = 0;
            }
            self.pending.clearAndFree(self.alloc);
        }

        fn maybeFinishClose(self: *Self) void {
            if (self.state != .closing) return;
            if (self.reading or self.writing) return;
            // `cancelRead`'s, which libxev holds until its callback.
            if (polls_for_reads and self.write_c.state() != .dead) return;
            self.state = .closed;
            // The fd is closed from the deferred callback, not here: this
            // may run inside a completion's callback, and libxev's epoll
            // backend deregisters that fd after the callback returns.
            self.active.clearAndFree(self.alloc);
            self.pending.clearAndFree(self.alloc);
            self.timers.defer_(&self.closed_cb);
        }

        fn onDeferredClose(d: *timers.Deferred) void {
            const self: *Self = @fieldParentPtr("closed_cb", d);
            self.closeFd();
            self.freeReadBuf();
            Owner.onSocketClosed(self.owner);
        }

        fn freeReadBuf(self: *Self) void {
            if (shared_read_buf) return;
            if (self.own_read_buf) |b| self.alloc.destroy(b);
            self.own_read_buf = null;
        }

        /// Close the fd now: for a server tearing down on a loop that will
        /// not run again, where no completion is left to wait for.
        pub fn closeFd(self: *Self) void {
            if (self.fd_closed) return;
            self.fd_closed = true;
            sys.close(self.tcp.fd);
        }

        /// Free the buffers without touching the fd; see `closeFd`.
        pub fn freeBuffers(self: *Self) void {
            self.active.clearAndFree(self.alloc);
            self.pending.clearAndFree(self.alloc);
            self.freeReadBuf();
        }
    };
}

/// Accept one queued connection without waiting; null when none is queued.
pub fn acceptNow(listen_fd: std.posix.socket_t) ?std.posix.socket_t {
    if (comptime builtin.target.os.tag == .windows) {
        const fd = sys.accept(listen_fd) catch return null;
        sys.setNonBlocking(fd);
        return fd;
    }
    if (comptime builtin.target.os.tag == .linux) {
        const fd = std.c.accept4(listen_fd, null, null, std.posix.SOCK.NONBLOCK | std.posix.SOCK.CLOEXEC);
        return if (fd < 0) null else fd;
    }
    const fd = std.c.accept(listen_fd, null, null);
    if (fd < 0) return null;
    sys.setNonBlocking(fd);
    _ = std.c.fcntl(fd, std.c.F.SETFD, @as(c_int, std.c.FD_CLOEXEC));
    return fd;
}

/// After `acceptNow` gave nothing: whether a connection was waiting that
/// the process or the system had no descriptor for.
pub fn acceptRefused() bool {
    return sys.outOfDescriptors();
}

pub fn setNoDelay(fd: std.posix.socket_t) void {
    sys.setsockopt(fd, std.posix.IPPROTO.TCP, std.posix.TCP.NODELAY, &std.mem.toBytes(@as(c_int, 1))) catch {};
}

/// The kernel's smoothed round trip for a TCP socket, in nanoseconds, at the
/// kernel's resolution: microseconds on Linux (`TCP_INFO`, `tcpi_rtt`),
/// milliseconds on macOS (`TCP_CONNECTION_INFO`, `tcpi_srtt`). 0 until the
/// kernel has a sample; null on other platforms or when the query fails.
pub fn tcpRtt(fd: std.posix.socket_t) ?u64 {
    // std declares neither struct: read the one field at its offset.
    const opt: u32, const at: usize, const unit_ns: u64 = switch (builtin.target.os.tag) {
        .linux => .{ std.posix.TCP.INFO, 68, std.time.ns_per_us },
        .macos, .ios, .tvos, .watchos, .visionos => .{ std.posix.TCP.CONNECTION_INFO, 44, std.time.ns_per_ms },
        else => return null,
    };
    var info: [128]u8 align(4) = undefined;
    var len: std.posix.socklen_t = info.len;
    if (std.c.getsockopt(fd, std.posix.IPPROTO.TCP, opt, &info, &len) != 0 or len < at + 4) return null;
    return @as(u64, std.mem.readInt(u32, info[at..][0..4], builtin.cpu.arch.endian())) * unit_ns;
}

/// For a listener: what it accepts inherits it, a connection that has ended
/// by then included, on which macOS sets nothing any more.
pub fn setNoSigpipe(fd: std.posix.socket_t) void {
    if (comptime builtin.target.os.tag.isDarwin()) {
        const one: c_int = 1;
        _ = std.c.setsockopt(fd, std.posix.SOL.SOCKET, std.c.SO.NOSIGPIPE, std.mem.asBytes(&one), @sizeOf(c_int));
    }
}

test "sharedReadBuffer: the thread's one read buffer, only where reads share it" {
    if (shared_read_buf) {
        // What the thread's reads use (on Windows, allocated by the first).
        const buf = threadReadBuf().?;
        try std.testing.expectEqual(@as([]u8, buf), sharedReadBuffer().?);
    } else {
        try std.testing.expect(sharedReadBuffer() == null);
    }
}
