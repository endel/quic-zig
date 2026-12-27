const std = @import("std");
const Allocator = std.mem.Allocator;
const quic = @import("quic");
const event_loop = quic.event_loop;
const ConnEntry = quic.connection_manager.ConnEntry;

// ---------------------------------------------------------------------------
// Event types — matches the binary protocol consumed by JS
// ---------------------------------------------------------------------------

/// Each event is a 24-byte header — type, flags, reserved u16, payload length
/// u32, client id u64, id u64, little-endian — then the type's extended
/// fields, then the payload. Flags bit 0 is the FIN on STREAM_DATA, and on
/// SESSION_CLOSED says the session ended abruptly: the peer reset its CONNECT
/// stream, or the connection ended under it, so the code is 0. Every session
/// a client had gets one SESSION_CLOSED, by its own id, before the client's
/// CLIENT_DISCONNECTED, which is its last event. A session's streams end with
/// it, and have no events of their own after that.
///
/// The extended fields are the code (u32) on SESSION_CLOSED, the stream id
/// (u64) on BIDI_STREAM and UNI_STREAM, whose id is the session's, and the
/// session id (u64) on the events whose id is a stream's: STREAM_DATA,
/// STREAM_WRITABLE, and STREAM_RESET and STOP_SENDING, which have the client's
/// WebTransport error code (u32) after it, 0 for one that isn't WebTransport's.
/// Types are added at the end; skip one you don't know.
const EventType = enum(u8) {
    none = 0,
    /// A client asks for a session, at the path in the payload. Until
    /// `qz_session_accept` or `qz_session_reject` answers it,
    /// `qz_session_header` has the request's headers.
    connect_request = 1,
    session_ready = 2,
    session_closed = 3,
    session_draining = 4,
    bidi_stream = 5,
    uni_stream = 6,
    stream_data = 7,
    datagram = 8,
    client_disconnected = 9,
    /// `qz_stream_writable` found no room on the stream, and there is now.
    stream_writable = 10,
    /// The client gave its half of the stream up: no more STREAM_DATA comes, and
    /// some of what it had sent may be missing. On a bidi stream our half stays
    /// open until it is closed or reset.
    stream_reset = 11,
    /// The client wants no more of the stream: our half is reset, and what is
    /// written to it from here on goes nowhere.
    stop_sending = 12,
};

const HEADER_SIZE: usize = 24;

// ---------------------------------------------------------------------------
// QueuedEvent — internal representation of a pending event
// ---------------------------------------------------------------------------

const QueuedEvent = struct {
    event_type: EventType,
    flags: u8 = 0,
    client_id: u64 = 0,
    id1: u64 = 0, // session_id or stream_id depending on event type
    // Extended fields (event-type specific):
    error_code: u32 = 0, // SESSION_CLOSED, STREAM_RESET, STOP_SENDING
    extra_id: u64 = 0, // stream_id for BIDI/UNI, session_id for what is about a stream
    data: ?[]u8 = null, // owned copy — freed when event is consumed
    /// Bytes of `data` already delivered, in parts.
    sent: usize = 0,

    fn deinit(self: *QueuedEvent, allocator: Allocator) void {
        if (self.data) |d| allocator.free(d);
    }

    fn payload(self: *const QueuedEvent) []const u8 {
        const d = self.data orelse return &.{};
        return d[self.sent..];
    }

    fn headerSize(self: *const QueuedEvent) usize {
        return HEADER_SIZE + self.extendedSize();
    }

    fn extendedSize(self: *const QueuedEvent) usize {
        return switch (self.event_type) {
            .session_closed => 4,
            .bidi_stream, .uni_stream, .stream_data, .stream_writable => 8,
            .stream_reset, .stop_sending => 12,
            else => 0,
        };
    }

    fn totalSize(self: *const QueuedEvent) usize {
        return self.headerSize() + self.payload().len;
    }

    /// What it counts against the queue's limits.
    fn cost(self: *const QueuedEvent) usize {
        return event_cost + self.payload().len;
    }

    /// Serialize with the first `n` bytes of the payload into `out`, which
    /// must hold them. Returns bytes written.
    fn serialize(self: *const QueuedEvent, out: []u8, n: usize) u32 {
        const data = self.payload()[0..n];
        // FIN goes with the last part.
        const flags = if (self.event_type == .stream_data and n < self.payload().len) self.flags & ~@as(u8, 1) else self.flags;

        // Fixed header (24 bytes, little-endian)
        out[0] = @backingInt(self.event_type);
        out[1] = flags;
        std.mem.writeInt(u16, out[2..4], 0, .little); // reserved
        std.mem.writeInt(u32, out[4..8], @intCast(n), .little);
        std.mem.writeInt(u64, out[8..16], self.client_id, .little);
        std.mem.writeInt(u64, out[16..24], self.id1, .little);

        // Extended fields
        var offset: usize = HEADER_SIZE;
        switch (self.event_type) {
            .session_closed => {
                std.mem.writeInt(u32, out[offset..][0..4], self.error_code, .little);
                offset += 4;
            },
            .bidi_stream, .uni_stream, .stream_data, .stream_writable => {
                std.mem.writeInt(u64, out[offset..][0..8], self.extra_id, .little);
                offset += 8;
            },
            .stream_reset, .stop_sending => {
                std.mem.writeInt(u64, out[offset..][0..8], self.extra_id, .little);
                std.mem.writeInt(u32, out[offset + 8 ..][0..4], self.error_code, .little);
                offset += 12;
            },
            else => {},
        }

        @memcpy(out[offset..][0..n], data);
        return @intCast(offset + n);
    }
};

// ---------------------------------------------------------------------------
// CApiHandler — implements the quic-zig Handler interface
// ---------------------------------------------------------------------------

/// What an event counts for besides its payload: its slot, the room a queue
/// grows by, and what allocating the payload takes.
const event_cost = 2 * @sizeOf(QueuedEvent);
/// What one client may have queued before its streams are paused, so flow
/// control holds the peer back, and its datagrams are dropped. They resume
/// once the host has taken half.
const max_client_backlog = 1 << 20;
/// What the queue may hold for all clients, those that have left too, before
/// sessions are refused. The less of it is free, the less each client may have.
const max_backlog = 64 << 20;
/// What a client may add while its streams are paused: it can still open
/// streams and sessions, and resetting one earns it the credit for another.
/// Past this its connection is closed.
const max_excess = 128 << 10;

const Client = struct {
    entry: *ConnEntry,
    /// What its queued events cost.
    bytes: usize = 0,
    /// What they did when its streams were paused, for as long as they are.
    held_at: ?usize = null,
    /// The streams the host waits for room on, and for how much.
    waits: std.array_hash_map.Auto(u64, u32) = .empty,
    /// The packets its connection had sent and received when `waits` were last
    /// looked at.
    packets: u64 = 0,
};

const SessionKey = struct { client_id: u64, session_id: u64 };

/// `headers` in one block, a NUL after each name and each value: neither holds
/// one (RFC 9114 §10.3).
fn packHeaders(allocator: Allocator, headers: []const quic.qpack.Header) ![]u8 {
    var len: usize = 0;
    for (headers) |h| len += h.name.len + h.value.len + 2;
    const block = try allocator.alloc(u8, len);
    var w: std.Io.Writer = .fixed(block);
    for (headers) |h| w.print("{s}\x00{s}\x00", .{ h.name, h.value }) catch unreachable;
    return block;
}

pub const CApiHandler = struct {
    pub const protocol: event_loop.Protocol = .webtransport;

    allocator: Allocator,
    next_client_id: u64 = 1,
    entry_to_client: std.AutoHashMapUnmanaged(*ConnEntry, u64) = .empty,
    clients: std.AutoHashMapUnmanaged(u64, Client) = .empty,
    /// The headers of each session the host has yet to answer; see
    /// `packHeaders`. A client has `MAX_SESSIONS` at most.
    requests: std.array_hash_map.Auto(SessionKey, []u8) = .empty,
    event_queue: std.Deque(QueuedEvent) = .empty,
    /// What the events of `event_queue` cost.
    queued: usize = 0,

    pub fn deinit(self: *CApiHandler) void {
        var it = self.event_queue.iterator();
        while (it.nextPtr()) |ev| ev.deinit(self.allocator);
        self.event_queue.deinit(self.allocator);
        self.entry_to_client.deinit(self.allocator);
        var clients = self.clients.valueIterator();
        while (clients.next()) |c| c.waits.deinit(self.allocator);
        self.clients.deinit(self.allocator);
        for (self.requests.values()) |headers| self.allocator.free(headers);
        self.requests.deinit(self.allocator);
    }

    /// The client's id, which it gets with its first event.
    fn getOrAssignClientId(self: *CApiHandler, entry: *ConnEntry) !u64 {
        if (self.entry_to_client.get(entry)) |id| return id;
        // All or nothing: the host can't act on a client it knows by half.
        try self.reserve();
        try self.entry_to_client.ensureUnusedCapacity(self.allocator, 1);
        try self.clients.ensureUnusedCapacity(self.allocator, 1);
        const id = self.next_client_id;
        self.next_client_id += 1;
        self.entry_to_client.putAssumeCapacity(entry, id);
        self.clients.putAssumeCapacity(id, .{ .entry = entry });
        return id;
    }

    /// What the host would have heard of is lost: the connection ends, so that
    /// neither it nor the peer waits for what comes of it.
    fn outOfMemory(session: *event_loop.Session) void {
        const wtc = session.entry.wt_conn orelse return;
        wtc.h3.closeWithError(.internal_error, "out of memory");
    }

    /// A slot for one more event, and for what every client ends with: a
    /// SESSION_CLOSED each session and a CLIENT_DISCONNECTED, which the host
    /// has to hear whatever there is no memory for.
    fn reserve(self: *CApiHandler) !void {
        const clients = self.clients.count() + 1; // or one about to be
        try self.event_queue.ensureUnusedCapacity(self.allocator, 1 + clients * (quic.webtransport.MAX_SESSIONS + 1));
    }

    /// Queues `ev`, whose data it owns. Without a slot for it, the
    /// connection ends.
    fn push(self: *CApiHandler, session: *event_loop.Session, ev: QueuedEvent) void {
        self.reserve() catch {
            var owned = ev;
            owned.deinit(self.allocator);
            return outOfMemory(session);
        };
        self.append(ev);
    }

    /// Queues `ev` in a slot kept by `reserve`.
    fn append(self: *CApiHandler, ev: QueuedEvent) void {
        self.event_queue.pushBackAssumeCapacity(ev);
        self.clients.getPtr(ev.client_id).?.bytes += ev.cost();
        self.queued += ev.cost();
    }

    fn backlogOf(self: *const CApiHandler, client_id: u64) usize {
        return if (self.clients.getPtr(client_id)) |c| c.bytes else 0;
    }

    fn isHeld(self: *const CApiHandler, client_id: u64) bool {
        const c = self.clients.getPtr(client_id) orelse return false;
        return c.held_at != null;
    }

    /// What a client may have queued, as full as the queue is.
    fn clientLimit(self: *const CApiHandler) usize {
        return @min(max_client_backlog, (max_backlog -| self.queued) / 16);
    }

    /// Whether an event with this much payload is within the client's limit.
    fn hasRoom(self: *const CApiHandler, client_id: u64, payload_len: usize) bool {
        return self.backlogOf(client_id) + event_cost + payload_len <= self.clientLimit();
    }

    /// After an event that nothing refuses, about `stream_id` if about one:
    /// hold the client back once it is past its limit. Data is copied, which
    /// gives the peer its credit back, so only pausing does.
    fn holdBack(self: *CApiHandler, session: *event_loop.Session, client_id: u64, stream_id: ?u64) void {
        const c = self.clients.getPtr(client_id) orelse return;
        const wtc = session.entry.wt_conn orelse return;
        if (c.held_at) |at| {
            if (c.bytes > at + max_excess) wtc.h3.closeWithError(.excessive_load, "too many streams or sessions");
        } else {
            if (c.bytes <= self.clientLimit()) return;
            c.held_at = c.bytes;
            // All of them: each could bring a chunk more.
            for ([_]@TypeOf(wtc.wt_bidi_streams){ wtc.wt_bidi_streams, wtc.wt_uni_streams }) |streams| {
                var it = streams.keyIterator();
                while (it.next()) |id| session.pauseStream(id.*) catch {};
            }
        }
        if (stream_id) |id| session.pauseStream(id) catch {};
    }

    /// The host took `n` of what `client_id`'s events cost.
    fn release(self: *CApiHandler, client_id: u64, n: usize) void {
        self.queued -= n;
        const c = self.clients.getPtr(client_id) orelse return;
        c.bytes -= n;
        if (c.held_at == null or c.bytes > self.clientLimit() / 2) return;
        c.held_at = null;
        const wtc = c.entry.wt_conn orelse return;
        var session: event_loop.Session = .{ .entry = c.entry };
        // In batches: a stream that resumes leaves the map.
        while (wtc.paused_streams.count() > 0) {
            var ids: [64]u64 = undefined;
            var len: usize = 0;
            var it = wtc.paused_streams.keyIterator();
            while (len < ids.len) : (len += 1) ids[len] = (it.next() orelse break).*;
            for (ids[0..len]) |id| session.resumeStream(id);
        }
    }

    /// The session of a WebTransport stream.
    fn sessionOf(entry: *const ConnEntry, stream_id: u64) ?u64 {
        const wtc = entry.wt_conn orelse return null;
        return wtc.wt_bidi_streams.get(stream_id) orelse wtc.wt_uni_streams.get(stream_id);
    }

    /// Whether fewer than `len` bytes wait unsent on a stream and its session
    /// has the credit for `len` more. Fails once the stream takes no more.
    fn hasStreamRoom(entry: *ConnEntry, stream_id: u64, len: u32) !bool {
        const wtc = entry.wt_conn orelse return error.StreamNotFound;
        const session_id = sessionOf(entry, stream_id) orelse
            return if (wtc.gone_streams.contains(stream_id)) error.SessionGone else error.StreamNotFound;
        const send = entry.conn.streams.getSendStream(stream_id) orelse return error.StreamNotFound;
        if (send.resetRequested() or send.fin_queued) return error.StreamFinished;
        const session = wtc.getSession(session_id) orelse return error.SessionGone;
        return send.unsent() < len and session.fc.canSend(len);
    }

    /// STREAM_WRITABLE for each wait that is over, after a tick's sends. One
    /// whose stream has ended meanwhile goes without.
    fn pollWaits(self: *CApiHandler) void {
        var it = self.clients.iterator();
        while (it.next()) |kv| {
            const c = kv.value_ptr;
            if (c.waits.count() == 0) continue;
            const conn = c.entry.conn;
            const packets = conn.total_packets_sent + conn.total_packets_received;
            if (packets == c.packets) continue; // nothing they wait for has moved
            c.packets = packets;
            var session: event_loop.Session = .{ .entry = c.entry };
            var i: usize = 0;
            while (i < c.waits.count()) {
                const stream_id = c.waits.keys()[i];
                const room = hasStreamRoom(c.entry, stream_id, c.waits.values()[i]) catch null;
                if (room == false) {
                    i += 1;
                    continue;
                }
                c.waits.swapRemoveAt(i);
                if (room != null) self.push(&session, .{
                    .event_type = .stream_writable,
                    .client_id = kv.key_ptr.*,
                    .id1 = stream_id,
                    .extra_id = sessionOf(c.entry, stream_id).?,
                });
            }
        }
    }

    /// Writes the next event into `buf`. Returns its size, or 0 when there
    /// is none, or `buf` can't hold its header and a byte of stream data.
    ///
    /// An event never waits for a bigger buffer, which the host may never
    /// bring: stream data comes in parts, a close reason is cut short, and
    /// a datagram or CONNECT path that doesn't fit is dropped.
    fn poll(self: *CApiHandler, buf: []u8) u32 {
        while (self.event_queue.frontPtr()) |ev| {
            const head = ev.headerSize();
            if (head > buf.len) return 0;
            const room = buf.len - head;
            const len = ev.payload().len;
            if (len <= room) return self.take(buf, len, true);
            switch (ev.event_type) {
                .stream_data => return if (room > 0) self.take(buf, room, false) else 0,
                .session_closed => return self.take(buf, room, true),
                .connect_request => {
                    // Cut short, it would name another resource. Refused, the
                    // session has no end to tell of either.
                    if (self.clients.getPtr(ev.client_id)) |c| {
                        var session: event_loop.Session = .{ .entry = c.entry };
                        session.rejectSession(ev.id1, 414) catch {};
                        self.forgetRequest(ev.client_id, ev.id1);
                    }
                    self.discard();
                },
                else => self.discard(),
            }
        }
        return 0;
    }

    /// Writes the head event with `n` bytes of its payload. Pops it once
    /// the payload is out, or when `last` drops the rest.
    fn take(self: *CApiHandler, buf: []u8, n: usize, last: bool) u32 {
        const ev = self.event_queue.frontPtr().?;
        const written = ev.serialize(buf, n);
        if (!last and n < ev.payload().len) {
            ev.sent += n;
            self.release(ev.client_id, n);
            return written;
        }
        self.discard();
        return written;
    }

    fn discard(self: *CApiHandler) void {
        var ev = self.event_queue.popFront().?;
        defer ev.deinit(self.allocator);
        self.release(ev.client_id, ev.cost());
    }

    // -----------------------------------------------------------------------
    // Handler callbacks — copy data and push to event_queue
    // -----------------------------------------------------------------------

    pub fn onConnectRequest(self: *CApiHandler, session: *event_loop.Session, session_id: u64, path: []const u8, headers: []const quic.qpack.Header) void {
        self.announce(session, session_id, path, headers) catch session.rejectSession(session_id, 503) catch {};
    }

    /// Fails with nothing kept: the host never hears of the session.
    fn announce(self: *CApiHandler, session: *event_loop.Session, session_id: u64, path: []const u8, headers: []const quic.qpack.Header) error{ QueueFull, OutOfMemory }!void {
        if (self.queued >= max_backlog) return error.QueueFull;
        const path_copy = try self.allocator.dupe(u8, path);
        errdefer self.allocator.free(path_copy);
        const headers_copy = try packHeaders(self.allocator, headers);
        errdefer self.allocator.free(headers_copy);
        try self.requests.ensureUnusedCapacity(self.allocator, 1);
        try self.reserve();
        const client_id = try self.getOrAssignClientId(session.entry);
        self.requests.putAssumeCapacity(.{ .client_id = client_id, .session_id = session_id }, headers_copy);
        self.append(.{
            .event_type = .connect_request,
            .client_id = client_id,
            .id1 = session_id,
            .data = path_copy,
        });
        self.holdBack(session, client_id, null);
    }

    /// The session is answered, or over.
    fn forgetRequest(self: *CApiHandler, client_id: u64, session_id: u64) void {
        const kv = self.requests.fetchSwapRemove(.{ .client_id = client_id, .session_id = session_id }) orelse return;
        self.allocator.free(kv.value);
    }

    pub fn onSessionReady(self: *CApiHandler, session: *event_loop.Session, session_id: u64) void {
        const client_id = self.getOrAssignClientId(session.entry) catch return outOfMemory(session);
        self.push(session, .{
            .event_type = .session_ready,
            .client_id = client_id,
            .id1 = session_id,
        });
    }

    pub fn onStreamData(self: *CApiHandler, session: *event_loop.Session, stream_id: u64, data: []const u8, fin: bool) void {
        const client_id = self.getOrAssignClientId(session.entry) catch return outOfMemory(session);
        const data_copy = self.allocator.dupe(u8, data) catch return outOfMemory(session);
        self.push(session, .{
            .event_type = .stream_data,
            .flags = if (fin) 1 else 0,
            .client_id = client_id,
            .id1 = stream_id,
            .extra_id = sessionOf(session.entry, stream_id) orelse 0,
            .data = data_copy,
        });
        self.holdBack(session, client_id, stream_id);
    }

    pub fn onStreamReset(self: *CApiHandler, session: *event_loop.Session, session_id: u64, stream_id: u64, error_code: u32) void {
        self.streamAborted(.stream_reset, session, session_id, stream_id, error_code);
    }

    pub fn onStopSending(self: *CApiHandler, session: *event_loop.Session, session_id: u64, stream_id: u64, error_code: u32) void {
        self.streamAborted(.stop_sending, session, session_id, stream_id, error_code);
    }

    /// No `holdBack`: there are two of these at most for a stream, and its
    /// opening does that.
    fn streamAborted(self: *CApiHandler, event_type: EventType, session: *event_loop.Session, session_id: u64, stream_id: u64, error_code: u32) void {
        const client_id = self.getOrAssignClientId(session.entry) catch return outOfMemory(session);
        self.push(session, .{
            .event_type = event_type,
            .client_id = client_id,
            .id1 = stream_id,
            .extra_id = session_id,
            .error_code = error_code,
        });
    }

    pub fn onDatagram(self: *CApiHandler, session: *event_loop.Session, session_id: u64, data: []const u8) void {
        const client_id = self.getOrAssignClientId(session.entry) catch return;
        if (!self.hasRoom(client_id, data.len)) return;
        // Out of memory it is dropped, as the network might have.
        self.reserve() catch return;
        const data_copy = self.allocator.dupe(u8, data) catch return;
        self.append(.{
            .event_type = .datagram,
            .client_id = client_id,
            .id1 = session_id,
            .data = data_copy,
        });
    }

    pub fn onSessionClosed(self: *CApiHandler, session: *event_loop.Session, session_id: u64, error_code: u32, reason: []const u8, abrupt: bool) void {
        const client_id = self.getOrAssignClientId(session.entry) catch return outOfMemory(session);
        self.forgetRequest(client_id, session_id);
        const reason_copy: ?[]u8 = if (reason.len > 0) (self.allocator.dupe(u8, reason) catch null) else null;
        self.append(.{
            .event_type = .session_closed,
            .flags = if (abrupt) 1 else 0,
            .client_id = client_id,
            .id1 = session_id,
            .error_code = error_code,
            .data = reason_copy,
        });
    }

    /// The connection is gone, every session on it reported first: the
    /// client's last event. Its entry is freed once this returns.
    pub fn onConnectionClosed(self: *CApiHandler, session: *event_loop.Session) void {
        const kv = self.entry_to_client.fetchRemove(session.entry) orelse return;
        self.append(.{ .event_type = .client_disconnected, .client_id = kv.value });
        var client = self.clients.fetchRemove(kv.value).?.value;
        client.waits.deinit(self.allocator);
    }

    pub fn onSessionDraining(self: *CApiHandler, session: *event_loop.Session, session_id: u64) void {
        const client_id = self.getOrAssignClientId(session.entry) catch return outOfMemory(session);
        self.push(session, .{
            .event_type = .session_draining,
            .client_id = client_id,
            .id1 = session_id,
        });
    }

    pub fn onBidiStream(self: *CApiHandler, session: *event_loop.Session, session_id: u64, stream_id: u64) void {
        const client_id = self.getOrAssignClientId(session.entry) catch return outOfMemory(session);
        self.push(session, .{
            .event_type = .bidi_stream,
            .client_id = client_id,
            .id1 = session_id,
            .extra_id = stream_id,
        });
        // Now, as its data and FIN could come in one event.
        self.holdBack(session, client_id, stream_id);
    }

    pub fn onUniStream(self: *CApiHandler, session: *event_loop.Session, session_id: u64, stream_id: u64) void {
        const client_id = self.getOrAssignClientId(session.entry) catch return outOfMemory(session);
        self.push(session, .{
            .event_type = .uni_stream,
            .client_id = client_id,
            .id1 = session_id,
            .extra_id = stream_id,
        });
        // Now, as its data and FIN could come in one event.
        self.holdBack(session, client_id, stream_id);
    }
};

// ---------------------------------------------------------------------------
// WtServer — top-level struct holding server + handler
// ---------------------------------------------------------------------------

const WtServer = struct {
    server: event_loop.Server(CApiHandler),
    handler: CApiHandler,
    allocator: Allocator,
};

// Error codes returned by C API functions
const ERR_OK: i32 = 0;
const ERR_INVALID_CLIENT: i32 = -1;
const ERR_INVALID_SESSION: i32 = -2;
const ERR_STREAM: i32 = -3;
const ERR_QUEUE_FULL: i32 = -4;
const ERR_TOO_LARGE: i32 = -5;
/// A NULL handle, or NULL where a non-zero length says bytes are.
const ERR_INVALID_ARG: i32 = -6;
/// The session is closed, by either side, or never was: draft-16 §6 allows no
/// new stream or datagram on it, and its streams take no more writes.
const ERR_SESSION_GONE: i32 = -7;
/// The session's request has no such header.
const ERR_NO_HEADER: i32 = -8;

fn sendError(err: anyerror) i32 {
    return if (err == error.SessionGone) ERR_SESSION_GONE else ERR_STREAM;
}
const STREAM_ERROR: u64 = std.math.maxInt(u64);

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

// Every pointer from C is optional: C can pass NULL, and Zig would take a
// non-optional one as a promise that it hasn't.
fn getWtServer(handle: ?*anyopaque) ?*WtServer {
    return @ptrCast(@alignCast(handle orelse return null));
}

fn getEntry(ws: *WtServer, client_id: u64) ?*ConnEntry {
    const client = ws.handler.clients.getPtr(client_id) orelse return null;
    return client.entry;
}

/// Null when NULL stands for a non-zero length.
fn cBytes(ptr: ?[*]const u8, len: u32) ?[]const u8 {
    if (len == 0) return &.{};
    return (ptr orelse return null)[0..len];
}

// ---------------------------------------------------------------------------
// Exported C functions — Server lifecycle
// ---------------------------------------------------------------------------

export fn qz_server_create(
    addr: ?[*:0]const u8,
    port: u16,
    cert: ?[*:0]const u8,
    key: ?[*:0]const u8,
) ?*anyopaque {
    return createServer(std.heap.c_allocator, .{
        .address = std.mem.span(addr orelse return null),
        .port = port,
        .cert_path = std.mem.span(cert orelse return null),
        .key_path = std.mem.span(key orelse return null),
    });
}

fn createServer(allocator: Allocator, config: event_loop.Config) ?*WtServer {
    const ws = allocator.create(WtServer) catch return null;

    ws.handler = .{ .allocator = allocator };
    ws.allocator = allocator;
    ws.server = event_loop.Server(CApiHandler).init(allocator, &ws.handler, config) catch {
        ws.handler.deinit();
        allocator.destroy(ws);
        return null;
    };

    return ws;
}

export fn qz_server_tick(handle: ?*anyopaque) i32 {
    const ws = getWtServer(handle) orelse return -1;
    ws.server.tick() catch return -1;
    // Explicitly drain socket and process connections on every tick.
    // In no_wait mode, kqueue/epoll edge-triggered events can be missed
    // between ticks, so we must poll directly to ensure packets are read.
    ws.server.pollDirect();
    ws.handler.pollWaits();
    return 0;
}

/// Writes the next event into `buf`. Returns its size, 0 when there is none.
///
/// Take them all after each tick. A client with 1 MiB queued is held back
/// until the host has taken half: its streams wait and its datagrams are
/// dropped, and if it goes on opening streams or sessions it is disconnected.
/// The limit falls as the whole queue nears 64 MiB, where new sessions are
/// refused with a 503.
export fn qz_server_poll(handle: ?*anyopaque, buf: ?[*]u8, buf_len: u32) u32 {
    const ws = getWtServer(handle) orelse return 0;
    return ws.handler.poll((buf orelse return 0)[0..buf_len]);
}

export fn qz_server_flush(handle: ?*anyopaque) void {
    const ws = getWtServer(handle) orelse return;
    ws.server.flush();
}

/// The first step of a graceful shutdown: new connections refused, a GOAWAY
/// to every client and a WT_DRAIN_SESSION to every session, nothing closed.
/// End the sessions, wait for `qz_server_is_drained` or a deadline, then
/// `qz_server_stop`. See `Server.drain`.
export fn qz_server_drain(handle: ?*anyopaque) void {
    const ws = getWtServer(handle) orelse return;
    ws.server.drain(.{});
}

/// 1 once `qz_server_drain` has left nothing in flight, else 0.
export fn qz_server_is_drained(handle: ?*anyopaque) i32 {
    const ws = getWtServer(handle) orelse return 0;
    return if (ws.server.isDrained()) 1 else 0;
}

/// Close everything now: every connection gets CONNECTION_CLOSE at once.
export fn qz_server_stop(handle: ?*anyopaque) void {
    const ws = getWtServer(handle) orelse return;
    ws.server.stop();
}

export fn qz_server_destroy(handle: ?*anyopaque) void {
    const ws = getWtServer(handle) orelse return;
    ws.server.deinit();
    ws.handler.deinit();
    ws.allocator.destroy(ws);
}

export fn qz_server_connection_count(handle: ?*anyopaque) u32 {
    const ws = getWtServer(handle) orelse return 0;
    return @intCast(ws.handler.clients.count());
}

export fn qz_is_client_connected(handle: ?*anyopaque, client_id: u64) i32 {
    const ws = getWtServer(handle) orelse return 0;
    const entry = getEntry(ws, client_id) orelse return 0;
    return if (entry.conn.isClosed()) 0 else 1;
}

// ---------------------------------------------------------------------------
// Exported C functions — Session management
// ---------------------------------------------------------------------------

/// Accept a session asked for. A page of any site can ask for one, and the
/// server doesn't look at which: a host that isn't open to all of them has to,
/// by the `origin` that `qz_session_header` gives, and refuse the others with
/// a 403 (draft-16 §3.2).
export fn qz_session_accept(handle: ?*anyopaque, client_id: u64, session_id: u64) i32 {
    const ws = getWtServer(handle) orelse return ERR_INVALID_ARG;
    const entry = getEntry(ws, client_id) orelse return ERR_INVALID_CLIENT;
    var session = event_loop.Session{ .entry = entry };
    session.acceptSession(session_id) catch return ERR_INVALID_SESSION;
    ws.handler.forgetRequest(client_id, session_id);
    return ERR_OK;
}

/// Writes the value of a header of a session's request into `buf`, for as long
/// as the session is unanswered, and returns its length. ERR_NO_HEADER says that
/// the client sent no such header, as one that isn't a browser may leave
/// `origin` out. No other error says that: ERR_TOO_LARGE is for a value `buf`
/// can't hold, ERR_INVALID_SESSION for a session that is answered or over.
///
/// `name` may be in any case, and `:authority`, `:path` or `:scheme`. A header
/// the client repeated is one value here, joined by ", ", or "; " for `cookie`.
export fn qz_session_header(
    handle: ?*anyopaque,
    client_id: u64,
    session_id: u64,
    name: ?[*]const u8,
    name_len: u32,
    buf: ?[*]u8,
    buf_len: u32,
) i32 {
    const ws = getWtServer(handle) orelse return ERR_INVALID_ARG;
    const wanted = cBytes(name, name_len) orelse return ERR_INVALID_ARG;
    if (buf == null and buf_len > 0) return ERR_INVALID_ARG;
    if (getEntry(ws, client_id) == null) return ERR_INVALID_CLIENT;
    const headers = ws.handler.requests.get(.{ .client_id = client_id, .session_id = session_id }) orelse return ERR_INVALID_SESSION;

    const joint = if (std.ascii.eqlIgnoreCase(wanted, "cookie")) "; " else ", "; // RFC 9114 §4.2.1, RFC 9110 §5.3
    var out: std.Io.Writer = .fixed(if (buf) |b| b[0..buf_len] else &.{});
    var found = false;
    var parts = std.mem.splitScalar(u8, headers, 0);
    while (parts.next()) |header| {
        const value = parts.next() orelse break;
        if (!std.ascii.eqlIgnoreCase(header, wanted)) continue;
        out.print("{s}{s}", .{ if (found) joint else "", value }) catch return ERR_TOO_LARGE;
        found = true;
    }
    return if (found) @intCast(out.end) else ERR_NO_HEADER;
}

/// Refuse a session not yet accepted with an HTTP status (300–599).
export fn qz_session_reject(handle: ?*anyopaque, client_id: u64, session_id: u64, status: u16) i32 {
    const ws = getWtServer(handle) orelse return ERR_INVALID_ARG;
    const entry = getEntry(ws, client_id) orelse return ERR_INVALID_CLIENT;
    var session = event_loop.Session{ .entry = entry };
    const answer = session.rejectSession(session_id, status);
    answer catch |err| if (err == error.InvalidStatus) return ERR_INVALID_ARG;
    ws.handler.forgetRequest(client_id, session_id); // over, even if the answer failed
    answer catch return ERR_INVALID_SESSION;
    return ERR_OK;
}

export fn qz_session_close(handle: ?*anyopaque, client_id: u64, session_id: u64) void {
    const ws = getWtServer(handle) orelse return;
    const entry = getEntry(ws, client_id) orelse return;
    var session = event_loop.Session{ .entry = entry };
    session.closeSession(session_id);
    ws.handler.forgetRequest(client_id, session_id);
}

/// Ask the client to wind one session down (WT_DRAIN_SESSION), closing
/// nothing.
export fn qz_session_drain(handle: ?*anyopaque, client_id: u64, session_id: u64) i32 {
    const ws = getWtServer(handle) orelse return ERR_INVALID_ARG;
    const entry = getEntry(ws, client_id) orelse return ERR_INVALID_CLIENT;
    var session = event_loop.Session{ .entry = entry };
    session.drainSession(session_id) catch return ERR_INVALID_SESSION;
    return ERR_OK;
}

/// `qz_server_drain` for one client's connection: a GOAWAY, and a
/// WT_DRAIN_SESSION on each of its sessions.
export fn qz_client_drain(handle: ?*anyopaque, client_id: u64) i32 {
    const ws = getWtServer(handle) orelse return ERR_INVALID_ARG;
    const entry = getEntry(ws, client_id) orelse return ERR_INVALID_CLIENT;
    var session = event_loop.Session{ .entry = entry };
    session.drainConnection();
    return ERR_OK;
}

/// Close one client's connection, whatever is open on it: one that takes
/// nothing of what it is sent, say. `err_code` is HTTP/3's (RFC 9114 §8.1),
/// 0x100 for no error. SESSION_CLOSED follows for each of its sessions, then
/// CLIENT_DISCONNECTED; before them may come what it had already sent.
export fn qz_client_close(handle: ?*anyopaque, client_id: u64, err_code: u64) i32 {
    const ws = getWtServer(handle) orelse return ERR_INVALID_ARG;
    const entry = getEntry(ws, client_id) orelse return ERR_INVALID_CLIENT;
    entry.conn.close(err_code, "");
    entry.wake();
    return ERR_OK;
}

export fn qz_session_close_error(
    handle: ?*anyopaque,
    client_id: u64,
    session_id: u64,
    err_code: u32,
    reason: ?[*]const u8,
    reason_len: u32,
) i32 {
    const ws = getWtServer(handle) orelse return ERR_INVALID_ARG;
    const bytes = cBytes(reason, reason_len) orelse return ERR_INVALID_ARG;
    const entry = getEntry(ws, client_id) orelse return ERR_INVALID_CLIENT;
    var session = event_loop.Session{ .entry = entry };
    defer ws.handler.forgetRequest(client_id, session_id);
    session.closeSessionWithError(session_id, err_code, bytes) catch return ERR_INVALID_SESSION;
    return ERR_OK;
}

// ---------------------------------------------------------------------------
// Exported C functions — Streams
// ---------------------------------------------------------------------------

export fn qz_stream_open_bidi(handle: ?*anyopaque, client_id: u64, session_id: u64) u64 {
    const ws = getWtServer(handle) orelse return STREAM_ERROR;
    const entry = getEntry(ws, client_id) orelse return STREAM_ERROR;
    var session = event_loop.Session{ .entry = entry };
    const stream_id = session.openBidiStream(session_id, null) catch return STREAM_ERROR;
    if (ws.handler.isHeld(client_id)) session.pauseStream(stream_id) catch {};
    return stream_id;
}

export fn qz_stream_open_uni(handle: ?*anyopaque, client_id: u64, session_id: u64) u64 {
    const ws = getWtServer(handle) orelse return STREAM_ERROR;
    const entry = getEntry(ws, client_id) orelse return STREAM_ERROR;
    var session = event_loop.Session{ .entry = entry };
    return session.openUniStream(session_id, null) catch return STREAM_ERROR;
}

/// Write to a stream. All of it is taken, and kept until the client takes it:
/// a host that sends more than a few messages has to ask `qz_stream_writable`
/// before each write, or a client that stops reading costs it the memory for
/// everything it writes. ERR_STREAM, with nothing taken, also means that the
/// client's WebTransport credit is short of `len`.
export fn qz_stream_send(
    handle: ?*anyopaque,
    client_id: u64,
    stream_id: u64,
    data: ?[*]const u8,
    len: u32,
) i32 {
    const ws = getWtServer(handle) orelse return ERR_INVALID_ARG;
    const bytes = cBytes(data, len) orelse return ERR_INVALID_ARG;
    const entry = getEntry(ws, client_id) orelse return ERR_INVALID_CLIENT;
    var session = event_loop.Session{ .entry = entry };
    session.sendStreamData(stream_id, bytes) catch |err| return sendError(err);
    return ERR_OK;
}

/// Whether a stream has room for `len` bytes: fewer than that are waiting to
/// be sent on it, and the client's WebTransport credit covers them. 1 when it
/// has. 0 when not, and one STREAM_WRITABLE comes once it has, for the `len`
/// asked for last. Negative for a stream that takes no more. No event comes for
/// one that ends first, nor for more than the client ever gives credit for.
export fn qz_stream_writable(handle: ?*anyopaque, client_id: u64, stream_id: u64, len: u32) i32 {
    const ws = getWtServer(handle) orelse return ERR_INVALID_ARG;
    const client = ws.handler.clients.getPtr(client_id) orelse return ERR_INVALID_CLIENT;
    const room = CApiHandler.hasStreamRoom(client.entry, stream_id, @max(len, 1)) catch |err| return sendError(err);
    if (room) {
        _ = client.waits.swapRemove(stream_id);
        return 1;
    }
    client.waits.put(ws.handler.allocator, stream_id, @max(len, 1)) catch return ERR_STREAM;
    return 0;
}

/// Bytes written to a stream that are not sent yet, whether the client takes
/// no more or the network is slow. Negative (ERR_*) for one we don't send on.
export fn qz_stream_buffered(handle: ?*anyopaque, client_id: u64, stream_id: u64) i64 {
    const ws = getWtServer(handle) orelse return ERR_INVALID_ARG;
    const entry = getEntry(ws, client_id) orelse return ERR_INVALID_CLIENT;
    const session = event_loop.Session{ .entry = entry };
    return @intCast(session.streamBufferedBytes(stream_id) orelse return ERR_STREAM);
}

export fn qz_stream_close(handle: ?*anyopaque, client_id: u64, stream_id: u64) void {
    const ws = getWtServer(handle) orelse return;
    const entry = getEntry(ws, client_id) orelse return;
    var session = event_loop.Session{ .entry = entry };
    session.closeStream(stream_id);
}

export fn qz_stream_reset(handle: ?*anyopaque, client_id: u64, stream_id: u64, err: u32) void {
    const ws = getWtServer(handle) orelse return;
    const entry = getEntry(ws, client_id) orelse return;
    var session = event_loop.Session{ .entry = entry };
    session.resetStream(stream_id, err);
}

// ---------------------------------------------------------------------------
// Exported C functions — Datagrams
// ---------------------------------------------------------------------------

export fn qz_datagram_send(
    handle: ?*anyopaque,
    client_id: u64,
    session_id: u64,
    data: ?[*]const u8,
    len: u32,
) i32 {
    const ws = getWtServer(handle) orelse return ERR_INVALID_ARG;
    const bytes = cBytes(data, len) orelse return ERR_INVALID_ARG;
    const entry = getEntry(ws, client_id) orelse return ERR_INVALID_CLIENT;
    var session = event_loop.Session{ .entry = entry };
    if (session.isDatagramSendQueueFull()) return ERR_QUEUE_FULL;
    if (session.maxDatagramPayloadSize(session_id)) |max| {
        if (len > max) return ERR_TOO_LARGE;
    }
    session.sendDatagram(session_id, bytes) catch |err| return sendError(err);
    return ERR_OK;
}

export fn qz_datagram_max_size(handle: ?*anyopaque, client_id: u64, session_id: u64) u32 {
    const ws = getWtServer(handle) orelse return 0;
    const entry = getEntry(ws, client_id) orelse return 0;
    const session = event_loop.Session{ .entry = entry };
    return @intCast(session.maxDatagramPayloadSize(session_id) orelse 0);
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

const testing = std.testing;

/// A connection with just enough WebTransport state to pause its streams.
const TestPeer = struct {
    h3: quic.h3.H3Connection = undefined,
    wt: quic.webtransport.WebTransportConnection = undefined,
    entry: ConnEntry = undefined,

    fn init(self: *TestPeer) void {
        self.wt = .init(testing.allocator, &self.h3, undefined, true);
        self.entry = .{ .conn = undefined, .wt_conn = &self.wt };
    }

    fn deinit(self: *TestPeer) void {
        self.wt.deinit();
    }

    fn session(self: *TestPeer) event_loop.Session {
        return .{ .entry = &self.entry };
    }
};

/// A client whose sessions are on a real connection, which puts nothing on the
/// wire.
const TestClient = struct {
    conn: *quic.connection.Connection,
    h3: quic.h3.H3Connection,
    wt: quic.webtransport.WebTransportConnection,
    entry: ConnEntry,

    /// With session 0, in `state`.
    fn init(self: *TestClient, state: quic.webtransport.SessionState) !void {
        const Connection = quic.connection.Connection;
        const cid: [20]u8 = @splat(1);
        self.conn = try testing.allocator.create(Connection);
        self.conn.* = .{
            .allocator = testing.allocator,
            .is_server = true,
            .dcid = cid,
            .dcid_len = 8,
            .scid = cid,
            .scid_len = 8,
            .version = 1,
            .pkt_handler = .init(testing.allocator),
            .conn_flow_ctrl = .init(1 << 20, 6 << 20),
            .streams = .init(testing.allocator, true),
            .crypto_streams = .init(testing.allocator),
            .packer = .init(testing.allocator, true, cid[0..8], cid[0..8], 1),
        };
        self.conn.streams.setMaxStreams(100, 100);
        self.conn.streams.setMaxIncomingStreams(100, 100);
        self.h3 = .init(testing.allocator, self.conn, true);
        self.wt = .init(testing.allocator, &self.h3, self.conn, true);
        self.entry = .{ .conn = self.conn, .wt_conn = &self.wt, .h3_conn = &self.h3 };
        try self.open(0, state);
    }

    fn deinit(self: *TestClient) void {
        self.wt.deinit();
        self.h3.deinit();
        self.conn.deinit();
        testing.allocator.destroy(self.conn);
    }

    /// Session `id`, on the CONNECT stream of that id.
    fn open(self: *TestClient, id: u64, state: quic.webtransport.SessionState) !void {
        _ = try self.conn.streams.getOrCreateStream(id);
        for (&self.wt.sessions) |*s| {
            if (s.occupied) continue;
            s.occupied = true;
            s.session_id = id;
            s.state = state;
            return;
        }
        return error.TooManySessions;
    }

    fn session(self: *TestClient) event_loop.Session {
        return .{ .entry = &self.entry };
    }

    /// The end of its connection, as the event loop reports it.
    fn leave(self: *TestClient, h: *CApiHandler) void {
        var s = self.session();
        while (self.wt.nextLostSession()) |ev| {
            const c = ev.session_closed;
            h.onSessionClosed(&s, c.session_id, c.error_code, c.reason, c.abrupt);
        }
        h.onConnectionClosed(&s);
    }

    /// The session is over, and its CONNECT was answered.
    fn refused(self: *TestClient, id: u64) bool {
        return self.wt.getSession(id) == null and self.conn.streams.getStream(id).?.send.fin_queued;
    }
};

/// A server whose handler the tests drive directly; only polling touches it.
fn testServer(ws: *WtServer) void {
    ws.handler = .{ .allocator = testing.allocator };
    ws.allocator = testing.allocator;
}

fn queuedBytes(h: *const CApiHandler) usize {
    var n: usize = 0;
    var it = h.event_queue.iterator();
    while (it.next()) |ev| n += if (ev.data) |d| d.len else 0;
    return n;
}

/// What the queue takes at least: a slot an event, and its payload.
fn queueSize(h: *const CApiHandler) usize {
    return queuedBytes(h) + h.event_queue.len * @sizeOf(QueuedEvent);
}

test "c_api: a peer the host isn't keeping up with is held back, not queued" {
    // Stream data was copied and its credit returned at once, so a peer
    // grew the queue for as long as the host didn't poll.
    var ws: WtServer = undefined;
    testServer(&ws);
    const h = &ws.handler;
    defer h.deinit();
    var p: TestPeer = .{};
    p.init();
    defer p.deinit();
    var s = p.session();

    const chunk: [16 * 1024]u8 = @splat('d');
    for (0..256) |_| {
        if (p.wt.isStreamPaused(4)) break;
        h.onStreamData(&s, 4, &chunk, false);
        h.onDatagram(&s, 0, &chunk);
    }
    try testing.expect(p.wt.isStreamPaused(4));
    try testing.expect(queuedBytes(h) <= max_client_backlog + 2 * chunk.len);
    // A stream that would bring all of its data and FIN at once is held
    // back before any of it is taken.
    h.onBidiStream(&s, 0, 8);
    try testing.expect(p.wt.isStreamPaused(8));

    // Drained by the host, the stream goes again.
    var buf: [64 * 1024]u8 = undefined;
    while (h.backlogOf(1) > max_client_backlog / 2) try testing.expect(qz_server_poll(&ws, &buf, buf.len) > 0);
    try testing.expect(!p.wt.isStreamPaused(4));
    try testing.expect(!p.wt.isStreamPaused(8));
}

test "c_api: an event counts against its client's limit without a payload too" {
    var ws: WtServer = undefined;
    testServer(&ws);
    const h = &ws.handler;
    defer h.deinit();
    var p: TestPeer = .{};
    p.init();
    defer p.deinit();
    var s = p.session();

    for (0..100_000) |_| h.onDatagram(&s, 0, "");
    try testing.expect(h.event_queue.len > 5000);
    try testing.expect(queueSize(h) <= max_client_backlog);
}

test "c_api: no stream of a client that is held back brings more" {
    var ws: WtServer = undefined;
    testServer(&ws);
    const h = &ws.handler;
    defer h.deinit();
    var p: TestPeer = .{};
    p.init();
    defer p.deinit();
    var s = p.session();

    const chunk: [32 * 1024]u8 = @splat('d');
    for (0..200) |i| try p.wt.wt_uni_streams.put(2 + 4 * i, 0);
    for (0..200) |i| {
        if (!p.wt.isStreamPaused(2 + 4 * i)) h.onStreamData(&s, 2 + 4 * i, &chunk, false);
    }
    try testing.expect(queueSize(h) <= max_client_backlog + 2 * chunk.len);

    var buf: [64 * 1024]u8 = undefined;
    while (qz_server_poll(&ws, &buf, buf.len) > 0) {}
    for (0..200) |i| try testing.expect(!p.wt.isStreamPaused(2 + 4 * i));
}

test "c_api: the queue has a limit of its own, for clients that have left too" {
    var ws: WtServer = undefined;
    testServer(&ws);
    const h = &ws.handler;
    defer h.deinit();

    const chunk: [64 * 1024]u8 = @splat('d');
    for (0..150) |_| {
        var p: TestPeer = .{};
        p.init();
        defer p.deinit();
        var s = p.session();
        h.onConnectRequest(&s, 0, "/", &.{});
        for (0..32) |_| h.onDatagram(&s, 0, &chunk);
        h.onConnectionClosed(&s);
    }
    try testing.expect(queueSize(h) <= max_backlog);

    var buf: [128 * 1024]u8 = undefined;
    while (qz_server_poll(&ws, &buf, buf.len) > 0) {}
    try testing.expectEqual(@as(usize, 0), h.queued);
}

test "c_api: a client with little queued has room while others fill the queue" {
    var ws: WtServer = undefined;
    testServer(&ws);
    const h = &ws.handler;
    defer h.deinit();
    const peers = try testing.allocator.alloc(TestPeer, 81);
    defer testing.allocator.free(peers);
    for (peers) |*p| p.init();
    defer for (peers) |*p| p.deinit();

    const chunk: [16 * 1024]u8 = @splat('d');
    for (peers[1..]) |*p| {
        var s = p.session();
        for (0..100) |_| h.onDatagram(&s, 0, &chunk);
    }
    var s = peers[0].session();
    h.onDatagram(&s, 0, "hello");
    h.onStreamData(&s, 4, &chunk, false);
    try testing.expectEqual(2 * event_cost + 5 + chunk.len, h.backlogOf(h.entry_to_client.get(&peers[0].entry).?));
    try testing.expect(!peers[0].wt.isStreamPaused(4));
}

test "c_api: a session there is no memory to announce is refused" {
    var allocations: usize = 0;
    while (true) : (allocations += 1) {
        var ws: WtServer = undefined;
        testServer(&ws);
        const h = &ws.handler;
        defer h.deinit();
        var c: TestClient = undefined;
        try c.init(.connecting);
        defer c.deinit();
        var s = c.session();

        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = allocations });
        h.allocator = failing.allocator();
        h.onConnectRequest(&s, 0, "/", &.{.{ .name = "origin", .value = "https://example.com" }});
        h.allocator = testing.allocator;

        if (!failing.has_induced_failure) break;
        try testing.expect(c.refused(0));
        // The host hears nothing of it, nor of a client it doesn't know yet.
        try testing.expectEqual(@as(usize, 0), h.event_queue.len);
        try testing.expectEqual(@as(?u64, null), h.entry_to_client.get(&c.entry));
        try testing.expectEqual(@as(u32, 0), qz_server_connection_count(&ws));
    }
    try testing.expect(allocations > 5);
}

test "c_api: a client whose event there is no memory for is cut off, and the host told" {
    var allocations: usize = 0;
    while (true) : (allocations += 1) {
        var ws: WtServer = undefined;
        testServer(&ws);
        const h = &ws.handler;
        defer h.deinit();
        var c: TestClient = undefined;
        try c.init(.active);
        defer c.deinit();
        for (1..quic.webtransport.MAX_SESSIONS) |i| try c.open(4 * i, .active);
        var s = c.session();
        for (0..quic.webtransport.MAX_SESSIONS) |i| h.onConnectRequest(&s, 4 * i, "/", &.{});

        // Bytes that count up, and then no memory for good.
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = allocations });
        h.allocator = failing.allocator();
        var sent: u8 = 0;
        while (sent < 200 and !c.h3.failed) : (sent += 1) h.onStreamData(&s, 2, &.{sent}, false);
        c.leave(h);
        h.allocator = testing.allocator;
        try testing.expectEqual(failing.has_induced_failure, c.h3.failed);

        // The host gets all that came before, then each session's end and the client's.
        var buf: [64]u8 = undefined;
        var got: u8 = 0;
        var closed: u64 = 0;
        while (qz_server_poll(&ws, &buf, buf.len) > 0) switch (@as(EventType, @fromBackingInt(@intCast(buf[0])))) {
            .stream_data => {
                try testing.expectEqual(got, buf[HEADER_SIZE + 8]);
                got += 1;
            },
            .session_closed => closed += 1,
            .client_disconnected => break,
            else => {},
        } else return error.NeverToldOfTheEnd;
        try testing.expectEqual(quic.webtransport.MAX_SESSIONS, closed);
        try testing.expectEqual(sent - @intFromBool(c.h3.failed), got);
        if (!failing.has_induced_failure) break;
    }
    try testing.expect(allocations > 200);
}

test "c_api: a datagram there is no memory for is dropped, and nothing else" {
    var ws: WtServer = undefined;
    testServer(&ws);
    const h = &ws.handler;
    defer h.deinit();
    var c: TestClient = undefined;
    try c.init(.active);
    defer c.deinit();
    var s = c.session();
    h.onConnectRequest(&s, 0, "/", &.{});

    // Without a slot for it, then without room for its payload.
    for (1..3) |queued| {
        var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0 });
        h.allocator = failing.allocator();
        h.onDatagram(&s, 0, "lost");
        h.allocator = testing.allocator;
        try testing.expect(failing.has_induced_failure);
        try testing.expect(!c.h3.failed);
        try testing.expectEqual(queued, h.event_queue.len);
        h.onDatagram(&s, 0, "kept");
    }
}

test "c_api: an event too big for the host's buffer doesn't stall the queue" {
    // It stayed at the head, and poll's 0 reads as "no events", for good.
    var ws: WtServer = undefined;
    testServer(&ws);
    const h = &ws.handler;
    defer h.deinit();
    var p: TestPeer = .{};
    p.init();
    defer p.deinit();
    var s = p.session();

    const big: [10 * 1024]u8 = @splat('b');
    h.onConnectRequest(&s, 0, &big, &.{});
    h.onDatagram(&s, 0, &big);
    h.onStreamData(&s, 4, &big, true);
    h.onSessionClosed(&s, 0, 7, big[0..1024], false);

    var buf: [4096]u8 = undefined;
    var got: usize = 0;
    var fin = false;
    while (true) {
        const n = qz_server_poll(&ws, &buf, buf.len);
        try testing.expect(n > 0);
        const len = std.mem.readInt(u32, buf[4..8], .little);
        switch (@as(EventType, @fromBackingInt(@intCast(buf[0])))) {
            .stream_data => {
                try testing.expect(!fin);
                try testing.expectEqual(n, HEADER_SIZE + 8 + len);
                got += len;
                fin = buf[1] & 1 != 0;
            },
            .session_closed => break,
            // A path can't be cut short, nor a datagram: both are dropped.
            else => return error.TestUnexpectedResult,
        }
    }
    try testing.expectEqual(big.len, got);
    try testing.expect(fin);
    try testing.expectEqual(@as(usize, 0), h.event_queue.len);
}

test "c_api: an abrupt end is flagged, and a client's sessions all close before it disconnects" {
    var ws: WtServer = undefined;
    testServer(&ws);
    const h = &ws.handler;
    defer h.deinit();
    var p: TestPeer = .{};
    p.init();
    defer p.deinit();
    var s = p.session();

    h.onSessionClosed(&s, 0, 9, "bye", false);
    h.onSessionClosed(&s, 4, 0, "", true);
    try testing.expectEqual(@as(u32, 1), qz_server_connection_count(&ws)); // the connection lives on
    h.onConnectionClosed(&s);
    try testing.expectEqual(@as(u32, 0), qz_server_connection_count(&ws));

    var buf: [256]u8 = undefined;
    const want = [_]struct { t: EventType, flags: u8, id: u64 }{
        .{ .t = .session_closed, .flags = 0, .id = 0 },
        .{ .t = .session_closed, .flags = 1, .id = 4 },
        .{ .t = .client_disconnected, .flags = 0, .id = 0 },
    };
    for (want) |w| {
        try testing.expect(qz_server_poll(&ws, &buf, buf.len) > 0);
        try testing.expectEqual(w.t, @as(EventType, @fromBackingInt(buf[0])));
        try testing.expectEqual(w.flags, buf[1]);
        try testing.expectEqual(@as(u64, 1), std.mem.readInt(u64, buf[8..16], .little));
        try testing.expectEqual(w.id, std.mem.readInt(u64, buf[16..24], .little));
    }
    try testing.expectEqual(@as(u32, 0), qz_server_poll(&ws, &buf, buf.len));
}

test "c_api: an event fills the size that was checked against the buffer" {
    for (std.enums.values(EventType)) |t| {
        const ev: QueuedEvent = .{ .event_type = t };
        var buf: [64]u8 = undefined;
        try testing.expectEqual(ev.totalSize(), ev.serialize(buf[0..ev.totalSize()], 0));
    }
}

test "c_api: an event about a stream names its session" {
    var ws: WtServer = undefined;
    testServer(&ws);
    const h = &ws.handler;
    defer h.deinit();
    var c: TestClient = undefined;
    try c.init(.active);
    defer c.deinit();
    try c.open(4, .active);
    var s = c.session();

    h.onStreamData(&s, 2, "stray", false);
    const id = qz_stream_open_uni(&ws, 1, 4);
    h.onStreamData(&s, id, "hello", false);
    try testing.expectEqual(@as(i32, 0), qz_stream_writable(&ws, 1, id, 1));
    const send = c.conn.streams.getSendStream(id).?;
    send.send_offset = send.write_offset;
    c.conn.total_packets_sent += 1;
    h.pollWaits();
    h.onStreamReset(&s, 4, id, 7);
    h.onStopSending(&s, 4, id, 7);

    var buf: [64]u8 = undefined;
    for ([_]struct { EventType, u64, u64 }{
        .{ .stream_data, 2, 0 },
        .{ .stream_data, id, 4 },
        .{ .stream_writable, id, 4 },
        .{ .stream_reset, id, 4 },
        .{ .stop_sending, id, 4 },
    }) |want| {
        const ev: HostEvent = .read(buf[0..qz_server_poll(&ws, &buf, buf.len)]);
        try testing.expectEqual(want, .{ ev.kind, ev.id, std.mem.readInt(u64, ev.rest[0..8], .little) });
    }
}

test "c_api: a send on a closed session says so" {
    try testing.expectEqual(ERR_SESSION_GONE, sendError(error.SessionGone));
    try testing.expectEqual(ERR_STREAM, sendError(error.StreamNotFound));
    try testing.expectEqual(ERR_STREAM, sendError(error.StreamFinished));
}

test "c_api: NULL from C is refused, not dereferenced" {
    try testing.expectEqual(@as(?*anyopaque, null), qz_server_create(null, 4433, null, null));
    try testing.expectEqual(@as(i32, -1), qz_server_tick(null));
    try testing.expectEqual(@as(u32, 0), qz_server_poll(null, null, 64));
    qz_server_flush(null);
    qz_server_drain(null);
    try testing.expectEqual(@as(i32, 0), qz_server_is_drained(null));
    try testing.expectEqual(ERR_INVALID_ARG, qz_session_drain(null, 1, 0));
    try testing.expectEqual(ERR_INVALID_ARG, qz_client_drain(null, 1));
    try testing.expectEqual(ERR_INVALID_ARG, qz_client_close(null, 1, 0x100));
    try testing.expectEqual(ERR_INVALID_ARG, qz_stream_writable(null, 1, 0, 1));
    try testing.expectEqual(@as(i64, ERR_INVALID_ARG), qz_stream_buffered(null, 1, 0));
    qz_server_stop(null);
    qz_server_destroy(null);
    try testing.expectEqual(@as(u32, 0), qz_server_connection_count(null));
    try testing.expectEqual(@as(i32, 0), qz_is_client_connected(null, 1));
    try testing.expectEqual(ERR_INVALID_ARG, qz_session_accept(null, 1, 0));
    try testing.expectEqual(ERR_INVALID_ARG, qz_session_reject(null, 1, 0, 409));
    try testing.expectEqual(ERR_INVALID_ARG, qz_session_header(null, 1, 0, null, 0, null, 0));
    qz_session_close(null, 1, 0);
    try testing.expectEqual(STREAM_ERROR, qz_stream_open_bidi(null, 1, 0));
    try testing.expectEqual(STREAM_ERROR, qz_stream_open_uni(null, 1, 0));
    qz_stream_close(null, 1, 0);
    qz_stream_reset(null, 1, 0, 0);
    try testing.expectEqual(@as(u32, 0), qz_datagram_max_size(null, 1, 0));

    // A live handle, with NULL where bytes should be.
    var ws: WtServer = undefined;
    testServer(&ws);
    defer ws.handler.deinit();
    var p: TestPeer = .{};
    p.init();
    defer p.deinit();
    var s = p.session();
    ws.handler.onSessionReady(&s, 0);
    try testing.expectEqual(@as(u32, 0), qz_server_poll(&ws, null, 64));
    try testing.expectEqual(ERR_INVALID_ARG, qz_stream_send(&ws, 1, 0, null, 5));
    try testing.expectEqual(ERR_INVALID_ARG, qz_datagram_send(&ws, 1, 0, null, 5));
    try testing.expectEqual(ERR_INVALID_ARG, qz_session_close_error(&ws, 1, 0, 0, null, 5));
    var buf: [5]u8 = undefined;
    try testing.expectEqual(ERR_INVALID_ARG, qz_session_header(&ws, 1, 0, null, 5, &buf, buf.len));
    try testing.expectEqual(ERR_INVALID_ARG, qz_session_header(&ws, 1, 0, "origin", 6, null, 5));
}

/// A browser's side of a session with the C API's server.
const ShutdownClient = struct {
    pub const protocol: event_loop.Protocol = .webtransport;
    session_id: ?u64 = null,
    drainings: u32 = 0,
    closed: u32 = 0,
    /// The status its session was refused with.
    refused: u16 = 0,
    /// It reads nothing of the streams the host opens.
    stalled: bool = false,
    /// The last of those.
    opened: u64 = 0,

    pub fn onSessionReady(self: *ShutdownClient, _: *event_loop.ClientSession, session_id: u64) void {
        self.session_id = session_id;
    }
    pub fn onSessionRejected(self: *ShutdownClient, _: *event_loop.ClientSession, _: u64, status: []const u8) void {
        self.refused = std.fmt.parseInt(u16, status, 10) catch 1;
    }
    pub fn onUniStream(self: *ShutdownClient, session: *event_loop.ClientSession, _: u64, stream_id: u64) void {
        self.opened = stream_id;
        if (self.stalled) session.pauseStream(stream_id) catch unreachable;
    }
    pub fn onStreamData(_: *ShutdownClient, _: *event_loop.ClientSession, _: u64, _: []const u8, _: bool) void {}
    pub fn onSessionDraining(self: *ShutdownClient, _: *event_loop.ClientSession, _: u64) void {
        self.drainings += 1;
    }
    pub fn onSessionClosed(self: *ShutdownClient, _: *event_loop.ClientSession, _: u64, _: u32, _: []const u8) void {
        self.closed += 1;
    }

    fn ready(self: *ShutdownClient) bool {
        return self.session_id != null;
    }
    fn toldToDrain(self: *ShutdownClient) bool {
        return self.drainings > 0;
    }
    fn sessionOver(self: *ShutdownClient) bool {
        return self.closed > 0;
    }
};

/// A generated key, offered as a raw public key: the client skips verification.
fn testTlsConfig() quic.tls13.TlsConfig {
    const S = struct {
        var secret_key: [32]u8 = undefined;
        var public_key: [65]u8 = undefined;
        var cert_chain: [1][]const u8 = undefined;
        var alpn: [1][]const u8 = .{"h3"};
        var ticket_key: [16]u8 = undefined;
    };
    const kp = std.crypto.sign.ecdsa.EcdsaP256Sha256.KeyPair.generate(std.testing.io);
    S.secret_key = kp.secret_key.toBytes();
    S.public_key = kp.public_key.toUncompressedSec1();
    S.cert_chain = .{&S.public_key};
    quic.sys.randomBytes(&S.ticket_key);
    return .{ .cert_chain_der = &S.cert_chain, .private_key_bytes = &S.secret_key, .alpn = &S.alpn, .ticket_key = S.ticket_key };
}

/// What a C host does each frame: tick, then take every event, accepting
/// each session asked for. The client runs between frames.
fn hostUntil(ws: *WtServer, client: anytype, ch: *ShutdownClient, comptime done: fn (*ShutdownClient) bool, timeout_ms: i64) !void {
    const deadline = quic.sys.nanoTimestamp() + timeout_ms * std.time.ns_per_ms;
    var buf: [4096]u8 = undefined;
    while (!done(ch)) {
        if (quic.sys.nanoTimestamp() > deadline) return error.Timeout;
        try testing.expectEqual(@as(i32, 0), qz_server_tick(ws));
        while (qz_server_poll(ws, &buf, buf.len) > 0) {
            if (buf[0] != @backingInt(EventType.connect_request)) continue;
            const client_id = std.mem.readInt(u64, buf[8..16], .little);
            const session_id = std.mem.readInt(u64, buf[16..24], .little);
            try testing.expectEqual(ERR_OK, qz_session_accept(ws, client_id, session_id));
        }
        try client.tick();
        quic.sys.sleepNs(50 * std.time.ns_per_us);
    }
}

test "c_api: drain, is_drained and stop take a host's server down gracefully" {
    const ws = createServer(testing.allocator, .{ .port = 29551, .tls_config = testTlsConfig() }) orelse return error.TestUnexpectedResult;
    defer qz_server_destroy(ws);
    var ch = ShutdownClient{};
    var client = try event_loop.Client(ShutdownClient).init(testing.allocator, &ch, .{ .port = 29551, .skip_cert_verify = true });
    defer client.deinit();
    client.start();
    try hostUntil(ws, &client, &ch, ShutdownClient.ready, 10_000);

    qz_server_drain(ws);
    try hostUntil(ws, &client, &ch, ShutdownClient.toldToDrain, 3000);
    try testing.expectEqual(@as(i32, 0), qz_server_is_drained(ws)); // the session is still open
    try testing.expectEqual(@as(u32, 1), qz_server_connection_count(ws));

    // The host's deadline passes with the session open: stop() closes it at once.
    qz_server_stop(ws);
    try testing.expectEqual(@as(i32, 1), qz_server_is_drained(ws));
    try hostUntil(ws, &client, &ch, ShutdownClient.sessionOver, 3000);
    try testing.expect(client.conn.state != .connected);
}

/// An event as the host reads it.
const HostEvent = struct {
    kind: EventType,
    flags: u8,
    client: u64,
    id: u64,
    /// The extended fields, then the payload.
    rest: []const u8,

    fn read(bytes: []const u8) HostEvent {
        return .{
            .kind = @fromBackingInt(@intCast(bytes[0])),
            .flags = bytes[1],
            .client = std.mem.readInt(u64, bytes[8..16], .little),
            .id = std.mem.readInt(u64, bytes[16..24], .little),
            .rest = bytes[HEADER_SIZE..],
        };
    }
};

/// A host and a browser on the loopback, which take turns.
const Loopback = struct {
    ws: *WtServer,
    client: event_loop.Client(ShutdownClient),
    ch: ShutdownClient,
    buf: [64 * 1024]u8,

    fn init(self: *Loopback, port: u16) !void {
        return self.initWith(port, .{});
    }

    fn initWith(self: *Loopback, port: u16, client: event_loop.ClientConfig) !void {
        self.ch = .{};
        self.ws = createServer(testing.allocator, .{ .port = port, .tls_config = testTlsConfig() }) orelse return error.TestUnexpectedResult;
        errdefer qz_server_destroy(self.ws);
        var config = client;
        config.port = port;
        config.skip_cert_verify = true;
        self.client = try .init(testing.allocator, &self.ch, config);
        self.client.start();
    }

    fn deinit(self: *Loopback) void {
        self.client.deinit();
        qz_server_destroy(self.ws);
    }

    fn tick(self: *Loopback) !void {
        try testing.expectEqual(@as(i32, 0), qz_server_tick(self.ws));
        try self.client.tick();
        quic.sys.sleepNs(50 * std.time.ns_per_us);
    }

    /// Accepts the session asked for. Returns its id.
    fn open(self: *Loopback) !u64 {
        const asked = try self.next(.connect_request);
        try testing.expectEqual(ERR_OK, qz_session_accept(self.ws, asked.client, asked.id));
        try self.until(ready);
        return self.ch.session_id.?;
    }

    fn ready(self: *Loopback) bool {
        return self.ch.session_id != null;
    }

    fn refused(self: *Loopback) bool {
        return self.ch.refused != 0;
    }

    fn reached(self: *Loopback) bool {
        return self.ch.opened != 0;
    }

    /// The client reads what it was stalled on.
    fn read(self: *Loopback) void {
        var cs = self.client.clientSession();
        cs.resumeStream(self.ch.opened);
    }

    /// Lets things settle, and fails if the host is told anything meanwhile.
    fn quiet(self: *Loopback) !void {
        for (0..200) |_| {
            try self.tick();
            try testing.expectEqual(@as(u32, 0), qz_server_poll(self.ws, &self.buf, self.buf.len));
        }
    }

    fn held(self: *Loopback) bool {
        return self.ws.handler.isHeld(1);
    }

    fn until(self: *Loopback, comptime done: fn (*Loopback) bool) !void {
        const deadline = quic.sys.nanoTimestamp() + 10 * std.time.ns_per_s;
        while (!done(self)) {
            if (quic.sys.nanoTimestamp() > deadline) return error.Timeout;
            try self.tick();
        }
    }

    /// The host's next event of this kind, or of any; it takes what comes
    /// before too.
    fn next(self: *Loopback, kind: ?EventType) !HostEvent {
        const deadline = quic.sys.nanoTimestamp() + 10 * std.time.ns_per_s;
        while (quic.sys.nanoTimestamp() < deadline) {
            const n = qz_server_poll(self.ws, &self.buf, self.buf.len);
            if (n == 0) {
                try self.tick();
                continue;
            }
            const ev: HostEvent = .read(self.buf[0..n]);
            if (kind == null or ev.kind == kind) return ev;
        }
        return error.Timeout;
    }
};

test "c_api: a client that goes on opening streams while held back is closed" {
    var lo: Loopback = undefined;
    try lo.init(29840);
    defer lo.deinit();
    const session_id = try lo.open();
    var cs = lo.client.clientSession();

    // The host takes no event from here on.
    const chunk: [64 * 1024]u8 = @splat('d');
    const big = try cs.openUniStream(session_id, null);
    for (0..24) |_| try cs.sendStreamData(big, &chunk);
    try lo.until(Loopback.held);

    // One the host opens would bring as much as any other.
    const answered = qz_stream_open_bidi(lo.ws, 1, session_id);
    try testing.expect(getEntry(lo.ws, 1).?.wt_conn.?.isStreamPaused(answered));

    // Each one reset gives it the credit for another.
    var opened: usize = 0;
    for (0..200) |_| {
        if (lo.client.conn.state != .connected) break;
        var ids: [64]u64 = undefined;
        var n: usize = 0;
        while (n < ids.len) : (n += 1) ids[n] = cs.openUniStream(session_id, null) catch break;
        for (0..3) |_| try lo.tick();
        for (ids[0..n]) |id| cs.resetStream(id, 0);
        try lo.tick();
        opened += n;
    }
    try testing.expect(opened > 100 and opened < 2000);
    try testing.expectEqual(@as(u64, @backingInt(quic.h3.H3Error.excessive_load)), lo.client.conn.local_err.?.code);

    // The host still learns how it ended.
    try testing.expectEqual(session_id, (try lo.next(.session_closed)).id);
    _ = try lo.next(.client_disconnected);
}

test "c_api: a client that goes on asking for sessions while held back is closed" {
    var lo: Loopback = undefined;
    try lo.init(29841);
    defer lo.deinit();
    _ = try lo.open();
    const h = &lo.ws.handler;
    const entry = getEntry(lo.ws, 1).?;
    var s: event_loop.Session = .{ .entry = entry };

    const path: [16 * 1024]u8 = @splat('p');
    for (0..1000) |i| {
        if (entry.conn.state != .connected) break;
        h.onConnectRequest(&s, 4 + 4 * i, &path, &.{});
    }
    try testing.expect(entry.conn.state != .connected);
    try testing.expect(queueSize(h) <= max_client_backlog + max_excess + 2 * path.len);
}

test "c_api: a session asked for while the queue is full gets a 503" {
    var lo: Loopback = undefined;
    try lo.init(29842);
    defer lo.deinit();
    lo.ws.handler.queued += max_backlog;
    try lo.until(Loopback.refused);
    try testing.expectEqual(@as(u16, 503), lo.ch.refused);
    lo.ws.handler.queued -= max_backlog;
    try testing.expectEqual(@as(u32, 0), qz_server_poll(lo.ws, &lo.buf, lo.buf.len));
}

test "c_api: a host sees what a client leaves unread, and is told once there is room again" {
    var lo: Loopback = undefined;
    try lo.init(29843);
    defer lo.deinit();
    const session_id = try lo.open();
    lo.ch.stalled = true;

    const chunk: [64 * 1024]u8 = @splat('d');
    const id = qz_stream_open_uni(lo.ws, 1, session_id);
    try testing.expectEqual(@as(i32, 1), qz_stream_writable(lo.ws, 1, id, chunk.len));
    for (0..64) |_| try testing.expectEqual(ERR_OK, qz_stream_send(lo.ws, 1, id, &chunk, chunk.len));
    try testing.expectEqual(@as(i32, 0), qz_stream_writable(lo.ws, 1, id, chunk.len));
    // What was asked last is what counts.
    try testing.expectEqual(@as(i32, 1), qz_stream_writable(lo.ws, 1, id, 8 << 20));
    try testing.expectEqual(@as(usize, 0), lo.ws.handler.clients.getPtr(1).?.waits.count());
    try testing.expectEqual(@as(i32, 0), qz_stream_writable(lo.ws, 1, id, 1));
    try testing.expectEqual(@as(i32, 0), qz_stream_writable(lo.ws, 1, id, chunk.len));

    // The client takes what its window holds, which leaves the most of it.
    try lo.until(Loopback.reached);
    try lo.quiet();
    try testing.expect(qz_stream_buffered(lo.ws, 1, id) > 2 << 20);

    lo.read();
    const ev = try lo.next(.stream_writable);
    try testing.expectEqual(id, ev.id);
    try testing.expectEqual(session_id, std.mem.readInt(u64, ev.rest[0..8], .little));
    try testing.expect(qz_stream_buffered(lo.ws, 1, id) < chunk.len);
    try lo.quiet(); // once
    try testing.expectEqual(@as(i32, 1), qz_stream_writable(lo.ws, 1, id, chunk.len));
}

test "c_api: a host is told once a client has the WebTransport credit for a write" {
    var lo: Loopback = undefined;
    try lo.initWith(29844, .{ .wt_credits = .{ .max_streams_uni = 100, .max_data = 10_000 } });
    defer lo.deinit();
    const session_id = try lo.open();
    try lo.quiet(); // the credit comes in a capsule of its own
    lo.ch.stalled = true;

    const chunk: [8000]u8 = @splat('d');
    const id = qz_stream_open_uni(lo.ws, 1, session_id);
    try testing.expectEqual(ERR_OK, qz_stream_send(lo.ws, 1, id, &chunk, chunk.len));
    try testing.expectEqual(ERR_STREAM, qz_stream_send(lo.ws, 1, id, &chunk, chunk.len));
    try testing.expectEqual(@as(i32, 0), qz_stream_writable(lo.ws, 1, id, chunk.len));
    try lo.until(Loopback.reached);
    try lo.quiet();
    try testing.expectEqual(@as(i64, 0), qz_stream_buffered(lo.ws, 1, id)); // it isn't for want of sending

    lo.read();
    try testing.expectEqual(id, (try lo.next(.stream_writable)).id);
    try testing.expectEqual(ERR_OK, qz_stream_send(lo.ws, 1, id, &chunk, chunk.len));
    try testing.expectEqual(@as(i32, 0), qz_stream_writable(lo.ws, 1, id, chunk.len)); // as the server goes
}

test "c_api: a stream that ends is not waited on" {
    var lo: Loopback = undefined;
    try lo.init(29845);
    defer lo.deinit();
    const session_id = try lo.open();
    lo.ch.stalled = true;
    const waits = &lo.ws.handler.clients.getPtr(1).?.waits;

    const chunk: [64 * 1024]u8 = @splat('d');
    var ids: [2]u64 = undefined;
    for (&ids) |*id| {
        id.* = qz_stream_open_uni(lo.ws, 1, session_id);
        for (0..32) |_| try testing.expectEqual(ERR_OK, qz_stream_send(lo.ws, 1, id.*, &chunk, chunk.len));
        try testing.expectEqual(@as(i32, 0), qz_stream_writable(lo.ws, 1, id.*, chunk.len));
    }
    try testing.expectEqual(@as(usize, 2), waits.count());

    // By the host, which finishes one and resets the other.
    qz_stream_close(lo.ws, 1, ids[0]);
    qz_stream_reset(lo.ws, 1, ids[1], 7);
    for (ids) |id| try testing.expectEqual(ERR_STREAM, qz_stream_writable(lo.ws, 1, id, chunk.len));
    try lo.quiet();
    try testing.expectEqual(@as(usize, 0), waits.count());
}

test "c_api: a host can close one client's connection" {
    var lo: Loopback = undefined;
    try lo.init(29846);
    defer lo.deinit();
    const session_id = try lo.open();
    try lo.quiet(); // or what is on its way would take the close along
    try testing.expectEqual(ERR_INVALID_CLIENT, qz_client_close(lo.ws, 2, 0x107));
    try testing.expectEqual(ERR_OK, qz_client_close(lo.ws, 1, 0x107));

    const ended = try lo.next(.session_closed);
    try testing.expectEqual(session_id, ended.id);
    try testing.expectEqual(@as(u8, 1), ended.flags);
    try testing.expectEqual(@as(u64, 1), (try lo.next(.client_disconnected)).client);
    try testing.expectEqual(@as(u32, 0), qz_server_connection_count(lo.ws));
    try testing.expectEqual(@as(u64, 0x107), lo.client.conn.local_err.?.code);
}

test "c_api: a host is told of a stream its client resets or stops" {
    var lo: Loopback = undefined;
    try lo.init(29847);
    defer lo.deinit();
    const session_id = try lo.open();
    var cs = lo.client.clientSession();

    // Each half of one stream. The codes take a whole u32.
    const id = try cs.openBidiStream(session_id, null);
    try cs.sendStreamData(id, "hello");
    _ = try lo.next(.stream_data);
    cs.stopSending(id, 70_000);
    try expectAbort(try lo.next(.stop_sending), id, session_id, 70_000);
    try testing.expectEqual(ERR_STREAM, qz_stream_writable(lo.ws, 1, id, 1));
    cs.resetStream(id, 0xffff_ffff);
    try expectAbort(try lo.next(.stream_reset), id, session_id, 0xffff_ffff);
    try lo.quiet(); // once each

    // One the host opened.
    const ours = qz_stream_open_uni(lo.ws, 1, session_id);
    try testing.expectEqual(ERR_OK, qz_stream_send(lo.ws, 1, ours, "hello", 5));
    try lo.until(Loopback.reached);
    cs.stopSending(ours, 7);
    try expectAbort(try lo.next(.stop_sending), ours, session_id, 7);

    // A stream left open ends with its session: the next event is the client's
    // end, as it leaves after its last session.
    try cs.sendStreamData(try cs.openBidiStream(session_id, null), "hello");
    _ = try lo.next(.stream_data);
    cs.closeSession(session_id);
    _ = try lo.next(.session_closed);
    try testing.expectEqual(.client_disconnected, (try lo.next(null)).kind);
}

fn expectAbort(ev: HostEvent, id: u64, session_id: u64, code: u32) !void {
    try testing.expectEqual(id, ev.id);
    try testing.expectEqual(@as(usize, 12), ev.rest.len);
    try testing.expectEqual(session_id, std.mem.readInt(u64, ev.rest[0..8], .little));
    try testing.expectEqual(code, std.mem.readInt(u32, ev.rest[8..12], .little));
}

fn headerOf(ws: *WtServer, session_id: u64, name: []const u8, buf: []u8) i32 {
    return qz_session_header(ws, 1, session_id, name.ptr, @intCast(name.len), buf.ptr, @intCast(buf.len));
}

test "c_api: a host sees whose page asks for a session, and where" {
    var lo: Loopback = undefined;
    try lo.initWith(29848, .{ .connect_headers = &.{
        .{ .name = "origin", .value = "https://example.com" },
        .{ .name = "x-tag", .value = "a" },
        .{ .name = "cookie", .value = "a=1" },
        .{ .name = "x-tag", .value = "" },
        .{ .name = "cookie", .value = "b=2" },
    } });
    defer lo.deinit();
    const id = (try lo.next(.connect_request)).id;

    var buf: [32]u8 = undefined;
    for ([_][2][]const u8{
        .{ "origin", "https://example.com" },
        .{ "Origin", "https://example.com" },
        .{ ":authority", "localhost:29848" },
        // Repeated: RFC 9110 §5.3, and RFC 9114 §4.2.1 for a cookie.
        .{ "x-tag", "a, " },
        .{ "cookie", "a=1; b=2" },
    }) |want| {
        const name, const value = want;
        try testing.expectEqual(@as(i32, @intCast(value.len)), headerOf(lo.ws, id, name, buf[0..value.len]));
        try testing.expectEqualStrings(value, buf[0..value.len]);
        try testing.expectEqual(ERR_TOO_LARGE, headerOf(lo.ws, id, name, buf[0 .. value.len - 1]));
    }
    try testing.expectEqual(ERR_NO_HEADER, headerOf(lo.ws, id, "referer", &buf));
    try testing.expectEqual(ERR_NO_HEADER, headerOf(lo.ws, id, "https://example.com", &buf));
}

test "c_api: a session at a path the host's buffer can't hold is refused, and never heard of" {
    const path: [500]u8 = @splat('p');
    var lo: Loopback = undefined;
    try lo.initWith(29849, .{ .path = "/" ++ path });
    defer lo.deinit();

    var small: [256]u8 = undefined;
    const deadline = quic.sys.nanoTimestamp() + 10 * std.time.ns_per_s;
    while (lo.ch.refused == 0) {
        if (quic.sys.nanoTimestamp() > deadline) return error.Timeout;
        try lo.tick();
        try testing.expectEqual(@as(u32, 0), qz_server_poll(lo.ws, &small, small.len));
    }
    try testing.expectEqual(@as(u16, 414), lo.ch.refused);
    try testing.expectEqual(@as(usize, 0), lo.ws.handler.requests.count());
    try testing.expectEqual(null, getEntry(lo.ws, 1).?.wt_conn.?.getSession(0));
    // The client gives up, and that is all the host hears.
    try testing.expectEqual(EventType.client_disconnected, (try lo.next(null)).kind);
}

test "c_api: a session's headers go once it is answered or over" {
    var ws: WtServer = undefined;
    testServer(&ws);
    const h = &ws.handler;
    defer h.deinit();
    var c: TestClient = undefined;
    try c.init(.connecting);
    defer c.deinit();
    for (1..quic.webtransport.MAX_SESSIONS) |i| try c.open(4 * i, .connecting);
    var s = c.session();
    const headers = [_]quic.qpack.Header{.{ .name = "origin", .value = "https://example.com" }};
    for (0..quic.webtransport.MAX_SESSIONS) |i| h.onConnectRequest(&s, 4 * i, "/", &headers);

    var buf: [32]u8 = undefined;
    try testing.expectEqual(ERR_INVALID_ARG, qz_session_reject(&ws, 1, 4, 200)); // no answer
    for (0..4) |i| try testing.expectEqual(@as(i32, 19), headerOf(&ws, 4 * i, "origin", &buf));

    try testing.expectEqual(ERR_OK, qz_session_accept(&ws, 1, 0));
    try testing.expectEqual(ERR_OK, qz_session_reject(&ws, 1, 4, 403));
    qz_session_close(&ws, 1, 8);
    try testing.expectEqual(ERR_OK, qz_session_close_error(&ws, 1, 12, 7, null, 0));
    for (0..4) |i| try testing.expectEqual(ERR_INVALID_SESSION, headerOf(&ws, 4 * i, "origin", &buf));

    // The client goes before it has an answer.
    try c.open(16, .connecting);
    h.onConnectRequest(&s, 16, "/", &headers);
    try testing.expectEqual(@as(i32, 19), headerOf(&ws, 16, "origin", &buf));
    c.leave(h);
    try testing.expectEqual(ERR_INVALID_CLIENT, headerOf(&ws, 16, "origin", &buf));
    try testing.expectEqual(@as(usize, 0), h.requests.count());
}
