const std = @import("std");
const Allocator = std.mem.Allocator;
const assert = std.debug.assert;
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
/// CLIENT_DISCONNECTED, which is its last event.
const EventType = enum(u8) {
    none = 0,
    connect_request = 1,
    session_ready = 2,
    session_closed = 3,
    session_draining = 4,
    bidi_stream = 5,
    uni_stream = 6,
    stream_data = 7,
    datagram = 8,
    client_disconnected = 9,
};

const HEADER_SIZE: usize = 24;

comptime {
    // type, flags, reserved, payload length, client id, id.
    assert(HEADER_SIZE == 1 + 1 + 2 + 4 + 8 + 8);
}

// ---------------------------------------------------------------------------
// QueuedEvent — internal representation of a pending event
// ---------------------------------------------------------------------------

const QueuedEvent = struct {
    event_type: EventType,
    flags: u8 = 0,
    client_id: u64 = 0,
    id1: u64 = 0, // session_id or stream_id depending on event type
    // Extended fields (event-type specific):
    error_code: u32 = 0, // SESSION_CLOSED
    extra_id: u64 = 0, // stream_id for BIDI/UNI, session_id for STREAM_DATA
    data: ?[]u8 = null, // owned copy — freed when event is consumed
    /// Bytes of `data` already delivered, in parts.
    sent: usize = 0,

    fn deinit(self: *QueuedEvent, allocator: Allocator) void {
        if (self.data) |d| allocator.free(d);
    }

    fn payload(self: *const QueuedEvent) []const u8 {
        const d = self.data orelse return &.{};
        assert(self.sent <= d.len);
        return d[self.sent..];
    }

    fn headerSize(self: *const QueuedEvent) usize {
        return HEADER_SIZE + self.extendedSize();
    }

    fn extendedSize(self: *const QueuedEvent) usize {
        return switch (self.event_type) {
            .session_closed => 4,
            .bidi_stream, .uni_stream, .stream_data => 8,
            else => 0,
        };
    }

    fn totalSize(self: *const QueuedEvent) usize {
        return self.headerSize() + self.payload().len;
    }

    /// Serialize with the first `n` bytes of the payload into `out`, which
    /// must hold them. Returns bytes written.
    fn serialize(self: *const QueuedEvent, out: []u8, n: usize) u32 {
        assert(n <= self.payload().len);
        assert(out.len >= self.headerSize());
        assert(out.len - self.headerSize() >= n);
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
            .bidi_stream, .uni_stream, .stream_data => {
                std.mem.writeInt(u64, out[offset..][0..8], self.extra_id, .little);
                offset += 8;
            },
            else => {},
        }

        assert(offset == self.headerSize());
        @memcpy(out[offset..][0..n], data);
        return @intCast(offset + n);
    }
};

// ---------------------------------------------------------------------------
// CApiHandler — implements the quic-zig Handler interface
// ---------------------------------------------------------------------------

/// Payload bytes queued for one client past which its streams are paused, so
/// flow control holds the peer back, and its datagrams are dropped.
const max_client_backlog = 1 << 20;
/// A client's paused streams resume once the host has drained it to this.
const resume_client_backlog = max_client_backlog / 2;

comptime {
    // Resuming at the cap would pause again on the next event.
    assert(resume_client_backlog < max_client_backlog);
}

const Backlog = struct {
    bytes: u64 = 0,
    paused: std.ArrayListUnmanaged(u64) = .empty,
};

pub const CApiHandler = struct {
    pub const protocol: event_loop.Protocol = .webtransport;

    allocator: Allocator,
    next_client_id: u64 = 1,
    entry_to_client: std.AutoHashMapUnmanaged(*ConnEntry, u64) = .empty,
    client_to_entry: std.AutoHashMapUnmanaged(u64, *ConnEntry) = .empty,
    event_queue: std.Deque(QueuedEvent) = .empty,
    backlogs: std.AutoHashMapUnmanaged(u64, Backlog) = .empty,

    pub fn deinit(self: *CApiHandler) void {
        var it = self.event_queue.iterator();
        while (it.nextPtr()) |ev| ev.deinit(self.allocator);
        self.event_queue.deinit(self.allocator);
        var bit = self.backlogs.valueIterator();
        while (bit.next()) |b| b.paused.deinit(self.allocator);
        self.backlogs.deinit(self.allocator);
        self.entry_to_client.deinit(self.allocator);
        self.client_to_entry.deinit(self.allocator);
    }

    fn getOrAssignClientId(self: *CApiHandler, entry: *ConnEntry) u64 {
        if (self.entry_to_client.get(entry)) |id| return id;
        const id = self.next_client_id;
        assert(id != 0); // 0 is the id of no client
        self.next_client_id += 1;
        // Out of memory: the events still go out, under an id the host cannot address.
        self.entry_to_client.put(self.allocator, entry, id) catch return 0;
        self.client_to_entry.put(self.allocator, id, entry) catch return 0;
        return id;
    }

    /// Queues `ev`, owning its data whether or not it fits.
    fn push(self: *CApiHandler, ev: QueuedEvent) void {
        var owned = ev;
        const b = self.backlogs.getOrPut(self.allocator, ev.client_id) catch return owned.deinit(self.allocator);
        if (!b.found_existing) b.value_ptr.* = .{};
        self.event_queue.pushBack(self.allocator, ev) catch return owned.deinit(self.allocator);
        b.value_ptr.bytes += if (ev.data) |d| d.len else 0;
    }

    fn backlogOf(self: *const CApiHandler, client_id: u64) u64 {
        return if (self.backlogs.get(client_id)) |b| b.bytes else 0;
    }

    fn pause(self: *CApiHandler, session: *event_loop.Session, client_id: u64, stream_id: u64) void {
        const b = self.backlogs.getPtr(client_id) orelse return;
        if (std.mem.indexOfScalar(u64, b.paused.items, stream_id) != null) return;
        // Out of memory: left unpaused, and its next event tries again.
        b.paused.append(self.allocator, stream_id) catch return;
        session.pauseStream(stream_id) catch {
            _ = b.paused.pop();
        };
    }

    /// The host took `n` bytes of `client_id`'s backlog.
    fn release(self: *CApiHandler, client_id: u64, n: usize) void {
        const b = self.backlogs.getPtr(client_id) orelse return;
        // Every byte released was counted by `push` while this entry lived.
        assert(b.bytes >= n);
        b.bytes -|= n;
        if (b.bytes > resume_client_backlog or b.paused.items.len == 0) return;
        if (self.client_to_entry.get(client_id)) |entry| {
            var session: event_loop.Session = .{ .entry = entry };
            for (b.paused.items) |id| session.resumeStream(id);
        }
        b.paused.clearRetainingCapacity();
    }

    /// Forgets a client's backlog. Events still queued for it are delivered
    /// uncounted.
    fn dropBacklog(self: *CApiHandler, client_id: u64) void {
        var kv = self.backlogs.fetchRemove(client_id) orelse return;
        kv.value.paused.deinit(self.allocator);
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
            assert(head >= HEADER_SIZE);
            if (head > buf.len) return 0;
            const room = buf.len - head;
            const len = ev.payload().len;
            if (len <= room) return self.take(buf, len, true);
            switch (ev.event_type) {
                .stream_data => return if (room > 0) self.take(buf, room, false) else 0,
                .session_closed => return self.take(buf, room, true),
                .connect_request => {
                    // Cut short, it would name another resource.
                    if (self.client_to_entry.get(ev.client_id)) |entry| {
                        var session: event_loop.Session = .{ .entry = entry };
                        session.resetRequest(ev.id1, @backingInt(quic.h3.H3Error.request_rejected));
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
        assert(written <= buf.len);
        assert(written >= HEADER_SIZE);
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
        self.release(ev.client_id, ev.payload().len);
    }

    // -----------------------------------------------------------------------
    // Handler callbacks — copy data and push to event_queue
    // -----------------------------------------------------------------------

    pub fn onConnectRequest(self: *CApiHandler, session: *event_loop.Session, session_id: u64, path: []const u8) void {
        const client_id = self.getOrAssignClientId(session.entry);
        const path_copy = self.allocator.dupe(u8, path) catch return;
        self.push(.{
            .event_type = .connect_request,
            .client_id = client_id,
            .id1 = session_id,
            .data = path_copy,
        });
    }

    pub fn onSessionReady(self: *CApiHandler, session: *event_loop.Session, session_id: u64) void {
        const client_id = self.getOrAssignClientId(session.entry);
        self.push(.{
            .event_type = .session_ready,
            .client_id = client_id,
            .id1 = session_id,
        });
    }

    pub fn onStreamData(self: *CApiHandler, session: *event_loop.Session, stream_id: u64, data: []const u8, fin: bool) void {
        const client_id = self.getOrAssignClientId(session.entry);

        // Look up session_id from the WebTransport connection's stream maps
        const session_id: u64 = blk: {
            if (session.entry.wt_conn) |wtc| {
                if (wtc.wt_bidi_streams.get(stream_id)) |sid| break :blk sid;
                if (wtc.wt_uni_streams.get(stream_id)) |sid| break :blk sid;
            }
            break :blk 0;
        };

        const data_copy = self.allocator.dupe(u8, data) catch return;
        self.push(.{
            .event_type = .stream_data,
            .flags = if (fin) 1 else 0,
            .client_id = client_id,
            .id1 = stream_id,
            .extra_id = session_id,
            .data = data_copy,
        });
        // Copied, the data's credit goes back to the peer: past the cap, only
        // pausing holds it back.
        if (!fin and self.backlogOf(client_id) > max_client_backlog) self.pause(session, client_id, stream_id);
    }

    pub fn onDatagram(self: *CApiHandler, session: *event_loop.Session, session_id: u64, data: []const u8) void {
        const client_id = self.getOrAssignClientId(session.entry);
        if (self.backlogOf(client_id) > max_client_backlog) return;
        // Datagram data is freed by event_loop after this callback — copy only
        const data_copy = self.allocator.dupe(u8, data) catch return; // datagrams may be lost
        self.push(.{
            .event_type = .datagram,
            .client_id = client_id,
            .id1 = session_id,
            .data = data_copy,
        });
    }

    pub fn onSessionClosed(self: *CApiHandler, session: *event_loop.Session, session_id: u64, error_code: u32, reason: []const u8, abrupt: bool) void {
        const client_id = self.getOrAssignClientId(session.entry);
        // Out of memory: the close is still reported, without its reason.
        const reason_copy: ?[]u8 = if (reason.len > 0) (self.allocator.dupe(u8, reason) catch null) else null;
        self.push(.{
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
        _ = self.client_to_entry.remove(kv.value);
        self.push(.{ .event_type = .client_disconnected, .client_id = kv.value });
        self.dropBacklog(kv.value);
    }

    pub fn onSessionDraining(self: *CApiHandler, session: *event_loop.Session, session_id: u64) void {
        const client_id = self.getOrAssignClientId(session.entry);
        self.push(.{
            .event_type = .session_draining,
            .client_id = client_id,
            .id1 = session_id,
        });
    }

    pub fn onBidiStream(self: *CApiHandler, session: *event_loop.Session, session_id: u64, stream_id: u64) void {
        const client_id = self.getOrAssignClientId(session.entry);
        self.push(.{
            .event_type = .bidi_stream,
            .client_id = client_id,
            .id1 = session_id,
            .extra_id = stream_id,
        });
        // Its data and FIN could come in one event, too late to pause.
        if (self.backlogOf(client_id) > max_client_backlog) self.pause(session, client_id, stream_id);
    }

    pub fn onUniStream(self: *CApiHandler, session: *event_loop.Session, session_id: u64, stream_id: u64) void {
        const client_id = self.getOrAssignClientId(session.entry);
        self.push(.{
            .event_type = .uni_stream,
            .client_id = client_id,
            .id1 = session_id,
            .extra_id = stream_id,
        });
        // Its data and FIN could come in one event, too late to pause.
        if (self.backlogOf(client_id) > max_client_backlog) self.pause(session, client_id, stream_id);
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
    return ws.handler.client_to_entry.get(client_id);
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
    return 0;
}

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
    return @intCast(ws.handler.client_to_entry.count());
}

export fn qz_is_client_connected(handle: ?*anyopaque, client_id: u64) i32 {
    const ws = getWtServer(handle) orelse return 0;
    const entry = ws.handler.client_to_entry.get(client_id) orelse return 0;
    return if (entry.conn.isClosed()) 0 else 1;
}

// ---------------------------------------------------------------------------
// Exported C functions — Session management
// ---------------------------------------------------------------------------

export fn qz_session_accept(handle: ?*anyopaque, client_id: u64, session_id: u64) i32 {
    const ws = getWtServer(handle) orelse return ERR_INVALID_ARG;
    const entry = getEntry(ws, client_id) orelse return ERR_INVALID_CLIENT;
    var session = event_loop.Session{ .entry = entry };
    session.acceptSession(session_id) catch return ERR_INVALID_SESSION;
    return ERR_OK;
}

/// Refuse a session not yet accepted with an HTTP status (300–599).
export fn qz_session_reject(handle: ?*anyopaque, client_id: u64, session_id: u64, status: u16) i32 {
    const ws = getWtServer(handle) orelse return ERR_INVALID_ARG;
    const entry = getEntry(ws, client_id) orelse return ERR_INVALID_CLIENT;
    var session = event_loop.Session{ .entry = entry };
    session.rejectSession(session_id, status) catch |err| return switch (err) {
        error.InvalidStatus => ERR_INVALID_ARG,
        else => ERR_INVALID_SESSION,
    };
    return ERR_OK;
}

export fn qz_session_close(handle: ?*anyopaque, client_id: u64, session_id: u64) void {
    const ws = getWtServer(handle) orelse return;
    const entry = getEntry(ws, client_id) orelse return;
    var session = event_loop.Session{ .entry = entry };
    session.closeSession(session_id);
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
    return session.openBidiStream(session_id, null) catch return STREAM_ERROR;
}

export fn qz_stream_open_uni(handle: ?*anyopaque, client_id: u64, session_id: u64) u64 {
    const ws = getWtServer(handle) orelse return STREAM_ERROR;
    const entry = getEntry(ws, client_id) orelse return STREAM_ERROR;
    var session = event_loop.Session{ .entry = entry };
    return session.openUniStream(session_id, null) catch return STREAM_ERROR;
}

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
    while (queuedBytes(h) > resume_client_backlog) try testing.expect(qz_server_poll(&ws, &buf, buf.len) > 0);
    try testing.expect(!p.wt.isStreamPaused(4));
    try testing.expect(!p.wt.isStreamPaused(8));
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
    h.onConnectRequest(&s, 0, &big);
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

test "c_api: a send on a closed session says so" {
    try testing.expectEqual(ERR_SESSION_GONE, sendError(error.SessionGone));
    try testing.expectEqual(ERR_STREAM, sendError(error.StreamNotFound));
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
    qz_server_stop(null);
    qz_server_destroy(null);
    try testing.expectEqual(@as(u32, 0), qz_server_connection_count(null));
    try testing.expectEqual(@as(i32, 0), qz_is_client_connected(null, 1));
    try testing.expectEqual(ERR_INVALID_ARG, qz_session_accept(null, 1, 0));
    try testing.expectEqual(ERR_INVALID_ARG, qz_session_reject(null, 1, 0, 409));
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
}

/// A browser's side of a session with the C API's server.
const ShutdownClient = struct {
    pub const protocol: event_loop.Protocol = .webtransport;
    session_id: ?u64 = null,
    drainings: u32 = 0,
    closed: u32 = 0,

    pub fn onSessionReady(self: *ShutdownClient, _: *event_loop.ClientSession, session_id: u64) void {
        self.session_id = session_id;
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
