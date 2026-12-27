//! The echo the WebTransport servers share. A client may send and never read
//! what comes back, so a stream is read no further while its echo has no room:
//! what the client doesn't take waits with it, not here.

const std = @import("std");
const quic = @import("quic");
const relay_test = @import("relay_test.zig");
const Session = quic.event_loop.Session;
const testing = std.testing;

/// Bytes of echo a stream may have waiting to go out.
const max_unsent = 64 * 1024;

pub const Echo = struct {
    allocator: std.mem.Allocator,
    held: std.ArrayList(Held) = .empty,

    /// Echo there was no room for. `from` is paused until it has all gone.
    const Held = struct {
        session: Session,
        from: u64,
        to: u64,
        bytes: []u8,
        sent: usize = 0,
        fin: bool,
    };

    pub fn deinit(self: *Echo) void {
        for (self.held.items) |h| self.allocator.free(h.bytes);
        self.held.deinit(self.allocator);
    }

    /// Answers `data`, read from `from`, on `to`: `prefix`, the data, and the
    /// FIN if that came too.
    pub fn send(self: *Echo, session: *Session, from: u64, to: u64, prefix: []const u8, data: []const u8, fin: bool) void {
        const free = room(session, to) orelse return;
        const head = if (data.len > 0) prefix else "";
        if (head.len + data.len <= free) {
            session.sendStreamData(to, head) catch return session.resetStream(to, 0);
            session.sendStreamData(to, data) catch return session.resetStream(to, 0);
            if (fin) session.closeStream(to);
            return;
        }
        self.hold(session, from, to, &.{ head, data }, fin) catch session.resetStream(to, 0);
    }

    fn hold(self: *Echo, session: *Session, from: u64, to: u64, parts: []const []const u8, fin: bool) !void {
        const bytes = try std.mem.concat(self.allocator, u8, parts);
        errdefer self.allocator.free(bytes);
        try self.held.ensureUnusedCapacity(self.allocator, 1);
        try session.pauseStream(from);
        self.held.appendAssumeCapacity(.{ .session = session.*, .from = from, .to = to, .bytes = bytes, .fin = fin });
    }

    /// Bytes `to` can take now, or null if it can take no more at all.
    fn room(session: *Session, to: u64) ?usize {
        const out = session.entry.conn.streams.getSendStream(to) orelse return null;
        if (out.resetRequested()) return null;
        const unsent = session.streamBufferedBytes(to).?;
        return @intCast(@min(max_unsent -| unsent, session.streamSendCapacity(to).?));
    }

    /// Sends what there is room for by now. The handler's `onPass` calls it:
    /// whatever makes room, a pass follows.
    pub fn onPass(self: *Echo) void {
        var i = self.held.items.len;
        while (i > 0) {
            i -= 1;
            const h = &self.held.items[i];
            if (room(&h.session, h.to)) |free| {
                if (free == 0) continue;
                const now = h.bytes[h.sent..][0..@min(free, h.bytes.len - h.sent)];
                if (h.session.sendStreamData(h.to, now)) {
                    h.sent += now.len;
                    if (h.sent < h.bytes.len) continue;
                    if (h.fin) h.session.closeStream(h.to);
                } else |_| h.session.resetStream(h.to, 0);
            }
            h.session.resumeStream(h.from);
            self.drop(i);
        }
    }

    /// The handler's `onConnectionClosed` calls it: the connection is freed
    /// after that.
    pub fn onConnectionClosed(self: *Echo, session: *Session) void {
        var i = self.held.items.len;
        while (i > 0) {
            i -= 1;
            if (self.held.items[i].session.entry == session.entry) self.drop(i);
        }
    }

    fn drop(self: *Echo, i: usize) void {
        self.allocator.free(self.held.swapRemove(i).bytes);
    }
};

/// A client on session 0, with nothing on the wire: it is sent only what a
/// test takes for it.
pub const TestClient = struct {
    entry: quic.connection_manager.ConnEntry,
    h3: quic.h3.H3Connection,
    wt: quic.webtransport.WebTransportConnection,
    echo: Echo = .{ .allocator = testing.allocator },

    pub fn init(self: *TestClient) !void {
        const conn = try relay_test.conn();
        self.* = .{
            .h3 = .init(testing.allocator, conn, true),
            .wt = .init(testing.allocator, &self.h3, conn, true),
            .entry = .{ .conn = conn, .h3_conn = &self.h3, .wt_conn = &self.wt },
        };
        self.wt.sessions[0].occupied = true;
        self.wt.sessions[0].session_id = 0;
        self.wt.sessions[0].state = .active;
    }

    pub fn deinit(self: *TestClient) void {
        self.echo.deinit();
        self.wt.deinit();
        self.h3.deinit();
        relay_test.free(self.entry.conn);
    }

    fn open(self: *TestClient, id: u64) !void {
        _ = try self.entry.conn.streams.getOrCreateStream(id);
        try self.wt.wt_bidi_streams.put(id, 0);
    }

    fn send(self: *TestClient, id: u64, data: []const u8, fin: bool) void {
        var session: Session = .{ .entry = &self.entry };
        self.echo.send(&session, id, id, "", data, fin);
    }
};

test "a client that doesn't read its echo is read no further" {
    var c: TestClient = undefined;
    try c.init();
    defer c.deinit();
    try c.open(4);

    var read: usize = 0;
    while (!c.wt.isStreamPaused(4)) : (read += 1000) {
        try testing.expect(read <= max_unsent);
        c.send(4, &@as([1000]u8, @splat('x')), false);
        c.echo.onPass();
    }
    // It has all the credit it needs, and still nothing has gone out.
    c.echo.onPass();
    try testing.expect(c.wt.isStreamPaused(4));
}

test "a client that reads slowly gets all of its echo" {
    var c: TestClient = undefined;
    try c.init();
    defer c.deinit();
    try c.open(4);
    const out = c.entry.conn.streams.getSendStream(4).?;

    // Windows smaller than what it sends, the session's (WT_MAX_DATA) the smallest.
    const fc = &c.wt.sessions[0].fc;
    c.h3.local_settings.wt_max_sessions_v13 = 2;
    c.h3.peer_settings.wt_max_sessions_v13 = 2;
    fc.raiseSendDataLimit(500);
    out.send_window = 700;

    var data: [20_000]u8 = undefined;
    for (&data, 0..) |*b, i| b.* = @truncate(i / 7);
    var read: usize = 0;
    var got: std.ArrayList(u8) = .empty;
    defer got.deinit(testing.allocator);
    while (!out.fin_sent) {
        if (!c.wt.isStreamPaused(4) and read < data.len) {
            c.send(4, data[read..][0..2000], read + 2000 == data.len);
            read += 2000;
        }
        c.echo.onPass();
        const f = out.popStreamFrame(300) orelse return error.EchoStalled;
        try got.appendSlice(testing.allocator, f.stream.data);
        fc.raiseSendDataLimit(got.items.len + 500);
        out.updateSendWindow(got.items.len + 700);
    }
    try testing.expectEqualSlices(u8, &data, got.items);
}

test "a held echo goes when its stream is reset or its connection ends" {
    var c: TestClient = undefined;
    try c.init();
    defer c.deinit();
    for ([_]u64{ 4, 8 }) |id| {
        try c.open(id);
        while (!c.wt.isStreamPaused(id)) c.send(id, &@as([1000]u8, @splat('x')), false);
    }

    // As a STOP_SENDING does. The client may still finish what it was sending.
    c.wt.resetStream(4, 0);
    c.echo.onPass();
    try testing.expect(!c.wt.isStreamPaused(4));
    try testing.expect(c.wt.isStreamPaused(8));

    var session: Session = .{ .entry = &c.entry };
    c.echo.onConnectionClosed(&session);
    try testing.expectEqual(0, c.echo.held.items.len);
}
