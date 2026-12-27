//! Test fixtures shared by the apps' tests.

const std = @import("std");
const builtin = @import("builtin");
const quic = @import("quic");
const Connection = quic.connection.Connection;

/// A server connection with nothing on the wire: enough to open, write,
/// finish and reset streams, every byte of which stays unsent.
pub fn conn() !*Connection {
    const alloc = std.testing.allocator;
    const cid: [20]u8 = @splat(1);
    const c = try alloc.create(Connection);
    c.* = .{
        .allocator = alloc,
        .is_server = true,
        .dcid = cid,
        .dcid_len = 8,
        .scid = cid,
        .scid_len = 8,
        .version = 1,
        .pkt_handler = @FieldType(Connection, "pkt_handler").init(alloc),
        .conn_flow_ctrl = @FieldType(Connection, "conn_flow_ctrl").init(1 << 20, 6 << 20),
        .streams = @FieldType(Connection, "streams").init(alloc, true),
        .crypto_streams = @FieldType(Connection, "crypto_streams").init(alloc),
        .packer = @FieldType(Connection, "packer").init(alloc, true, cid[0..8], cid[0..8], 1),
    };
    c.streams.setMaxStreams(100, 100);
    c.streams.setMaxIncomingStreams(100, 100);
    c.streams.peer_initial_max_stream_data_uni = 1 << 20;
    c.streams.peer_initial_max_stream_data_bidi_local = 1 << 20;
    c.streams.peer_initial_max_stream_data_bidi_remote = 1 << 20;
    c.conn_flow_ctrl.base.send_window = 1 << 20;
    return c;
}

pub fn free(c: *Connection) void {
    c.deinit();
    std.testing.allocator.destroy(c);
}

/// Runs `f`, which is given `n` names with an escape character in them to
/// print, and fails unless each came out as `\x1b`.
pub fn expectEscaped(n: usize, comptime f: anytype, args: anytype) !void {
    if (builtin.os.tag == .windows) return error.SkipZigTest; // no dup2
    const io = std.testing.io;
    var tmp = std.testing.tmpDir(.{});
    defer tmp.cleanup();
    {
        const file = try tmp.dir.createFile(io, "printed", .{});
        defer file.close(io);
        const stderr = std.c.dup(2);
        defer _ = std.c.close(stderr);
        if (std.c.dup2(file.handle, 2) < 0) return error.Unexpected;
        defer _ = std.c.dup2(stderr, 2);
        try @call(.auto, f, args);
    }
    const text = try tmp.dir.readFileAlloc(io, "printed", std.testing.allocator, .unlimited);
    defer std.testing.allocator.free(text);
    try std.testing.expectEqual(@as(usize, 0), std.mem.countScalar(u8, text, 0x1b));
    try std.testing.expectEqual(n, std.mem.count(u8, text, "\\x1b"));
}

/// A server's WebTransport client, with its session 0 open.
pub const WtClient = struct {
    conn: *Connection,
    h3: quic.h3.H3Connection,
    wt: quic.webtransport.WebTransportConnection,
    entry: quic.connection_manager.ConnEntry,

    pub fn init(self: *WtClient) !void {
        const alloc = std.testing.allocator;
        self.conn = try conn();
        self.h3 = quic.h3.H3Connection.init(alloc, self.conn, true);
        self.wt = quic.webtransport.WebTransportConnection.init(alloc, &self.h3, self.conn, true);
        try self.open(0, .active);
        self.entry = .{ .conn = self.conn, .wt_conn = &self.wt, .h3_conn = &self.h3 };
    }

    pub fn deinit(self: *WtClient) void {
        self.wt.deinit();
        self.h3.deinit();
        free(self.conn);
    }

    /// Session `id`, on the CONNECT stream of that ID.
    pub fn open(self: *WtClient, id: u64, state: quic.webtransport.SessionState) !void {
        _ = try self.conn.streams.getOrCreateStream(id);
        const s = for (&self.wt.sessions) |*s| {
            if (!s.occupied) break s;
        } else return error.TooManySessions;
        s.occupied = true;
        s.session_id = id;
        s.state = state;
    }

    pub fn session(self: *WtClient) quic.event_loop.Session {
        return .{ .entry = &self.entry };
    }
};

/// Whether server `h`, with nobody on it, gives a connection one session at
/// a time: a second is refused, and costs the first nothing.
pub fn expectOneSession(h: anytype) !void {
    const serves = struct {
        fn serves(server: @TypeOf(h)) ?u64 {
            for (&server.clients) |*c| if (c.active) return c.wt_session_id;
            return null;
        }
    }.serves;
    var c: WtClient = undefined;
    try c.init();
    defer c.deinit();
    var s = c.session();

    c.wt.sessions[0].state = .connecting;
    h.onConnectRequest(&s, 0, "/", &.{});
    try std.testing.expectEqual(@as(?u64, 0), serves(h));
    try std.testing.expect(c.conn.streams.send_streams.count() > 0); // its SETUP

    try c.open(4, .connecting);
    h.onConnectRequest(&s, 4, "/", &.{});
    try std.testing.expect(c.wt.sessionActive(0) and !c.wt.sessionActive(4));
    h.onSessionClosed(&s, 4, 0, "");
    try std.testing.expectEqual(@as(?u64, 0), serves(h));

    // One the server closed is over before the client's end of it is in.
    s.closeSession(0);
    try c.open(8, .connecting);
    h.onConnectRequest(&s, 8, "/", &.{});
    try std.testing.expect(c.wt.sessionActive(8));
    h.onSessionClosed(&s, 0, 0, "");
    try std.testing.expectEqual(@as(?u64, 8), serves(h));
    h.onSessionClosed(&s, 8, 0, "");
    try std.testing.expectEqual(@as(?u64, null), serves(h));
}
