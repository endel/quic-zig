//! Test fixtures shared by the apps' tests.

const std = @import("std");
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
        self.open(0, 0, .active);
        self.entry = .{ .conn = self.conn, .wt_conn = &self.wt, .h3_conn = &self.h3 };
    }

    pub fn deinit(self: *WtClient) void {
        self.wt.deinit();
        self.h3.deinit();
        free(self.conn);
    }

    /// Fills session slot `i`.
    pub fn open(self: *WtClient, i: usize, id: u64, state: quic.webtransport.SessionState) void {
        self.wt.sessions[i].occupied = true;
        self.wt.sessions[i].session_id = id;
        self.wt.sessions[i].state = state;
    }

    pub fn session(self: *WtClient) quic.event_loop.Session {
        return .{ .entry = &self.entry };
    }
};
