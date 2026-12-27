//! What the servers that drive `ConnectionManager` themselves, without the
//! event loop, have to get right alike.

const std = @import("std");
const quic = @import("quic");
const relay_test = @import("relay_test.zig");
const connection_manager = quic.connection_manager;
const ConnectionManager = connection_manager.ConnectionManager;
const ConnEntry = connection_manager.ConnEntry;
const H3Connection = quic.h3.H3Connection;
const H3Error = quic.h3.H3Error;
const testing = std.testing;

/// One pass over the connections. Each has one turn, however the loop's body
/// ends it, and those `tickEntry` found closed are freed after the last.
pub const Pass = struct {
    mgr: *ConnectionManager,
    at: usize = 0,
    last: ?*ConnEntry = null,

    pub fn next(self: *Pass) ?*ConnEntry {
        const entries = self.mgr.entries.items;
        // The list's last entry takes the place of one that was removed.
        if (self.at < entries.len and entries[self.at] == self.last) self.at += 1;
        if (self.at < entries.len) {
            self.last = entries[self.at];
            return self.last;
        }
        self.mgr.freeDeadEntries();
        return null;
    }
};

/// Closes a connection whose protocol layers couldn't be built: a peer that
/// grants fewer than three streams leaves HTTP/3 none for its own. Half-built,
/// they would be built over at every pass.
pub fn setUpFailed(mgr: *ConnectionManager, entry: *ConnEntry, err: anyerror) void {
    std.log.warn("connection setup failed: {any}", .{err});
    connection_manager.destroyProtocols(mgr.allocator, entry.wt_conn, entry.h3_conn, entry.h0_conn);
    entry.wt_conn = null;
    entry.h3_conn = null;
    entry.h0_conn = null;
    const code: H3Error = if (err == error.StreamLimitError) .general_protocol_error else .internal_error;
    entry.conn.close(@backingInt(code), "protocol setup failed");
}

fn testManager() ConnectionManager {
    return .init(testing.allocator, .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &.{},
    }, .{}, @splat(0), @splat(0));
}

/// A connection with its handshake done, last heard of at `heard`.
fn connect(mgr: *ConnectionManager, heard: i64) !*ConnEntry {
    const conn = try relay_test.conn();
    errdefer relay_test.free(conn);
    conn.state = .connected;
    conn.last_packet_received_time = heard;
    const entry = try mgr.allocator.create(ConnEntry);
    errdefer mgr.allocator.destroy(entry);
    entry.* = .{ .conn = conn };
    try mgr.entries.append(mgr.allocator, entry);
    return entry;
}

test "a pass gives every connection a turn, and frees those that have timed out" {
    var mgr = testManager();
    defer mgr.deinit();
    const now: i64 = @intCast(quic.sys.nanoTimestamp());
    for ([_]i64{ now, 0, 0, now, 0 }) |heard| _ = try connect(&mgr, heard);

    var turns: usize = 0;
    var pass: Pass = .{ .mgr = &mgr };
    while (pass.next()) |entry| {
        turns += 1;
        if (!mgr.tickEntry(entry)) continue;
    }
    try testing.expectEqual(5, turns);
    try testing.expectEqual(2, mgr.entries.items.len);
    try testing.expectEqual(0, mgr.dead_entries.items.len);
}

test "a connection HTTP/3 can't be set up on is closed, with nothing left of it" {
    var mgr = testManager();
    defer mgr.deinit();
    const entry = try connect(&mgr, @intCast(quic.sys.nanoTimestamp()));
    entry.conn.streams.setMaxStreams(100, 2);

    const h3c = try testing.allocator.create(H3Connection);
    h3c.* = .init(testing.allocator, entry.conn, true);
    entry.h3_conn = h3c;
    if (h3c.initConnection()) |_| return error.TestUnexpectedResult else |err| setUpFailed(&mgr, entry, err);
    try testing.expect(entry.h3_conn == null);
    try testing.expect(!entry.conn.isEstablished());
}
