//! What the samples that drive connections themselves, without the event
//! loop, have to get right alike.

const std = @import("std");
const posix = std.posix;
const quic = @import("quic");
const sys = quic.sys;
const connection = quic.connection;
const ecn_socket = quic.ecn_socket;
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

/// Client: sends the datagram `conn.send` has just written. Each says where it
/// goes, as one may ask the server's preferred address whether it is there.
/// Until the handshake is done that is `server`, whoever answers.
pub fn sendToServer(fd: posix.socket_t, conn: *const connection.Connection, server: *const posix.sockaddr.storage, datagram: []const u8) !void {
    const to = if (conn.handshake_confirmed) conn.peerAddress() else server;
    ecn_socket.setEcnMark(fd, conn.getEcnMark()) catch {};
    _ = try sys.sendto(fd, datagram, 0, @ptrCast(to), connection.sockaddrLen(to));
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

/// A socket of its own on this machine, and where it is.
fn localSocket(at: *posix.sockaddr.storage) !posix.socket_t {
    const any = try quic.sockaddr.Address.parseIp4("127.0.0.1", 0);
    const fd = try sys.udpSocket(posix.AF.INET, .{});
    errdefer sys.close(fd);
    try sys.bind(fd, &any.any, any.getOsSockLen());
    at.* = std.mem.zeroes(posix.sockaddr.storage);
    var len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    try sys.getsockname(fd, @ptrCast(at), &len);
    return fd;
}

test "a client's datagram goes where the connection says, once its handshake is done" {
    var at: [3]posix.sockaddr.storage = undefined;
    var fds: [3]posix.socket_t = undefined;
    for (&fds, &at, 0..) |*fd, *a, i| {
        errdefer for (fds[0..i]) |open| sys.close(open);
        fd.* = try localSocket(a);
    }
    defer for (fds) |fd| sys.close(fd);
    const conn = try relay_test.conn();
    defer relay_test.free(conn);
    conn.paths[0].peer_addr = at[1];
    conn.paths[1].peer_addr = at[2];

    try sendToServer(fds[2], conn, &at[0], "a");
    conn.handshake_confirmed = true;
    try sendToServer(fds[2], conn, &at[0], "b");
    conn.probed_path = 1;
    try sendToServer(fds[0], conn, &at[0], "c");
    for (fds, "abc") |fd, want| {
        var buf: [8]u8 = undefined;
        const n = for (0..1000) |_| {
            break sys.recvfrom(fd, &buf, 0, null, null) catch {
                sys.sleepNs(std.time.ns_per_ms);
                continue;
            };
        } else return error.NothingCame;
        try testing.expectEqualStrings(&.{want}, buf[0..n]);
    }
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
