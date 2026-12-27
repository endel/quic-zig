const std = @import("std");
const quic = @import("quic");
const event_loop = quic.event_loop;
const relay_test = @import("relay_test.zig");

const QuicEchoHandler = struct {
    pub const protocol: event_loop.Protocol = .quic;

    pub fn onPollComplete(_: *QuicEchoHandler, session: *event_loop.Session) void {
        var ids = session.entry.conn.streams.streams.keyIterator();
        while (ids.next()) |id| creditEchoed(session, id.*);
    }

    /// A client may send and never read. It is given credit for what has gone
    /// back to it, not for what we have read, so its own flow-control window
    /// is the most we hold for it.
    fn creditEchoed(session: *event_loop.Session, stream_id: u64) void {
        const in = session.entry.conn.streams.getRecvStream(stream_id) orelse return;
        const unsent = session.streamBufferedBytes(stream_id) orelse 0;
        if (unsent < in.retained) in.release(@intCast(in.retained - unsent)) else in.retained = unsent;
    }

    pub fn onStreamData(_: *QuicEchoHandler, session: *event_loop.Session, stream_id: u64, data: []const u8, fin: bool) void {
        if (data.len > 0) {
            std.log.info("stream {d} received: {f}", .{ stream_id, std.zig.fmtString(data) });
            // Echo back
            session.writeStream(stream_id, data) catch |err| {
                std.log.err("writeStream error: {any}", .{err});
                return;
            };
            creditEchoed(session, stream_id);
            std.log.info("stream {d} echoed {d} bytes", .{ stream_id, data.len });
        }
        if (fin) {
            session.closeQuicStream(stream_id);
            std.log.info("stream {d} finished", .{stream_id});
        }
    }
};

pub fn main(init: std.process.Init.Minimal) !void {
    // A server outlives its streams, so it needs an allocator that reuses what
    // they give back — an arena would grow for as long as the process runs.
    const alloc = std.heap.smp_allocator;

    var port: u16 = 4434;
    var args = quic.sys.argsIterator(init.args);
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |v| port = std.fmt.parseInt(u16, v, 10) catch 4434;
        }
    }

    var handler = QuicEchoHandler{};
    var server = try event_loop.Server(QuicEchoHandler).init(alloc, &handler, .{
        .port = port,
        .cert_path = "interop/certs/server.crt",
        .key_path = "interop/certs/server.key",
    });
    defer server.deinit();

    std.log.info("QUIC echo server listening on 127.0.0.1:{d}", .{port});
    try server.run();
}

test "a client gets its credit back as it takes its echo" {
    const testing = std.testing;
    const conn = try relay_test.conn();
    defer relay_test.free(conn);
    var entry: quic.connection_manager.ConnEntry = .{ .conn = conn };
    var session: event_loop.Session = .{ .entry = &entry };
    var handler: QuicEchoHandler = .{};
    const s = try conn.streams.getOrCreateStream(0);

    for (0..3) |i| {
        try s.recv.handleStreamFrame(i * 1000, &@as([1000]u8, @splat('x')), false);
        const data = s.recv.read().?;
        defer testing.allocator.free(data);
        handler.onStreamData(&session, 0, data, false);
    }
    try testing.expectEqual(0, s.recv.consumed());

    _ = s.send.popStreamFrame(1200).?;
    handler.onPollComplete(&session);
    try testing.expectEqual(1200, s.recv.consumed());
}
