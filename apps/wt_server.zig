const std = @import("std");
const quic = @import("quic");
const event_loop = quic.event_loop;
const Echo = @import("echo.zig").Echo;

const EchoHandler = struct {
    pub const protocol: event_loop.Protocol = .webtransport;

    echo: Echo,

    pub fn onConnectRequest(_: *EchoHandler, session: *event_loop.Session, session_id: u64, path: []const u8) void {
        std.debug.print("WT session request (session_id={d}, path={f})\n", .{ session_id, std.zig.fmtString(path) });
        session.acceptSession(session_id) catch |err| {
            std.log.err("WT accept error: {any}", .{err});
            return;
        };
        std.debug.print("WT session accepted (session_id={d})\n", .{session_id});
    }

    pub fn onSessionReady(_: *EchoHandler, _: *event_loop.Session, sid: u64) void {
        std.debug.print("WT: session {d} ready\n", .{sid});
    }

    pub fn onStreamData(self: *EchoHandler, session: *event_loop.Session, stream_id: u64, data: []const u8, fin: bool) void {
        if (data.len > 0) std.debug.print("WT: stream {d} data: {f}\n", .{ stream_id, std.zig.fmtString(data) });
        self.echo.send(session, stream_id, stream_id, "Echo: ", data, fin);
    }

    pub fn onPass(self: *EchoHandler, _: i64) ?i64 {
        self.echo.onPass();
        return null;
    }

    pub fn onConnectionClosed(self: *EchoHandler, session: *event_loop.Session) void {
        self.echo.onConnectionClosed(session);
    }

    pub fn onDatagram(_: *EchoHandler, session: *event_loop.Session, session_id: u64, data: []const u8) void {
        std.debug.print("WT: datagram from session {d}: {f}\n", .{ session_id, std.zig.fmtString(data) });
        var echo_buf: [1024]u8 = undefined;
        const echo_msg = std.fmt.bufPrint(&echo_buf, "Echo: {s}", .{data}) catch return;
        session.sendDatagram(session_id, echo_msg) catch {}; // lost, as a datagram may be
    }

    pub fn onSessionClosed(_: *EchoHandler, _: *event_loop.Session, session_id: u64, error_code: u32, reason: []const u8) void {
        std.debug.print("WT: session {d} closed (code={d}, reason={f})\n", .{ session_id, error_code, std.zig.fmtString(reason) });
    }
};

pub fn main(init: std.process.Init.Minimal) !void {
    // A server outlives its streams, so it needs an allocator that reuses what
    // they give back — an arena would grow for as long as the process runs.
    const alloc = std.heap.smp_allocator;

    // Parse --port argument
    var port: u16 = 4434;
    var args = quic.sys.argsIterator(init.args);
    _ = args.next(); // skip program name
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |port_str| {
                port = std.fmt.parseInt(u16, port_str, 10) catch 4434;
            }
        }
    }

    var handler: EchoHandler = .{ .echo = .{ .allocator = alloc } };
    defer handler.echo.deinit();
    var server = try event_loop.Server(EchoHandler).init(alloc, &handler, .{
        .port = port,
        .cert_path = "interop/certs/server.crt",
        .key_path = "interop/certs/server.key",
    });
    defer server.deinit();

    std.debug.print("WebTransport server listening on 127.0.0.1:{d}\n", .{port});
    try server.run();
}
