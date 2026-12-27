//! WebSocket and WebTransport echo from one handler on one port: WebSocket
//! over TCP (the HTTP/1.1 listener), WebTransport over QUIC, both on the
//! same event loop.
//!
//!   zig build run-ws-echo-server -- [--port 4433] [--plain] [--static DIR]
//!                                   [--address 0.0.0.0] [--cert F --key F]
//!                                   [--autobahn]
//!
//! `--plain` serves ws:// and http:// instead of wss:// and https://.
//! `--autobahn` raises the message limits for that suite's 16 MiB cases:
//! each connection may then have the server hold 192 MiB for it.

const std = @import("std");
const quic = @import("quic");
const event_loop = quic.event_loop;
const browser_files = @import("browser_files.zig");
const Echo = @import("echo.zig").Echo;

pub const std_options: std.Options = .{
    .log_level = .err,
};

const EchoHandler = struct {
    pub const protocol: event_loop.Protocol = .webtransport;

    echo: Echo,

    pub fn onWsUpgrade(_: *EchoHandler, req: *event_loop.WsRequest, _: []const u8) void {
        _ = req.accept(.{}) catch return;
    }

    pub fn onWsMessage(_: *EchoHandler, ws: *event_loop.WsConn, data: []const u8, kind: event_loop.WsMessageKind) void {
        switch (kind) {
            .binary => ws.send(data) catch {},
            .text => ws.sendText(data) catch {},
        }
    }

    pub fn onWsClose(_: *EchoHandler, _: *event_loop.WsConn, _: u16, _: []const u8) void {}

    pub fn onConnectRequest(_: *EchoHandler, session: *event_loop.Session, session_id: u64, _: []const u8) void {
        session.acceptSession(session_id) catch return;
    }

    pub fn onStreamData(self: *EchoHandler, session: *event_loop.Session, stream_id: u64, data: []const u8, fin: bool) void {
        self.echo.send(session, stream_id, stream_id, "", data, fin);
    }

    pub fn onPass(self: *EchoHandler, _: i64) ?i64 {
        self.echo.onPass();
        return null;
    }

    pub fn onConnectionClosed(self: *EchoHandler, session: *event_loop.Session) void {
        self.echo.onConnectionClosed(session);
    }

    pub fn onDatagram(_: *EchoHandler, session: *event_loop.Session, session_id: u64, data: []const u8) void {
        session.sendDatagram(session_id, data) catch return;
    }
};

pub fn main(init: std.process.Init.Minimal) !void {
    const alloc = std.heap.smp_allocator;

    var port: u16 = 4433;
    var address: []const u8 = "0.0.0.0";
    var cert_path: []const u8 = browser_files.cert_path;
    var key_path: []const u8 = browser_files.key_path;
    var static_dir: ?[]const u8 = null;
    var plain = false;
    var websocket: quic.http1.WebSocketConfig = .{};

    var args = quic.sys.argsIterator(init.args);
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |v| port = std.fmt.parseInt(u16, v, 10) catch 4433;
        } else if (std.mem.eql(u8, arg, "--address")) {
            if (args.next()) |v| address = v;
        } else if (std.mem.eql(u8, arg, "--cert")) {
            if (args.next()) |v| cert_path = v;
        } else if (std.mem.eql(u8, arg, "--key")) {
            if (args.next()) |v| key_path = v;
        } else if (std.mem.eql(u8, arg, "--static")) {
            if (args.next()) |v| static_dir = v;
        } else if (std.mem.eql(u8, arg, "--plain")) {
            plain = true;
        } else if (std.mem.eql(u8, arg, "--autobahn")) {
            websocket.max_message_size = 64 << 20;
            websocket.max_send_buffer = 128 << 20;
        }
    }

    browser_files.hintIfMissing(cert_path);
    var handler: EchoHandler = .{ .echo = .{ .allocator = alloc } };
    defer handler.echo.deinit();
    var server = try event_loop.Server(EchoHandler).init(alloc, &handler, .{
        .address = address,
        .port = port,
        .cert_path = cert_path,
        .key_path = key_path,
        .http1 = .{
            .static_dir = static_dir,
            .tls = !plain,
            .websocket = websocket,
        },
    });
    defer server.deinit();

    const scheme = if (plain) "ws" else "wss";
    std.debug.print("WebSocket echo on {s}://{s}:{d}/ (TCP)\n", .{ scheme, address, port });
    std.debug.print("WebTransport echo on https://{s}:{d}/ (QUIC)\n", .{ address, port });
    if (static_dir) |d| std.debug.print("Static files from {s} on {s}://{s}:{d}/\n", .{ d, if (plain) "http" else "https", address, port });
    try server.run();
}
