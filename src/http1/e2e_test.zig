//! End-to-end tests of the HTTP/1.1 listener inside `event_loop.Server`:
//! WebSockets and static files, plain and over TLS, next to WebTransport on
//! the same handler and loop. The client side is a plain socket driven from
//! the test, between non-blocking runs of the loop.

const std = @import("std");
const builtin = @import("builtin");
const posix = std.posix;
const testing = std.testing;
const sys = @import("../sys.zig");
const net = @import("../sockaddr.zig");
const event_loop = @import("../event_loop.zig");
const tls13 = @import("../quic/tls13.zig");
const ja4 = @import("../tls/ja4.zig");
const tls_client = @import("../tls/client.zig");
const test_certs = @import("../tls/test_certs.zig");
const http1 = @import("server.zig");
const websocket = @import("websocket.zig");
const parser = @import("parser.zig");
const queue = @import("queue.zig");
const socket = @import("socket.zig");
const timers = @import("timers.zig");
const Conn = @import("conn.zig").Conn;

const xev = event_loop.Xev;
const WsConn = event_loop.WsConn;
const WsRequest = event_loop.WsRequest;

const sample_key = "dGhlIHNhbXBsZSBub25jZQ==";
const sample_accept = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=";

// ─── Server side ─────────────────────────────────────────────────────

/// Echoes WebSocket messages and WebTransport streams, and records what
/// the WebSocket callbacks saw.
const EchoHandler = struct {
    pub const protocol: event_loop.Protocol = .webtransport;

    mode: enum { accept, reject_404, undecided } = .accept,
    upgrades: u32 = 0,
    path_buf: [64]u8 = undefined,
    path_len: usize = 0,
    ws: ?*WsConn = null,
    ws_id: u64 = 0,
    closes: u32 = 0,
    close_code: u16 = 0,
    close_reason_buf: [64]u8 = undefined,
    close_reason_len: usize = 0,
    send_after_close: ?event_loop.WsSendError = null,
    flood_result: ?event_loop.WsSendError = null,
    flood_sent: usize = 0,
    /// `bufferedAmount` while "corked" held three messages, and after.
    corked_buffered: usize = 0,
    uncorked_buffered: usize = 0,
    /// "hold" left the WebSocket corked.
    holding: bool = false,
    /// What "move" let go of, for the test to adopt or discard.
    handed: ?event_loop.WsHandover = null,
    /// A read or write of it was still in flight on this loop then.
    handed_busy: bool = false,
    wt_session_ids: [4]u64 = @splat(0),
    wt_sessions: usize = 0,

    pub fn onWsUpgrade(self: *EchoHandler, req: *WsRequest, path: []const u8) void {
        self.upgrades += 1;
        self.path_len = @min(path.len, self.path_buf.len);
        @memcpy(self.path_buf[0..self.path_len], path[0..self.path_len]);
        switch (self.mode) {
            .reject_404 => req.reject(404),
            .undecided => {},
            .accept => {
                const proto: ?[]const u8 = if (req.offersProtocol("echo")) "echo" else null;
                const ws = req.accept(.{ .protocol = proto, .headers = &.{.{ .name = "X-Test", .value = "1" }} }) catch return;
                self.ws = ws;
                self.ws_id = ws.id();
                ws.send("hello") catch unreachable;
            },
        }
    }

    pub fn onWsMessage(self: *EchoHandler, ws: *WsConn, data: []const u8, kind: event_loop.WsMessageKind) void {
        if (std.mem.eql(u8, data, "close-me")) {
            ws.close(4000, "done");
            ws.send("late") catch |err| {
                self.send_after_close = err;
            };
            return;
        }
        if (std.mem.startsWith(u8, data, "flood")) {
            var chunk: [16 * 1024]u8 = undefined;
            @memset(&chunk, 'f');
            for (0..4096) |_| {
                ws.send(&chunk) catch |err| {
                    self.flood_result = err;
                    break;
                };
                self.flood_sent += 1;
            }
            if (std.mem.endsWith(u8, data, "move")) ws.handOver() catch unreachable;
            return;
        }
        if (std.mem.eql(u8, data, "move")) return ws.handOver() catch unreachable;
        if (std.mem.eql(u8, data, "corked")) {
            ws.cork();
            for ([_][]const u8{ "a", "b", "c" }) |m| ws.send(m) catch unreachable;
            self.corked_buffered = ws.bufferedAmount();
            ws.uncork();
            self.uncorked_buffered = ws.bufferedAmount();
            return;
        }
        // Corked here, uncorked by a later message.
        if (std.mem.eql(u8, data, "hold")) {
            ws.cork();
            self.holding = true;
            return ws.send("held") catch unreachable;
        }
        if (std.mem.eql(u8, data, "release")) return ws.uncork();
        switch (kind) {
            .binary => ws.send(data) catch {},
            .text => ws.sendText(data) catch {},
        }
    }

    pub fn onWsClose(self: *EchoHandler, ws: *WsConn, code: u16, reason: []const u8) void {
        self.closes += 1;
        self.close_code = code;
        self.close_reason_len = @min(reason.len, self.close_reason_buf.len);
        @memcpy(self.close_reason_buf[0..self.close_reason_len], reason[0..self.close_reason_len]);
        if (self.ws == ws) self.ws = null;
    }

    pub fn onWsHandover(self: *EchoHandler, h: event_loop.WsHandover) void {
        self.handed = h;
        self.handed_busy = h.conn.sock.reading or h.conn.sock.writing;
    }

    pub fn onHttpRequest(_: *EchoHandler, req: *event_loop.HttpRequest, target: []const u8) void {
        if (std.mem.eql(u8, target, "/hello")) req.respond(200, "text/plain", "hi there");
        if (std.mem.eql(u8, target, "/cors")) req.respondWith(200, "application/json", "Access-Control-Allow-Origin: *\r\n", "[]");
    }

    pub fn onConnectRequest(self: *EchoHandler, session: *event_loop.Session, session_id: u64, _: []const u8) void {
        session.acceptSession(session_id) catch return;
        if (self.wt_sessions < self.wt_session_ids.len) {
            self.wt_session_ids[self.wt_sessions] = session.id();
            self.wt_sessions += 1;
        }
    }

    pub fn onStreamData(_: *EchoHandler, session: *event_loop.Session, stream_id: u64, data: []const u8, fin: bool) void {
        if (data.len > 0) session.sendStreamData(stream_id, data) catch {};
        if (fin) session.closeStream(stream_id);
    }

    fn closeReason(self: *const EchoHandler) []const u8 {
        return self.close_reason_buf[0..self.close_reason_len];
    }
};

const Harness = HarnessFor(EchoHandler);

/// A server on a loop the test owns, with real certificates so TLS over
/// TCP works as well as QUIC.
fn HarnessFor(comptime H: type) type {
    return struct {
        const Self = @This();

        loop: xev.Loop,
        certs: test_certs.TestCerts,
        handler: H,
        server: event_loop.Server(H),
        port: u16,

        /// In place: the server keeps pointers into `self` once started.
        fn init(self: *Self, port: u16, h1: event_loop.Http1Config) !void {
            return self.initTls(port, h1, .{});
        }

        const TlsOptions = struct {
            filter: ?ja4.Filter = null,
            sources: ?event_loop.SourceFilter = null,
            /// What *.example.com asks of its clients; the others ask nothing.
            client_auth: ?*const tls13.ClientAuth = null,
        };

        fn initTls(self: *Self, port: u16, h1: event_loop.Http1Config, tls: TlsOptions) !void {
            self.port = port;
            self.handler = .{};
            try self.certs.load();
            self.certs.entries[1].client_auth = tls.client_auth;
            self.loop = try xev.Loop.init(.{});
            errdefer self.loop.deinit();
            self.server = try event_loop.Server(H).init(testing.allocator, &self.handler, .{
                .port = port,
                .tls_config = .{
                    .cert_chain_der = &.{},
                    .private_key_bytes = &.{},
                    .certs = &self.certs.entries,
                    .alpn = &.{"h3"},
                    .fingerprint_filter = tls.filter,
                },
                .loop = &self.loop,
                .http1 = h1,
                .source_filter = tls.sources,
            });
            self.server.start();
        }

        fn deinit(self: *Self) void {
            self.server.stop();
            self.spinUntil(self, stopped) catch @panic("server did not stop");
            self.server.deinit();
            self.loop.deinit();
        }

        fn stopped(self: *Self) bool {
            return self.server.isStopped();
        }

        /// So that the kernel can't take a long answer whole: the listener's
        /// send buffer carries to the sockets it accepts.
        fn smallBuffers(self: *Self) !void {
            const size: c_int = 32 * 1024;
            try sys.setsockopt(self.server.http1_server.?.listen_fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&size));
        }

        fn step(self: *Self) !void {
            try self.loop.run(.no_wait);
            sys.sleepNs(50 * std.time.ns_per_us);
        }

        fn spinUntil(self: *Self, ctx: anytype, comptime done: fn (@TypeOf(ctx)) bool) !void {
            const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
            while (!done(ctx)) {
                if (sys.nanoTimestamp() > deadline) return error.Timeout;
                try self.step();
            }
        }

        /// The next response head from `c`.
        fn head(self: *Self, c: *TestClient) ![]const u8 {
            const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
            while (true) {
                c.poll();
                if (c.takeHead()) |h| return h;
                if (c.eof) return error.EndOfStream;
                if (sys.nanoTimestamp() > deadline) return error.Timeout;
                try self.step();
            }
        }

        /// The next `n` bytes from `c`.
        fn bytes(self: *Self, c: *TestClient, n: usize) ![]const u8 {
            const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
            while (true) {
                c.poll();
                if (c.in.items.len - c.pos >= n) {
                    defer c.pos += n;
                    return c.in.items[c.pos..][0..n];
                }
                if (c.eof) return error.EndOfStream;
                if (sys.nanoTimestamp() > deadline) return error.Timeout;
                try self.step();
            }
        }

        /// The next frame the server sent `c`.
        fn frame(self: *Self, c: *TestClient) !ServerFrame {
            const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
            while (true) {
                c.poll();
                if (try c.takeFrame()) |f| return f;
                if (c.eof) return error.EndOfStream;
                if (sys.nanoTimestamp() > deadline) return error.Timeout;
                try self.step();
            }
        }

        /// Waits for the server to close `c`'s connection.
        fn eof(self: *Self, c: *TestClient) !void {
            const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
            while (!c.eof) {
                c.poll();
                if (sys.nanoTimestamp() > deadline) return error.Timeout;
                try self.step();
            }
        }

        fn handlerCloses(self: *Self, n: u32) !void {
            const W = struct {
                h: *Self,
                n: u32,
                fn done(w: *const @This()) bool {
                    return w.h.handler.closes >= w.n;
                }
            };
            try self.spinUntil(&W{ .h = self, .n = n }, W.done);
        }

        /// Connects, upgrades, and checks the 101 and the greeting.
        fn upgrade(self: *Self, c: *TestClient, path: []const u8, use_tls: bool) !void {
            try c.connect(self.port, use_tls);
            if (use_tls) try self.handshake(c);
            try c.sendRequest(path, "13", "echo");
            const h = try self.head(c);
            try testing.expect(std.mem.startsWith(u8, h, "HTTP/1.1 101 Switching Protocols\r\n"));
            try testing.expect(std.mem.indexOf(u8, h, "Sec-WebSocket-Accept: " ++ sample_accept ++ "\r\n") != null);
            try testing.expect(std.mem.indexOf(u8, h, "Sec-WebSocket-Protocol: echo\r\n") != null);
            try testing.expect(std.mem.indexOf(u8, h, "X-Test: 1\r\n") != null);
            const hello = try self.frame(c);
            try testing.expectEqual(websocket.Opcode.binary, hello.opcode);
            try testing.expectEqualStrings("hello", hello.payload);
        }

        /// Until both ends are done: the client is first, and its last flight
        /// may not have been read yet. `c` is the newest connection.
        fn handshake(self: *Self, c: *TestClient) !void {
            const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
            while (!c.tls.?.handshakeComplete() or !self.server.http1_server.?.conns.?.tls.?.handshakeComplete()) {
                c.poll();
                if (c.eof) return error.EndOfStream;
                if (sys.nanoTimestamp() > deadline) return error.Timeout;
                try self.step();
            }
        }
    };
}

/// Two servers, each on a loop of its own as two workers' would be: a
/// WebSocket the first lets go of is adopted by the second at once.
const Pair = struct {
    a: Harness,
    b: Harness,
    /// Of `a`'s connections: `b` frees those it adopts there.
    memory: std.heap.DebugAllocator(.{}),
    adopted: u32,

    fn init(self: *Pair, port: u16, h1: event_loop.Http1Config) !void {
        self.adopted = 0;
        self.memory = .init;
        try self.a.init(port, h1);
        self.a.server.http1_server.?.alloc = self.memory.allocator();
        errdefer self.a.deinit();
        try self.b.init(port + 1, h1);
    }

    fn deinit(self: *Pair) void {
        self.b.deinit();
        self.a.deinit();
        if (self.memory.deinit() != .ok) @panic("leaked");
    }

    fn step(self: *Pair) !void {
        try self.a.loop.run(.no_wait);
        if (self.a.handler.handed) |h| {
            self.a.handler.handed = null;
            try testing.expect(!self.a.handler.handed_busy);
            self.b.handler.ws = try self.b.server.http1_server.?.adopt(h);
            self.adopted += 1;
        }
        try self.b.loop.run(.no_wait);
        sys.sleepNs(50 * std.time.ns_per_us);
    }

    fn frame(self: *Pair, c: *TestClient) !ServerFrame {
        const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
        while (true) {
            c.poll();
            if (try c.takeFrame()) |f| return f;
            if (c.eof) return error.EndOfStream;
            if (sys.nanoTimestamp() > deadline) return error.Timeout;
            try self.step();
        }
    }

    fn closesOnB(self: *Pair, n: u32) !void {
        const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
        while (self.b.handler.closes < n) {
            if (sys.nanoTimestamp() > deadline) return error.Timeout;
            try self.step();
        }
    }
};

// ─── Client side ─────────────────────────────────────────────────────

const ServerFrame = struct {
    fin: bool,
    opcode: websocket.Opcode,
    payload: []const u8,

    fn closeCode(self: ServerFrame) ?u16 {
        if (self.opcode != .close or self.payload.len < 2) return null;
        return std.mem.readInt(u16, self.payload[0..2], .big);
    }
};

const TestClient = struct {
    fd: posix.socket_t = sys.invalid_socket,
    tls_config: tls_client.Config = .{},
    tls: ?tls_client.Conn = null,
    /// Plaintext from the server; `pos` bytes of it consumed.
    in: std.ArrayList(u8) = .empty,
    pos: usize = 0,
    eof: bool = false,

    /// In place: the TLS connection points at `tls_config`.
    fn connect(self: *TestClient, port: u16, use_tls: bool) !void {
        return self.connectWith(port, use_tls, null);
    }

    /// `rcvbuf` is set before the handshake, so the window stays that small:
    /// Linux grows loopback buffers to MiBs, which would take a long answer
    /// whole and leave the server nothing to pace.
    fn connectWith(self: *TestClient, port: u16, use_tls: bool, rcvbuf: ?c_int) !void {
        self.* = .{};
        const fd = try sys.socket(posix.AF.INET, posix.SOCK.STREAM, 0);
        errdefer sys.close(fd);
        if (rcvbuf) |n| try sys.setsockopt(fd, posix.SOL.SOCKET, posix.SO.RCVBUF, std.mem.asBytes(&n));
        const addr = try net.Address.parseIp4("127.0.0.1", port);
        if (std.c.connect(fd, &addr.any, addr.getOsSockLen()) != 0) return error.ConnectionRefused;
        sys.setNonBlocking(fd);
        self.fd = fd;
        if (use_tls) try self.startTls("localhost", null);
    }

    fn startTls(self: *TestClient, server_name: []const u8, certificate: ?tls13.ServerCertificate) !void {
        self.tls_config = .{ .server_name = server_name, .skip_cert_verify = true, .alpn = &.{"http/1.1"}, .client_certificate = certificate };
        self.tls = try tls_client.Conn.init(testing.allocator, &self.tls_config);
        self.flushTls();
    }

    fn connectUnix(self: *TestClient, path: []const u8) !void {
        self.* = .{};
        const fd = try sys.socket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
        errdefer sys.close(fd);
        var addr: posix.sockaddr.un = .{ .path = @splat(0) };
        @memcpy(addr.path[0..path.len], path);
        if (std.c.connect(fd, @ptrCast(&addr), @sizeOf(posix.sockaddr.un)) != 0) return error.ConnectionRefused;
        sys.setNonBlocking(fd);
        self.fd = fd;
    }

    fn deinit(self: *TestClient) void {
        if (self.tls) |*t| t.deinit();
        self.in.deinit(testing.allocator);
        if (self.fd != sys.invalid_socket) sys.close(self.fd);
        self.fd = sys.invalid_socket;
    }

    /// Sends nothing more, reading on: a FIN, or over TLS a close_notify.
    fn halfClose(self: *TestClient) void {
        if (self.tls) |*t| {
            t.close();
            return self.flushTls();
        }
        sys.shutdown(self.fd, .send);
    }

    /// Drops the connection with no Close frame.
    fn abort(self: *TestClient) void {
        sys.close(self.fd);
        self.fd = sys.invalid_socket;
    }

    /// Drops it with a reset, so the kernel keeps nothing of it either.
    fn reset(self: *TestClient) void {
        const linger: std.c.linger = .{ .onoff = 1, .linger = 0 };
        sys.setsockopt(self.fd, posix.SOL.SOCKET, posix.SO.LINGER, std.mem.asBytes(&linger)) catch unreachable;
        self.abort();
    }

    fn writeAll(self: *TestClient, bytes: []const u8) void {
        var rest = bytes;
        while (rest.len > 0) {
            const rc = std.c.send(self.fd, rest.ptr, rest.len, 0);
            if (rc < 0) {
                if (sys.wouldBlock()) {
                    sys.sleepNs(100 * std.time.ns_per_us);
                    continue;
                }
                return;
            }
            rest = rest[@intCast(rc)..];
        }
    }

    fn flushTls(self: *TestClient) void {
        const t = &(self.tls orelse return);
        const out = t.pendingOutput();
        self.writeAll(out);
        t.consumeOutput(out.len);
    }

    fn send(self: *TestClient, plaintext: []const u8) !void {
        if (self.tls) |*t| {
            try t.write(plaintext);
            self.flushTls();
        } else {
            self.writeAll(plaintext);
        }
    }

    fn sendRequest(self: *TestClient, path: []const u8, version: []const u8, protocol: ?[]const u8) !void {
        var buf: [512]u8 = undefined;
        var w: std.Io.Writer = .fixed(&buf);
        try w.print("GET {s} HTTP/1.1\r\nHost: localhost\r\nUpgrade: websocket\r\nConnection: keep-alive, Upgrade\r\n" ++
            "Sec-WebSocket-Key: " ++ sample_key ++ "\r\nSec-WebSocket-Version: {s}\r\n", .{ path, version });
        if (protocol) |p| try w.print("Sec-WebSocket-Protocol: chat, {s}\r\n", .{p});
        try w.writeAll("\r\n");
        try self.send(w.buffered());
    }

    /// A masked client frame.
    fn sendFrame(self: *TestClient, opcode: websocket.Opcode, fin: bool, payload: []const u8) !void {
        var buf: [4096]u8 = undefined;
        var hdr: [10]u8 = undefined;
        const h = websocket.writeFrameHeader(&hdr, opcode, fin, payload.len);
        @memcpy(buf[0..h.len], h);
        buf[1] |= 0x80;
        const key = [4]u8{ 0xa1, 0x07, 0x5e, 0xc3 };
        @memcpy(buf[h.len..][0..4], &key);
        const body = buf[h.len + 4 ..][0..payload.len];
        @memcpy(body, payload);
        websocket.unmask(body, key);
        try self.send(buf[0 .. h.len + 4 + payload.len]);
    }

    fn poll(self: *TestClient) void {
        if (self.eof or self.fd == sys.invalid_socket) return;
        var buf: [16 * 1024]u8 = undefined;
        while (true) {
            const rc = std.c.recv(self.fd, &buf, buf.len, 0);
            if (rc < 0) {
                if (sys.wouldBlock()) return;
                self.eof = true;
                return;
            }
            if (rc == 0) {
                self.eof = true;
                return;
            }
            const data = buf[0..@intCast(rc)];
            if (self.tls) |*t| {
                t.feed(data) catch {
                    self.eof = true;
                    return;
                };
                self.flushTls();
                while (true) {
                    self.in.ensureUnusedCapacity(testing.allocator, 16 * 1024) catch return;
                    const n = t.read(self.in.unusedCapacitySlice());
                    if (n == 0) break;
                    self.in.items.len += n;
                }
            } else {
                self.in.appendSlice(testing.allocator, data) catch return;
            }
        }
    }

    fn takeHead(self: *TestClient) ?[]const u8 {
        const rest = self.in.items[self.pos..];
        const end = std.mem.indexOf(u8, rest, "\r\n\r\n") orelse return null;
        self.pos += end + 4;
        return rest[0 .. end + 4];
    }

    fn takeFrame(self: *TestClient) !?ServerFrame {
        const b = self.in.items[self.pos..];
        if (b.len < 2) return null;
        if (b[1] & 0x80 != 0) return error.MaskedServerFrame;
        var pos: usize = 2;
        const len: usize = switch (b[1] & 0x7f) {
            126 => blk: {
                if (b.len < 4) return null;
                pos = 4;
                break :blk std.mem.readInt(u16, b[2..4], .big);
            },
            127 => blk: {
                if (b.len < 10) return null;
                pos = 10;
                break :blk @intCast(std.mem.readInt(u64, b[2..10], .big));
            },
            else => |n| n,
        };
        if (b.len < pos + len) return null;
        self.pos += pos + len;
        return .{
            .fin = b[0] & 0x80 != 0,
            .opcode = @fromBackingInt(@intCast(@as(u4, @truncate(b[0])))),
            .payload = b[pos..][0..len],
        };
    }
};

/// A masked client frame written into `buf`.
fn maskedFrame(buf: []u8, opcode: websocket.Opcode, payload: []const u8) []u8 {
    var hdr: [10]u8 = undefined;
    const h = websocket.writeFrameHeader(&hdr, opcode, true, payload.len);
    @memcpy(buf[0..h.len], h);
    buf[1] |= 0x80;
    const key = [4]u8{ 0x5c, 0x21, 0xe0, 0x17 };
    @memcpy(buf[h.len..][0..4], &key);
    const body = buf[h.len + 4 ..][0..payload.len];
    @memcpy(body, payload);
    websocket.unmask(body, key);
    return buf[0 .. h.len + 4 + payload.len];
}

// ─── Tests ───────────────────────────────────────────────────────────

test "ws: upgrade, echo, a fragmented message with a ping inside, and the client's close" {
    var h: Harness = undefined;
    try h.init(29440, .{ .tls = false });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/room?token=ab", false);
    try testing.expectEqualStrings("/room?token=ab", h.handler.path_buf[0..h.handler.path_len]);
    // Ids come from the QUIC connection counter, which starts at 1.
    try testing.expect(h.handler.ws_id >= 1);

    try c.sendFrame(.binary, true, &.{ 1, 2, 3 });
    const echo = try h.frame(&c);
    try testing.expectEqual(websocket.Opcode.binary, echo.opcode);
    try testing.expectEqualSlices(u8, &.{ 1, 2, 3 }, echo.payload);

    try c.sendFrame(.text, false, "Hel");
    try c.sendFrame(.ping, true, "p!");
    try c.sendFrame(.continuation, true, "lo");
    const pong = try h.frame(&c);
    try testing.expectEqual(websocket.Opcode.pong, pong.opcode);
    try testing.expectEqualStrings("p!", pong.payload);
    const text = try h.frame(&c);
    try testing.expectEqual(websocket.Opcode.text, text.opcode);
    try testing.expectEqualStrings("Hello", text.payload);

    var p: [125]u8 = undefined;
    try c.sendFrame(.close, true, websocket.closePayload(&p, 1000, "bye"));
    const close = try h.frame(&c);
    try testing.expectEqual(@as(?u16, 1000), close.closeCode());
    try h.eof(&c);
    try h.handlerCloses(1);
    try testing.expectEqual(@as(u16, 1000), h.handler.close_code);
    try testing.expectEqualStrings("bye", h.handler.closeReason());
    try testing.expectEqual(@as(u32, 1), h.handler.closes);
}

fn pathExists(path: [*:0]const u8) bool {
    return std.c.access(path, 0) == 0;
}

test "unix socket: a WebSocket and a request, and stop() removes the file" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    const path = "/tmp/quic-zig-e2e-29620.sock";
    var h: Harness = undefined;
    var nobody: Denylist = .{};
    try h.initTls(29620, .{ .tls = false, .unix_path = path }, .{ .sources = nobody.filter() });
    var stopped = false;
    defer if (!stopped) h.deinit();
    try testing.expectEqual(@as(u16, 0), h.server.http1_server.?.port());
    try testing.expect(pathExists(path));

    var ws: TestClient = undefined;
    try ws.connectUnix(path);
    defer ws.deinit();
    try ws.sendRequest("/chat", "13", null);
    try testing.expect(std.mem.startsWith(u8, try h.head(&ws), "HTTP/1.1 101"));
    try testing.expectEqualStrings("hello", (try h.frame(&ws)).payload);
    try ws.sendFrame(.text, true, "over a file");
    try testing.expectEqualStrings("over a file", (try h.frame(&ws)).payload);
    try testing.expectEqual(posix.AF.UNIX, h.handler.ws.?.peerAddress().family);
    try testing.expectEqual(@as(?u64, null), h.handler.ws.?.rtt());

    var http: TestClient = undefined;
    try http.connectUnix(path);
    defer http.deinit();
    try http.send("GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n");
    try testing.expect(std.mem.startsWith(u8, try h.head(&http), "HTTP/1.1 200"));

    h.deinit();
    stopped = true;
    try testing.expect(!pathExists(path));
    try testing.expect(!nobody.nameless.load(.monotonic));
}

test "unix socket: replaces a dead server's file, not a live server's or a regular file" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    const path = "/tmp/quic-zig-e2e-29622.sock";
    const opts: http1.ListenOptions = .{ .quic_port = 0 };
    const config: http1.Config = .{ .tls = false, .unix_path = path };

    var addr: posix.sockaddr.un = .{ .path = @splat(0) };
    @memcpy(addr.path[0..path.len], path);
    _ = std.c.unlink(path);
    const dead = try sys.socket(posix.AF.UNIX, posix.SOCK.STREAM, 0);
    try sys.bind(dead, @ptrCast(&addr), @sizeOf(posix.sockaddr.un));
    sys.close(dead);
    try testing.expect(pathExists(path));

    var live = try http1.Server.init(testing.allocator, config, opts);
    try testing.expectError(error.AddressInUse, http1.Server.init(testing.allocator, config, opts));
    live.deinit();
    try testing.expect(!pathExists(path));

    const file = std.c.open(path, .{ .ACCMODE = .WRONLY, .CREAT = true }, @as(std.c.mode_t, 0o600));
    try testing.expect(file >= 0);
    sys.close(file);
    defer _ = std.c.unlink(path);
    try testing.expectError(error.AddressInUse, http1.Server.init(testing.allocator, config, opts));
    try testing.expect(pathExists(path));

    const long: [@sizeOf(posix.sockaddr.un)]u8 = @splat('x');
    try testing.expectError(error.NameTooLong, http1.Server.init(testing.allocator, .{ .tls = false, .unix_path = &long }, opts));
    try testing.expectError(error.FileNotFound, http1.Server.init(testing.allocator, .{ .tls = false, .unix_path = "" }, opts));
}

test "ws: rtt() reads the kernel's round trip for the TCP connection" {
    var h: Harness = undefined;
    try h.init(29454, .{ .tls = false });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", false);
    try c.sendFrame(.binary, true, "x");
    _ = try h.frame(&c);

    const rtt = h.handler.ws.?.rtt();
    switch (builtin.target.os.tag) {
        // Loopback: a sample under a second, possibly 0 at macOS's ms resolution.
        .linux, .macos => try testing.expect(rtt.? < std.time.ns_per_s),
        else => try testing.expectEqual(@as(?u64, null), rtt),
    }
}

test "ws: a frame split across reads, then two frames in one read" {
    for ([_]bool{ false, true }) |use_tls| {
        var h: Harness = undefined;
        try h.init(if (use_tls) 29451 else 29450, .{ .tls = use_tls });
        defer h.deinit();
        var c: TestClient = .{};
        defer c.deinit();
        try h.upgrade(&c, "/", use_tls);

        // Two masked frames built back to back, then cut mid-way through the
        // first: its head arrives alone, its tail with the whole second one.
        var frames: [2400]u8 = undefined;
        const first: [1000]u8 = @splat(0x61);
        const second: [1200]u8 = @splat(0x62);
        var n: usize = 0;
        n += maskedFrame(frames[n..], .binary, &first).len;
        n += maskedFrame(frames[n..], .binary, &second).len;
        try c.send(frames[0..300]);
        for (0..20) |_| try h.step();
        try c.send(frames[300..n]);

        try testing.expectEqualSlices(u8, &first, (try h.frame(&c)).payload);
        try testing.expectEqualSlices(u8, &second, (try h.frame(&c)).payload);
    }
}

test "ws: rejected, undecided and wrong-version upgrades get HTTP errors" {
    var h: Harness = undefined;
    try h.init(29441, .{ .tls = false });
    defer h.deinit();

    h.handler.mode = .reject_404;
    var a: TestClient = .{};
    defer a.deinit();
    try a.connect(h.port, false);
    try a.sendRequest("/nope", "13", null);
    try testing.expect(std.mem.startsWith(u8, try h.head(&a), "HTTP/1.1 404 "));
    try h.eof(&a);

    h.handler.mode = .undecided;
    var b: TestClient = .{};
    defer b.deinit();
    try b.connect(h.port, false);
    try b.sendRequest("/", "13", null);
    try testing.expect(std.mem.startsWith(u8, try h.head(&b), "HTTP/1.1 403 "));

    var v: TestClient = .{};
    defer v.deinit();
    try v.connect(h.port, false);
    try v.sendRequest("/", "12", null);
    const head = try h.head(&v);
    try testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 426 "));
    try testing.expect(std.mem.indexOf(u8, head, "Sec-WebSocket-Version: 13\r\n") != null);

    // The handler only saw the two well-formed upgrades, and none opened.
    try testing.expectEqual(@as(u32, 2), h.handler.upgrades);
    try testing.expectEqual(@as(u32, 0), h.handler.closes);
}

test "ws: a dropped connection reports 1006; a server close waits for the peer's" {
    var h: Harness = undefined;
    try h.init(29442, .{ .tls = false });
    defer h.deinit();

    var a: TestClient = .{};
    defer a.deinit();
    try h.upgrade(&a, "/", false);
    a.abort();
    try h.handlerCloses(1);
    try testing.expectEqual(@as(u16, 1006), h.handler.close_code);

    var b: TestClient = .{};
    defer b.deinit();
    try h.upgrade(&b, "/", false);
    try b.sendFrame(.binary, true, "close-me");
    const close = try h.frame(&b);
    try testing.expectEqual(@as(?u16, 4000), close.closeCode());
    try testing.expectEqualStrings("done", close.payload[2..]);
    // Sending after close() fails, and onWsClose waits for the handshake.
    try testing.expectEqual(@as(?event_loop.WsSendError, error.Closed), h.handler.send_after_close);
    try testing.expectEqual(@as(u32, 1), h.handler.closes);
    var p: [125]u8 = undefined;
    try b.sendFrame(.close, true, websocket.closePayload(&p, 4000, ""));
    try h.eof(&b);
    try h.handlerCloses(2);
    try testing.expectEqual(@as(u16, 4000), h.handler.close_code);
}

test "ws: protocol violations close with 1002, 1007 and 1009" {
    var h: Harness = undefined;
    try h.init(29443, .{ .tls = false, .websocket = .{ .max_message_size = 1024 } });
    defer h.deinit();

    const Case = struct { code: u16, frame: []const u8 };
    // Built by hand: an unmasked frame, invalid UTF-8, and a header
    // announcing 2000 bytes.
    const cases = [_]Case{
        .{ .code = 1002, .frame = &.{ 0x82, 0x01, 'x' } },
        .{ .code = 1007, .frame = &.{ 0x81, 0x81, 0, 0, 0, 0, 0xff } },
        .{ .code = 1009, .frame = &.{ 0x82, 0xfe, 0x07, 0xd0, 0, 0, 0, 0 } },
    };
    for (cases, 1..) |case, i| {
        var c: TestClient = .{};
        defer c.deinit();
        try h.upgrade(&c, "/", false);
        try c.send(case.frame);
        const close = try h.frame(&c);
        try testing.expectEqual(@as(?u16, case.code), close.closeCode());
        try h.eof(&c);
        try h.handlerCloses(@intCast(i));
        try testing.expectEqual(case.code, h.handler.close_code);
    }
}

test "ws: stop() sends 1001 and reports it once" {
    var h: Harness = undefined;
    try h.init(29444, .{ .tls = false });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", false);

    try testing.expect(!h.server.isStopping());
    h.server.stop();
    try testing.expect(h.server.isStopping());
    const close = try h.frame(&c);
    try testing.expectEqual(@as(?u16, 1001), close.closeCode());
    try h.eof(&c);
    try testing.expectEqual(@as(u32, 1), h.handler.closes);
    try testing.expectEqual(@as(u16, 1001), h.handler.close_code);
}

fn listenerClosed(h: *Harness) bool {
    return h.server.http1_server.?.port() == 0;
}

test "ws: drain() refuses new connections and leaves an open WebSocket working until stop()" {
    var h: Harness = undefined;
    try h.init(29483, .{ .tls = false });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", false);

    h.server.drain(.{});
    try h.spinUntil(&h, listenerClosed);
    // Refused by the kernel, rather than accepted only to be closed.
    var late: TestClient = .{};
    defer late.deinit();
    try testing.expectError(error.ConnectionRefused, late.connect(h.port, false));
    try testing.expect(!h.server.isDrained()); // the WebSocket is open

    try c.sendFrame(.binary, true, "still here");
    const echo = try h.frame(&c);
    try testing.expectEqualStrings("still here", echo.payload);
    try testing.expectEqual(@as(u32, 0), h.handler.closes);

    h.server.stop();
    try testing.expectEqual(@as(?u16, 1001), (try h.frame(&c)).closeCode());
    try h.eof(&c);
    try testing.expectEqual(@as(u16, 1001), h.handler.close_code);
}

test "ws: an idle peer gets a ping, and is dropped when it stays silent" {
    var h: Harness = undefined;
    try h.init(29445, .{ .tls = false, .websocket = .{ .ping_interval_ms = 200 } });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", false);

    const ping = try h.frame(&c);
    try testing.expectEqual(websocket.Opcode.ping, ping.opcode);
    try h.eof(&c);
    try h.handlerCloses(1);
    try testing.expectEqual(@as(u16, 1006), h.handler.close_code);
}

test "ws: a message that stops making progress is dropped, a slow one is not" {
    // Any byte counted as a sign of life, so a peer that trickled a byte per
    // interval held its unfinished message in memory for good.
    var h: Harness = undefined;
    try h.init(29460, .{ .tls = false, .websocket = .{ .ping_interval_ms = 200 } });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", false);

    // 16 KiB over ~0.6 s, well above the floor, spanning several intervals.
    var msg: [16 * 1024]u8 = undefined;
    @memset(&msg, 'm');
    try c.send(&.{ 0x82, 0xfe, 0x40, 0x00, 0, 0, 0, 0 });
    var sent: usize = 0;
    while (sent < msg.len) : (sent += 256) {
        try c.send(msg[sent..][0..256]);
        const next = sys.nanoTimestamp() + 10 * std.time.ns_per_ms;
        while (sys.nanoTimestamp() < next) try h.step();
    }
    const echo = try h.frame(&c);
    try testing.expectEqual(websocket.Opcode.binary, echo.opcode);
    try testing.expectEqual(msg.len, echo.payload.len);

    // A 64 KiB frame fed a byte every 50 ms.
    try c.send(&.{ 0x82, 0xfe, 0xff, 0xff, 0, 0, 0, 0 });
    const deadline = sys.nanoTimestamp() + 3 * std.time.ns_per_s;
    while (!c.eof) {
        if (sys.nanoTimestamp() > deadline) return error.Timeout;
        try c.send("x");
        const next = sys.nanoTimestamp() + 50 * std.time.ns_per_ms;
        while (sys.nanoTimestamp() < next and !c.eof) {
            c.poll();
            try h.step();
        }
    }
    try h.handlerCloses(1);
    try testing.expectEqual(@as(u16, 1006), h.handler.close_code);
}

test "ws: send refuses to queue past max_send_buffer for a peer that isn't reading" {
    var h: Harness = undefined;
    try h.init(29446, .{ .tls = false, .websocket = .{ .max_send_buffer = 256 * 1024 } });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", false);

    try c.sendFrame(.binary, true, "flood");
    const W = struct {
        fn done(hh: *Harness) bool {
            return hh.handler.flood_result != null;
        }
    };
    try h.spinUntil(&h, W.done);
    try testing.expectEqual(@as(?event_loop.WsSendError, error.SendBufferFull), h.handler.flood_result);
    try testing.expect(h.handler.ws.?.bufferedAmount() <= 256 * 1024);
}

fn flooded(h: *Harness) bool {
    return h.handler.flood_result != null;
}

test "ws: close() waits for the peer's Close once ours has left, behind what it still reads" {
    var h: Harness = undefined;
    try h.init(29729, .{ .tls = false, .websocket = .{ .max_send_buffer = 512 * 1024 } });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", false);
    try c.sendFrame(.binary, true, "flood");
    try h.spinUntil(&h, flooded);
    h.handler.ws.?.close(1000, "");
    {
        const conn = h.server.http1_server.?.conns.?;
        sys.test_clock = sys.nanoTimestamp();
        defer sys.test_clock = null;
        try takeSlowly(&h, &c, conn, 4);
        try testing.expectEqual(@as(i64, 5_000), conn.deadline.at_ms - timers.nowMs());
    }
    for (0..h.handler.flood_sent) |_| try testing.expectEqual(websocket.Opcode.binary, (try h.frame(&c)).opcode);
    try testing.expectEqual(@as(?u16, 1000), (try h.frame(&c)).closeCode());
    var p: [125]u8 = undefined;
    try c.sendFrame(.close, true, websocket.closePayload(&p, 1000, ""));
    try h.handlerCloses(1);
    try testing.expectEqual(@as(u16, 1000), h.handler.close_code);
}

test "ws: a client that only listens is kept while it reads a backlog, and dropped when it doesn't" {
    var h: Harness = undefined;
    try h.init(29730, .{ .tls = false, .websocket = .{ .ping_interval_ms = 100, .max_send_buffer = 16 << 20 } });
    defer h.deinit();
    var clients: [2]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    for (&clients) |*c| {
        try h.upgrade(c, "/", false);
        h.handler.flood_result = null;
        try c.sendFrame(.binary, true, "flood");
        try h.spinUntil(&h, flooded);
    }
    // The first takes 4 MB a second of its 16, over four of the timers'
    // ticks, half a second each: two without a sign of life drop a client.
    const start = sys.nanoTimestamp();
    var taken: usize = 0;
    while (true) {
        const ms: usize = @intCast(@divTrunc(sys.nanoTimestamp() - start, std.time.ns_per_ms));
        if (ms > 2_200 and h.handler.closes > 0) break;
        if (ms > 10_000) return error.Timeout;
        var some: [16 * 1024]u8 = undefined;
        if (taken < ms * 4096) taken += @intCast(@max(0, std.c.recv(clients[0].fd, &some, some.len, 0)));
        try h.step();
    }
    try testing.expectEqual(@as(u32, 1), h.handler.closes);
    try testing.expectEqual(@as(u16, 1006), h.handler.close_code);
    for (&clients) |*c| c.poll();
    try testing.expect(!clients[0].eof and clients[1].eof);
}

/// The room `conn` holds for input and output, used or not.
fn roomOf(conn: anytype) usize {
    var n = conn.in.capacity + conn.sock.active.capacity + conn.sock.pending.capacity;
    if (conn.tls) |t| n += t.app_in.capacity + t.out.capacity + t.hs_in.capacity + t.hs_out.capacity + t.records.part.capacity;
    return n;
}

fn quietHoldsNothing(port: u16, tls: bool) !void {
    var h: Harness = undefined;
    try h.init(port, .{ .tls = tls, .websocket = .{ .ping_interval_ms = 200 } });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", tls);
    const conn = h.server.http1_server.?.conns.?;

    const gpa = testing.allocator;
    const msg = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(msg);
    @memset(msg, 'm');
    const buf = try gpa.alloc(u8, msg.len + 14);
    defer gpa.free(buf);
    const framed = maskedFrame(buf, .binary, msg);
    conn.onSocketData(if (tls) try sealed(&c, framed) else framed);
    if (c.tls) |*t| t.consumeOutput(t.pendingOutput().len);
    try testing.expectEqualSlices(u8, msg, (try h.frame(&c)).payload);

    try testing.expectEqual(websocket.Opcode.ping, (try h.frame(&c)).opcode);
    try testing.expectEqual(@as(usize, 0), roomOf(conn));
    try c.sendFrame(.binary, true, "still here");
    try testing.expectEqualStrings("still here", (try h.frame(&c)).payload);
}

test "ws: a quiet connection holds nothing of the large message it carried, plain and over TLS" {
    try quietHoldsNothing(29764, false);
    try quietHoldsNothing(29765, true);
}

test "ws: a backlog's room goes once its client has read it" {
    var h: Harness = undefined;
    try h.init(29766, .{ .tls = false });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", false);
    try c.sendFrame(.binary, true, "flood");
    try h.spinUntil(&h, flooded);
    const conn = h.server.http1_server.?.conns.?;
    try testing.expect(conn.sock.buffered() > 3 << 20);
    for (0..h.handler.flood_sent) |_| _ = try h.frame(&c);
    try testing.expectEqual(@as(usize, 0), conn.sock.buffered());
    try testing.expect(roomOf(conn) <= 1 << 20);
}

test "http1: a client that sends but never reads cannot grow the send queue without end" {
    // Pipelined requests were all answered as they came, so a client that
    // never read queued responses until the server ran out of memory.
    var h: Harness = undefined;
    try h.init(29459, .{ .tls = false, .static_dir = "src/http1" });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);

    const req = "GET /missing.txt HTTP/1.1\r\nHost: a\r\n\r\n";
    var reqs: [req.len * 512]u8 = undefined;
    for (0..512) |i| @memcpy(reqs[i * req.len ..][0..req.len], req);
    var off: usize = 0;
    for (0..3000) |_| {
        const rc = std.c.send(c.fd, reqs[off..].ptr, reqs.len - off, 0);
        if (rc > 0) off = (off + @as(usize, @intCast(rc))) % req.len;
        try h.step();
    }
    const conn = h.server.http1_server.?.conns.?;
    try testing.expect(conn.sock.buffered() <= socket.high_water + 16 * 1024);
}

fn corkedSendsLeaveTogether(port: u16, tls: bool) !void {
    var h: Harness = undefined;
    try h.init(port, if (tls) .{} else .{ .tls = false });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", tls);
    try c.sendFrame(.text, true, "corked");
    for ([_][]const u8{ "a", "b", "c" }) |want| {
        const f = try h.frame(&c);
        try testing.expectEqualStrings(want, f.payload);
    }
    // Held while corked, and past the uncork: the read's answers leave together.
    try testing.expect(h.handler.corked_buffered > 0);
    try testing.expectEqual(h.handler.corked_buffered, h.handler.uncorked_buffered);
}

test "ws: corked sends wait for uncork, then leave in one send, plain and over TLS" {
    try corkedSendsLeaveTogether(29493, false);
    try corkedSendsLeaveTogether(29494, true);
}

test "ws: over TLS, answers to frames read together leave in one send, whatever records they came in" {
    var h: Harness = undefined;
    try h.init(29564, .{});
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", true);
    const conn = h.server.http1_server.?.conns.?;

    var buf: [64]u8 = undefined;
    conn.onSocketData(try sealed(&c, maskedFrame(&buf, .text, "corked")));
    c.tls.?.consumeOutput(c.tls.?.pendingOutput().len);
    const alone = h.handler.corked_buffered;
    // Read behind another record, whose answer is still here.
    try c.tls.?.write(maskedFrame(&buf, .binary, "ping"));
    conn.onSocketData(try sealed(&c, maskedFrame(&buf, .text, "corked")));
    c.tls.?.consumeOutput(c.tls.?.pendingOutput().len);
    try testing.expect(h.handler.corked_buffered > alone);
    try testing.expectEqual(@as(usize, 0), conn.sock.buffered());
    for ([_][]const u8{ "a", "b", "c", "ping", "a", "b", "c" }) |want| {
        try testing.expectEqualStrings(want, (try h.frame(&c)).payload);
    }
}

test "ws: a cork taken in onWsMessage holds past the frames it came with" {
    var h: Harness = undefined;
    try h.init(29452, .{ .tls = false });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", false);

    try c.sendFrame(.text, true, "hold");
    const W = struct {
        fn done(hh: *Harness) bool {
            return hh.handler.holding;
        }
    };
    try h.spinUntil(&h, W.done);
    try testing.expect(h.handler.ws.?.bufferedAmount() > 0);

    try c.sendFrame(.text, true, "release");
    try testing.expectEqualStrings("held", (try h.frame(&c)).payload);
}

test "ws: frames behind one whose answer passes high water are answered too" {
    var h: Harness = undefined;
    try h.init(29456, .{ .tls = false });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", false);

    // Sent in one go, so the big one's tail and the small one share a read.
    const big = try testing.allocator.alloc(u8, socket.high_water + 64 * 1024);
    defer testing.allocator.free(big);
    @memset(big, 'b');
    const frames = try testing.allocator.alloc(u8, big.len + 64);
    defer testing.allocator.free(frames);
    var n = maskedFrame(frames, .binary, big).len;
    n += maskedFrame(frames[n..], .binary, "small").len;
    var off: usize = 0;
    while (off < n) {
        const rc = std.c.send(c.fd, frames[off..n].ptr, n - off, 0);
        if (rc > 0) off += @intCast(rc);
        try h.step();
    }

    try testing.expectEqual(big.len, (try h.frame(&c)).payload.len);
    try testing.expectEqualStrings("small", (try h.frame(&c)).payload);
}

test "ws: frames answered together count only the peer's backlog against max_send_buffer" {
    var h: Harness = undefined;
    try h.init(29458, .{ .tls = false, .websocket = .{ .max_send_buffer = 4096 } });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", false);

    const payload: [1000]u8 = @splat('p');
    var frames: [12 * 1010]u8 = undefined;
    var n: usize = 0;
    for (0..12) |_| n += maskedFrame(frames[n..], .binary, &payload).len;
    try c.send(frames[0..n]);
    for (0..12) |_| try testing.expectEqual(payload.len, (try h.frame(&c)).payload.len);
}

test "ws: over TLS, with ALPN http/1.1" {
    var h: Harness = undefined;
    try h.init(29447, .{});
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/tls", true);
    try testing.expectEqualStrings("http/1.1", c.tls.?.alpn().?);

    const big: [3000]u8 = @splat(0x5a);
    try c.sendFrame(.binary, true, &big);
    const echo = try h.frame(&c);
    try testing.expectEqualSlices(u8, &big, echo.payload);

    var p: [125]u8 = undefined;
    try c.sendFrame(.close, true, websocket.closePayload(&p, 1000, ""));
    try testing.expectEqual(@as(?u16, 1000), (try h.frame(&c)).closeCode());
    try h.handlerCloses(1);
}

test "http1: a client the QUIC server's fingerprint_filter refuses is refused over TCP too" {
    const Filter = struct {
        asked: ?ja4.Ja4 = null,

        fn refuse(ctx: ?*anyopaque, fp: *const ja4.Ja4) bool {
            const self: *@This() = @ptrCast(@alignCast(ctx.?));
            self.asked = fp.*;
            return false;
        }
    };
    var filter: Filter = .{};
    var h: Harness = undefined;
    try h.initTls(29763, .{}, .{ .filter = .{ .ctx = &filter, .func = Filter.refuse } });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, true);
    try testing.expectError(error.EndOfStream, h.handshake(&c));
    try testing.expectEqual(.handshake_failure, c.tls.?.peerAlert().?);
    try testing.expectEqual('t', filter.asked.?.text()[0]);
}

/// Turns every address away while `denied`.
const Denylist = struct {
    denied: std.atomic.Value(bool) = .init(true),
    /// Asked about a peer without an address.
    nameless: std.atomic.Value(bool) = .init(false),

    fn filter(self: *Denylist) event_loop.SourceFilter {
        return .{ .ctx = self, .func = admits };
    }

    fn admits(ctx: ?*anyopaque, peer: *const posix.sockaddr.storage) bool {
        const self: *Denylist = @ptrCast(@alignCast(ctx.?));
        if (peer.family == posix.AF.INET) return !self.denied.load(.monotonic);
        self.nameless.store(true, .monotonic);
        return true;
    }
};

test "http1: an address the QUIC server's source_filter refuses is refused over TCP too" {
    var list: Denylist = .{};
    var h: Harness = undefined;
    try h.initTls(29819, .{ .tls = false }, .{ .sources = list.filter() });
    defer h.deinit();
    var denied: TestClient = .{};
    defer denied.deinit();
    try denied.connect(h.port, false);
    try h.eof(&denied);
    try testing.expectEqual(@as(usize, 0), h.server.http1_server.?.conn_count);

    // One that has reset already may have left its request, but no address.
    var gone: TestClient = .{};
    defer gone.deinit();
    try gone.connect(h.port, false);
    try gone.send("GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n");
    gone.reset();
    sys.sleepNs(20 * std.time.ns_per_ms); // before the server looks
    for (0..100) |_| try h.step();
    try testing.expect(!list.nameless.load(.monotonic));
    try testing.expectEqual(@as(usize, 0), h.server.http1_server.?.conn_count);

    list.denied.store(false, .monotonic);
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);
    try c.send("GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n");
    try testing.expect(std.mem.startsWith(u8, try h.head(&c), "HTTP/1.1 200"));
}

test "shared: an address source_filter refuses is closed on as it connects" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var list: Denylist = .{};
    var h: QueueHarness(QueueHandler) = undefined;
    try h.init(plain_queue, .{ .quic_port = 0, .source_filter = list.filter() }, 2, 0);
    defer h.pool.destroy();
    var denied: TestClient = .{};
    defer denied.deinit();
    try denied.connect(h.pool.port(), false);
    for (0..100_000) |_| {
        denied.poll();
        if (denied.eof) break;
        sys.sleepNs(50 * std.time.ns_per_us);
    } else return error.Timeout;

    list.denied.store(false, .monotonic);
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.pool.port(), false);
    try c.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
    _ = try nextAnswer(&c);
}

test "http1: listeners given one ticket key seal tickets with it; others draw their own" {
    // Equal keys are what lets one resume another's session: see tls/server.zig.
    const key: [16]u8 = @splat(0x4b);
    const old: [1][16]u8 = .{@splat(0x4a)};
    var shared: Pair = undefined;
    try shared.init(29453, .{ .ticket_key = key, .accepted_ticket_keys = &old });
    defer shared.deinit();
    try testing.expectEqual(&old, shared.a.server.http1_server.?.tlsConfig().?.accepted_ticket_keys);
    try testing.expectEqual(key, shared.a.server.http1_server.?.tlsConfig().?.ticket_key.?);
    try testing.expectEqual(key, shared.b.server.http1_server.?.tlsConfig().?.ticket_key.?);

    var own: Pair = undefined;
    try own.init(29455, .{});
    defer own.deinit();
    const a = own.a.server.http1_server.?.tlsConfig().?.ticket_key.?;
    try testing.expect(!std.mem.eql(u8, &a, &own.b.server.http1_server.?.tlsConfig().?.ticket_key.?));
}

test "http1: static files with keep-alive, HEAD, 404 and 403 on the WebSocket listener" {
    var h: Harness = undefined;
    try h.init(29448, .{ .tls = false, .static_dir = "src/http1" });
    defer h.deinit();
    const expected = try sys.readFileAlloc(testing.allocator, "src/http1/parser.zig", 1 << 20);
    defer testing.allocator.free(expected);

    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);
    // Two requests in one write: pipelined, answered in order.
    try c.send("GET /parser.zig HTTP/1.1\r\nHost: a\r\n\r\nHEAD /parser.zig HTTP/1.1\r\nHost: a\r\n\r\n");
    const get = try h.head(&c);
    try testing.expect(std.mem.startsWith(u8, get, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.indexOf(u8, get, "Alt-Svc: h3=\":29448\"") != null);
    // Pages elsewhere can't read it: the listener may be one only this browser reaches.
    try testing.expect(std.mem.indexOf(u8, get, "Access-Control-") == null);
    try testing.expectEqualStrings(expected, try h.bytes(&c, expected.len));
    const head = try h.head(&c);
    try testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 200 OK\r\n"));

    // Same connection: errors keep it alive too.
    try c.send("GET /missing.txt HTTP/1.1\r\nHost: a\r\n\r\n");
    const missing = try h.head(&c);
    try testing.expect(std.mem.startsWith(u8, missing, "HTTP/1.1 404 "));
    _ = try h.bytes(&c, "Not found".len);
    try c.send("GET /../build.zig HTTP/1.1\r\nHost: a\r\n\r\n");
    try testing.expect(std.mem.startsWith(u8, try h.head(&c), "HTTP/1.1 403 "));
    _ = try h.bytes(&c, "Forbidden".len);

    try c.send("POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 0\r\n\r\n");
    try testing.expect(std.mem.startsWith(u8, try h.head(&c), "HTTP/1.1 405 "));
    try h.eof(&c);
}

/// Opens a WebTransport stream, sends "wt-ping", and keeps the echo.
const WtEchoClient = struct {
    pub const protocol: event_loop.Protocol = .webtransport;
    echo_buf: [32]u8 = undefined,
    echo_len: usize = 0,

    pub fn onSessionReady(_: *WtEchoClient, session: *event_loop.ClientSession, session_id: u64) void {
        const sid = session.openBidiStream(session_id, null) catch return;
        session.sendStreamData(sid, "wt-ping") catch return;
    }

    pub fn onStreamData(self: *WtEchoClient, _: *event_loop.ClientSession, _: u64, data: []const u8, _: bool) void {
        const n = @min(data.len, self.echo_buf.len - self.echo_len);
        @memcpy(self.echo_buf[self.echo_len..][0..n], data[0..n]);
        self.echo_len += n;
    }

    fn done(self: *WtEchoClient) bool {
        return self.echo_len >= "wt-ping".len;
    }
};

test "ws: a WebTransport client and a WebSocket client share one handler and loop" {
    var h: Harness = undefined;
    try h.init(29449, .{});
    defer h.deinit();

    var wh = WtEchoClient{};
    var wt_client = try event_loop.Client(WtEchoClient).init(testing.allocator, &wh, .{
        .port = h.port,
        .skip_cert_verify = true,
        .loop = &h.loop,
    });
    wt_client.start();
    defer {
        wt_client.stop();
        const S = struct {
            fn done(cl: *event_loop.Client(WtEchoClient)) bool {
                return cl.isStopped();
            }
        };
        h.spinUntil(&wt_client, S.done) catch {};
        wt_client.deinit();
    }

    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/mixed", true);
    try c.sendFrame(.binary, true, "ws-ping");
    try testing.expectEqualStrings("ws-ping", (try h.frame(&c)).payload);

    try h.spinUntil(&wh, WtEchoClient.done);
    try testing.expectEqualStrings("wt-ping", wh.echo_buf[0..wh.echo_len]);

    // One counter for both: the WebSocket's id is no session's.
    try testing.expectEqual(@as(usize, 1), h.handler.wt_sessions);
    try testing.expect(h.handler.ws_id != h.handler.wt_session_ids[0]);
    try testing.expect(h.server.passes > 0 and h.server.pass_ns > 0);
}

test "ws: handed over to a server on another loop, with the message behind the move" {
    // A socket stays on its first completion port.
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    for ([_]bool{ false, true }) |use_tls| {
        var p: Pair = undefined;
        try p.init(if (use_tls) 29472 else 29470, .{ .tls = use_tls });
        defer p.deinit();
        var c: TestClient = .{};
        defer c.deinit();
        try p.a.upgrade(&c, "/", use_tls);
        try c.sendFrame(.binary, true, "before");
        try testing.expectEqualStrings("before", (try p.frame(&c)).payload);

        // In one write, so the first server reads both and delivers one.
        var frames: [64]u8 = undefined;
        var n = maskedFrame(&frames, .binary, "move").len;
        n += maskedFrame(frames[n..], .binary, "behind").len;
        try c.send(frames[0..n]);
        try testing.expectEqualStrings("behind", (try p.frame(&c)).payload);
        try testing.expectEqual(@as(u32, 1), p.adopted);
        try testing.expectEqual(p.a.handler.ws_id, p.b.handler.ws.?.id());
        try c.sendFrame(.binary, true, "after");
        try testing.expectEqualStrings("after", (try p.frame(&c)).payload);
        try testing.expectEqual(@as(usize, 0), p.a.server.http1_server.?.conn_count);
        try testing.expectEqual(@as(usize, 1), p.b.server.http1_server.?.ws_count);
        // Its ping timer went with it.
        try testing.expect(p.a.server.http1_server.?.timers.head == null);
        try testing.expect(p.b.server.http1_server.?.timers.head != null);

        var cp: [125]u8 = undefined;
        try c.sendFrame(.close, true, websocket.closePayload(&cp, 1000, ""));
        try testing.expectEqual(@as(?u16, 1000), (try p.frame(&c)).closeCode());
        try p.closesOnB(1);
        try testing.expectEqual(@as(u32, 0), p.a.handler.closes);
    }
}

test "ws: a handover in the middle of a message, what is buffered of it the first server's" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest; // see the handover test
    var p: Pair = undefined;
    try p.init(29825, .{ .tls = false });
    defer p.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try p.a.upgrade(&c, "/", false);
    const part: [1000]u8 = @splat('p');
    try c.sendFrame(.binary, false, part[0..100]);
    try c.sendFrame(.continuation, true, part[0..100]);
    try testing.expectEqual(@as(usize, 200), (try p.frame(&c)).payload.len);

    // One frame cut in two, then a message in two frames.
    var frames: [64]u8 = undefined;
    var n = maskedFrame(&frames, .binary, "move").len;
    const cut = n + 10;
    n += maskedFrame(frames[n..], .binary, "cut in two").len;
    try c.send(frames[0..cut]);
    while (p.adopted == 0) try p.step();
    try c.send(frames[cut..n]);
    try testing.expectEqualStrings("cut in two", (try p.frame(&c)).payload);
    try c.sendFrame(.binary, false, &part);
    try c.sendFrame(.continuation, true, &part);
    try testing.expectEqual(2 * part.len, (try p.frame(&c)).payload.len);
}

test "ws: a handover waits out a write in flight, and the new server sends the rest" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest; // see the handover test
    // Asked for with a write in flight, or once the flood drained enough for
    // the next message to be read. `Pair.step` checks nothing was in flight
    // when it moved.
    for ([_]bool{ true, false }) |at_once| {
        var p: Pair = undefined;
        try p.init(29474, .{ .tls = false });
        defer p.deinit();
        var c: TestClient = .{};
        defer c.deinit();
        try p.a.upgrade(&c, "/", false);
        if (at_once) {
            try c.sendFrame(.binary, true, "flood, move");
        } else {
            try c.sendFrame(.binary, true, "flood");
            try c.sendFrame(.binary, true, "move");
        }
        try c.sendFrame(.binary, true, "behind");
        try expectFloodThenBehind(&p, &c);
        try testing.expect(p.a.handler.flood_result != null);
    }
}

fn expectFloodThenBehind(p: *Pair, c: *TestClient) !void {
    var floods: usize = 0;
    while (true) {
        const f = try p.frame(c);
        if (f.payload.len != 16 * 1024) {
            try testing.expectEqualStrings("behind", f.payload);
            break;
        }
        floods += 1;
    }
    try testing.expectEqual(p.a.handler.flood_sent, floods);
    try testing.expectEqual(@as(u32, 1), p.adopted);
}

test "ws: a peer that drops while handed over is closed by the new server" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest; // see the handover test
    var p: Pair = undefined;
    try p.init(29480, .{ .tls = false });
    defer p.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try p.a.upgrade(&c, "/", false);
    try c.sendFrame(.binary, true, "move");
    c.abort();
    try p.closesOnB(1);
    try testing.expectEqual(@as(u16, 1006), p.b.handler.close_code);
    try testing.expectEqual(@as(u32, 1), p.adopted);
    try testing.expectEqual(@as(u32, 0), p.a.handler.closes);
}

test "ws: handOver only from onWsMessage; a discarded handover ends the connection" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest; // see the handover test
    var h: Harness = undefined;
    try h.init(29478, .{ .tls = false });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", false);
    try testing.expectError(error.NotInMessage, h.handler.ws.?.handOver());

    try c.sendFrame(.binary, true, "move");
    const W = struct {
        fn done(hh: *Harness) bool {
            return hh.handler.handed != null;
        }
    };
    try h.spinUntil(&h, W.done);
    try testing.expectEqual(@as(usize, 0), h.server.http1_server.?.conn_count);
    h.handler.handed.?.discard();
    try h.eof(&c);
    try testing.expectEqual(@as(u32, 0), h.handler.closes);
}

test "ws: a client that takes nothing is cut off while its WebSocket waits to move" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest; // see the handover test
    var h: Harness = undefined;
    try h.init(29804, .{ .tls = false });
    defer h.deinit();
    try h.smallBuffers();
    var c: TestClient = .{};
    defer c.deinit();
    try c.connectWith(h.port, false, 8 * 1024);
    try c.sendRequest("/", "13", null);
    _ = try h.head(&c);
    const conn = h.server.http1_server.?.conns.?;
    // Echoes it leaves unread, until the kernel takes no more of them.
    const message: [4000]u8 = @splat('e');
    for (0..2000) |_| {
        const before = conn.sock.drained + conn.sock.buffered();
        try c.sendFrame(.binary, true, &message);
        for (0..100_000) |_| {
            if (conn.sock.drained + conn.sock.buffered() > before) break;
            try h.step();
        } else return error.Timeout;
        for (0..5) |_| try h.step();
        if (conn.sock.buffered() > 0) break;
    } else return error.TestUnexpectedResult;
    try c.sendFrame(.binary, true, "move");
    for (0..100_000) |_| {
        if (conn.phase == .moving) break;
        try h.step();
    } else return error.Timeout;

    sys.test_clock = sys.nanoTimestamp();
    defer sys.test_clock = null;
    sys.test_clock.? += 31 * std.time.ns_per_s;
    for (0..100_000) |_| {
        if (h.handler.closes > 0) break;
        try h.step();
    } else return error.Timeout;
    try testing.expectEqual(@as(u16, 1006), h.handler.close_code);
    try testing.expect(h.handler.handed == null);
}

test "ws: a server that stops while a WebSocket waits to move closes it there" {
    var h: Harness = undefined;
    try h.init(29479, .{ .tls = false });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try h.upgrade(&c, "/", false);
    try c.sendFrame(.binary, true, "move");
    // The loop iteration that reads the move lets go of it on a later one.
    const conn = h.server.http1_server.?.conns.?;
    const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
    while (conn.phase != .moving) {
        if (sys.nanoTimestamp() > deadline) return error.Timeout;
        c.poll();
        try h.loop.run(.no_wait);
    }

    h.server.stop();
    try h.handlerCloses(1);
    try testing.expectEqual(@as(u16, 1001), h.handler.close_code);
    for (0..20) |_| try h.step();
    try testing.expect(h.handler.handed == null);
}

test "http1: onHttpRequest answers what it takes; the rest goes to the static files" {
    var h: Harness = undefined;
    try h.init(29482, .{ .tls = false, .static_dir = "src/http1" });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);

    try c.send("GET /hello HTTP/1.1\r\nHost: a\r\n\r\n");
    const head = try h.head(&c);
    try testing.expect(std.mem.startsWith(u8, head, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.indexOf(u8, head, "Content-Type: text/plain\r\n") != null);
    try testing.expectEqualStrings("hi there", try h.bytes(&c, 8));

    // Same connection: HEAD has no body, and an unanswered path is a file.
    try c.send("HEAD /hello HTTP/1.1\r\nHost: a\r\n\r\n");
    try testing.expect(std.mem.indexOf(u8, try h.head(&c), "Content-Length: 8\r\n") != null);
    try c.send("GET /missing.txt HTTP/1.1\r\nHost: a\r\n\r\n");
    try testing.expect(std.mem.startsWith(u8, try h.head(&c), "HTTP/1.1 404 "));

    // respondWith adds its own header lines.
    try c.send("GET /cors HTTP/1.1\r\nHost: a\r\n\r\n");
    const cors = try h.head(&c);
    try testing.expect(std.mem.indexOf(u8, cors, "Content-Type: application/json\r\nContent-Length: 2\r\nAccess-Control-Allow-Origin: *\r\n") != null);
    try testing.expectEqualStrings("[]", try h.bytes(&c, 2));
}

// ─── Raw connections ─────────────────────────────────────────────────

/// Serves what the server doesn't answer itself: echoes it, and records
/// what it saw. "close" asks for a goodbye and a close; "big" for writes
/// until they queue past high water.
const RawHandler = struct {
    pub const protocol: event_loop.Protocol = .webtransport;

    raw: ?*event_loop.RawConn = null,
    opens: u32 = 0,
    closes: u32 = 0,
    drains: u32 = 0,
    ends: u32 = 0,
    /// `peerClosed` at `onRawEnd`.
    peer_closed: ?bool = null,
    /// Close on the peer's end, as Node's http.Server does by default; off,
    /// the connection stays open for a reply to a half-closed peer.
    close_on_end: bool = true,
    /// Bytes the "big" writes made, `bufferedAmount` after them, and at `onRawDrain`.
    big_written: usize = 0,
    queued_after_big: usize = 0,
    queued_at_drain: usize = 0,
    pause_on_open: bool = false,
    received: std.ArrayList(u8) = .empty,

    pub fn onWsUpgrade(_: *RawHandler, req: *WsRequest, _: []const u8) void {
        _ = req.accept(.{}) catch {};
    }

    pub fn onHttpRequest(_: *RawHandler, req: *event_loop.HttpRequest, target: []const u8) void {
        if (std.mem.eql(u8, target, "/hello")) req.respond(200, "text/plain", "hi");
    }

    pub fn onRawOpen(self: *RawHandler, raw: *event_loop.RawConn) void {
        self.opens += 1;
        self.raw = raw;
        if (self.pause_on_open) raw.pauseReading();
    }

    pub fn onRawData(self: *RawHandler, raw: *event_loop.RawConn, data: []const u8) void {
        self.received.appendSlice(testing.allocator, data) catch unreachable;
        if (std.mem.endsWith(u8, data, "close")) {
            raw.write("bye") catch unreachable;
            return raw.close();
        }
        if (std.mem.endsWith(u8, data, "corked")) {
            // Past low water while corked: a drain is owed, and the uncork
            // that sends it all must still pay it.
            const chunk: [16 * 1024]u8 = @splat('c');
            raw.cork();
            while (raw.bufferedAmount() < socket.low_water) {
                raw.write(&chunk) catch unreachable;
                self.big_written += chunk.len;
            }
            self.queued_after_big = raw.bufferedAmount();
            raw.uncork();
            return;
        }
        if (std.mem.endsWith(u8, data, "big")) {
            // Until something queues: the kernel's buffers take the first
            // megabytes on loopback, however many that is.
            const chunk: [64 * 1024]u8 = @splat('b');
            while (raw.bufferedAmount() <= socket.high_water and self.big_written < 64 << 20) {
                raw.write(&chunk) catch unreachable;
                self.big_written += chunk.len;
            }
            self.queued_after_big = raw.bufferedAmount();
            return;
        }
        raw.write(data) catch unreachable;
    }

    pub fn onRawClose(self: *RawHandler, raw: *event_loop.RawConn) void {
        self.closes += 1;
        if (self.raw == raw) self.raw = null;
    }

    pub fn onRawEnd(self: *RawHandler, raw: *event_loop.RawConn) void {
        self.ends += 1;
        self.peer_closed = raw.peerClosed();
        if (self.close_on_end) raw.close();
    }

    pub fn onRawDrain(self: *RawHandler, raw: *event_loop.RawConn) void {
        self.drains += 1;
        self.queued_at_drain = raw.bufferedAmount();
    }
};

const RawHarness = HarnessFor(RawHandler);

fn rawOpened(h: *RawHarness) bool {
    return h.handler.opens > 0;
}

test "http1: what the handler doesn't answer reaches onRawOpen as bytes, request line first, with its connection" {
    var h: RawHarness = undefined;
    try h.init(29484, .{ .tls = false });
    defer h.deinit();
    defer h.handler.received.deinit(testing.allocator);
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);

    // onHttpRequest still answers first, and the connection stays the server's.
    try c.send("GET /hello HTTP/1.1\r\nHost: a\r\n\r\n");
    try testing.expect(std.mem.startsWith(u8, try h.head(&c), "HTTP/1.1 200 OK\r\n"));
    try testing.expectEqualStrings("hi", try h.bytes(&c, 2));
    try testing.expectEqual(@as(u32, 0), h.handler.opens);

    // A method and a body the server can't serve itself.
    const post = "POST /matchmake/joinOrCreate/room HTTP/1.1\r\nHost: a\r\nContent-Length: 7\r\n\r\n{\"a\":1}";
    try c.send(post);
    try testing.expectEqualStrings(post, try h.bytes(&c, post.len));
    try testing.expectEqual(@as(u32, 1), h.handler.opens);

    // From here on everything is the handler's, even what the server would answer.
    const get = "GET /hello HTTP/1.1\r\nHost: a\r\n\r\n";
    try c.send(get);
    try testing.expectEqualStrings(get, try h.bytes(&c, get.len));
    try testing.expectEqualStrings(post ++ get, h.handler.received.items);
    try testing.expectEqual(@as(u32, 1), h.handler.opens);

    // An upgrade on another connection is still a WebSocket.
    var ws: TestClient = .{};
    defer ws.deinit();
    try ws.connect(h.port, false);
    try ws.sendRequest("/", "13", null);
    try testing.expect(std.mem.startsWith(u8, try h.head(&ws), "HTTP/1.1 101 Switching Protocols\r\n"));
    try testing.expectEqual(@as(u32, 1), h.handler.opens);
}

test "http1: a raw connection's close sends what was queued first; a peer's end reports it too" {
    var h: RawHarness = undefined;
    try h.init(29485, .{ .tls = false });
    defer h.deinit();
    defer h.handler.received.deinit(testing.allocator);

    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);
    try c.send("DELETE /x HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nclose");
    try testing.expectEqualStrings("bye", try h.bytes(&c, 3));
    try h.eof(&c);
    try h.handlerCloses(1);

    var d: TestClient = .{};
    defer d.deinit();
    try d.connect(h.port, false);
    const put = "PUT /y HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi";
    try d.send(put);
    _ = try h.bytes(&d, put.len); // left unread, closing would be a reset
    d.abort();
    try h.handlerCloses(2);
    try testing.expect(h.handler.raw == null);
    try testing.expectEqual(@as(u32, 1), h.handler.ends);
}

test "http1: pauseReading holds input back until resumeReading" {
    var h: RawHarness = undefined;
    try h.init(29486, .{ .tls = false });
    defer h.deinit();
    defer h.handler.received.deinit(testing.allocator);
    h.handler.pause_on_open = true;

    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);
    const req = "POST /up HTTP/1.1\r\nHost: a\r\nContent-Length: 4\r\n\r\nbody";
    try c.send(req);
    try h.spinUntil(&h, rawOpened);
    for (0..50) |_| try h.step();
    try testing.expectEqual(@as(usize, 0), h.handler.received.items.len);

    h.handler.raw.?.resumeReading();
    try testing.expectEqualStrings(req, try h.bytes(&c, req.len));
    try testing.expectEqualStrings(req, h.handler.received.items);
}

test "http1: a raw write that queues owes onRawDrain, paid once the peer reads it down" {
    var h: RawHarness = undefined;
    try h.init(29487, .{ .tls = false });
    defer h.deinit();
    defer h.handler.received.deinit(testing.allocator);

    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);
    try c.send("POST /dl HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nbig");
    try h.spinUntil(&h, rawOpened);
    try testing.expect(h.handler.queued_after_big > socket.high_water);
    try testing.expect(h.handler.raw.?.owesDrain());

    _ = try h.bytes(&c, h.handler.big_written);
    const W = struct {
        fn done(hh: *RawHarness) bool {
            return hh.handler.drains > 0;
        }
    };
    try h.spinUntil(&h, W.done);
    for (0..20) |_| try h.step();
    try testing.expectEqual(@as(u32, 1), h.handler.drains);
    try testing.expect(h.handler.queued_at_drain < socket.low_water);
    try testing.expect(!h.handler.raw.?.owesDrain());
}

test "http1: a corked raw write past low water still owes onRawDrain, paid after the uncork" {
    var h: RawHarness = undefined;
    try h.init(29495, .{ .tls = false });
    defer h.deinit();
    defer h.handler.received.deinit(testing.allocator);

    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);
    try c.send("POST /c HTTP/1.1\r\nHost: a\r\nContent-Length: 6\r\n\r\ncorked");
    try h.spinUntil(&h, rawOpened);
    try testing.expect(h.handler.queued_after_big >= socket.low_water);

    _ = try h.bytes(&c, h.handler.big_written);
    const W = struct {
        fn done(hh: *RawHarness) bool {
            return hh.handler.drains > 0;
        }
    };
    try h.spinUntil(&h, W.done);
    try testing.expectEqual(@as(u32, 1), h.handler.drains);
    try testing.expect(!h.handler.raw.?.owesDrain());
}

test "http1: raw connections over TLS hold drain() open and end at stop()" {
    var h: RawHarness = undefined;
    try h.init(29488, .{});
    defer h.deinit();
    defer h.handler.received.deinit(testing.allocator);

    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, true);
    try h.handshake(&c);
    const req = "PATCH /tls HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nabc";
    try c.send(req);
    try testing.expectEqualStrings(req, try h.bytes(&c, req.len));

    h.server.drain(.{});
    for (0..20) |_| try h.step();
    try testing.expect(!h.server.isDrained());
    try testing.expectEqual(@as(u32, 0), h.handler.closes);

    h.server.stop();
    try h.eof(&c);
    try h.handlerCloses(1);
}

fn replyAfterHalfClose(port: u16, h1: event_loop.Http1Config, use_tls: bool) !void {
    var h: RawHarness = undefined;
    try h.init(port, h1);
    defer h.deinit();
    defer h.handler.received.deinit(testing.allocator);
    h.handler.close_on_end = false;
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, use_tls);
    if (use_tls) try h.handshake(&c);

    const req = "POST /half HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi";
    try c.send(req);
    try testing.expectEqualStrings(req, try h.bytes(&c, req.len));
    c.halfClose();
    for (0..30) |_| try h.step();
    try testing.expectEqual(@as(u32, 0), h.handler.closes);
    try testing.expectEqual(@as(u32, 1), h.handler.ends);

    h.handler.raw.?.write("late reply") catch unreachable;
    h.handler.raw.?.close();
    try testing.expectEqualStrings("late reply", try h.bytes(&c, 10));
    try h.eof(&c);
    try h.handlerCloses(1);
}

test "http1: a raw connection's peer may half-close and still get the handler's reply" {
    try replyAfterHalfClose(29489, .{ .tls = false }, false);
    try replyAfterHalfClose(29490, .{}, true);
}

test "http1: a raw connection over TLS that ends without close_notify was cut off" {
    for ([_]struct { port: u16, tls: bool, close_notify: bool, peer_closed: bool }{
        .{ .port = 29760, .tls = true, .close_notify = true, .peer_closed = true },
        .{ .port = 29761, .tls = true, .close_notify = false, .peer_closed = false },
        .{ .port = 29762, .tls = false, .close_notify = false, .peer_closed = true },
    }) |t| {
        errdefer std.debug.print("{any}\n", .{t});
        var h: RawHarness = undefined;
        try h.init(t.port, .{ .tls = t.tls });
        defer h.deinit();
        defer h.handler.received.deinit(testing.allocator);
        var c: TestClient = .{};
        defer c.deinit();
        try c.connect(h.port, t.tls);
        if (t.tls) try h.handshake(&c);
        try c.send("POST /up HTTP/1.0\r\n\r\nall of it?");
        try h.spinUntil(&h, rawOpened);
        if (t.close_notify) c.halfClose() else sys.shutdown(c.fd, .send);
        try h.handlerCloses(1);
        try testing.expectEqual(t.peer_closed, h.handler.peer_closed.?);
    }
}

test "http1: a raw connection's abort drops what was queued, and onRawClose follows" {
    var h: RawHarness = undefined;
    try h.init(29492, .{ .tls = false });
    defer h.deinit();
    defer h.handler.received.deinit(testing.allocator);
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);

    try c.send("POST /dl HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\nbig");
    try h.spinUntil(&h, rawOpened);
    try testing.expect(h.handler.queued_after_big > socket.high_water);

    h.handler.raw.?.abort();
    try testing.expectEqual(@as(u32, 0), h.handler.closes); // never from inside the call
    try h.eof(&c);
    // What was queued never left; only what the kernel already had arrived.
    try testing.expect(c.in.items.len + h.handler.queued_after_big <= h.handler.big_written);
    try h.handlerCloses(1);
}

fn closesOnceWritesFail(port: u16, h1: event_loop.Http1Config, use_tls: bool, comptime ask: []const u8) !void {
    var h: RawHarness = undefined;
    try h.init(port, h1);
    defer h.deinit();
    defer h.handler.received.deinit(testing.allocator);
    h.handler.close_on_end = false; // an answer goes on past the client's end
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, use_tls);
    if (use_tls) try h.handshake(&c);
    try c.send(std.fmt.comptimePrint("POST /sse HTTP/1.1\r\nHost: a\r\nContent-Length: {d}\r\n\r\n", .{ask.len}) ++ ask);
    try h.spinUntil(&h, rawOpened);
    const owed = h.handler.raw.?.owesDrain();
    c.abort();

    const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
    while (h.server.http1_server.?.conn_count > 0) {
        if (sys.nanoTimestamp() > deadline) return error.Timeout;
        if (h.handler.raw) |raw| if (!owed) raw.write("data: beat\n\n") catch {};
        try h.step();
    }
    try testing.expectEqual(@as(u32, 1), h.handler.closes);
    try testing.expectEqual(@as(u32, 0), h.handler.drains);
}

test "http1: a raw connection whose writes fail is closed, its handler told once, a drain it was owed dropped" {
    try closesOnceWritesFail(29724, .{ .tls = false }, false, "hi");
    try closesOnceWritesFail(29725, .{}, true, "hi");
    try closesOnceWritesFail(29726, .{ .tls = false }, false, "big");
}

/// Takes every request as an exchange: answers "/now" inside the callback,
/// passes "/raw" there, and leaves the rest pending for the test.
const ExchangeHandler = struct {
    pub const protocol: event_loop.Protocol = .webtransport;

    offers: u32 = 0,
    gone: u32 = 0,
    pending: ?*event_loop.HttpExchange = null,
    target_buf: [64]u8 = undefined,
    target_len: usize = 0,
    body_buf: [64]u8 = undefined,
    body_len: usize = 0,
    method_buf: [8]u8 = undefined,
    method_len: usize = 0,
    raw_opens: u32 = 0,
    raw_ends: u32 = 0,
    raw_received: std.ArrayList(u8) = .empty,

    pub fn onRawEnd(self: *ExchangeHandler, _: *event_loop.RawConn) void {
        self.raw_ends += 1;
    }

    pub fn onWsUpgrade(_: *ExchangeHandler, req: *WsRequest, _: []const u8) void {
        _ = req.accept(.{}) catch {};
    }

    pub fn onHttpExchange(self: *ExchangeHandler, ex: *event_loop.HttpExchange) void {
        self.offers += 1;
        self.target_len = @min(ex.target().len, self.target_buf.len);
        @memcpy(self.target_buf[0..self.target_len], ex.target()[0..self.target_len]);
        self.body_len = @min(ex.body().len, self.body_buf.len);
        @memcpy(self.body_buf[0..self.body_len], ex.body()[0..self.body_len]);
        self.method_len = @min(ex.method().len, self.method_buf.len);
        @memcpy(self.method_buf[0..self.method_len], ex.method()[0..self.method_len]);
        if (std.mem.eql(u8, ex.target(), "/now")) return ex.respond(200, "Content-Type: text/plain\r\n", "now");
        if (std.mem.eql(u8, ex.target(), "/raw")) return ex.pass();
        self.pending = ex;
    }

    pub fn onHttpExchangeGone(self: *ExchangeHandler, ex: *event_loop.HttpExchange) void {
        self.gone += 1;
        if (self.pending == ex) self.pending = null;
    }

    pub fn onRawOpen(self: *ExchangeHandler, _: *event_loop.RawConn) void {
        self.raw_opens += 1;
    }

    pub fn onRawData(self: *ExchangeHandler, _: *event_loop.RawConn, data: []const u8) void {
        self.raw_received.appendSlice(testing.allocator, data) catch unreachable;
    }

    pub fn onRawClose(_: *ExchangeHandler, _: *event_loop.RawConn) void {}

    fn target(self: *const ExchangeHandler) []const u8 {
        return self.target_buf[0..self.target_len];
    }
};

const ExchangeHarness = HarnessFor(ExchangeHandler);

fn offeredTwice(h: *ExchangeHarness) bool {
    return h.handler.offers >= 2;
}

fn exchangePending(h: *ExchangeHarness) bool {
    return h.handler.pending != null;
}

test "http1: an exchange is answered after its callback, then the request pipelined behind it is offered" {
    var h: ExchangeHarness = undefined;
    try h.init(29496, .{ .tls = false });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);

    try c.send("POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 2\r\n\r\nhiGET /b HTTP/1.1\r\nHost: x\r\n\r\n");
    try h.spinUntil(&h, exchangePending);
    try testing.expectEqualStrings("POST", h.handler.method_buf[0..h.handler.method_len]);
    try testing.expectEqualStrings("/a", h.handler.target());
    try testing.expectEqualStrings("hi", h.handler.body_buf[0..h.handler.body_len]);
    // The second waits for the first's answer.
    for (0..20) |_| try h.step();
    try testing.expectEqual(@as(u32, 1), h.handler.offers);

    const first = h.handler.pending.?;
    h.handler.pending = null;
    first.respond(201, "Content-Type: text/plain\r\nX-Test: 1\r\n", "made");
    const head1 = try h.head(&c);
    try testing.expect(std.mem.startsWith(u8, head1, "HTTP/1.1 201 Created\r\n"));
    try testing.expect(std.mem.indexOf(u8, head1, "Content-Length: 4\r\n") != null);
    try testing.expect(std.mem.indexOf(u8, head1, "X-Test: 1\r\n") != null);
    try testing.expectEqualStrings("made", try h.bytes(&c, 4));

    try h.spinUntil(&h, exchangePending);
    try testing.expectEqualStrings("/b", h.handler.target());
    try testing.expectEqual(@as(usize, 0), h.handler.body_len);
    h.handler.pending.?.respond(200, "", "");
    const head2 = try h.head(&c);
    try testing.expect(std.mem.startsWith(u8, head2, "HTTP/1.1 200 OK\r\n"));
    try testing.expectEqual(@as(u32, 0), h.handler.gone);
}

test "http1: an exchange answered inside its callback, and passed ones reach the raw handler whole" {
    var h: ExchangeHarness = undefined;
    try h.init(29497, .{ .tls = false });
    defer h.deinit();
    defer h.handler.raw_received.deinit(testing.allocator);

    var a: TestClient = .{};
    defer a.deinit();
    try a.connect(h.port, false);
    try a.send("GET /now HTTP/1.1\r\nHost: x\r\n\r\n");
    try testing.expect(std.mem.startsWith(u8, try h.head(&a), "HTTP/1.1 200 OK\r\n"));
    try testing.expectEqualStrings("now", try h.bytes(&a, 3));

    // Passed inside the callback.
    const raw_req = "POST /raw HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc";
    var b: TestClient = .{};
    defer b.deinit();
    try b.connect(h.port, false);
    try b.send(raw_req);
    const W = struct {
        fn got(hh: *ExchangeHarness, n: usize) bool {
            return hh.handler.raw_received.items.len >= n;
        }
        fn first(hh: *ExchangeHarness) bool {
            return got(hh, raw_req.len);
        }
        fn both(hh: *ExchangeHarness) bool {
            return got(hh, 2 * raw_req.len - "/raw".len + "/later".len);
        }
    };
    try h.spinUntil(&h, W.first);
    try testing.expectEqualStrings(raw_req, h.handler.raw_received.items);

    // Passed after it.
    var d: TestClient = .{};
    defer d.deinit();
    try d.connect(h.port, false);
    const later_req = "POST /later HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc";
    try d.send(later_req);
    try h.spinUntil(&h, exchangePending);
    h.handler.pending.?.pass();
    h.handler.pending = null;
    try h.spinUntil(&h, W.both);
    try testing.expectEqualStrings(later_req, h.handler.raw_received.items[raw_req.len..]);
    try testing.expectEqual(@as(u32, 2), h.handler.raw_opens);
}

test "http1: a chunked request isn't offered; a half-closed peer still gets its answer; stop() ends a pending one" {
    var h: ExchangeHarness = undefined;
    try h.init(29498, .{ .tls = false });
    defer h.deinit();
    defer h.handler.raw_received.deinit(testing.allocator);

    var a: TestClient = .{};
    defer a.deinit();
    try a.connect(h.port, false);
    try a.send("POST /up HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n3\r\nabc\r\n0\r\n\r\n");
    const W = struct {
        fn rawOpened(hh: *ExchangeHarness) bool {
            return hh.handler.raw_opens > 0;
        }
        fn isGone(hh: *ExchangeHarness) bool {
            return hh.handler.gone > 0;
        }
    };
    try h.spinUntil(&h, W.rawOpened);
    try testing.expectEqual(@as(u32, 0), h.handler.offers);

    // TCP can't tell a half-close from a peer that left: it waits.
    var b: TestClient = .{};
    defer b.deinit();
    try b.connect(h.port, false);
    try b.send("GET /half HTTP/1.1\r\nHost: x\r\n\r\n");
    try h.spinUntil(&h, exchangePending);
    b.halfClose();
    for (0..20) |_| try h.step();
    try testing.expectEqual(@as(u32, 0), h.handler.gone);
    h.handler.pending.?.respond(200, "", "late");
    h.handler.pending = null;
    const head = try h.head(&b);
    try testing.expect(std.mem.indexOf(u8, head, "Connection: close\r\n") != null);
    try testing.expectEqualStrings("late", try h.bytes(&b, 4));
    try h.eof(&b);

    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);
    try c.send("GET /wait HTTP/1.1\r\nHost: x\r\n\r\n");
    try h.spinUntil(&h, exchangePending);
    h.server.stop();
    try h.spinUntil(&h, W.isGone);
    try testing.expect(h.handler.pending == null);
}

test "http1: a name that asks for a client certificate isn't served on a connection made for another" {
    var clients: test_certs.ClientCerts = undefined;
    try clients.load(testing.allocator);
    defer clients.deinit(testing.allocator);
    const policy: tls13.ClientAuth = .{ .ca_bundle = &clients.bundle };
    var h: HeadHarness = undefined;
    try h.initTls(29806, .{}, .{ .client_auth = &policy });
    defer h.deinit();
    defer h.handler.body.deinit(testing.allocator);

    const T = struct { sni: []const u8 = "localhost", request: []const u8, status: []const u8 };
    for ([_]T{
        .{ .request = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", .status = "200" },
        .{ .request = "GET / HTTP/1.1\r\nHost: other.test\r\n\r\n", .status = "200" },
        .{ .request = "GET / HTTP/1.0\r\n\r\n", .status = "200" },
        .{ .request = "GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n", .status = "421" },
        .{ .request = "GET / HTTP/1.1\r\nHost: A.example.com.:8443\r\n\r\n", .status = "421" },
        .{ .request = "GET http://a.example.com/ HTTP/1.1\r\nHost: localhost\r\n\r\n", .status = "421" },
        .{ .sni = "other.test", .request = "GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n", .status = "421" },
        // With what it asks for, and from there to one that asks for nothing.
        .{ .sni = "b.example.com", .request = "GET / HTTP/1.1\r\nHost: a.example.com\r\n\r\n", .status = "200" },
        .{ .sni = "b.example.com", .request = "GET / HTTP/1.1\r\nHost: localhost\r\n\r\n", .status = "200" },
    }) |t| {
        errdefer std.debug.print("SNI {s}, {s}", .{ t.sni, t.request });
        var c: TestClient = .{};
        defer c.deinit();
        try c.connect(h.port, false);
        try c.startTls(t.sni, clients.certificate(.valid));
        try h.handshake(&c);
        const before = h.handler.heads;
        try c.send(t.request);
        try testing.expectEqualStrings(t.status, (try h.head(&c))["HTTP/1.1 ".len..][0..3]);
        try testing.expectEqual(@intFromBool(t.status[0] == '2'), h.handler.heads - before);
        if (h.handler.heads == before) continue;
        const asked = std.mem.endsWith(u8, t.sni, ".example.com");
        try expectWho(.{
            .server_name = t.sni,
            .peer_certificate = if (asked) clients.chains[0][0] else null,
            .client_auth = if (asked) &policy else null,
        }, h.handler.who);
    }
}

fn expectWho(want: event_loop.TlsInfo, who: event_loop.TlsInfo) !void {
    try testing.expectEqualDeep(want.server_name, who.server_name);
    try testing.expectEqualDeep(want.peer_certificate, who.peer_certificate);
    try testing.expectEqual(want.client_auth, who.client_auth);
}

/// Takes a request in every way but `onHttpHead`, and notes who each says it
/// is from.
const WhoHandler = struct {
    pub const protocol: event_loop.Protocol = .webtransport;

    said: [8]event_loop.TlsInfo = undefined,
    n: usize = 0,

    fn note(self: *WhoHandler, who: event_loop.TlsInfo) void {
        self.said[self.n] = who;
        self.n += 1;
    }

    pub fn onWsUpgrade(self: *WhoHandler, req: *WsRequest, _: []const u8) void {
        self.note(req.tls());
        req.reject(404);
    }

    pub fn onHttpRequest(self: *WhoHandler, req: *event_loop.HttpRequest, target: []const u8) void {
        self.note(req.tls());
        if (std.mem.eql(u8, target, "/request")) req.respond(200, "text/plain", "");
    }

    pub fn onHttpExchange(self: *WhoHandler, ex: *event_loop.HttpExchange) void {
        self.note(ex.tls());
        if (std.mem.eql(u8, ex.target(), "/exchange")) ex.respond(200, "", "") else ex.pass();
    }

    pub fn onHttpExchangeGone(_: *WhoHandler, _: *event_loop.HttpExchange) void {}

    pub fn onRawOpen(self: *WhoHandler, raw: *event_loop.RawConn) void {
        self.note(raw.tls());
        raw.write("HTTP/1.1 200 OK\r\n\r\n") catch unreachable;
    }

    pub fn onRawData(_: *WhoHandler, _: *event_loop.RawConn, _: []const u8) void {}
    pub fn onRawClose(_: *WhoHandler, _: *event_loop.RawConn) void {}
};

test "http1: every kind of request says who its client is by TLS, or that there is none" {
    var clients: test_certs.ClientCerts = undefined;
    try clients.load(testing.allocator);
    defer clients.deinit(testing.allocator);
    const policy: tls13.ClientAuth = .{ .ca_bundle = &clients.bundle };
    for ([_]u16{ 29808, 29809 }, [_]bool{ true, false }) |port, use_tls| {
        var h: HarnessFor(WhoHandler) = undefined;
        try h.initTls(port, .{ .tls = use_tls }, .{ .client_auth = &policy });
        defer h.deinit();
        const upgrade = "/ws HTTP/1.1\r\nHost: a.example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n" ++
            "Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n";
        var clients_of: [2]TestClient = .{ .{}, .{} };
        defer for (&clients_of) |*c| c.deinit();
        for (&clients_of, [_][]const []const u8{ &.{upgrade}, &.{ "/request", "/exchange", "/raw" } }) |*c, targets| {
            try c.connect(h.port, false);
            if (use_tls) {
                try c.startTls("a.example.com", clients.certificate(.valid));
                try h.handshake(c);
            }
            for (targets) |target| {
                try c.send("GET ");
                try c.send(target);
                if (target.len < 16) try c.send(" HTTP/1.1\r\nHost: a.example.com\r\n\r\n");
                _ = try h.head(c);
            }
        }
        // The upgrade; the request; it again and the exchange; both and the raw one.
        try testing.expectEqual(@as(usize, 7), h.handler.n);
        for (h.handler.said[0..7]) |who| {
            try expectWho(if (use_tls) .{ .server_name = "a.example.com", .peer_certificate = clients.chains[0][0], .client_auth = &policy } else .{}, who);
        }
    }
}

/// Sends `piece`, and waits until all `unread` bytes so far are in and seen to.
fn trickle(h: *ExchangeHarness, c: *TestClient, conn: *Conn, piece: []const u8) !void {
    const want = conn.in.items.len + piece.len;
    try c.send(piece);
    for (0..100_000) |_| {
        if (conn.in.items.len == want) return;
        try h.step();
    }
    return error.Timeout;
}

test "http1: a request that comes in pieces is gone through once, not again for each" {
    var h: ExchangeHarness = undefined;
    try h.init(29805, .{ .tls = false });
    defer h.deinit();
    defer h.handler.raw_received.deinit(testing.allocator);
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);
    // Blank lines may come first.
    try c.send("\r\n\r\nPOST /wait HTTP/1.1\r\nHost: x\r\n");
    for (0..100_000) |_| {
        if (h.server.http1_server.?.conns) |conn| if (conn.in.items.len > 0) break;
        try h.step();
    } else return error.Timeout;
    const conn = h.server.http1_server.?.conns.?;
    try trickle(&h, &c, conn, "X: aaaa\r\n");

    // An end put where there was none, and then a request spoilt, go unseen.
    const at = std.mem.indexOf(u8, conn.in.items, "aaaa").?;
    @memcpy(conn.in.items[at..][0..4], "\r\n\r\n");
    try trickle(&h, &c, conn, "Content-Length: 3\r\n");
    try testing.expectEqual(@as(u32, 0), h.handler.offers);
    @memcpy(conn.in.items[at..][0..4], "aaaa");
    try trickle(&h, &c, conn, "\r\n");
    conn.in.items[4] = ' ';
    try trickle(&h, &c, conn, "a");
    try testing.expect(conn.phase == .head);
    conn.in.items[4] = 'P';
    try c.send("bcGET /now HTTP/1.1\r\nHost: x\r\n\r\n");
    try h.spinUntil(&h, exchangePending);
    try testing.expectEqualStrings("abc", h.handler.body_buf[0..h.handler.body_len]);

    // The next one starts afresh.
    h.handler.pending.?.respond(200, "", "ok");
    h.handler.pending = null;
    _ = try h.head(&c);
    try testing.expectEqualStrings("ok", try h.bytes(&c, 2));
    _ = try h.head(&c);
    try testing.expectEqualStrings("now", try h.bytes(&c, 3));
}

/// Has no answer to a request at first, and `ready` once its exchange passes.
const LateHandler = struct {
    pub const protocol: event_loop.Protocol = .webtransport;
    offers: u32 = 0,
    ready: bool = false,
    pending: ?*event_loop.HttpExchange = null,

    pub fn onHttpRequest(self: *LateHandler, req: *event_loop.HttpRequest, _: []const u8) void {
        if (!self.ready) return;
        self.ready = false;
        req.respond(200, "text/plain", "");
    }

    pub fn onHttpExchange(self: *LateHandler, ex: *event_loop.HttpExchange) void {
        self.offers += 1;
        self.pending = ex;
    }

    pub fn onHttpExchangeGone(_: *LateHandler, _: *event_loop.HttpExchange) void {}

    fn asked(self: *LateHandler) bool {
        return self.pending != null;
    }
};

test "http1: a request passed on and then answered doesn't hide the next one" {
    var h: HarnessFor(LateHandler) = undefined;
    try h.init(29816, .{ .tls = false });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);
    for (1..3) |n| {
        try c.send("GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        try h.spinUntil(&h.handler, LateHandler.asked);
        try testing.expectEqual(n, h.handler.offers);
        h.handler.ready = true;
        h.handler.pending.?.pass();
        h.handler.pending = null;
        try testing.expect(std.mem.startsWith(u8, try h.head(&c), "HTTP/1.1 200 OK\r\n"));
    }
}

test "http1: a raw connection ended for want of memory isn't resumed" {
    var h: RawHarness = undefined;
    try h.init(29817, .{ .tls = false });
    defer h.deinit();
    defer h.handler.received.deinit(testing.allocator);
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);
    const request = "POST /a HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi";
    try c.send(request);
    _ = try h.bytes(&c, request.len);
    const conn = h.server.http1_server.?.conns.?;
    const raw = h.handler.raw.?;
    raw.pauseReading();
    try c.send("more"); // ends the read under way
    while (conn.sock.reading) try h.step();
    var full: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = 0, .resize_fail_index = 0 });
    conn.sock.alloc = full.allocator();
    const more_than_the_kernel_takes = try testing.allocator.alloc(u8, 16 << 20);
    defer testing.allocator.free(more_than_the_kernel_takes);
    try testing.expectError(error.Closed, raw.write(more_than_the_kernel_takes));
    raw.resumeReading();
    // It would run once the connection is freed.
    try testing.expect(!conn.resume_cb.queued);
    try h.spinUntil(&h, rawClosed);
}

fn rawClosed(h: *RawHarness) bool {
    return h.handler.closes == 1;
}

test "http1: a client's end, come while an exchange waited, reaches the raw handler it is passed to" {
    for ([_]u16{ 29810, 29811 }, [_]bool{ false, true }) |port, use_tls| {
        var h: ExchangeHarness = undefined;
        try h.init(port, .{ .tls = use_tls });
        defer h.deinit();
        defer h.handler.raw_received.deinit(testing.allocator);
        var c: TestClient = .{};
        defer c.deinit();
        try c.connect(h.port, use_tls);
        if (use_tls) try h.handshake(&c);
        try c.send("GET /wait HTTP/1.1\r\nHost: x\r\n\r\n");
        try h.spinUntil(&h, exchangePending);
        c.halfClose();
        try h.spinUntil(h.server.http1_server.?.conns.?, heardEnd);

        h.handler.pending.?.pass();
        h.handler.pending = null;
        try testing.expectEqual(@as(u32, 1), h.handler.raw_opens);
        for (0..20_000) |_| {
            if (h.handler.raw_ends > 0) break;
            try h.loop.run(.no_wait);
        }
        try testing.expectEqual(@as(u32, 1), h.handler.raw_ends);
    }
}

fn heardEnd(conn: *Conn) bool {
    return !conn.keep_alive;
}

test "http1: a client's reset is told to the handler that has yet to answer" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    for ([_]bool{ false, true }, [_]u16{ 29800, 29801 }) |use_tls, port| {
        var h: ExchangeHarness = undefined;
        try h.init(port, .{ .tls = use_tls });
        defer h.deinit();
        var c: TestClient = .{};
        defer c.deinit();
        try c.connect(h.port, use_tls);
        if (use_tls) try h.handshake(&c);
        try c.send("GET /wait HTTP/1.1\r\nHost: x\r\n\r\n");
        try h.spinUntil(&h, exchangePending);
        c.reset();
        const W = struct {
            fn gone(hh: *ExchangeHarness) bool {
                return hh.handler.gone > 0 and hh.server.http1_server.?.conns == null;
            }
        };
        try h.spinUntil(&h, W.gone);
        try testing.expect(h.handler.pending == null);
    }
    // A raw connection's: it is over, not at its end.
    {
        var h: RawHarness = undefined;
        try h.init(29803, .{ .tls = false });
        defer h.deinit();
        defer h.handler.received.deinit(testing.allocator);
        var c: TestClient = .{};
        defer c.deinit();
        try c.connect(h.port, false);
        try c.send("PUT /y HTTP/1.1\r\nHost: a\r\nContent-Length: 2\r\n\r\nhi");
        try h.spinUntil(&h, rawOpened);
        c.reset();
        try h.handlerCloses(1);
        try testing.expectEqual(@as(u32, 0), h.handler.ends);
    }
    // One that took the request at its head, its body in.
    var h: HeadHarness = undefined;
    try h.init(29802, .{ .tls = false });
    defer h.deinit();
    defer h.handler.body.deinit(testing.allocator);
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);
    try c.send("GET /later HTTP/1.1\r\nHost: x\r\n\r\n");
    try h.spinUntil(&h, headEnded);
    c.reset();
    const W = struct {
        fn gone(hh: *HeadHarness) bool {
            return hh.handler.gone > 0 and hh.server.http1_server.?.conns == null;
        }
    };
    try h.spinUntil(&h, W.gone);
    try testing.expect(h.handler.pending == null);
}

test "shared: a client's reset is told to the handler that has yet to answer" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(QueueHandler) = undefined;
    try h.init(plain_queue, .{ .quic_port = 0 }, 2, 0);
    defer h.pool.destroy();
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.pool.port(), false);
    try c.send("GET /slow HTTP/1.1\r\nHost: a\r\n\r\n");
    while (h.heads() == 0) sys.sleepNs(200 * std.time.ns_per_us);
    c.reset();
    try awaitCount(&h.stats.gone, 1);
}

test "http1: an exchange over TLS, answered after its callback" {
    var h: ExchangeHarness = undefined;
    try h.init(29499, .{});
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, true);
    try h.handshake(&c);
    try c.send("POST /tls HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello");
    try h.spinUntil(&h, exchangePending);
    try testing.expectEqualStrings("hello", h.handler.body_buf[0..h.handler.body_len]);
    h.handler.pending.?.respond(200, "Content-Type: text/plain\r\n", "ok");
    h.handler.pending = null;
    try testing.expect(std.mem.startsWith(u8, try h.head(&c), "HTTP/1.1 200 OK\r\n"));
    try testing.expectEqualStrings("ok", try h.bytes(&c, 2));
}

/// A client that sends `bytes` over and over, as its socket takes them.
const Flood = struct {
    c: *TestClient,
    bytes: []const u8,
    off: usize = 0,

    fn more(self: *Flood) !void {
        const rest = if (self.c.tls) |*t| blk: {
            if (t.pendingOutput().len == 0) try t.write(self.bytes);
            break :blk t.pendingOutput();
        } else self.bytes[self.off..];
        const rc = std.c.send(self.c.fd, rest.ptr, rest.len, 0);
        if (rc <= 0) return;
        const n: usize = @intCast(rc);
        if (self.c.tls) |*t| t.consumeOutput(n) else self.off = (self.off + n) % self.bytes.len;
    }
};

fn heldBehindExchange(port: u16, h1: event_loop.Http1Config, use_tls: bool) !void {
    var h: ExchangeHarness = undefined;
    try h.init(port, h1);
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, use_tls);
    if (use_tls) try h.handshake(&c);

    const one = "GET /wait HTTP/1.1\r\nHost: x\r\n\r\n";
    var many: [512][one.len]u8 = @splat(one.*);
    var flood: Flood = .{ .c = &c, .bytes = std.mem.asBytes(&many) };
    try flood.more();
    try h.spinUntil(&h, exchangePending);
    const conn = h.server.http1_server.?.conns.?;
    // 64 KiB, and the read that went past it, however many are answered.
    for (0..200) |_| {
        for (0..5) |_| {
            try flood.more();
            try h.loop.run(.no_wait);
        }
        const held = if (conn.tls) |t| t.unread().len else conn.in.items.len;
        try testing.expect(held <= 64 * 1024 + socket.read_buffer_size);
        const ex = h.handler.pending.?;
        h.handler.pending = null;
        ex.respond(200, "", "");
        try testing.expect(h.handler.pending != null); // the next was here already
    }
}

test "http1: requests behind an unanswered exchange are read only so far, plain and over TLS" {
    try heldBehindExchange(29720, .{ .tls = false }, false);
    try heldBehindExchange(29721, .{}, true);
}

test "http1: an exchange passed with input held back behind it reaches the raw handler whole" {
    var h: ExchangeHarness = undefined;
    try h.init(29722, .{ .tls = false });
    defer h.deinit();
    defer h.handler.raw_received.deinit(testing.allocator);
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);

    const head = "POST /later HTTP/1.1\r\nHost: x\r\nContent-Length: 3\r\n\r\nabc";
    const sent = try testing.allocator.alloc(u8, head.len + (4 << 20));
    defer testing.allocator.free(sent);
    @memcpy(sent[0..head.len], head);
    for (sent[head.len..], 0..) |*b, i| b.* = @truncate(i *% 31);
    var off: usize = 0;
    const deadline = sys.nanoTimestamp() + 30 * std.time.ns_per_s;
    while (h.handler.raw_received.items.len < sent.len) {
        if (sys.nanoTimestamp() > deadline) return error.Timeout;
        const rc = std.c.send(c.fd, sent[off..].ptr, sent.len - off, 0);
        if (rc > 0) off += @intCast(rc);
        try h.loop.run(.no_wait);
        const ex = h.handler.pending orelse continue;
        if (!h.server.http1_server.?.conns.?.sock.read_paused) continue;
        h.handler.pending = null;
        ex.pass();
    }
    try testing.expectEqualSlices(u8, sent, h.handler.raw_received.items);
}

test "http1: behind an exchange of the largest size, the client's end is still noticed" {
    var h: ExchangeHarness = undefined;
    try h.init(29723, .{ .tls = false });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);
    try c.send(std.fmt.comptimePrint("POST /half HTTP/1.1\r\nHost: x\r\nContent-Length: {d}\r\n\r\n", .{http1.max_exchange_body}));
    const body: [http1.max_exchange_body]u8 = @splat('b');
    try c.send(&body);
    c.halfClose();
    try h.spinUntil(&h, exchangePending);
    for (0..20) |_| try h.step();
    h.handler.pending.?.respond(200, "", "late");
    h.handler.pending = null;
    try testing.expect(std.mem.indexOf(u8, try h.head(&c), "Connection: close\r\n") != null);
    try testing.expectEqualStrings("late", try h.bytes(&c, 4));
    try h.eof(&c);
}

test "http1: an exchange waiting behind an answer that can't be sent is gone" {
    var h: ExchangeHarness = undefined;
    try h.init(29727, .{ .tls = false });
    defer h.deinit();
    const sndbuf: c_int = 32 * 1024;
    try sys.setsockopt(h.server.http1_server.?.listen_fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));
    var c: TestClient = .{};
    defer c.deinit();
    try c.connectWith(h.port, false, 16 * 1024);
    try c.send("GET /a HTTP/1.1\r\nHost: x\r\n\r\nGET /b HTTP/1.1\r\nHost: x\r\n\r\n");
    try h.spinUntil(&h, exchangePending);
    const first = h.handler.pending.?;
    h.handler.pending = null;
    const long: [socket.high_water]u8 = @splat('a');
    first.respond(200, "", &long);
    try testing.expectEqualStrings("/b", h.handler.target());
    try testing.expect(h.server.http1_server.?.conns.?.sock.buffered() > 0);

    c.abort(); // the first never read
    const W = struct {
        fn gone(hh: *ExchangeHarness) bool {
            return hh.handler.gone > 0;
        }
    };
    try h.spinUntil(&h, W.gone);
    try testing.expect(h.handler.pending == null);
}

const long_answer: [1 << 20]u8 = @splat('l');

/// Takes requests at their head (`onHttpHead`), each body streamed in.
const HeadHandler = struct {
    pub const protocol: event_loop.Protocol = .webtransport;

    heads: u32 = 0,
    ends: u32 = 0,
    gone: u32 = 0,
    writable: u32 = 0,
    mode: enum { echo, later, stream } = .echo,
    body: std.ArrayList(u8) = .empty,
    pending: ?*event_loop.Exchange = null,
    sent: usize = 0,
    who: event_loop.TlsInfo = .{},

    const stream_total = 1 << 20;

    pub fn onHttpHead(self: *HeadHandler, ex: *event_loop.Exchange) void {
        self.heads += 1;
        self.who = ex.tls();
        self.body.clearRetainingCapacity();
        if (std.mem.eql(u8, ex.target, "/pass") or std.mem.endsWith(u8, ex.target, ".zig")) return ex.pass();
        if (std.mem.eql(u8, ex.target, "/early")) return ex.respond(413, &.{}, "too big\n");
        if (std.mem.eql(u8, ex.target, "/long")) return ex.respond(200, &.{}, &long_answer);
        self.mode = if (std.mem.eql(u8, ex.target, "/stream")) .stream else if (std.mem.eql(u8, ex.target, "/later")) .later else .echo;
    }

    pub fn onHttpBody(self: *HeadHandler, _: *event_loop.Exchange, data: []const u8) void {
        self.body.appendSlice(testing.allocator, data) catch unreachable;
    }

    pub fn onHttpEnd(self: *HeadHandler, ex: *event_loop.Exchange) void {
        self.ends += 1;
        switch (self.mode) {
            .echo => ex.respond(200, &.{.{ .name = "X-Echo", .value = "1" }}, self.body.items),
            .later => self.pending = ex,
            .stream => {
                ex.sendHead(200, &.{}, null) catch return;
                self.pending = ex;
                self.pump();
            },
        }
    }

    pub fn onHttpGone(self: *HeadHandler, ex: *event_loop.Exchange) void {
        self.gone += 1;
        if (self.pending == ex) self.pending = null;
    }

    pub fn onHttpWritable(self: *HeadHandler, ex: *event_loop.Exchange) void {
        self.writable += 1;
        if (self.pending == ex) self.pump();
    }

    /// Writes until a quarter MiB waits, then again once it drains.
    fn pump(self: *HeadHandler) void {
        const ex = self.pending orelse return;
        var chunk: [16 * 1024]u8 = undefined;
        while (self.sent < stream_total) {
            if (ex.bufferedAmount() >= 256 * 1024) return;
            const n = @min(chunk.len, stream_total - self.sent);
            for (chunk[0..n], self.sent..) |*b, off| b.* = @truncate(off *% 31);
            ex.write(chunk[0..n]) catch return;
            self.sent += n;
        }
        self.pending = null;
        ex.finish();
    }
};

const HeadHarness = HarnessFor(HeadHandler);

fn headEnded(h: *HeadHarness) bool {
    return h.handler.pending != null;
}

test "http1: onHttpHead takes a request at its head, its body sized or chunked, then onHttpEnd" {
    var h: HeadHarness = undefined;
    try h.init(29550, .{ .tls = false });
    defer h.deinit();
    defer h.handler.body.deinit(testing.allocator);
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);

    try c.send("POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello" ++
        "POST /b HTTP/1.1\r\nHost: x\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nWiki\r\n5;x=1\r\npedia\r\n0\r\n\r\n");
    const first = try h.head(&c);
    try testing.expect(std.mem.startsWith(u8, first, "HTTP/1.1 200 OK\r\n"));
    try testing.expect(std.mem.indexOf(u8, first, "X-Echo: 1\r\nContent-Length: 5\r\n") != null);
    try testing.expectEqualStrings("hello", try h.bytes(&c, 5));
    _ = try h.head(&c);
    try testing.expectEqualStrings("Wikipedia", try h.bytes(&c, 9));
    try testing.expectEqual(@as(u32, 2), h.handler.ends);
    try testing.expectEqual(@as(u32, 0), h.handler.gone);
}

/// What a test has a handler answer with, not always as it should, and to
/// "/next" as it should.
const Reply = struct {
    status: u16 = 200,
    content_type: []const u8 = "text/plain",
    lines: []const u8 = "",
    headers: []const parser.Header = &.{},
    /// For `sendHead`; the body's own when null.
    length: ?u64 = null,
    body: []const u8 = "body",
    /// What goes out after the request's end, not at its head.
    rest: []const u8 = "",

    fn of(self: Reply, target: []const u8) Reply {
        return if (std.mem.eql(u8, target, "/next")) .{ .body = "next" } else self;
    }

    // Through each of the three ways to give one.
    const Request = struct {
        pub const protocol: event_loop.Protocol = .webtransport;
        say: Reply = .{},

        pub fn onHttpRequest(self: *Request, req: *event_loop.HttpRequest, target: []const u8) void {
            const a = self.say.of(target);
            req.respondWith(a.status, a.content_type, a.lines, a.body);
        }
    };
    const Whole = struct {
        pub const protocol: event_loop.Protocol = .webtransport;
        say: Reply = .{},

        pub fn onHttpExchange(self: *Whole, ex: *event_loop.HttpExchange) void {
            const a = self.say.of(ex.target());
            ex.respond(a.status, a.lines, a.body);
        }
        pub fn onHttpExchangeGone(_: *Whole, _: *event_loop.HttpExchange) void {}
    };
    const Head = struct {
        pub const protocol: event_loop.Protocol = .webtransport;
        say: Reply = .{},

        pub fn onHttpHead(self: *Head, ex: *event_loop.Exchange) void {
            const a = self.say.of(ex.target);
            const length = a.length orelse return ex.respond(a.status, a.headers, a.body);
            ex.sendHead(a.status, a.headers, length) catch return;
            ex.write(a.body) catch return;
            if (a.rest.len == 0) ex.finish();
        }
        pub fn onHttpBody(_: *Head, _: *event_loop.Exchange, _: []const u8) void {}
        pub fn onHttpEnd(self: *Head, ex: *event_loop.Exchange) void {
            ex.write(self.say.rest) catch return;
            ex.finish();
        }
        pub fn onHttpGone(_: *Head, _: *event_loop.Exchange) void {}
    };
};

/// All that comes back for `request` with one for "/next" behind it, on a
/// connection that closes after that one's answer at the latest.
fn answersTo(h: anytype, c: *TestClient, request: []const u8) ![]const u8 {
    try c.connect(h.port, false);
    try c.send(request);
    try c.send("GET /next HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
    try h.eof(c);
    return c.in.items;
}

test "http1: an answer that isn't as long as it said is the connection's last" {
    var h: HarnessFor(Reply.Head) = undefined;
    try h.init(29746, .{ .tls = false });
    defer h.deinit();
    for ([_]u64{ 3, 5 }) |length| {
        h.handler.say = .{ .length = length };
        var c: TestClient = .{};
        defer c.deinit();
        const got = try answersTo(&h, &c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        errdefer std.debug.print("{s}\n", .{got});
        // The next answer would be read as the rest of this one's body.
        try testing.expect(std.mem.count(u8, got, "HTTP/1.1 ") <= 1);
        try testing.expect(std.mem.indexOf(u8, got, "next") == null);
    }
}

test "http1: an answer's headers are headers, whatever a handler puts in them" {
    inline for (.{ Reply.Request, Reply.Whole, Reply.Head }, .{ 29747, 29748, 29749 }) |H, port| {
        var h: HarnessFor(H) = undefined;
        try h.init(port, .{ .tls = false });
        defer h.deinit();
        const said = [_]Reply{
            // Two headers for one, the second in another's name.
            .{ .content_type = "a\r\nSet-Cookie: b=c", .headers = &.{.{ .name = "X", .value = "a\r\nSet-Cookie: b=c" }} },
            .{ .content_type = "a\nSet-Cookie: b=c", .headers = &.{.{ .name = "X: a\r\nSet-Cookie", .value = "b=c" }} },
            .{ .content_type = "a\x00Set-Cookie", .headers = &.{.{ .name = "Set-Cookie b", .value = "c" }} },
            // Lines that end the head, or run on into the next.
            .{ .lines = "X: a\r\n\r\nSet-Cookie: b=c\r\n" },
            .{ .lines = "X: a\nSet-Cookie: b=c\r\n" },
            .{ .lines = "X: a\r\nSet-Cookie: b=c" },
            .{ .lines = "X: a\r\nSet-Cookie\r\n" },
            .{ .lines = "\r\nSet-Cookie: b=c\r\n" },
        };
        for (said, 0..) |say, i| {
            if (if (H == Reply.Head) say.headers.len == 0 else H == Reply.Whole and say.lines.len == 0) continue;
            h.handler.say = say;
            var c: TestClient = .{};
            defer c.deinit();
            const got = try answersTo(&h, &c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
            errdefer std.debug.print("{s} {d}:\n{s}\n", .{ @typeName(H), i, got });
            try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 500 "));
            try testing.expect(std.mem.indexOf(u8, got, "Set-Cookie") == null);
        }
        // What isn't wrong with them goes out as given.
        h.handler.say = .{ .lines = "X-A: 1\r\nX-B:\r\nX-C: caf\xc3\xa9\ta, b\r\n", .headers = &.{ .{ .name = "X-A", .value = "1" }, .{ .name = "X-B", .value = "" }, .{ .name = "X-C", .value = "caf\xc3\xa9\ta, b" } } };
        var c: TestClient = .{};
        defer c.deinit();
        const got = try answersTo(&h, &c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
        try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 "));
        try testing.expect(std.mem.indexOf(u8, got, "\r\nX-A: 1\r\nX-B:") != null);
        try testing.expect(std.mem.indexOf(u8, got, "\r\nX-C: caf\xc3\xa9\ta, b\r\n") != null);
        try testing.expect(std.mem.endsWith(u8, got, "next"));
    }
}

test "http1: 100 Continue is for a client that waits, not in an answer already begun" {
    var h: HarnessFor(Reply.Head) = undefined;
    try h.init(29751, .{ .tls = false });
    defer h.deinit();
    h.handler.say = .{ .length = 8, .rest = "more" };
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);
    try c.send("POST / HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 1\r\n\r\n");
    _ = try h.head(&c);
    try testing.expectEqualStrings("body", try h.bytes(&c, 4));
    try c.send("x"); // it saw the answer begin, and sends its body all the same
    try h.eof(&c);
    try testing.expectEqualStrings("more", c.in.items[c.pos..]);

    // HTTP/1.0 has no interim answers: one asks for none (RFC 9110 §10.1.1).
    var e: HeadHarness = undefined;
    try e.init(29752, .{ .tls = false });
    defer e.deinit();
    defer e.handler.body.deinit(testing.allocator);
    for ([_][]const u8{ "1.1", "1.0" }, [_][]const u8{ "HTTP/1.1 100 Continue\r\n\r\n", "HTTP/1.1 200 OK\r\n" }) |version, first| {
        var d: TestClient = .{};
        defer d.deinit();
        try d.connect(e.port, false);
        var buf: [128]u8 = undefined;
        try d.send(try std.fmt.bufPrint(&buf, "POST /a HTTP/{s}\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 5\r\n\r\n", .{version}));
        const heads = e.handler.heads;
        while (e.handler.heads == heads) try e.step();
        try d.send("hello");
        try testing.expectEqualStrings(first, try e.bytes(&d, first.len));
    }
}

test "http1: an answer in a status without a body has none, nor a length" {
    inline for (.{ Reply.Request, Reply.Whole, Reply.Head }, .{ 29753, 29754, 29755 }) |H, port| {
        var h: HarnessFor(H) = undefined;
        try h.init(port, .{ .tls = false });
        defer h.deinit();
        for ([_]u16{ 204, 304, 100, 103, 199, 0, 1000 }) |status| {
            h.handler.say = .{ .status = status, .lines = "X-A: 1\r\n", .headers = &.{.{ .name = "X-A", .value = "1" }} };
            var c: TestClient = .{};
            defer c.deinit();
            const got = try answersTo(&h, &c, "GET / HTTP/1.1\r\nHost: x\r\n\r\n");
            errdefer std.debug.print("{s} {d}:\n{s}\n", .{ @typeName(H), status, got });
            try testing.expect(std.mem.indexOf(u8, got, "body") == null);
            if (status != 204 and status != 304) {
                // Its client would wait for the answer after an interim one.
                try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 500 "));
                continue;
            }
            const end = std.mem.indexOf(u8, got, "\r\n\r\n").? + 4;
            try testing.expect(std.mem.indexOf(u8, got[0..end], "\r\nX-A: 1\r\n") != null);
            try testing.expect(std.mem.indexOf(u8, got[0..end], "Content-Length") == null);
            try testing.expect(std.mem.startsWith(u8, got[end..], "HTTP/1.1 200 OK\r\n"));
        }
    }
}

/// What `c` would send, sealed but not sent, for a server to be given as one
/// read. Valid until `c` sends.
fn sealed(c: *TestClient, plaintext: []const u8) ![]u8 {
    try c.tls.?.write(plaintext);
    return @constCast(c.tls.?.pendingOutput());
}

test "http1: over TLS, a body read at once goes to the handler a record at a time" {
    var h: HeadHarness = undefined;
    try h.init(29559, .{});
    defer h.deinit();
    defer h.handler.body.deinit(testing.allocator);
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, true);
    try h.handshake(&c);

    const size = 512 * 1024;
    const request = try testing.allocator.alloc(u8, size + 100);
    defer testing.allocator.free(request);
    const head = try std.fmt.bufPrint(request, "POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: {d}\r\n\r\n", .{size});
    for (request[head.len..][0..size], 0..) |*b, i| b.* = @truncate(i *% 31);

    const conn = h.server.http1_server.?.conns.?;
    conn.onSocketData(try sealed(&c, request[0 .. head.len + size]));
    try testing.expectEqual(@as(u32, 1), h.handler.ends);
    try testing.expectEqualSlices(u8, request[head.len..][0..size], h.handler.body.items);
    // The connection never held more than a record or two of it.
    try testing.expect(conn.tls.?.app_in.capacity < 64 * 1024);
}

test "http1: over TLS, records behind an answer that closes are left unopened" {
    var h: HeadHarness = undefined;
    try h.init(29561, .{});
    defer h.deinit();
    defer h.handler.body.deinit(testing.allocator);
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, true);
    try h.handshake(&c);

    // The answer comes before the body's end, so the connection closes after it.
    try c.tls.?.write("POST /early HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n");
    const conn = h.server.http1_server.?.conns.?;
    const part: [90_000]u8 = @splat('x');
    conn.onSocketData(try sealed(&c, &part));
    try testing.expectEqual(@as(usize, 0), conn.tls.?.unread().len);
    c.tls.?.consumeOutput(c.tls.?.pendingOutput().len);
    try testing.expect(std.mem.startsWith(u8, try h.head(&c), "HTTP/1.1 413 "));
    try testing.expectEqual(@as(u32, 1), h.handler.heads);
}

test "http1: over TLS, a request in many records is tried when its read is all opened, not at each of them" {
    var h: ExchangeHarness = undefined;
    try h.init(29562, .{});
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, true);
    try h.handshake(&c);
    const conn = h.server.http1_server.?.conns.?;

    // A record for each byte of the body.
    const body = "hello, a record for each byte";
    try c.tls.?.write(std.fmt.comptimePrint("POST /now HTTP/1.1\r\nHost: x\r\nContent-Length: {d}\r\n\r\n", .{body.len}));
    for (0..body.len - 1) |i| try c.tls.?.write(body[i..][0..1]);
    conn.onSocketData(try sealed(&c, body[body.len - 1 ..]));
    c.tls.?.consumeOutput(c.tls.?.pendingOutput().len);
    try testing.expectEqual(@as(u32, 1), h.handler.offers);
    try testing.expectEqualStrings(body, h.handler.body_buf[0..h.handler.body_len]);
    try testing.expect(std.mem.startsWith(u8, try h.head(&c), "HTTP/1.1 200 OK\r\n"));
    try testing.expectEqualStrings("now", try h.bytes(&c, 3));

    // Tried at each record, a head past the limit is refused at the one that
    // crosses it, and those behind it are left unopened.
    const start = "GET / HTTP/1.1\r\nX-Long: ";
    const more: [100]u8 = @splat('x');
    try c.tls.?.write(start);
    for (0..299) |_| try c.tls.?.write(&more);
    conn.onSocketData(try sealed(&c, &more));
    c.tls.?.consumeOutput(c.tls.?.pendingOutput().len);
    try testing.expectEqual(start.len + 300 * more.len, conn.tls.?.unread().len);
    try testing.expect(std.mem.startsWith(u8, try h.head(&c), "HTTP/1.1 431 "));
}

test "http1: over TLS, what arrives while the last answer goes out is no error, and starts no new linger" {
    var h: HeadHarness = undefined;
    try h.init(29563, .{});
    defer h.deinit();
    defer h.handler.body.deinit(testing.allocator);
    var c: TestClient = .{};
    defer c.deinit();
    try c.connectWith(h.port, true, 16 * 1024);
    try h.handshake(&c);

    // Its client reads nothing, so once the kernel is full the answer waits.
    const conn = h.server.http1_server.?.conns.?;
    const junk: [16 * 1024]u8 = @splat(0);
    while (conn.sock.buffered() < 64 * 1024) conn.sock.write(&junk);
    conn.onSocketData(try sealed(&c, "POST /early HTTP/1.1\r\nHost: x\r\nContent-Length: 9\r\n\r\n"));
    try testing.expect(conn.sock.state == .flushing);

    const until = conn.deadline.at_ms;
    sys.sleepNs(3 * std.time.ns_per_ms);
    // The rest of a record whose start the close dropped.
    var tail: [64]u8 = @splat(0xff);
    conn.onSocketData(&tail);
    try testing.expect(conn.tls.?.state == .connected);
    try testing.expectEqual(until, conn.deadline.at_ms);
}

test "http1: what a closing connection is still sent is not kept" {
    var h: Harness = undefined;
    try h.init(29728, .{ .tls = false });
    defer h.deinit();
    var c: TestClient = .{};
    defer c.deinit();
    try c.connectWith(h.port, false, 16 * 1024);
    try c.send("GET /hello HTTP/1.1\r\nHost: a\r\n\r\n");
    _ = try h.head(&c);

    // Its client reads nothing, so once the kernel is full the answer waits.
    const conn = h.server.http1_server.?.conns.?;
    const junk: [16 * 1024]u8 = @splat(0);
    while (conn.sock.buffered() < 64 * 1024) conn.sock.write(&junk);
    // A head refused at its second read, the first still here.
    var bad = "BAD\r\n\r\n".*;
    conn.onSocketData(bad[0..3]);
    conn.onSocketData(bad[3..]);
    try testing.expect(conn.sock.state == .flushing);

    const kept = conn.in.items.len;
    var more: [16 * 1024]u8 = @splat('x');
    conn.onSocketData(&more);
    try testing.expectEqual(kept, conn.in.items.len);
}

test "http1: an answer without a length goes chunked, paced by onHttpWritable" {
    var h: HeadHarness = undefined;
    try h.init(29551, .{ .tls = false });
    defer h.deinit();
    defer h.handler.body.deinit(testing.allocator);
    // Small kernel buffers both ways, so they can't take the whole answer;
    // the listener's send buffer carries to the socket it accepts.
    const sndbuf: c_int = 32 * 1024;
    try sys.setsockopt(h.server.http1_server.?.listen_fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));
    var c: TestClient = .{};
    defer c.deinit();
    try c.connectWith(h.port, false, 16 * 1024);

    try c.send("GET /stream HTTP/1.1\r\nHost: x\r\n\r\n");
    try testing.expect(std.mem.indexOf(u8, try h.head(&c), "Transfer-Encoding: chunked\r\n") != null);
    var dec: parser.BodyDecoder = .{ .chunked = true };
    var got: usize = 0;
    var wrong: usize = 0;
    const deadline = sys.nanoTimestamp() + 20 * std.time.ns_per_s;
    while (!dec.done) {
        if (sys.nanoTimestamp() > deadline) return error.Timeout;
        try h.step();
        c.poll();
        while (c.pos < c.in.items.len and !dec.done) {
            const s = try dec.decode(c.in.items[c.pos..]);
            for (s.data, got..) |b, off| {
                if (b != @as(u8, @truncate(off *% 31))) wrong += 1;
            }
            got += s.data.len;
            c.pos += s.consumed;
            if (s.consumed == 0) break;
        }
    }
    try testing.expectEqual(@as(usize, HeadHandler.stream_total), got);
    try testing.expectEqual(@as(usize, 0), wrong);
    try testing.expect(h.handler.writable > 0);
}

test "http1: an answer before the body ends closes after it; Expect gets 100 Continue; a pass reaches the 404" {
    var h: HeadHarness = undefined;
    try h.init(29552, .{ .tls = false });
    defer h.deinit();
    defer h.handler.body.deinit(testing.allocator);

    var a: TestClient = .{};
    defer a.deinit();
    try a.connect(h.port, false);
    try a.send("POST /early HTTP/1.1\r\nHost: x\r\nContent-Length: 1000000\r\n\r\nsome");
    try testing.expect(std.mem.startsWith(u8, try h.head(&a), "HTTP/1.1 413 "));
    try h.eof(&a);

    var b: TestClient = .{};
    defer b.deinit();
    try b.connect(h.port, false);
    try b.send("PUT /later HTTP/1.1\r\nHost: x\r\nExpect: 100-continue\r\nContent-Length: 3\r\n\r\n");
    try testing.expect(std.mem.startsWith(u8, try h.head(&b), "HTTP/1.1 100 Continue"));
    try b.send("abc");
    try h.spinUntil(&h, headEnded);
    try testing.expectEqualStrings("abc", h.handler.body.items);
    h.handler.pending.?.respond(201, &.{}, "");
    h.handler.pending = null;
    try testing.expect(std.mem.startsWith(u8, try h.head(&b), "HTTP/1.1 201 Created\r\n"));

    try b.send("GET /pass HTTP/1.1\r\nHost: x\r\n\r\n");
    try testing.expect(std.mem.startsWith(u8, try h.head(&b), "HTTP/1.1 404 "));
}

test "http1: a peer that leaves mid-body reaches onHttpGone" {
    var h: HeadHarness = undefined;
    try h.init(29553, .{ .tls = false });
    defer h.deinit();
    defer h.handler.body.deinit(testing.allocator);
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.port, false);
    try c.send("POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 100\r\n\r\n0123456789");
    const W = struct {
        fn heard(hh: *HeadHarness) bool {
            return hh.handler.body.items.len == 10;
        }
        fn gone(hh: *HeadHarness) bool {
            return hh.handler.gone == 1;
        }
    };
    try h.spinUntil(&h, W.heard);
    c.abort();
    try h.spinUntil(&h, W.gone);
    try testing.expectEqual(@as(u32, 0), h.handler.ends);
}

test "http1: a body trickling in under min_body_rate is cut off, its handler told; one at pace is answered" {
    var h: HeadHarness = undefined;
    try h.init(29690, .{ .tls = false, .min_body_rate = 1000, .stall_timeout_ms = 300 });
    defer h.deinit();
    defer h.handler.body.deinit(testing.allocator);

    var fast: TestClient = .{};
    defer fast.deinit();
    try fast.connect(h.port, false);
    try fast.send("POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 5\r\n\r\nhello");
    try testing.expect(std.mem.startsWith(u8, try h.head(&fast), "HTTP/1.1 200 OK\r\n"));

    // A second, so several windows, at 25 times the rate: a busy machine may
    // take most of one away.
    var steady: TestClient = .{};
    defer steady.deinit();
    try steady.connect(h.port, false);
    try steady.send("POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 25000\r\n\r\n");
    const piece: [500]u8 = @splat('s');
    for (0..50) |_| {
        try steady.send(&piece);
        const until = sys.nanoTimestamp() + 20 * std.time.ns_per_ms;
        while (sys.nanoTimestamp() < until) try h.step();
    }
    try testing.expect(std.mem.startsWith(u8, try h.head(&steady), "HTTP/1.1 200 OK\r\n"));
    try testing.expectEqual(@as(u32, 0), h.handler.gone);

    var slow: TestClient = .{};
    defer slow.deinit();
    try slow.connect(h.port, false);
    try slow.send("POST /a HTTP/1.1\r\nHost: x\r\nContent-Length: 100000\r\n\r\n0123456789");
    // A byte every 50 ms: 20 a second, where 1000 are owed.
    const start = sys.nanoTimestamp();
    var next = start;
    while (h.handler.gone == 0) {
        const now = sys.nanoTimestamp();
        if (now - start > 5 * std.time.ns_per_s) return error.Timeout;
        if (now >= next) {
            slow.send("x") catch {};
            next = now + 50 * std.time.ns_per_ms;
        }
        try h.step();
    }
    try testing.expect(sys.nanoTimestamp() - start >= 300 * std.time.ns_per_ms);
    try testing.expectEqual(@as(u32, 2), h.handler.ends);
    try h.eof(&slow);
}

test "http1: a streamed answer its client stops reading is cut off after stall_timeout_ms" {
    var h: HeadHarness = undefined;
    try h.init(29691, .{ .tls = false, .stall_timeout_ms = 300 });
    defer h.deinit();
    defer h.handler.body.deinit(testing.allocator);
    const sndbuf: c_int = 32 * 1024;
    try sys.setsockopt(h.server.http1_server.?.listen_fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&sndbuf));
    var c: TestClient = .{};
    defer c.deinit();
    try c.connectWith(h.port, false, 16 * 1024);

    try c.send("GET /stream HTTP/1.1\r\nHost: x\r\n\r\n");
    const W = struct {
        fn gone(hh: *HeadHarness) bool {
            return hh.handler.gone == 1;
        }
    };
    try h.spinUntil(&h, W.gone); // never reading
    try testing.expect(h.handler.sent < HeadHandler.stream_total);
}

/// `c` asks for `target`, and has read none of the answer or only its start.
fn askLong(h: *HeadHarness, c: *TestClient, use_tls: bool, target: []const u8, keep: bool) !*Conn {
    try c.connectWith(h.port, use_tls, 16 * 1024);
    if (use_tls) try h.handshake(c);
    h.handler.sent = 0;
    const heads = h.handler.heads;
    var buf: [128]u8 = undefined;
    try c.send(try std.fmt.bufPrint(&buf, "GET {s} HTTP/1.1\r\nHost: x\r\n{s}\r\n", .{ target, if (keep) "" else "Connection: close\r\n" }));
    const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
    while (h.handler.heads == heads) {
        if (sys.nanoTimestamp() > deadline) return error.Timeout;
        try h.step();
    }
    const conn = h.server.http1_server.?.conns.?; // the newest
    try testing.expect(conn.sock.buffered() > 0);
    return conn;
}

/// Has `c` read what waits for it a piece at a time, `seconds` apart on
/// `sys.test_clock`, until all of it has left: at no time may its connection
/// have come due.
fn takeSlowly(h: anytype, c: *TestClient, conn: *Conn, seconds: i64) !void {
    while (conn.sock.buffered() > 0) {
        sys.test_clock.? += seconds * std.time.ns_per_s;
        if (conn.deadline.armed()) try testing.expect(conn.deadline.at_ms > timers.nowMs());
        const before = conn.sock.drained;
        var turns: u32 = 0;
        while (conn.sock.drained == before) : (turns += 1) {
            if (turns == 100_000) return error.Timeout;
            c.poll();
            try h.step();
        }
    }
}

/// Reads on until `c` has a whole answer, sized or chunked.
fn wholeAnswer(h: anytype, c: *TestClient) !void {
    const deadline = sys.nanoTimestamp() + 20 * std.time.ns_per_s;
    while (true) {
        c.poll();
        const in = c.in.items;
        if (std.mem.indexOf(u8, in, "\r\n\r\n")) |end| {
            const head = in[0 .. end + 4];
            if (std.mem.indexOf(u8, head, "chunked") != null) {
                if (std.mem.endsWith(u8, in, "\r\n0\r\n\r\n")) return;
            } else if (in.len == head.len + try contentLength(head)) return;
        }
        if (c.eof) return error.EndOfStream;
        if (sys.nanoTimestamp() > deadline) return error.Timeout;
        try h.step();
    }
}

fn keptWhileRead(port: u16, use_tls: bool) !void {
    var h: HeadHarness = undefined;
    try h.init(port, .{ .tls = use_tls, .static_dir = "src" });
    defer h.deinit();
    defer h.handler.body.deinit(testing.allocator);
    try h.smallBuffers();
    // In one go, streamed, and a file.
    for ([_][]const u8{ "/long", "/stream", "/event_loop.zig" }) |target| for ([_]bool{ true, false }) |keep| {
        var c: TestClient = .{};
        defer c.deinit();
        const conn = try askLong(&h, &c, use_tls, target, keep);
        {
            sys.test_clock = sys.nanoTimestamp();
            defer sys.test_clock = null;
            // One that takes nothing has 30 s.
            try takeSlowly(&h, &c, conn, 29);
            // Idle from here on, or waited for to close its end.
            try testing.expectEqual(@as(i64, if (keep) 15_000 else 5_000), conn.deadline.at_ms - timers.nowMs());
        }
        try wholeAnswer(&h, &c);
        if (!keep) try h.eof(&c);
    };
}

test "http1: a client that goes on reading its answer gets all of it, however slowly, plain and over TLS" {
    try keptWhileRead(29731, false);
    try keptWhileRead(29732, true);
}

test "http1: drain waits for the answers still being read" {
    var h: HeadHarness = undefined;
    try h.init(29733, .{ .tls = false });
    defer h.deinit();
    defer h.handler.body.deinit(testing.allocator);
    try h.smallBuffers();
    var clients: [2]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    for (&clients, [_]bool{ true, false }) |*c, keep| _ = try askLong(&h, c, false, "/long", keep);

    h.server.drain(.{});
    for (&clients) |*c| {
        try testing.expect(!h.server.isDrained());
        try wholeAnswer(&h, c);
    }
    try testing.expect(h.server.isDrained());
}

// ─── Pool ────────────────────────────────────────────────────────────

/// Answers with its server's number.
const PoolHandler = struct {
    pub const protocol: event_loop.Protocol = .h3;
    index: usize,
    turns: std.atomic.Value(u32) = .init(0),
    turned_on: std.atomic.Value(std.Thread.Id) = .init(0),
    answered_on: std.atomic.Value(std.Thread.Id) = .init(0),
    /// A request seen by a turn: the turn was after its callback.
    answered: bool = false,
    turned_after: std.atomic.Value(bool) = .init(false),

    const names = [_][]const u8{ "0", "1", "2", "3" };

    pub fn onHttpRequest(self: *PoolHandler, req: *event_loop.HttpRequest, _: []const u8) void {
        self.answered = true;
        self.answered_on.store(std.Thread.getCurrentId(), .release);
        req.respond(200, "text/plain", names[self.index]);
    }

    pub fn onLoopTurn(self: *PoolHandler) void {
        self.turned_on.store(std.Thread.getCurrentId(), .release);
        if (self.answered) self.turned_after.store(true, .release);
        _ = self.turns.fetchAdd(1, .release);
    }
};

const PoolHarness = struct {
    pool: *http1.Pool,
    handlers: [4]PoolHandler,

    fn init(self: *PoolHarness, balance: http1.Pool.Balance) !void {
        self.pool = try .create(testing.allocator, .{ .tls = false, .alt_svc = false }, .{ .quic_port = 0 }, .{ .workers = 4, .balance = balance });
        errdefer self.pool.destroy();
        var bound: [4]http1.Handlers = undefined;
        for (&self.handlers, &bound, 0..) |*h, *b, i| {
            h.* = .{ .index = i };
            b.* = http1.handlersFor(PoolHandler, h);
        }
        try self.pool.start(&bound);
    }

    /// Which server answers a request on `c`.
    fn ask(c: *TestClient) !usize {
        const from = c.in.items.len;
        try c.send("GET / HTTP/1.1\r\nHost: a\r\n\r\n");
        const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
        while (true) {
            c.poll();
            const got = c.in.items[from..];
            if (std.mem.indexOf(u8, got, "\r\n\r\n")) |end| if (got.len > end + 4) {
                try testing.expect(std.mem.startsWith(u8, got, "HTTP/1.1 200 OK\r\n"));
                return got[end + 4] - '0';
            };
            if (c.eof) return error.EndOfStream;
            if (sys.nanoTimestamp() > deadline) return error.Timeout;
            sys.sleepNs(50 * std.time.ns_per_us);
        }
    }
};

test "pool: one listener deals its connections to the servers in turn, and each keeps its own" {
    // A socket stays on its first completion port.
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    var h: PoolHarness = undefined;
    try h.init(.deal);
    defer h.pool.destroy();
    try testing.expect(h.pool.port() != 0);

    var clients: [8]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    var taken: [4]u32 = @splat(0);
    var by: [8]usize = undefined;
    for (&clients, &by) |*c, *i| {
        try c.connect(h.pool.port(), false);
        i.* = try PoolHarness.ask(c);
        taken[i.*] += 1;
    }
    try testing.expectEqualSlices(u32, &.{ 2, 2, 2, 2 }, &taken);
    // Keep-alive: a connection's next request is the same server's.
    for (&clients, by) |*c, i| try testing.expectEqual(i, try PoolHarness.ask(c));
}

test "pool: onLoopTurn on each server's thread, before its first turn and after each" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    var h: PoolHarness = undefined;
    try h.init(.deal);
    var destroyed = false;
    defer if (!destroyed) h.pool.destroy();

    var clients: [4]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    for (&clients) |*c| {
        try c.connect(h.pool.port(), false);
        const hd = &h.handlers[try PoolHarness.ask(c)];
        const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
        while (!hd.turned_after.load(.acquire)) {
            if (sys.nanoTimestamp() > deadline) return error.Timeout;
            sys.sleepNs(50 * std.time.ns_per_us);
        }
        try testing.expectEqual(hd.answered_on.load(.acquire), hd.turned_on.load(.acquire));
    }
    h.pool.destroy();
    destroyed = true;
    var threads: [4]std.Thread.Id = undefined;
    for (&h.handlers, &threads, 0..) |*hd, *t, i| {
        // The one before its first turn, and one after each of at least two.
        try testing.expect(hd.turns.load(.acquire) >= 3);
        t.* = hd.turned_on.load(.acquire);
        for (threads[0..i]) |other| try testing.expect(other != t.*);
    }
}

test "pool: listeners sharing the port the first was given, every connection answered" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    var h: PoolHarness = undefined;
    try h.init(.kernel);
    defer h.pool.destroy();
    for (0..4) |i| try testing.expectEqual(h.pool.port(), h.pool.server(i).port());

    var clients: [16]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    var taken: [4]u32 = @splat(0);
    for (&clients) |*c| {
        try c.connect(h.pool.port(), false);
        taken[try PoolHarness.ask(c)] += 1;
    }
    // Linux spreads by hash; macOS gives one listener all of them.
    try testing.expectEqual(@as(u32, 16), taken[0] + taken[1] + taken[2] + taken[3]);
}

test "pool: drain closes idle connections and the port, on every server" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    var h: PoolHarness = undefined;
    try h.init(.deal);
    defer h.pool.destroy();
    const port = h.pool.port();

    var clients: [4]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    for (&clients) |*c| {
        try c.connect(port, false);
        _ = try PoolHarness.ask(c);
    }
    h.pool.drain(5_000);
    for (&clients) |*c| {
        try awaitEof(c, 2_000);
    }
    var late: TestClient = .{};
    defer late.deinit();
    try testing.expectError(error.ConnectionRefused, late.connect(port, false));
}

/// Drains `pool` from a thread, and from another while the first waits: `c`
/// has a request half sent, which holds a drain up until its grace is over.
fn drainTwice(pool: anytype, c: *TestClient) !void {
    try c.connect(pool.port(), false);
    try c.send("GET / HTTP/1.1\r\n");
    sys.sleepNs(50 * std.time.ns_per_ms);
    const Drain = struct {
        fn run(p: @TypeOf(pool), took: *i64) void {
            const began = sys.nanoTimestamp();
            p.drain(200);
            took.* = sys.nanoTimestamp() - began;
        }
    };
    var took: [2]i64 = undefined;
    const other = try std.Thread.spawn(.{}, Drain.run, .{ pool, &took[0] });
    sys.sleepNs(10 * std.time.ns_per_ms); // the first has reached the loops
    Drain.run(pool, &took[1]);
    other.join();
    for (took) |t| try testing.expect(t >= 190 * std.time.ns_per_ms);
}

test "pool: a drain during another returns, as that does, when all have stopped" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    {
        var h: PoolHarness = undefined;
        try h.init(.deal);
        defer h.pool.destroy();
        var c: TestClient = .{};
        defer c.deinit();
        try drainTwice(h.pool, &c);
    }
    if (comptime http1.Shared.supported) {
        var h: QueueHarness(QueueHandler) = undefined;
        try h.init(plain_queue, .{ .quic_port = 0 }, 2, 0);
        defer h.pool.destroy();
        var c: TestClient = .{};
        defer c.deinit();
        try drainTwice(h.pool, &c);
    }

    const P = event_loop.Pool(PoolHandler);
    const pool: *P = try .create(testing.allocator, .{
        .port = 0,
        .tls_config = .{ .cert_chain_der = &.{}, .private_key_bytes = &.{}, .alpn = &.{"h3"} },
        .http1 = .{ .tls = false },
    }, .{ .workers = 2 });
    defer pool.destroy();
    var handlers: [2]PoolHandler = .{ .{ .index = 0 }, .{ .index = 1 } };
    try pool.start(&.{ &handlers[0], &handlers[1] });
    var c: TestClient = .{};
    defer c.deinit();
    try drainTwice(pool, &c);
}

test "pool: a drain during another leaves the servers their deadlines" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    const pool: *http1.Pool = try .create(testing.allocator, .{
        .tls = false,
        .alt_svc = false,
        .handshake_timeout_ms = 300,
    }, .{ .quic_port = 0 }, .{ .workers = 1, .balance = .deal });
    defer pool.destroy();
    var handler: PoolHandler = .{ .index = 0 };
    try pool.start(&.{http1.handlersFor(PoolHandler, &handler)});
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(pool.port(), false);
    try c.send("GET / HTTP/1.1\r\n");
    sys.sleepNs(50 * std.time.ns_per_ms);

    const began = sys.nanoTimestamp();
    const other = try std.Thread.spawn(.{}, http1.Pool.drain, .{ pool, 8_000 });
    sys.sleepNs(10 * std.time.ns_per_ms);
    pool.drain(8_000);
    other.join();
    // Done once the half-sent request is timed out, long before the grace is.
    try testing.expect(sys.nanoTimestamp() - began < 5 * std.time.ns_per_s);
}

/// Two clients for two servers in turn, one of whose loops, with `flags`,
/// fails until both are in.
fn askPastFailure(port: u16, flags: anytype) !void {
    var clients: [2]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    for (&clients) |*c| try c.connect(port, false);
    sys.sleepNs(50 * std.time.ns_per_ms);
    flags.in_run = false;
    const first = try PoolHarness.ask(&clients[0]);
    try testing.expect(first != try PoolHarness.ask(&clients[1]));
}

test "pool: a server whose loop fails runs it again, for the clients it is still given" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    var handlers: [2]PoolHandler = .{ .{ .index = 0 }, .{ .index = 1 } };
    const bound = [_]http1.Handlers{ http1.handlersFor(PoolHandler, &handlers[0]), http1.handlersFor(PoolHandler, &handlers[1]) };
    // The second time its loop never runs, which doesn't keep the pool.
    for ([_]bool{ true, false }) |recovers| {
        const pool: *http1.Pool = try .create(testing.allocator, .{ .tls = false, .alt_svc = false }, .{ .quic_port = 0 }, .{ .workers = 2, .balance = .deal });
        defer pool.destroy();
        const flags = &pool.workers[1].loop.flags;
        flags.in_run = true; // so running it is an error
        try pool.start(&bound);
        if (recovers) try askPastFailure(pool.port(), flags);
    }

    const pool: *event_loop.Pool(PoolHandler) = try .create(testing.allocator, .{
        .port = 0,
        .tls_config = .{ .cert_chain_der = &.{}, .private_key_bytes = &.{}, .alpn = &.{"h3"} },
        .http1 = .{ .tls = false },
    }, .{ .workers = 2, .balance = .deal });
    defer pool.destroy();
    const flags = &pool.workers[1].server.own_loop.flags;
    flags.in_run = true;
    try pool.start(&.{ &handlers[0], &handlers[1] });
    try askPastFailure(pool.port(), flags);
}

fn quicPoolDealsTcp(balance: event_loop.Pool(PoolHandler).Balance) ![4]u32 {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const pool: *event_loop.Pool(PoolHandler) = try .create(testing.allocator, .{
        .port = 0,
        .tls_config = .{ .cert_chain_der = &.{}, .private_key_bytes = &.{}, .certs = certs.entries[0..1], .alpn = &.{"h3"} },
        .http1 = .{ .tls = true },
    }, .{ .workers = 4, .balance = balance });
    defer pool.destroy();
    var handlers: [4]PoolHandler = undefined;
    var each: [4]*PoolHandler = undefined;
    for (&handlers, &each, 0..) |*h, *e, i| {
        h.* = .{ .index = i };
        e.* = h;
    }
    try pool.start(&each);

    var clients: [8]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    var taken: [4]u32 = @splat(0);
    for (&clients) |*c| {
        try c.connect(pool.port(), true);
        const by = try PoolHarness.ask(c);
        taken[by] += 1;
        // Keep-alive: a connection's next request is the same server's.
        try testing.expectEqual(by, try PoolHarness.ask(c));
    }
    return taken;
}

test "pool: a QUIC pool's HTTP/1.1 listener over TLS is dealt to its servers in turn" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    try testing.expectEqualSlices(u32, &.{ 2, 2, 2, 2 }, &try quicPoolDealsTcp(.deal));
}

test "pool: a QUIC pool's HTTP/1.1 listeners, one per server where the kernel spreads" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    const taken = try quicPoolDealsTcp(.kernel);
    try testing.expectEqual(@as(u32, 8), taken[0] + taken[1] + taken[2] + taken[3]);
}

// ─── Shared queue ────────────────────────────────────────────────────

const Mailbox = @import("../mailbox.zig").Mailbox;

/// What the handlers of every thread count, together.
const QueueStats = struct {
    heads: [8]std.atomic.Value(u32) = @splat(.init(0)),
    upgrades: [8]std.atomic.Value(u32) = @splat(.init(0)),
    gone: std.atomic.Value(u32) = .init(0),
    /// Posts that ran, their client there or not.
    late: std.atomic.Value(u32) = .init(0),
    /// A "hold" keeps its loop for as long as this is set.
    hold: std.atomic.Value(bool) = .init(false),
    held: std.atomic.Value(u32) = .init(0),
};

/// Takes requests at their head and keeps nothing of one on its thread:
/// the next callback may be another thread's handler.
const QueueHandler = struct {
    index: usize,
    stats: *QueueStats,

    const names = [_][]const u8{ "0", "1", "2", "3", "4", "5", "6", "7" };
    const stream_total = 1 << 20;

    const Req = struct {
        stats: *QueueStats,
        /// Null once its client has gone.
        ex: ?*event_loop.Exchange,
        mode: enum { echo, later, stream } = .echo,
        delay_ms: u32 = 0,
        body: std.ArrayList(u8) = .empty,
        sent: usize = 0,
        mailbox: *Mailbox = undefined,
        post: Mailbox.Post = .{ .run = answerLate },
        /// A post is on its way, and frees it.
        owed: bool = false,

        fn free(r: *Req) void {
            r.body.deinit(testing.allocator);
            testing.allocator.destroy(r);
        }

        /// On a thread of its own, as a blocking handler's work is.
        fn work(r: *Req) void {
            sys.sleepNs(@as(u64, r.delay_ms) * std.time.ns_per_ms);
            r.mailbox.post(&r.post);
        }

        fn answerLate(p: *Mailbox.Post) void {
            const r: *Req = @fieldParentPtr("post", p);
            _ = r.stats.late.fetchAdd(1, .monotonic);
            if (r.ex) |ex| ex.respond(200, &.{}, "late");
            r.free();
        }

        fn pump(r: *Req) void {
            const ex = r.ex.?;
            var chunk: [16 * 1024]u8 = undefined;
            while (r.sent < stream_total) {
                if (ex.bufferedAmount() >= 256 * 1024) return;
                const n = @min(chunk.len, stream_total - r.sent);
                for (chunk[0..n], r.sent..) |*b, off| b.* = @truncate(off *% 31);
                // Aborted by the failed write: no `onHttpGone` follows.
                ex.write(chunk[0..n]) catch return r.free();
                r.sent += n;
            }
            ex.finish();
            r.free();
        }
    };

    fn at(index: usize, stats: *QueueStats) QueueHandler {
        return .{ .index = index, .stats = stats };
    }

    pub fn onHttpHead(self: *QueueHandler, ex: *event_loop.Exchange) void {
        _ = self.stats.heads[self.index].fetchAdd(1, .monotonic);
        if (std.mem.eql(u8, ex.target, "/pass")) return ex.pass();
        if (std.mem.eql(u8, ex.target, "/who")) return ex.respond(200, &.{}, names[self.index]);
        if (std.mem.eql(u8, ex.target, "/long")) return ex.respond(200, &.{}, &long_answer);
        if (std.mem.eql(u8, ex.target, "/block")) {
            // A handler that keeps its thread.
            sys.sleepNs(80 * std.time.ns_per_ms);
            return ex.respond(200, &.{}, names[self.index]);
        }
        const r = testing.allocator.create(Req) catch unreachable;
        r.* = .{ .stats = self.stats, .ex = ex };
        if (std.mem.eql(u8, ex.target, "/later")) {
            r.mode = .later;
            r.delay_ms = 2;
        } else if (std.mem.eql(u8, ex.target, "/slow")) {
            r.mode = .later;
            r.delay_ms = 150;
        } else if (std.mem.eql(u8, ex.target, "/stream")) r.mode = .stream;
        ex.user_data = r;
    }

    pub fn onHttpBody(_: *QueueHandler, ex: *event_loop.Exchange, data: []const u8) void {
        const r: *Req = @ptrCast(@alignCast(ex.user_data.?));
        r.body.appendSlice(testing.allocator, data) catch unreachable;
    }

    pub fn onHttpEnd(_: *QueueHandler, ex: *event_loop.Exchange) void {
        const r: *Req = @ptrCast(@alignCast(ex.user_data.?));
        switch (r.mode) {
            .echo => {
                ex.respond(200, &.{}, r.body.items);
                r.free();
            },
            .later => {
                r.mailbox = ex.mailbox.?;
                r.mailbox.expect();
                r.owed = true;
                const t = std.Thread.spawn(.{}, Req.work, .{r}) catch unreachable;
                t.detach();
            },
            .stream => {
                ex.sendHead(200, &.{}, stream_total) catch return r.free();
                r.pump();
            },
        }
    }

    pub fn onHttpGone(self: *QueueHandler, ex: *event_loop.Exchange) void {
        _ = self.stats.gone.fetchAdd(1, .monotonic);
        const r: *Req = @ptrCast(@alignCast(ex.user_data orelse return));
        r.ex = null;
        if (!r.owed) r.free();
    }

    pub fn onHttpWritable(_: *QueueHandler, ex: *event_loop.Exchange) void {
        const r: *Req = @ptrCast(@alignCast(ex.user_data orelse return));
        if (r.mode == .stream) r.pump();
    }
};

/// `QueueHandler`, and WebSockets that echo: those need a loop.
const QueueWsHandler = struct {
    inner: QueueHandler,

    fn at(index: usize, stats: *QueueStats) QueueWsHandler {
        return .{ .inner = .at(index, stats) };
    }

    pub fn onHttpHead(self: *QueueWsHandler, ex: *event_loop.Exchange) void {
        self.inner.onHttpHead(ex);
    }
    pub fn onHttpBody(self: *QueueWsHandler, ex: *event_loop.Exchange, data: []const u8) void {
        self.inner.onHttpBody(ex, data);
    }
    pub fn onHttpEnd(self: *QueueWsHandler, ex: *event_loop.Exchange) void {
        self.inner.onHttpEnd(ex);
    }
    pub fn onHttpGone(self: *QueueWsHandler, ex: *event_loop.Exchange) void {
        self.inner.onHttpGone(ex);
    }
    pub fn onWsUpgrade(self: *QueueWsHandler, req: *WsRequest, _: []const u8) void {
        _ = self.inner.stats.upgrades[self.inner.index].fetchAdd(1, .monotonic);
        _ = req.accept(.{}) catch return;
    }
    pub fn onWsMessage(self: *QueueWsHandler, ws: *WsConn, data: []const u8) void {
        const stats = self.inner.stats;
        if (std.mem.eql(u8, data, "hold")) {
            _ = stats.held.fetchAdd(1, .monotonic);
            while (stats.hold.load(.monotonic)) sys.sleepNs(std.time.ns_per_ms);
        }
        ws.sendText(data) catch {};
    }
};

fn QueueHarness(comptime H: type) type {
    return struct {
        const Self = @This();

        pool: *http1.Pool,
        stats: QueueStats,
        handlers: [8]H,

        /// In place: the pool's threads call `handlers`.
        fn init(self: *Self, config: http1.Config, listen: http1.ListenOptions, workers: u32, loops: u32) !void {
            try self.create(config, listen, workers, loops);
            errdefer self.pool.destroy();
            try self.start();
        }

        /// Listening, with no thread to accept yet.
        fn create(self: *Self, config: http1.Config, listen: http1.ListenOptions, workers: u32, loops: u32) !void {
            self.stats = .{};
            self.pool = try .create(testing.allocator, config, listen, .{ .workers = workers, .balance = .shared, .loops = loops });
        }

        fn start(self: *Self) !void {
            var bound: [8]http1.Handlers = undefined;
            const n = self.pool.count();
            for (self.handlers[0..n], bound[0..n], 0..) |*h, *b, i| {
                h.* = .at(i, &self.stats);
                b.* = http1.handlersFor(H, h);
            }
            try self.pool.start(bound[0..n]);
        }

        fn heads(self: *Self) u32 {
            var n: u32 = 0;
            for (&self.stats.heads) |*h| n += h.load(.monotonic);
            return n;
        }
    };
}

const plain_queue: http1.Config = .{ .tls = false, .alt_svc = false };

const Answer = struct { head: []const u8, body: []const u8 };

/// The next whole answer on `c`, its body by Content-Length; good until
/// `c` is polled again.
fn nextAnswer(c: *TestClient) !Answer {
    // 10 s of turns: `sys.test_clock` may stand still.
    for (0..200_000) |_| {
        c.poll();
        const rest = c.in.items[c.pos..];
        if (std.mem.indexOf(u8, rest, "\r\n\r\n")) |end| {
            const head = rest[0 .. end + 4];
            const len = try contentLength(head);
            if (rest.len >= head.len + len) {
                c.pos += head.len + len;
                return .{ .head = head, .body = rest[head.len..][0..len] };
            }
        }
        if (c.eof) return error.EndOfStream;
        sys.sleepNs(50 * std.time.ns_per_us);
    }
    return error.Timeout;
}

fn contentLength(head: []const u8) !usize {
    const name = "\r\nContent-Length: ";
    const at = std.mem.indexOf(u8, head, name) orelse return 0;
    const value = head[at + name.len ..];
    return std.fmt.parseInt(usize, value[0..std.mem.indexOf(u8, value, "\r\n").?], 10);
}

fn sendPost(c: *TestClient, target: []const u8, body: []const u8) !void {
    var buf: [512]u8 = undefined;
    try c.send(try std.fmt.bufPrint(&buf, "POST {s} HTTP/1.1\r\nHost: a\r\nContent-Length: {d}\r\n\r\n{s}", .{ target, body.len, body }));
}

fn awaitEof(c: *TestClient, within_ms: i64) !void {
    const deadline = sys.nanoTimestamp() + within_ms * std.time.ns_per_ms;
    while (!c.eof) {
        c.poll();
        if (sys.nanoTimestamp() > deadline) return error.Timeout;
        sys.sleepNs(200 * std.time.ns_per_us);
    }
}

fn awaitCount(v: *const std.atomic.Value(u32), n: u32) !void {
    const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
    while (v.load(.monotonic) < n) {
        if (sys.nanoTimestamp() > deadline) return error.Timeout;
        sys.sleepNs(200 * std.time.ns_per_us);
    }
}

test "shared: a client's end is seen behind its request, not a keep-alive later" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(QueueHandler) = undefined;
    try h.create(plain_queue, .{ .quic_port = 0 }, 2, 0);
    defer h.pool.destroy();
    var clients: [6]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    // Both are there before a worker looks, so one event tells of them.
    for (clients[0..3]) |*c| {
        try c.connect(h.pool.port(), false);
        try c.send("GET /who HTTP/1.1\r\nHost: a\r\n\r\n");
        c.halfClose();
    }
    try h.start();
    // More than one read's worth.
    const body = try testing.allocator.alloc(u8, socket.read_buffer_size + 100);
    defer testing.allocator.free(body);
    @memset(body, 'b');
    for (clients[3..]) |*c| {
        try c.connect(h.pool.port(), false);
        var buf: [100]u8 = undefined;
        try c.send(try std.fmt.bufPrint(&buf, "POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: {d}\r\n\r\n", .{body.len}));
        try c.send(body);
        c.halfClose();
    }
    for (&clients) |*c| {
        try testing.expect(std.mem.startsWith(u8, (try nextAnswer(c)).head, "HTTP/1.1 200 OK\r\n"));
        try awaitEof(c, 3000);
    }
}

/// A WebSocket's upgrade on a client of its own, answered or refused.
fn askUpgrade(c: *TestClient, port: u16) !void {
    try c.connect(port, false);
    try c.sendRequest("/chat", "13", null);
}

test "shared: a loop holds no more of the queue's connections than it may, nor do more wait for it" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(QueueWsHandler) = undefined;
    var config = plain_queue;
    config.max_connections = 3;
    try h.init(config, .{ .quic_port = 0 }, 1, 1);
    defer h.pool.destroy();
    defer h.stats.hold.store(false, .monotonic);
    var clients: [10]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    const port = h.pool.port();
    for (clients[0..2]) |*c| {
        try askUpgrade(c, port);
        try testing.expect(std.mem.startsWith(u8, (try nextAnswer(c)).head, "HTTP/1.1 101 "));
    }
    // The loop is busy: three may wait for it, a fourth may not.
    h.stats.hold.store(true, .monotonic);
    try clients[0].sendFrame(.binary, true, "hold");
    try awaitCount(&h.stats.held, 1);
    for (clients[2..5]) |*c| try askUpgrade(c, port);
    const loop = h.pool.server(0);
    try awaitCount(&loop.arrivals.?.waiting, 3);
    for (clients[5..7]) |*c| {
        try askUpgrade(c, port);
        try testing.expectError(error.EndOfStream, nextAnswer(c));
    }
    // And has room for one of them.
    h.stats.hold.store(false, .monotonic);
    var up: usize = 0;
    for (clients[2..5]) |*c| {
        if (nextAnswer(c)) |a| {
            try testing.expect(std.mem.startsWith(u8, a.head, "HTTP/1.1 101 "));
            up += 1;
        } else |err| try testing.expectEqual(error.EndOfStream, err);
    }
    try testing.expectEqual(@as(usize, 1), up);
    // One that leaves makes room again.
    clients[0].abort();
    for (0..1000) |_| {
        clients[7].deinit();
        try askUpgrade(&clients[7], port);
        if (nextAnswer(&clients[7])) |_| break else |_| sys.sleepNs(std.time.ns_per_ms);
    } else return error.Timeout;
}

test "shared: a client that takes nothing is cut off while its connection waits to leave the queue" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    // Set before a thread reads it, and only moved from then on.
    sys.test_clock = sys.nanoTimestamp();
    defer sys.test_clock = null;
    var h: QueueHarness(QueueWsHandler) = undefined;
    try h.init(plain_queue, .{ .quic_port = 0 }, 1, 1);
    defer h.pool.destroy();
    var c: TestClient = .{};
    defer c.deinit();
    try c.connectWith(h.pool.port(), false, 8 * 1024);
    // Answers it leaves unread, until the kernel takes no more of them.
    const body: [48 * 1024]u8 = @splat('b');
    const shared = h.pool.shared.?;
    for (1..400) |n| {
        try c.send("POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 49152\r\n\r\n");
        try c.send(&body);
        for (0..100_000) |_| {
            if (h.heads() == n and shared.seats[0].conn.?.phase == .head) break;
            sys.sleepNs(50 * std.time.ns_per_us);
        } else return error.Timeout;
        if (shared.seats[0].conn.?.sock.buffered() > 0) break;
    } else return error.TestUnexpectedResult;
    try c.sendRequest("/chat", "13", null);
    for (0..100_000) |_| {
        if (shared.seats[0].conn.?.phase == .moving) break;
        sys.sleepNs(50 * std.time.ns_per_us);
    } else return error.Timeout;

    sys.test_clock.? += 31 * std.time.ns_per_s;
    for (0..100_000) |_| {
        if (shared.conn_count.load(.seq_cst) == 0) break;
        sys.sleepNs(50 * std.time.ns_per_us);
    } else return error.Timeout;
    try testing.expectEqual(@as(u32, 0), h.stats.upgrades[0].load(.monotonic));
}

test "shared: requests answered by whichever worker is free, kept alive and pipelined in order" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(QueueHandler) = undefined;
    try h.init(plain_queue, .{ .quic_port = 0 }, 4, 0);
    defer h.pool.destroy();
    try testing.expectEqual(@as(usize, 4), h.pool.count());
    try testing.expectEqual(@as(usize, 4), h.pool.queued());

    var clients: [8]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    for (&clients, 0..) |*c, i| {
        try c.connect(h.pool.port(), false);
        try sendPost(c, "/echo", QueueHandler.names[i]);
        const a = try nextAnswer(c);
        try testing.expect(std.mem.startsWith(u8, a.head, "HTTP/1.1 200 OK\r\n"));
        try testing.expectEqualStrings(QueueHandler.names[i], a.body);
    }
    for (&clients) |*c| {
        try c.send("POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 3\r\n\r\none" ++
            "GET /who HTTP/1.1\r\nHost: a\r\n\r\n" ++
            "POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\n\r\nthree");
        try testing.expectEqualStrings("one", (try nextAnswer(c)).body);
        try testing.expectEqual(@as(usize, 1), (try nextAnswer(c)).body.len);
        try testing.expectEqualStrings("three", (try nextAnswer(c)).body);
    }
    try testing.expectEqual(@as(u32, 32), h.heads());

    // What the handler passes is the server's to answer.
    try clients[0].send("GET /pass HTTP/1.1\r\nHost: a\r\n\r\n");
    try testing.expect(std.mem.startsWith(u8, (try nextAnswer(&clients[0])).head, "HTTP/1.1 404 "));
}

test "shared: an answer posted from another thread; a stop waits for the post a closed connection is owed" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(QueueHandler) = undefined;
    try h.init(plain_queue, .{ .quic_port = 0 }, 3, 0);
    var destroyed = false;
    defer if (!destroyed) h.pool.destroy();

    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.pool.port(), false);
    for (0..4) |_| {
        try c.send("GET /later HTTP/1.1\r\nHost: a\r\n\r\n");
        try testing.expectEqualStrings("late", (try nextAnswer(&c)).body);
    }

    var cut: TestClient = .{};
    defer cut.deinit();
    try cut.connect(h.pool.port(), false);
    try cut.send("GET /slow HTTP/1.1\r\nHost: a\r\n\r\n");
    while (h.heads() < 5) sys.sleepNs(200 * std.time.ns_per_us);
    try testing.expectEqual(@as(u32, 4), h.stats.late.load(.monotonic));
    // Its connection closes at once, its handler told; the post comes later.
    h.pool.destroy();
    destroyed = true;
    try testing.expectEqual(@as(u32, 1), h.stats.gone.load(.monotonic));
    try testing.expectEqual(@as(u32, 5), h.stats.late.load(.monotonic));
    cut.poll();
    try testing.expect(cut.eof);
    try testing.expectEqual(@as(usize, 0), cut.in.items.len);
}

test "shared: a long answer waits for a client that reads slowly" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(QueueHandler) = undefined;
    try h.init(plain_queue, .{ .quic_port = 0 }, 2, 0);
    defer h.pool.destroy();

    var c: TestClient = .{};
    defer c.deinit();
    try c.connectWith(h.pool.port(), false, 8 * 1024);
    try c.send("GET /stream HTTP/1.1\r\nHost: a\r\n\r\n");
    // The server has filled what the socket takes, and waits.
    sys.sleepNs(50 * std.time.ns_per_ms);
    const a = try nextAnswer(&c);
    try testing.expectEqual(@as(usize, QueueHandler.stream_total), a.body.len);
    for (a.body, 0..) |b, off| if (b != @as(u8, @truncate(off *% 31))) return error.TestUnexpectedResult;
    // And the connection is good for another.
    try sendPost(&c, "/echo", "after");
    try testing.expectEqualStrings("after", (try nextAnswer(&c)).body);
}

/// Two clients that ask for a long answer, the second's connection to close
/// after it, and have read only its start: the rest is queued by then.
fn askQueueLong(h: *QueueHarness(QueueHandler), clients: *[2]TestClient) !void {
    const size: c_int = 32 * 1024;
    try sys.setsockopt(h.pool.shared.?.listen_fd, posix.SOL.SOCKET, posix.SO.SNDBUF, std.mem.asBytes(&size));
    for (clients, [_][]const u8{ "", "Connection: close\r\n" }) |*c, extra| {
        try c.connectWith(h.pool.port(), false, 16 * 1024);
        var buf: [128]u8 = undefined;
        try c.send(try std.fmt.bufPrint(&buf, "GET /long HTTP/1.1\r\nHost: a\r\n{s}\r\n", .{extra}));
        for (0..200_000) |_| {
            c.poll();
            if (c.in.items.len > 0) break;
            sys.sleepNs(50 * std.time.ns_per_us);
        } else return error.Timeout;
    }
}

test "shared: an answer its client reads late arrives whole" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    // Set before a thread reads it, and only moved from then on.
    sys.test_clock = sys.nanoTimestamp();
    defer sys.test_clock = null;
    var h: QueueHarness(QueueHandler) = undefined;
    try h.init(plain_queue, .{ .quic_port = 0 }, 2, 0);
    defer h.pool.destroy();
    var clients: [2]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    try askQueueLong(&h, &clients);

    // Longer than a connection may be idle, or wait for its client's end;
    // deadlines are swept twice a second.
    sys.test_clock.? += 20 * std.time.ns_per_s;
    sys.sleepNs(1_200 * std.time.ns_per_ms);
    for (&clients) |*c| try testing.expectEqual(long_answer.len, (try nextAnswer(c)).body.len);
}

test "shared: drain waits for the answers still being read" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(QueueHandler) = undefined;
    try h.init(plain_queue, .{ .quic_port = 0 }, 2, 0);
    defer h.pool.destroy();
    var clients: [2]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    try askQueueLong(&h, &clients);

    const t = try std.Thread.spawn(.{}, http1.Pool.drain, .{ h.pool, 10_000 });
    defer t.join();
    sys.sleepNs(50 * std.time.ns_per_ms);
    for (&clients) |*c| try testing.expectEqual(long_answer.len, (try nextAnswer(c)).body.len);
}

test "shared: a body of many reads is taken whole, its worker shared meanwhile" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(QueueHandler) = undefined;
    try h.init(plain_queue, .{ .quic_port = 0 }, 1, 0);
    defer h.pool.destroy();

    const body = try testing.allocator.alloc(u8, 3 << 20);
    defer testing.allocator.free(body);
    for (body, 0..) |*b, off| b.* = @truncate(off *% 7);
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.pool.port(), false);
    var head: [128]u8 = undefined;
    try c.send(try std.fmt.bufPrint(&head, "POST /echo HTTP/1.1\r\nHost: a\r\nContent-Length: {d}\r\n\r\n", .{body.len}));
    try c.send(body[0 .. body.len / 2]);
    // The one worker is not the upload's alone.
    var other: TestClient = .{};
    defer other.deinit();
    try other.connect(h.pool.port(), false);
    try sendPost(&other, "/echo", "meanwhile");
    try testing.expectEqualStrings("meanwhile", (try nextAnswer(&other)).body);
    try c.send(body[body.len / 2 ..]);
    try testing.expectEqualSlices(u8, body, (try nextAnswer(&c)).body);
}

test "shared: idle workers are parked, and back for requests that keep the awake ones" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(QueueHandler) = undefined;
    try h.init(plain_queue, .{ .quic_port = 0 }, 4, 0);
    defer h.pool.destroy();
    try testing.expectEqual(@as(usize, 4), h.pool.awake());

    var clients: [3]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    for (&clients) |*c| try c.connect(h.pool.port(), false);
    // A request now and then keeps one worker, which answers them all.
    const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
    while (h.pool.awake() > 1) {
        if (sys.nanoTimestamp() > deadline) return error.Timeout;
        try clients[0].send("GET /who HTTP/1.1\r\nHost: a\r\n\r\n");
        _ = try nextAnswer(&clients[0]);
        sys.sleepNs(std.time.ns_per_ms);
    }
    // One still on the queue leaves it with the next event it is given.
    var in_a_row: u32 = 0;
    while (in_a_row < 20) {
        if (sys.nanoTimestamp() > deadline) return error.Timeout;
        try clients[0].send("GET /who HTTP/1.1\r\nHost: a\r\n\r\n");
        in_a_row = if ((try nextAnswer(&clients[0])).body[0] == '0') in_a_row + 1 else 0;
    }

    // Three that each hold a thread: no two wait for the same one.
    for (&clients) |*c| try c.send("GET /block HTTP/1.1\r\nHost: a\r\n\r\n");
    var who: [3]u8 = undefined;
    for (&clients, &who) |*c, *w| w.* = (try nextAnswer(c)).body[0];
    // By one parked and woken, or one that had not left the queue yet.
    try testing.expect(who[0] != who[1] and who[1] != who[2] and who[0] != who[2]);
}

test "shared: a WebSocket upgrade takes its connection to a loop, the requests before it answered on the queue" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(QueueWsHandler) = undefined;
    try h.init(plain_queue, .{ .quic_port = 0 }, 2, 2);
    defer h.pool.destroy();
    try testing.expectEqual(@as(usize, 4), h.pool.count());
    try testing.expectEqual(@as(usize, 2), h.pool.queued());

    var clients: [4]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    for (&clients) |*c| {
        try c.connect(h.pool.port(), false);
        try sendPost(c, "/echo", "first");
        try testing.expectEqualStrings("first", (try nextAnswer(c)).body);
        try c.sendRequest("/chat", "13", null);
        try testing.expect(std.mem.startsWith(u8, (try nextAnswer(c)).head, "HTTP/1.1 101"));
        try c.sendFrame(.text, true, "over a loop");
        const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
        const f = while (true) {
            c.poll();
            if (try c.takeFrame()) |f| break f;
            if (c.eof) return error.EndOfStream;
            if (sys.nanoTimestamp() > deadline) return error.Timeout;
            sys.sleepNs(100 * std.time.ns_per_us);
        };
        try testing.expectEqualStrings("over a loop", f.payload);
    }
    // The queue's workers took the requests; the loops, in turn, the upgrades.
    const s = &h.stats;
    try testing.expectEqual(@as(u32, 4), s.heads[0].load(.monotonic) + s.heads[1].load(.monotonic));
    try testing.expectEqual(@as(u32, 0), s.upgrades[0].load(.monotonic) + s.upgrades[1].load(.monotonic));
    try testing.expectEqual(@as(u32, 2), s.upgrades[2].load(.monotonic));
    try testing.expectEqual(@as(u32, 2), s.upgrades[3].load(.monotonic));
}

test "shared: a handler that needs loops is refused without any" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(QueueWsHandler) = undefined;
    try testing.expectError(error.SharedQueueNeedsLoops, h.init(plain_queue, .{ .quic_port = 0 }, 2, 0));
}

test "shared: a connection that sends no request, and one idle after its answer, are closed in time" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(QueueHandler) = undefined;
    var config = plain_queue;
    config.handshake_timeout_ms = 100;
    config.keepalive_timeout_ms = 100;
    try h.init(config, .{ .quic_port = 0 }, 2, 0);
    defer h.pool.destroy();

    var silent: TestClient = .{};
    defer silent.deinit();
    try silent.connect(h.pool.port(), false);
    var idle: TestClient = .{};
    defer idle.deinit();
    try idle.connect(h.pool.port(), false);
    try sendPost(&idle, "/echo", "x");
    try testing.expectEqualStrings("x", (try nextAnswer(&idle)).body);
    // Deadlines are swept twice a second.
    try awaitEof(&silent, 3_000);
    try awaitEof(&idle, 3_000);
}

test "shared: drain closes the port and idle connections, and waits for a request in flight" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(QueueWsHandler) = undefined;
    try h.init(plain_queue, .{ .quic_port = 0 }, 3, 1);
    defer h.pool.destroy();
    const port = h.pool.port();

    var clients: [4]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    for (&clients) |*c| {
        try c.connect(port, false);
        try sendPost(c, "/echo", "x");
        _ = try nextAnswer(c);
    }
    var busy: TestClient = .{};
    defer busy.deinit();
    try busy.connect(port, false);
    try busy.send("GET /slow HTTP/1.1\r\nHost: a\r\n\r\n");
    while (h.heads() < 5) sys.sleepNs(200 * std.time.ns_per_us);

    h.pool.drain(5_000);
    for (&clients) |*c| {
        try awaitEof(c, 2_000);
    }
    const a = try nextAnswer(&busy);
    try testing.expectEqualStrings("late", a.body);
    busy.poll();
    try testing.expect(busy.eof);
    var late: TestClient = .{};
    defer late.deinit();
    try testing.expectError(error.ConnectionRefused, late.connect(port, false));
}

test "shared: over TLS, on the queue and through an upgrade" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    var h: QueueHarness(QueueWsHandler) = undefined;
    try h.init(.{ .alt_svc = false }, .{ .quic_port = 0, .certs = .{ .entries = certs.entries[0..1] } }, 2, 1);
    defer h.pool.destroy();

    var clients: [3]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    for (&clients) |*c| {
        try c.connect(h.pool.port(), true);
        const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
        while (!c.tls.?.handshakeComplete()) {
            c.poll();
            if (c.eof) return error.EndOfStream;
            if (sys.nanoTimestamp() > deadline) return error.Timeout;
            sys.sleepNs(100 * std.time.ns_per_us);
        }
        try sendPost(c, "/echo", "sealed");
        try testing.expectEqualStrings("sealed", (try nextAnswer(c)).body);
        try c.send("GET /later HTTP/1.1\r\nHost: a\r\n\r\n");
        try testing.expectEqualStrings("late", (try nextAnswer(c)).body);
    }
    const c = &clients[0];
    try c.sendRequest("/chat", "13", null);
    try testing.expect(std.mem.startsWith(u8, (try nextAnswer(c)).head, "HTTP/1.1 101"));
    try c.sendFrame(.text, true, "still sealed");
    const deadline = sys.nanoTimestamp() + 10 * std.time.ns_per_s;
    const f = while (true) {
        c.poll();
        if (try c.takeFrame()) |f| break f;
        if (c.eof) return error.EndOfStream;
        if (sys.nanoTimestamp() > deadline) return error.Timeout;
        sys.sleepNs(100 * std.time.ns_per_us);
    };
    try testing.expectEqualStrings("still sealed", f.payload);
}

/// One client's share of the hammering: answers checked against what it sent.
fn hammer(port: u16, seed: usize, failed: *std.atomic.Value(u32)) void {
    hammerOnce(port, seed) catch |err| {
        std.debug.print("hammer {d}: {t}\n", .{ seed, err });
        _ = failed.fetchAdd(1, .monotonic);
    };
}

fn hammerOnce(port: u16, seed: usize) !void {
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(port, false);
    var body: [32]u8 = undefined;
    for (0..120) |i| {
        // A new connection now and then: seats are reused.
        if (i % 40 == 39) {
            c.deinit();
            try c.connect(port, false);
        }
        const mine = try std.fmt.bufPrint(&body, "{d}-{d}", .{ seed, i });
        switch ((seed + i) % 4) {
            0 => {
                try c.send("GET /later HTTP/1.1\r\nHost: a\r\n\r\n");
                try testing.expectEqualStrings("late", (try nextAnswer(&c)).body);
            },
            1 => {
                try sendPost(&c, "/echo", mine);
                try sendPost(&c, "/echo", "second");
                try testing.expectEqualStrings(mine, (try nextAnswer(&c)).body);
                try testing.expectEqualStrings("second", (try nextAnswer(&c)).body);
            },
            else => {
                try sendPost(&c, "/echo", mine);
                try testing.expectEqualStrings(mine, (try nextAnswer(&c)).body);
            },
        }
    }
}

test "shared: many clients at once, each answered with its own" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(QueueHandler) = undefined;
    try h.init(plain_queue, .{ .quic_port = 0 }, 4, 0);
    defer h.pool.destroy();

    var failed: std.atomic.Value(u32) = .init(0);
    var threads: [8]std.Thread = undefined;
    for (&threads, 0..) |*t, i| t.* = try std.Thread.spawn(.{}, hammer, .{ h.pool.port(), i, &failed });
    for (threads) |t| t.join();
    try testing.expectEqual(@as(u32, 0), failed.load(.monotonic));
    try testing.expectEqual(@as(u32, 0), h.stats.gone.load(.monotonic));
}

/// Keeps `/hold` for a post to answer, and notes which thread has the
/// request after it.
const HoldHandler = struct {
    var held: std.atomic.Value(?*event_loop.Exchange) = .init(null);
    var next_on: std.atomic.Value(std.Thread.Id) = .init(0);

    fn at(_: usize, _: *QueueStats) HoldHandler {
        return .{};
    }

    pub fn onHttpHead(_: *HoldHandler, ex: *event_loop.Exchange) void {
        if (std.mem.eql(u8, ex.target, "/hold")) {
            ex.mailbox.?.expect();
            return held.store(ex, .seq_cst);
        }
        next_on.store(std.Thread.getCurrentId(), .seq_cst);
        ex.respond(200, &.{}, "next");
    }
    pub fn onHttpBody(_: *HoldHandler, _: *event_loop.Exchange, _: []const u8) void {}
    pub fn onHttpEnd(_: *HoldHandler, _: *event_loop.Exchange) void {}
    pub fn onHttpGone(_: *HoldHandler, _: *event_loop.Exchange) void {}

    /// Answers once more input waits for whoever serves the connection.
    const Release = struct {
        post: Mailbox.Post = .{ .run = run },
        client: *TestClient,
        cell: *queue.Cell,
        ran_on: std.Thread.Id = 0,
        input_waits: bool = false,

        fn run(p: *Mailbox.Post) void {
            const r: *Release = @fieldParentPtr("post", p);
            r.ran_on = std.Thread.getCurrentId();
            // In pieces, an event each: one may go to the worker this thread
            // borrowed its context from, who waits to have it back.
            r.client.send("GET /next HTTP/1.1\r\nHost: a\r\nX: ") catch {};
            for (0..5_000) |_| {
                r.input_waits = r.cell.pending.load(.seq_cst) & queue.want.read != 0;
                if (r.input_waits) break;
                r.client.send("x") catch {};
                sys.sleepNs(2 * std.time.ns_per_ms);
            }
            r.client.send("\r\n\r\n") catch {};
            held.load(.seq_cst).?.respond(200, &.{}, "held");
        }
    };
};

test "shared: a thread that delivers a post doesn't read the connection's input" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(HoldHandler) = undefined;
    try h.init(plain_queue, .{ .quic_port = 0 }, 2, 0);
    defer h.pool.destroy();
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.pool.port(), false);
    try c.send("GET /hold HTTP/1.1\r\nHost: a\r\n\r\n");
    for (0..200_000) |_| {
        if (HoldHandler.held.load(.seq_cst) != null) break;
        sys.sleepNs(50 * std.time.ns_per_us);
    } else return error.Timeout;
    const cell = &h.pool.shared.?.seats[0].cell;
    cell.lock.lock(); // its worker has left
    cell.lock.unlock();

    // On epoll this thread's loops all read into one buffer, and what
    // delivers a post may be the handler of a message still in it.
    const open_message = "a message";
    const buf = http1.sharedReadBuffer();
    if (buf) |b| @memcpy(b[0..open_message.len], open_message);
    var release: HoldHandler.Release = .{ .client = &c, .cell = cell };
    HoldHandler.held.load(.seq_cst).?.mailbox.?.deliver(&release.post);
    try testing.expectEqual(std.Thread.getCurrentId(), release.ran_on);
    try testing.expect(release.input_waits);
    if (buf) |b| try testing.expectEqualStrings(open_message, b[0..open_message.len]);

    try testing.expectEqualStrings("held", (try nextAnswer(&c)).body);
    try testing.expectEqualStrings("next", (try nextAnswer(&c)).body);
    try testing.expect(HoldHandler.next_on.load(.seq_cst) != std.Thread.getCurrentId());
}

test "shared: an accept with no descriptor left is tried again, with nobody else connecting" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    var h: QueueHarness(QueueHandler) = undefined;
    try h.create(plain_queue, .{ .quic_port = 0 }, 2, 0);
    defer h.pool.destroy();
    const shared = h.pool.shared.?;
    // They connect while there are descriptors, and wait to be accepted.
    var clients: [6]TestClient = @splat(.{});
    defer for (&clients) |*c| c.deinit();
    for (&clients) |*c| {
        try c.connect(h.pool.port(), false);
        try c.send("GET /who HTTP/1.1\r\nHost: a\r\n\r\n");
    }
    {
        var limit: std.c.rlimit = undefined;
        try testing.expectEqual(@as(c_int, 0), std.c.getrlimit(.NOFILE, &limit));
        const next = std.c.dup(0);
        _ = std.c.close(next);
        var low = limit;
        low.cur = @intCast(next);
        try testing.expectEqual(@as(c_int, 0), std.c.setrlimit(.NOFILE, &low));
        defer _ = std.c.setrlimit(.NOFILE, &limit);
        try h.start();
        for (0..200_000) |_| {
            if (shared.refused.load(.seq_cst)) break;
            sys.sleepNs(50 * std.time.ns_per_us);
        } else return error.Timeout;
    }

    var served: usize = 0;
    var dropped: usize = 0;
    for (0..200_000) |_| {
        served = 0;
        dropped = 0;
        for (&clients) |*c| {
            c.poll();
            if (c.in.items.len > 0) served += 1 else if (c.eof) dropped += 1;
        }
        if (served + dropped == clients.len) break;
        sys.sleepNs(50 * std.time.ns_per_us);
    }
    // macOS drops the one an accept has no descriptor for, Linux none.
    try testing.expectEqual(clients.len, served + dropped);
    try testing.expect(if (comptime builtin.target.os.tag == .linux) dropped == 0 else served > 0);

    // Nothing is left to wake for: no sweep starts another.
    for (&clients) |*c| {
        sys.close(c.fd);
        c.fd = sys.invalid_socket;
    }
    for (0..200_000) |_| {
        if (shared.conn_count.load(.seq_cst) == 0 and !shared.ticking.load(.seq_cst)) break;
        sys.sleepNs(50 * std.time.ns_per_us);
    }
    for (0..70) |_| {
        try testing.expect(!shared.ticking.load(.seq_cst));
        sys.sleepNs(10 * std.time.ns_per_ms);
    }
}

/// Counts the SIGPIPEs raised, each the end of a host process that doesn't
/// expect them; Zig's own startup code ignores them.
const Sigpipe = struct {
    var raised: std.atomic.Value(u32) = .init(0);
    was: posix.Sigaction,

    fn watch() Sigpipe {
        raised.store(0, .monotonic);
        var s: Sigpipe = undefined;
        posix.sigaction(.PIPE, &.{ .handler = .{ .handler = count }, .mask = posix.sigemptyset(), .flags = 0 }, &s.was);
        return s;
    }

    fn unwatch(s: *const Sigpipe) void {
        posix.sigaction(.PIPE, &s.was, null);
    }

    fn count(_: posix.SIG) callconv(.c) void {
        _ = raised.fetchAdd(1, .monotonic);
    }
};

const Where = union(enum) { port: u16, path: []const u8 };

/// Clients that ask for something and are gone, with a reset, before
/// anyone has accepted them.
fn leaveEarly(where: Where) !void {
    for (0..3) |_| {
        var c: TestClient = .{};
        defer c.deinit();
        switch (where) {
            .port => |port| try c.connect(port, false),
            .path => |path| try c.connectUnix(path),
        }
        try c.send("GET /who HTTP/1.1\r\nHost: a\r\n\r\n");
        const linger: std.c.linger = .{ .onoff = 1, .linger = 0 };
        try sys.setsockopt(c.fd, posix.SOL.SOCKET, posix.SO.LINGER, std.mem.asBytes(&linger));
    }
    sys.sleepNs(50 * std.time.ns_per_ms);
}

test "http1: a client gone before it is accepted harms nobody: TCP, TLS, a Unix socket" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    const sigpipe = Sigpipe.watch();
    defer sigpipe.unwatch();
    const path = "/tmp/quic-zig-e2e-29736.sock";
    for ([_]Where{ .{ .port = 29734 }, .{ .port = 29735 }, .{ .path = path } }, [_]bool{ false, true, false }) |where, use_tls| {
        const port = if (where == .port) where.port else 29736;
        var h: Harness = undefined;
        try h.init(port, .{ .tls = use_tls, .unix_path = if (where == .path) path else null });
        defer h.deinit();
        try leaveEarly(where);
        var c: TestClient = .{};
        defer c.deinit();
        if (where == .path) try c.connectUnix(path) else try c.connect(port, use_tls);
        if (use_tls) try h.handshake(&c);
        try c.send("GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n");
        try testing.expect(std.mem.startsWith(u8, try h.head(&c), "HTTP/1.1 200"));
        try testing.expectEqual(@as(u32, 0), Sigpipe.raised.load(.monotonic));
    }
}

test "shared: a client gone before it is accepted harms nobody" {
    if (comptime !http1.Shared.supported) return error.SkipZigTest;
    const sigpipe = Sigpipe.watch();
    defer sigpipe.unwatch();
    var h: QueueHarness(QueueHandler) = undefined;
    try h.create(plain_queue, .{ .quic_port = 0 }, 2, 0);
    defer h.pool.destroy();
    try leaveEarly(.{ .port = h.pool.port() });
    try h.start();
    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(h.pool.port(), false);
    try c.send("GET /long HTTP/1.1\r\nHost: a\r\n\r\n");
    try testing.expectEqual(long_answer.len, (try nextAnswer(&c)).body.len);
    try testing.expectEqual(@as(u32, 0), Sigpipe.raised.load(.monotonic));
}

test "http1: an accept with no descriptor left pauses the listener, which comes back" {
    if (comptime builtin.target.os.tag == .windows) return error.SkipZigTest;
    var h: Harness = undefined;
    try h.init(29631, .{ .tls = false });
    defer h.deinit();

    // The client's socket is the last one the process may open.
    var limit: std.c.rlimit = undefined;
    try testing.expectEqual(@as(c_int, 0), std.c.getrlimit(.NOFILE, &limit));
    const next = std.c.dup(0);
    _ = std.c.close(next);
    var low = limit;
    low.cur = @intCast(next + 1);
    try testing.expectEqual(@as(c_int, 0), std.c.setrlimit(.NOFILE, &low));
    var restored = false;
    defer if (!restored) {
        _ = std.c.setrlimit(.NOFILE, &limit);
    };

    var c: TestClient = .{};
    defer c.deinit();
    try c.connect(29631, false);
    try c.send("GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n");
    // Not a spin on a backlog it can't take: the watch is off.
    try h.spinUntil(&h, struct {
        fn paused(hh: *Harness) bool {
            return hh.server.http1_server.?.accept_paused;
        }
    }.paused);

    _ = std.c.setrlimit(.NOFILE, &limit);
    restored = true;
    // Whether the one that waited is still there is the kernel's choice
    // (Linux keeps it, macOS has dropped it): the next is served.
    var again: TestClient = .{};
    defer again.deinit();
    try again.connect(29631, false);
    try again.send("GET /hello HTTP/1.1\r\nHost: localhost\r\n\r\n");
    try testing.expect(std.mem.startsWith(u8, try h.head(&again), "HTTP/1.1 200"));
    try testing.expect(!h.server.http1_server.?.accept_paused);
}
