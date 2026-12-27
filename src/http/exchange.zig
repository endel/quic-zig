//! One HTTP request and its response, the same over HTTP/1.1 and HTTP/3:
//! what a handler with `onHttpHead` is offered, on the HTTP/1.1 listener and
//! for the ordinary requests of an `.h3` or `.webtransport` server.
//!
//! The head comes first (`onHttpHead`), the body in pieces as it arrives
//! (`onHttpBody`), then its end (`onHttpEnd`). The handler answers whenever
//! it is ready: in one go (`respond`), or a head, then pieces (`write`),
//! then `finish`; `onHttpWritable` says when queued output has drained. An
//! answer started before the body ended leaves the rest unread: HTTP/1.1
//! closes the connection after it, HTTP/3 stops the stream.
//!
//! Valid from `onHttpHead` until `finish` or `abort` returns, or until
//! `onHttpGone` says the peer left first; no callback for it follows
//! either. Use it on the loop's thread only: on the HTTP/1.1 shared queue,
//! which has none, inside its own callbacks and posts to its `mailbox`.

const std = @import("std");
const posix = std.posix;
const Mailbox = @import("../mailbox.zig").Mailbox;
const parser = @import("../http1/parser.zig");
const tls13 = @import("../quic/tls13.zig");

pub const Header = @import("../h3/qpack.zig").Header;

/// Who a request is from, by its connection's TLS handshake; all null without
/// one. Valid as long as the connection.
pub const TlsInfo = struct {
    /// The name the client asked for in SNI.
    server_name: ?[]const u8 = null,
    /// The client's certificate (DER, leaf only), verified against `client_auth`.
    peer_certificate: ?[]const u8 = null,
    /// The policy of the certificate entry the client was served, which may
    /// let one in without a certificate.
    client_auth: ?*const tls13.ClientAuth = null,
};

pub const Exchange = struct {
    /// The request head, during `onHttpHead` only.
    method: []const u8 = "",
    /// A path from `/` with its query, `*` in an OPTIONS, or over HTTP/1.1 the
    /// host and port of a CONNECT.
    target: []const u8 = "",
    /// With a `host`, made from `:authority` when an HTTP/3 request has none.
    headers: []const Header = &.{},
    /// Null when the body's length is not known up front (chunked, or an
    /// HTTP/3 request without content-length).
    content_length: ?u64 = null,
    /// The handler's own, kept with the exchange.
    user_data: ?*anyopaque = null,
    /// A HEAD: the answer's body is left out.
    head_only: bool = false,
    /// `pass` was called in `onHttpHead`: the transport serves it.
    passed: bool = false,
    /// Its loop's: work done on another thread posts its answer back here.
    /// On the HTTP/1.1 shared queue it is the connection's own, a post run
    /// by whichever worker takes it, as the request's callbacks are.
    mailbox: ?*Mailbox = null,
    answer: Answer = .none,
    /// Of the length the answer's head gave, what is still to be written.
    left: ?u64 = null,
    impl: *anyopaque,
    vtable: *const VTable,

    pub const Answer = enum {
        none,
        /// Its head is out, and it has no body: HEAD, 204, 304.
        bodiless,
        body,
        /// Finished, aborted or gone.
        done,
    };

    pub const WriteError = error{
        /// Finished, aborted or gone.
        Closed,
    };

    /// Past `Closed`, nothing of the head is out, and another can be sent.
    pub const HeadError = WriteError || error{
        /// A name that isn't a token, or a value with a line break or another
        /// control character: in HTTP/1.1 it would start a header of its own.
        InvalidHeader,
        /// Not a final status, 200 to 999.
        InvalidStatus,
    };

    pub const Framing = union(enum) {
        /// The status has no body.
        none,
        length: u64,
        /// HTTP/1.1 sends it chunked.
        unknown,
    };

    /// What a transport does; the rules around it are the `Exchange`'s.
    pub const VTable = struct {
        peer: *const fn (*anyopaque) *const posix.sockaddr.storage,
        tls: *const fn (*anyopaque) TlsInfo,
        /// The status line and `headers`, less those `transportsOwn`.
        head: *const fn (*anyopaque, status: u16, headers: []const Header, framing: Framing) WriteError!void,
        body: *const fn (*anyopaque, data: []const u8) WriteError!void,
        /// The answer is whole; nothing more comes for the exchange.
        end: *const fn (*anyopaque) void,
        reset: *const fn (*anyopaque) void,
        buffered: *const fn (*anyopaque) usize,
        /// Holds output back until uncorked, so an answer leaves in one send.
        cork: *const fn (*anyopaque, on: bool) void,
    };

    /// An exchange no request has: what a transport keeps between them.
    pub const idle: Exchange = .{ .answer = .done, .impl = undefined, .vtable = undefined };

    pub fn peerAddress(self: *const Exchange) *const posix.sockaddr.storage {
        return self.vtable.peer(self.impl);
    }

    pub fn tls(self: *const Exchange) TlsInfo {
        return self.vtable.tls(self.impl);
    }

    /// The whole answer, in one send where the transport can: head,
    /// `body` (left out for HEAD), finish. One whose head `sendHead` would
    /// refuse is a 500.
    pub fn respond(self: *Exchange, status: u16, headers: []const Header, body: []const u8) void {
        if (self.answer != .none) return;
        self.vtable.cork(self.impl, true);
        self.sendHead(status, headers, body.len) catch |err| return switch (err) {
            error.Closed => {},
            error.InvalidHeader, error.InvalidStatus => self.respond(500, &.{}, ""),
        };
        self.write(body) catch return;
        self.vtable.cork(self.impl, false);
        self.finish();
    }

    /// The status line and `headers`. Content-Length comes from
    /// `content_length`; without one, HTTP/1.1 sends the body chunked.
    /// Connection and framing headers are the transport's own. An answer that
    /// ends up longer or shorter than that is aborted: over HTTP/1.1 its client
    /// would read the next one as part of it, or part of it as the next.
    pub fn sendHead(self: *Exchange, status: u16, headers: []const Header, content_length: ?u64) HeadError!void {
        if (self.answer != .none) return error.Closed;
        if (!isFinalStatus(status)) return error.InvalidStatus;
        for (headers) |h| if (!parser.isToken(h.name) or !parser.isFieldValue(h.value)) return error.InvalidHeader;
        const no_body = status == 204 or status == 304;
        const framing: Framing = if (no_body) .none else if (content_length) |n| .{ .length = n } else .unknown;
        self.answer = if (no_body or self.head_only) .bodiless else .body;
        self.left = if (self.answer == .body) content_length else null;
        self.vtable.head(self.impl, status, headers, framing) catch {
            self.abort();
            return error.Closed;
        };
    }

    /// Queues all of `data` (nothing for HEAD). Past the transport's low
    /// water, `onHttpWritable` follows once it drains: a producer waits for it.
    pub fn write(self: *Exchange, data: []const u8) WriteError!void {
        switch (self.answer) {
            .none, .done => return error.Closed,
            .bodiless => return,
            .body => if (data.len == 0) return,
        }
        if (self.left) |*left| {
            if (data.len > left.*) {
                self.abort();
                return error.Closed;
            }
            left.* -= data.len;
        }
        self.vtable.body(self.impl, data) catch {
            self.abort();
            return error.Closed;
        };
    }

    /// Without a head sent, the answer is a 204.
    pub fn finish(self: *Exchange) void {
        switch (self.answer) {
            .done => return,
            .none => self.sendHead(204, &.{}, null) catch return,
            .bodiless => {},
            .body => if ((self.left orelse 0) > 0) return self.abort(),
        }
        self.answer = .done;
        self.vtable.end(self.impl);
    }

    /// Ends it without a proper answer: the connection (HTTP/1.1) or the
    /// stream (HTTP/3) is reset, so the peer can tell.
    pub fn abort(self: *Exchange) void {
        if (self.answer == .done) return;
        self.answer = .done;
        self.vtable.reset(self.impl);
    }

    /// Bytes of the answer queued and not yet sent.
    pub fn bufferedAmount(self: *const Exchange) usize {
        return self.vtable.buffered(self.impl);
    }

    /// Inside `onHttpHead` only: serve the request as if never offered. On
    /// HTTP/1.1 that is the static files, the raw handler or a 404; on
    /// HTTP/3, a 404. The exchange is over with it.
    pub fn pass(self: *Exchange) void {
        if (self.method.len == 0 or self.answer != .none) return;
        self.passed = true;
        self.answer = .done;
    }
};

/// After an interim one, a 103 say, a client goes on waiting for the answer.
pub fn isFinalStatus(status: u16) bool {
    return status >= 200 and status <= 999;
}

/// Headers a transport writes itself, or that HTTP/3 forbids.
pub fn transportsOwn(name: []const u8) bool {
    for ([_][]const u8{ "connection", "content-length", "keep-alive", "proxy-connection", "transfer-encoding", "upgrade" }) |n| {
        if (std.ascii.eqlIgnoreCase(name, n)) return true;
    }
    return false;
}

/// A request body still on its way in, held to a rate over each window
/// (`min_body_rate`, `stall_timeout_ms`), as `websocket.min_receive_rate`
/// holds a message: a client can't keep a request open by trickling its
/// body, or by sending none. A body the app reads slowly doesn't count:
/// the transport hands it on as it comes.
pub const BodyWindow = struct {
    got: u64 = 0,
    /// `got` when the window began.
    mark: u64 = 0,
    ends_ms: i64,

    pub fn start(now_ms: i64, window_ms: u32) BodyWindow {
        return .{ .ends_ms = now_ms + window_ms };
    }

    /// At the window's end: whether the body kept up `min_rate` bytes a
    /// second over it, at least a byte. If so the next window begins.
    pub fn keptUp(self: *BodyWindow, now_ms: i64, min_rate: u32, window_ms: u32) bool {
        const floor = @max(@as(u64, min_rate) * window_ms / 1000, 1);
        if (self.got - self.mark < floor) return false;
        self.mark = self.got;
        self.ends_ms = now_ms + window_ms;
        return true;
    }
};

test "a body window: kept up at the rate, or at a byte with none; the next one counts afresh" {
    var w: BodyWindow = .start(0, 1000);
    try std.testing.expectEqual(@as(i64, 1000), w.ends_ms);
    w.got = 500;
    try std.testing.expect(w.keptUp(1000, 500, 1000));
    try std.testing.expectEqual(@as(i64, 2000), w.ends_ms);
    w.got = 999;
    try std.testing.expect(!w.keptUp(2000, 500, 1000));
    w.got = 1000;
    try std.testing.expect(w.keptUp(2000, 0, 1000));
    try std.testing.expect(!w.keptUp(3000, 0, 1000));
}

/// A transport that notes what an exchange asks of it.
const Noted = struct {
    text: [1024]u8 = undefined,
    len: usize = 0,
    corked: bool = false,

    const vtable: Exchange.VTable = .{ .peer = peer, .tls = who, .head = head, .body = body, .end = end, .reset = reset, .buffered = buffered, .cork = cork };

    fn who(_: *anyopaque) TlsInfo {
        return .{};
    }

    fn exchange(self: *Noted) Exchange {
        return .{ .method = "GET", .impl = self, .vtable = &vtable };
    }

    fn note(ptr: *anyopaque, comptime fmt: []const u8, args: anytype) void {
        const self: *Noted = @ptrCast(@alignCast(ptr));
        self.len += (std.fmt.bufPrint(self.text[self.len..], fmt ++ ";", args) catch unreachable).len;
    }

    fn peer(_: *anyopaque) *const posix.sockaddr.storage {
        unreachable;
    }
    fn head(ptr: *anyopaque, status: u16, headers: []const Header, framing: Exchange.Framing) Exchange.WriteError!void {
        note(ptr, "{d}", .{status});
        for (headers) |h| note(ptr, "{s}={s}", .{ h.name, h.value });
        if (framing == .length) note(ptr, "length {d}", .{framing.length});
    }
    fn body(ptr: *anyopaque, data: []const u8) Exchange.WriteError!void {
        note(ptr, "{s}", .{data});
    }
    fn end(ptr: *anyopaque) void {
        note(ptr, "end", .{});
    }
    fn reset(ptr: *anyopaque) void {
        note(ptr, "reset", .{});
    }
    fn buffered(_: *anyopaque) usize {
        return 0;
    }
    fn cork(ptr: *anyopaque, on: bool) void {
        const self: *Noted = @ptrCast(@alignCast(ptr));
        self.corked = on;
    }

    /// What was noted since the last call; the answer is out of its cork.
    fn expect(self: *Noted, text: []const u8) !void {
        try std.testing.expectEqualStrings(text, self.text[0..self.len]);
        try std.testing.expect(!self.corked);
        self.len = 0;
    }
};

test "an exchange passed on isn't answered as well" {
    var t: Noted = .{};
    var ex = t.exchange();
    ex.pass();
    ex.respond(200, &.{}, "mine");
    try std.testing.expectError(error.Closed, ex.sendHead(200, &.{}, null));
    try std.testing.expectError(error.Closed, ex.write("mine"));
    ex.finish();
    ex.abort();
    try std.testing.expect(ex.passed);
    try t.expect("");
}

test "a respond after the head is refused, and holds nothing back" {
    var t: Noted = .{};
    var ex = t.exchange();
    try ex.sendHead(200, &.{}, null);
    ex.respond(500, &.{}, "sorry");
    try ex.write("rest");
    try t.expect("200;rest;");
    ex.finish();
    ex.respond(500, &.{}, "sorry");
    try t.expect("end;");
}

test "an answer is as long as it said, or the client is told it isn't" {
    var t: Noted = .{};
    var whole = t.exchange();
    try whole.sendHead(200, &.{}, 5);
    try whole.write("ab");
    try whole.write("cde");
    whole.finish();
    try t.expect("200;length 5;ab;cde;end;");

    var short = t.exchange();
    try short.sendHead(200, &.{}, 5);
    try short.write("ab");
    short.finish();
    try t.expect("200;length 5;ab;reset;");

    var long = t.exchange();
    try long.sendHead(200, &.{}, 5);
    try long.write("abc");
    try std.testing.expectError(error.Closed, long.write("def"));
    try std.testing.expectError(error.Closed, long.write("d"));
    long.finish();
    try t.expect("200;length 5;abc;reset;");

    // One that says nothing of its length, and one without a body.
    var open = t.exchange();
    try open.sendHead(200, &.{}, null);
    try open.write("abc");
    open.finish();
    var head = t.exchange();
    head.head_only = true;
    try head.sendHead(200, &.{}, 5);
    try head.write("abc");
    head.finish();
    try t.expect("200;abc;end;200;length 5;end;");
}

test "a head that can't be sent as it is goes nowhere" {
    const good: Header = .{ .name = "X-Good", .value = "caf\xc3\xa9 \tau lait" };
    for ([_]Header{
        .{ .name = "location", .value = "/a\r\nset-cookie: b=c" },
        .{ .name = "location", .value = "/a\nb" },
        .{ .name = "location", .value = "/a\x00" },
        .{ .name = "x: y\r\nz", .value = "" },
        .{ .name = "x y", .value = "" },
        .{ .name = "", .value = "x" },
    }) |bad| {
        var t: Noted = .{};
        var ex = t.exchange();
        try std.testing.expectError(error.InvalidHeader, ex.sendHead(200, &.{ good, bad }, null));
        try t.expect("");
        // Nothing of it is out, so another can be.
        try ex.sendHead(502, &.{good}, 0);
        ex.finish();
        try t.expect("502;X-Good=caf\xc3\xa9 \tau lait;length 0;end;");

        var whole = t.exchange();
        whole.respond(200, &.{ good, bad }, "hello");
        try t.expect("500;length 0;end;");
    }
    // Nor is there an answer in an interim status, or in none.
    for ([_]u16{ 0, 99, 100, 101, 103, 199, 1000 }) |status| {
        var t: Noted = .{};
        var ex = t.exchange();
        try std.testing.expectError(error.InvalidStatus, ex.sendHead(status, &.{}, null));
        ex.respond(status, &.{}, "hello");
        try t.expect("500;length 0;end;");
    }
}
