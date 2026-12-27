//! HTTP/1.1 request heads (RFC 9112).
//!
//! Heads are parsed only once complete (`\r\n\r\n` seen), which keeps the
//! parser a pure function over a buffer; the caller bounds the buffer by
//! `Limits.max_head`. Parsed slices point into that buffer.
//!
//! Framing is strict where ambiguity enables request smuggling: requests with
//! both Content-Length and Transfer-Encoding, conflicting Content-Lengths,
//! transfer codings other than a final `chunked`, obs-fold, and whitespace
//! before the colon are all rejected.
//!
//! So is a request that names its host twice over: a target is given as a path,
//! and the host an absolute one named takes the place of Host's.
//!
//! Ported from routez's `http1/parser.zig` (request half).

const std = @import("std");

/// The same as HTTP/3's, so a request's headers pass between them as they are.
pub const Header = @import("../h3/qpack.zig").Header;

pub const Version = enum {
    http10,
    http11,

    pub fn text(self: Version) []const u8 {
        return switch (self) {
            .http10 => "HTTP/1.0",
            .http11 => "HTTP/1.1",
        };
    }
};

pub const Limits = struct {
    max_head: usize = 16 * 1024,
    max_headers: usize = 100,
};

pub const Error = error{
    BadRequest,
    HeadTooLarge,
    TooManyHeaders,
    VersionNotSupported,
    /// A transfer coding we don't implement.
    NotImplemented,
};

pub const RequestHead = struct {
    method: []const u8,
    /// A path from `/` with its query, `*` in an OPTIONS, or the host and port
    /// of a CONNECT.
    target: []const u8,
    version: Version,
    headers: []Header,
    content_length: ?u64 = null,
    chunked: bool = false,
    keep_alive: bool,
    /// The host the request is for, `headers`' Host with it: an absolute target's
    /// (RFC 9112 §3.2.2) or CONNECT's, else as the client gave it.
    host: ?[]const u8 = null,
    expect_continue: bool = false,
    /// The `Upgrade` value, when `Connection` also lists `upgrade`.
    upgrade: ?[]const u8 = null,

    pub fn hasBody(self: *const RequestHead) bool {
        return self.chunked or (self.content_length orelse 0) > 0;
    }

    pub fn get(self: *const RequestHead, name: []const u8) ?[]const u8 {
        return getHeader(self.headers, name);
    }
};

pub const Parsed = struct { head: RequestHead, len: usize };

/// The first header named `name`, compared case-insensitively.
pub fn getHeader(headers: []const Header, name: []const u8) ?[]const u8 {
    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, name)) return h.value;
    }
    return null;
}

/// Whether any comma-separated element of any `name` header equals `token`,
/// case-insensitively. `Connection: keep-alive, Upgrade` has `upgrade`.
pub fn headerHasToken(headers: []const Header, name: []const u8, token: []const u8) bool {
    for (headers) |h| {
        if (!std.ascii.eqlIgnoreCase(h.name, name)) continue;
        var it = std.mem.tokenizeAny(u8, h.value, ", \t");
        while (it.next()) |tok| {
            if (std.ascii.eqlIgnoreCase(tok, token)) return true;
        }
    }
    return false;
}

pub fn isTokenChar(c: u8) bool {
    return switch (c) {
        'a'...'z', 'A'...'Z', '0'...'9' => true,
        '!', '#', '$', '%', '&', '\'', '*', '+', '-', '.', '^', '_', '`', '|', '~' => true,
        else => false,
    };
}

pub fn isToken(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| if (!isTokenChar(c)) return false;
    return true;
}

/// field-value characters: VCHAR, SP, HTAB, obs-text. Rejects CR, LF, NUL.
pub fn isFieldValue(s: []const u8) bool {
    for (s) |c| {
        if (c == '\t' or c == ' ') continue;
        if (c < 0x21 or c == 0x7f) return false;
    }
    return true;
}

/// Whether `lines` are whole header lines and nothing else, each ending in
/// `\r\n`: they neither end the head nor run on into what is written next.
pub fn areHeaderLines(lines: []const u8) bool {
    var rest = lines;
    while (rest.len > 0) {
        const end = std.mem.indexOf(u8, rest, "\r\n") orelse return false;
        const colon = std.mem.indexOfScalar(u8, rest[0..end], ':') orelse return false;
        if (!isToken(rest[0..colon]) or !isFieldValue(rest[colon + 1 .. end])) return false;
        rest = rest[end + 2 ..];
    }
    return true;
}

/// What a request's target may hold: nothing that ends it, or that no URI has.
pub fn isTarget(s: []const u8) bool {
    if (s.len == 0) return false;
    for (s) |c| if (c <= 0x20 or c == 0x7f) return false;
    return true;
}

/// Whether `s` names a host as Host and HTTP/3's `:authority` do: a name or an
/// address, an IPv6 one in brackets, then a port or none (RFC 9110 §7.2), and
/// not the user name a URI may have before them (§4.2.4).
pub fn isHost(s: []const u8) bool {
    _ = portOf(s) catch return false;
    return true;
}

/// Whether `s` is what CONNECT names: a host, and always its port (RFC 9110
/// §9.3.6).
pub fn isHostAndPort(s: []const u8) bool {
    return (portOf(s) catch null) != null;
}

/// The host in `host[:port]`.
pub fn withoutPort(s: []const u8) []const u8 {
    const name = std.mem.lastIndexOfScalar(u8, s, ']') orelse 0; // an IPv6 address has colons
    return s[0 .. std.mem.indexOfScalarPos(u8, s, name, ':') orelse s.len];
}

/// The port in `host[:port]`, null without one.
fn portOf(s: []const u8) error{NotAHost}!?u16 {
    var host = s[0 .. std.mem.indexOfScalar(u8, s, ':') orelse s.len];
    if (s.len > 0 and s[0] == '[') {
        const end = std.mem.indexOfScalar(u8, s, ']') orelse return error.NotAHost;
        if (end == 1) return error.NotAHost;
        for (s[1..end]) |c| if (c != ':' and !isHostChar(c)) return error.NotAHost;
        host = s[0 .. end + 1];
    } else for (host) |c| if (!isHostChar(c)) return error.NotAHost;
    if (host.len == 0) return error.NotAHost;
    if (host.len == s.len) return null;
    const port = s[host.len + 1 ..];
    if (s[host.len] != ':') return error.NotAHost;
    for (port) |c| if (!std.ascii.isDigit(c)) return error.NotAHost;
    if (port.len == 0) return null;
    return std.fmt.parseInt(u16, port, 10) catch error.NotAHost;
}

/// RFC 3986 §3.2.2: unreserved, sub-delims, and the % of an encoded byte.
fn isHostChar(c: u8) bool {
    return std.ascii.isAlphanumeric(c) or std.mem.indexOfScalar(u8, "-._~%!$&'()*+,;=", c) != null;
}

/// Index just past the blank line ending the head, or null if not there yet.
/// `from` lets the caller resume scanning after bytes it already searched.
pub fn findHeadEnd(buf: []const u8, from: usize) ?usize {
    const start = if (from >= 3) from - 3 else 0;
    const idx = std.mem.indexOfPos(u8, buf, start, "\r\n\r\n") orelse return null;
    return idx + 4;
}

const Lines = struct {
    buf: []const u8,
    pos: usize = 0,

    fn next(self: *Lines) ?[]const u8 {
        const end = std.mem.indexOfPos(u8, self.buf, self.pos, "\r\n") orelse return null;
        const line = self.buf[self.pos..end];
        self.pos = end + 2;
        return line;
    }
};

fn parseVersion(s: []const u8) Error!Version {
    if (std.mem.eql(u8, s, "HTTP/1.1")) return .http11;
    if (std.mem.eql(u8, s, "HTTP/1.0")) return .http10;
    if (s.len == 8 and std.mem.startsWith(u8, s, "HTTP/") and std.ascii.isDigit(s[5]) and s[6] == '.' and std.ascii.isDigit(s[7])) {
        return error.VersionNotSupported;
    }
    return error.BadRequest;
}

/// Split header lines into `out`. Returns the filled prefix.
fn parseHeaderLines(lines: *Lines, out: []Header) Error![]Header {
    var n: usize = 0;
    while (lines.next()) |line| {
        if (line.len == 0) return out[0..n];
        // obs-fold
        if (line[0] == ' ' or line[0] == '\t') return error.BadRequest;
        const colon = std.mem.indexOfScalar(u8, line, ':') orelse return error.BadRequest;
        const name = line[0..colon];
        if (!isToken(name)) return error.BadRequest;
        const value = std.mem.trim(u8, line[colon + 1 ..], " \t");
        if (!isFieldValue(value)) return error.BadRequest;
        if (n == out.len) return error.TooManyHeaders;
        out[n] = .{ .name = name, .value = value };
        n += 1;
    }
    return error.BadRequest;
}

const Framing = struct {
    content_length: ?u64 = null,
    chunked: bool = false,
    has_te: bool = false,
    other_coding: bool = false,
    close: bool = false,
    keep_alive_token: bool = false,
    upgrade_token: bool = false,
};

fn scanFraming(headers: []const Header) Error!Framing {
    var f: Framing = .{};
    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "content-length")) {
            // A list of identical values is allowed (RFC 9110 §8.6); anything else is not.
            var it = std.mem.splitScalar(u8, h.value, ',');
            while (it.next()) |raw| {
                const v = std.mem.trim(u8, raw, " \t");
                if (v.len == 0 or v.len > 19) return error.BadRequest;
                for (v) |c| if (!std.ascii.isDigit(c)) return error.BadRequest;
                const n = std.fmt.parseInt(u64, v, 10) catch return error.BadRequest;
                if (f.content_length) |prev| {
                    if (prev != n) return error.BadRequest;
                }
                f.content_length = n;
            }
        } else if (std.ascii.eqlIgnoreCase(h.name, "transfer-encoding")) {
            f.has_te = true;
            var it = std.mem.splitScalar(u8, h.value, ',');
            while (it.next()) |raw| {
                const v = std.mem.trim(u8, raw, " \t");
                if (v.len == 0) continue;
                // chunked must be last and appear once
                if (f.chunked) return error.BadRequest;
                if (std.ascii.eqlIgnoreCase(v, "chunked")) {
                    f.chunked = true;
                } else {
                    f.other_coding = true;
                }
            }
        } else if (std.ascii.eqlIgnoreCase(h.name, "connection")) {
            var it = std.mem.tokenizeAny(u8, h.value, ", \t");
            while (it.next()) |tok| {
                if (std.ascii.eqlIgnoreCase(tok, "close")) f.close = true;
                if (std.ascii.eqlIgnoreCase(tok, "keep-alive")) f.keep_alive_token = true;
                if (std.ascii.eqlIgnoreCase(tok, "upgrade")) f.upgrade_token = true;
            }
        }
    }
    return f;
}

/// Parses the request head at the start of `buf`, or returns null while it
/// is incomplete. `Parsed.len` is how many bytes of `buf` the head took.
pub fn parseRequest(buf: []const u8, headers_out: []Header, limits: Limits) Error!?Parsed {
    // RFC 9112 §2.2: ignore empty lines before the request line.
    var skip: usize = 0;
    while (skip + 1 < buf.len and buf[skip] == '\r' and buf[skip + 1] == '\n' and skip < 8) skip += 2;
    const body = buf[skip..];

    const end = findHeadEnd(body, 0) orelse {
        if (buf.len > limits.max_head) return error.HeadTooLarge;
        return null;
    };
    if (end > limits.max_head) return error.HeadTooLarge;

    var lines: Lines = .{ .buf = body[0..end] };
    const request_line = lines.next() orelse return error.BadRequest;
    var parts = std.mem.splitScalar(u8, request_line, ' ');
    const method = parts.next() orelse return error.BadRequest;
    const target = parts.next() orelse return error.BadRequest;
    const version_text = parts.next() orelse return error.BadRequest;
    if (parts.next() != null) return error.BadRequest;
    if (!isToken(method)) return error.BadRequest;
    if (!isTarget(target)) return error.BadRequest;
    const version = try parseVersion(version_text);

    const max = @min(headers_out.len, limits.max_headers);
    const headers = try parseHeaderLines(&lines, headers_out[0..max]);
    const f = try scanFraming(headers);

    var head: RequestHead = .{
        .method = method,
        .target = target,
        .version = version,
        .headers = headers,
        .keep_alive = switch (version) {
            .http11 => !f.close,
            .http10 => f.keep_alive_token and !f.close,
        },
    };

    if (f.has_te) {
        if (version == .http10) return error.BadRequest;
        if (f.content_length != null) return error.BadRequest;
        if (f.other_coding or !f.chunked) return error.NotImplemented;
        head.chunked = true;
    } else {
        head.content_length = f.content_length;
    }

    var host_count: usize = 0;
    for (headers) |h| {
        if (std.ascii.eqlIgnoreCase(h.name, "host")) {
            host_count += 1;
            head.host = h.value;
        } else if (std.ascii.eqlIgnoreCase(h.name, "expect")) {
            // HTTP/1.0 has no interim answers (RFC 9110 §10.1.1).
            if (version == .http11 and std.ascii.eqlIgnoreCase(h.value, "100-continue")) head.expect_continue = true;
        } else if (std.ascii.eqlIgnoreCase(h.name, "upgrade")) {
            if (f.upgrade_token) head.upgrade = h.value;
        }
    }
    if (host_count > 1) return error.BadRequest;
    if (version == .http11 and host_count == 0) return error.BadRequest;
    if (head.host) |h| if (h.len > 0 and !isHost(h)) return error.BadRequest;
    try resolveTarget(&head);

    return .{ .head = head, .len = skip + end };
}

/// RFC 9112 §3.2: leaves `target` a path, and `host` the one it is a path of. A
/// check of either would be passed by a target like `http://other/admin`.
fn resolveTarget(head: *RequestHead) Error!void {
    const target = head.target;
    const for_server = std.mem.eql(u8, head.method, "OPTIONS");
    const named = if (std.mem.eql(u8, head.method, "CONNECT")) named: {
        if (!isHostAndPort(target)) return error.BadRequest;
        break :named target;
    } else named: {
        if (target[0] == '/' or (for_server and std.mem.eql(u8, target, "*"))) return;
        const rest = for ([_][]const u8{ "http://", "https://" }) |scheme| {
            if (std.ascii.startsWithIgnoreCase(target, scheme)) break target[scheme.len..];
        } else return error.BadRequest;
        const end = std.mem.indexOfScalar(u8, rest, '/') orelse rest.len;
        if (!isHost(rest[0..end])) return error.BadRequest;
        head.target = if (end < rest.len) rest[end..] else if (for_server) "*" else "/";
        break :named rest[0..end];
    };
    head.host = named;
    for (head.headers) |*h| {
        if (std.ascii.eqlIgnoreCase(h.name, "host")) h.value = named;
    }
}

/// The reason phrase for the statuses this server sends.
pub fn reason(status: u16) []const u8 {
    return switch (status) {
        101 => "Switching Protocols",
        200 => "OK",
        201 => "Created",
        202 => "Accepted",
        204 => "No Content",
        206 => "Partial Content",
        301 => "Moved Permanently",
        302 => "Found",
        303 => "See Other",
        304 => "Not Modified",
        307 => "Temporary Redirect",
        308 => "Permanent Redirect",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        405 => "Method Not Allowed",
        408 => "Request Timeout",
        409 => "Conflict",
        410 => "Gone",
        413 => "Content Too Large",
        414 => "URI Too Long",
        415 => "Unsupported Media Type",
        416 => "Range Not Satisfiable",
        421 => "Misdirected Request",
        422 => "Unprocessable Content",
        426 => "Upgrade Required",
        429 => "Too Many Requests",
        431 => "Request Header Fields Too Large",
        500 => "Internal Server Error",
        501 => "Not Implemented",
        502 => "Bad Gateway",
        503 => "Service Unavailable",
        504 => "Gateway Timeout",
        505 => "HTTP Version Not Supported",
        else => "Unknown",
    };
}

/// A request body as it arrives, framed by Content-Length or chunked.
pub const BodyDecoder = struct {
    chunked: bool,
    remaining: u64 = 0,
    state: ChunkState = .size,
    digits: u8 = 0,
    ext_bytes: u16 = 0,
    trailer_bytes: u16 = 0,
    done: bool = false,

    const ChunkState = enum { size, ext, size_lf, data, data_cr, data_lf, trailer_start, trailer, trailer_lf, final_lf };

    pub const Step = struct { consumed: usize, data: []const u8 };

    pub fn of(head: *const RequestHead) BodyDecoder {
        if (head.chunked) return .{ .chunked = true };
        const n = head.content_length orelse 0;
        return .{ .chunked = false, .remaining = n, .done = n == 0 };
    }

    /// How much of `input` it took, and at most one run of body bytes in it.
    pub fn decode(self: *BodyDecoder, input: []const u8) error{BadChunk}!Step {
        if (self.done) return .{ .consumed = 0, .data = &.{} };
        if (!self.chunked) {
            const n: usize = @intCast(@min(self.remaining, input.len));
            self.remaining -= n;
            self.done = self.remaining == 0;
            return .{ .consumed = n, .data = input[0..n] };
        }
        var i: usize = 0;
        while (i < input.len) {
            const c = input[i];
            switch (self.state) {
                .size => {
                    if (std.fmt.charToDigit(c, 16)) |d| {
                        if (self.digits == 16) return error.BadChunk;
                        self.remaining = (self.remaining << 4) | d;
                        self.digits += 1;
                    } else |_| {
                        if (self.digits == 0) return error.BadChunk;
                        self.state = switch (c) {
                            ';', ' ', '\t' => .ext,
                            '\r' => .size_lf,
                            else => return error.BadChunk,
                        };
                    }
                    i += 1;
                },
                .ext => {
                    if (c == '\n') return error.BadChunk;
                    if (c == '\r') self.state = .size_lf else {
                        self.ext_bytes += 1;
                        if (self.ext_bytes > 4096) return error.BadChunk;
                    }
                    i += 1;
                },
                .size_lf => {
                    if (c != '\n') return error.BadChunk;
                    i += 1;
                    self.digits = 0;
                    self.ext_bytes = 0;
                    self.state = if (self.remaining == 0) .trailer_start else .data;
                },
                .data => {
                    const n: usize = @intCast(@min(self.remaining, input.len - i));
                    self.remaining -= n;
                    if (self.remaining == 0) self.state = .data_cr;
                    return .{ .consumed = i + n, .data = input[i .. i + n] };
                },
                .data_cr => {
                    if (c != '\r') return error.BadChunk;
                    self.state = .data_lf;
                    i += 1;
                },
                .data_lf => {
                    if (c != '\n') return error.BadChunk;
                    self.state = .size;
                    i += 1;
                },
                .trailer_start => {
                    if (c == '\n') return error.BadChunk;
                    self.state = if (c == '\r') .final_lf else .trailer;
                    i += 1;
                },
                .trailer => {
                    if (c == '\n') return error.BadChunk;
                    if (c == '\r') self.state = .trailer_lf;
                    self.trailer_bytes += 1;
                    if (self.trailer_bytes > 8192) return error.BadChunk;
                    i += 1;
                },
                .trailer_lf => {
                    if (c != '\n') return error.BadChunk;
                    self.state = .trailer_start;
                    i += 1;
                },
                .final_lf => {
                    if (c != '\n') return error.BadChunk;
                    self.done = true;
                    return .{ .consumed = i + 1, .data = &.{} };
                },
            }
        }
        return .{ .consumed = i, .data = &.{} };
    }
};

const testing = std.testing;

fn decodeAll(dec: *BodyDecoder, input: []const u8, step: usize, out: *std.ArrayList(u8)) !void {
    var pos: usize = 0;
    while (pos < input.len and !dec.done) {
        var piece = input[pos..@min(pos + step, input.len)];
        while (piece.len > 0 and !dec.done) {
            const s = try dec.decode(piece);
            try out.appendSlice(testing.allocator, s.data);
            piece = piece[s.consumed..];
            pos += s.consumed;
            if (s.consumed == 0) break;
        }
    }
}

test "a chunked body decodes however it's split" {
    const body = "4\r\nWiki\r\n5;ext=1\r\npedia\r\nE\r\n in\r\n\r\nchunks.\r\n0\r\nTrailer: x\r\n\r\n";
    for (1..body.len + 1) |step| {
        var out: std.ArrayList(u8) = .empty;
        defer out.deinit(testing.allocator);
        var dec: BodyDecoder = .{ .chunked = true };
        try decodeAll(&dec, body, step, &out);
        try testing.expect(dec.done);
        try testing.expectEqualStrings("Wikipedia in\r\n\r\nchunks.", out.items);
    }
}

test "a bad chunk is refused; a sized body stops at its length" {
    var a: BodyDecoder = .{ .chunked = true };
    try testing.expectError(error.BadChunk, a.decode("zz\r\n"));
    var b: BodyDecoder = .{ .chunked = true };
    try testing.expectError(error.BadChunk, b.decode("11111111111111111\r\n"));
    var c: BodyDecoder = .{ .chunked = true };
    const s = try c.decode("1\r\nab");
    try testing.expectEqualStrings("a", s.data);
    try testing.expectError(error.BadChunk, c.decode("1\r\nab"[s.consumed..]));
    var d: BodyDecoder = .{ .chunked = false, .remaining = 3 };
    try testing.expectEqualStrings("abc", (try d.decode("abcdef")).data);
    try testing.expect(d.done);
}

test "parse simple request" {
    var hb: [16]Header = undefined;
    const raw = "GET /index.html?x=1 HTTP/1.1\r\nHost: example.com\r\nAccept: */*\r\n\r\nextra";
    const p = (try parseRequest(raw, &hb, .{})).?;
    try testing.expectEqualStrings("GET", p.head.method);
    try testing.expectEqualStrings("/index.html?x=1", p.head.target);
    try testing.expectEqualStrings("example.com", p.head.host.?);
    try testing.expect(p.head.keep_alive);
    try testing.expectEqual(raw.len - "extra".len, p.len);
}

test "incomplete head returns null" {
    var hb: [16]Header = undefined;
    try testing.expectEqual(@as(?Parsed, null), try parseRequest("GET / HTTP/1.1\r\nHost: a\r\n", &hb, .{}));
}

test "smuggling defenses" {
    var hb: [16]Header = undefined;
    const cases = [_][]const u8{
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nTransfer-Encoding: chunked\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 5\r\nContent-Length: 6\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: chunked, gzip\r\n\r\n",
        "GET / HTTP/1.1\r\nHost : a\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\n folded\r\n\r\n",
        "GET / HTTP/1.1\r\n\r\n",
        "GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n",
        "GET /a b HTTP/1.1\r\nHost: a\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: -1\r\n\r\n",
        "POST / HTTP/1.1\r\nHost: a\r\nContent-Length: 1\n2\r\n\r\n",
    };
    for (cases) |c| {
        if (parseRequest(c, &hb, .{})) |_| {
            std.debug.print("accepted: {s}\n", .{c});
            return error.TestUnexpectedResult;
        } else |_| {}
    }
    try testing.expectError(error.NotImplemented, parseRequest("POST / HTTP/1.1\r\nHost: a\r\nTransfer-Encoding: gzip\r\n\r\n", &hb, .{}));
    try testing.expectError(error.VersionNotSupported, parseRequest("GET / HTTP/2.0\r\nHost: a\r\n\r\n", &hb, .{}));
}

test "a target is a path, and Host names one host" {
    const Case = struct { []const u8, []const u8, []const u8 }; // request line, target, host
    var hb: [16]Header = undefined;
    var buf: [256]u8 = undefined;
    for ([_]Case{
        .{ "GET /a?b HTTP/1.1", "/a?b", "good.example" },
        .{ "GET //evil.example/x HTTP/1.1", "//evil.example/x", "good.example" },
        .{ "OPTIONS * HTTP/1.1", "*", "good.example" },
        // The target's host counts, whatever Host says (RFC 9112 §3.2.2).
        .{ "GET http://other.example:80/x?y=http://z/ HTTP/1.1", "/x?y=http://z/", "other.example:80" },
        .{ "GET HTTPS://[::1] HTTP/1.1", "/", "[::1]" },
        .{ "OPTIONS http://other.example HTTP/1.1", "*", "other.example" },
        .{ "CONNECT other.example:443 HTTP/1.1", "other.example:443", "other.example:443" },
    }) |c| {
        errdefer std.debug.print("{s}\n", .{c[0]});
        const raw = try std.fmt.bufPrint(&buf, "{s}\r\nAccept: */*\r\nHost: good.example\r\n\r\n", .{c[0]});
        const p = (try parseRequest(raw, &hb, .{})).?;
        try testing.expectEqualStrings(c[1], p.head.target);
        try testing.expectEqualStrings(c[2], p.head.host.?);
        try testing.expectEqualStrings(c[2], p.head.get("host").?);
    }
    for ([_][]const u8{
        "GET evil HTTP/1.1",
        "GET * HTTP/1.1",
        "GET ?x HTTP/1.1",
        "GET other.example:443 HTTP/1.1",
        "GET http:/x HTTP/1.1",
        "GET http:///x HTTP/1.1",
        "GET http://user@other.example/ HTTP/1.1",
        "GET http://other.example?x HTTP/1.1",
        "GET ftp://other.example/ HTTP/1.1",
        "CONNECT / HTTP/1.1",
        "CONNECT other.example HTTP/1.1",
        "CONNECT other.example: HTTP/1.1",
        "CONNECT http://other.example:443/ HTTP/1.1",
    }) |line| {
        errdefer std.debug.print("accepted: {s}\n", .{line});
        const raw = try std.fmt.bufPrint(&buf, "{s}\r\nHost: good.example\r\n\r\n", .{line});
        try testing.expectError(error.BadRequest, parseRequest(raw, &hb, .{}));
    }
    for ([_][]const u8{ "good.example/@evil.example", "user@good.example", "a b", ":80", "a:99999" }) |host| {
        errdefer std.debug.print("accepted: Host: {s}\n", .{host});
        for ([_][]const u8{ "/", "http://other.example/" }) |target| {
            const raw = try std.fmt.bufPrint(&buf, "GET {s} HTTP/1.1\r\nHost: {s}\r\n\r\n", .{ target, host });
            try testing.expectError(error.BadRequest, parseRequest(raw, &hb, .{}));
        }
    }
    // One for a URI without an authority is empty.
    try testing.expectEqualStrings("", (try parseRequest("GET / HTTP/1.1\r\nHost:\r\n\r\n", &hb, .{})).?.head.host.?);
    // HTTP/1.0 may have none.
    const old = (try parseRequest("GET http://other.example/x HTTP/1.0\r\n\r\n", &hb, .{})).?;
    try testing.expectEqualStrings("other.example", old.head.host.?);
    try testing.expectEqualStrings("/x", old.head.target);
}

test "withoutPort: the host alone" {
    for ([_][2][]const u8{
        .{ "a.test", "a.test" },          .{ "a.test:80", "a.test" }, .{ "a.test:", "a.test" },
        .{ "[::1]", "[::1]" },            .{ "[::1]:443", "[::1]" },  .{ "", "" },
        .{ "127.0.0.1:80", "127.0.0.1" },
    }) |t| try testing.expectEqualStrings(t[1], withoutPort(t[0]));
}

test "isHost: a name or an address, and a port" {
    for ([_][]const u8{ "a", "example.com", "a_b.example:80", "example.com:", "127.0.0.1:8080", "[::1]", "[2001:db8::1]:443", "[v1.fe:x]", "xn--bcher-kva.example", "a%20b" }) |h| {
        errdefer std.debug.print("refused: {s}\n", .{h});
        try testing.expect(isHost(h));
    }
    for ([_][]const u8{ "", ":80", "a b", "user@a", "a/b", "a?b", "a#b", "a\\b", "a,b:x", "a:80:80", "a:-1", "a:+80", "a:8_0", "[::1", "::1", "[]", "[::1]x", "[::1]:x", "[a]b]", "caf\xc3\xa9", "a\x00" }) |h| {
        errdefer std.debug.print("accepted: {s}\n", .{h});
        try testing.expect(!isHost(h));
    }
}

test "head size limit" {
    var hb: [16]Header = undefined;
    const big = "GET / HTTP/1.1\r\nHost: a\r\nX: " ++ &@as([100]u8, @splat('a'));
    try testing.expectError(error.HeadTooLarge, parseRequest(big, &hb, .{ .max_head = 64 }));
}

test "too many headers" {
    var hb: [2]Header = undefined;
    try testing.expectError(error.TooManyHeaders, parseRequest("GET / HTTP/1.1\r\nHost: a\r\nA: 1\r\nB: 2\r\n\r\n", &hb, .{}));
}

test "http/1.0 keep-alive" {
    var hb: [16]Header = undefined;
    const a = (try parseRequest("GET / HTTP/1.0\r\n\r\n", &hb, .{})).?;
    try testing.expect(!a.head.keep_alive);
    const b = (try parseRequest("GET / HTTP/1.0\r\nConnection: keep-alive\r\n\r\n", &hb, .{})).?;
    try testing.expect(b.head.keep_alive);
}

test "upgrade detection" {
    var hb: [16]Header = undefined;
    const p = (try parseRequest("GET /ws HTTP/1.1\r\nHost: a\r\nConnection: keep-alive, Upgrade\r\nUpgrade: websocket\r\n\r\n", &hb, .{})).?;
    try testing.expectEqualStrings("websocket", p.head.upgrade.?);
    try testing.expect(headerHasToken(p.head.headers, "connection", "upgrade"));
    // Upgrade without the Connection token is not an upgrade.
    const q = (try parseRequest("GET /ws HTTP/1.1\r\nHost: a\r\nUpgrade: websocket\r\n\r\n", &hb, .{})).?;
    try testing.expect(q.head.upgrade == null);
}
