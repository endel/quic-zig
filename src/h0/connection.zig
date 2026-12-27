// HTTP/0.9 over QUIC (hq-interop)
//
// Minimal protocol for QUIC interop testing. No framing, no headers.
// Server: read "GET /path\r\n" from bidi stream, write file contents, close.
// Client: write "GET /path\r\n" to bidi stream, read response, save to file.

const std = @import("std");
const builtin = @import("builtin");
const sys = @import("../sys.zig");
const io = @import("../io_compat.zig");
const fs = std.fs;
const mem = std.mem;
const Allocator = std.mem.Allocator;

const quic_connection = @import("../quic/connection.zig");
const stream_mod = @import("../quic/stream.zig");

pub const ALPN = [_][]const u8{ "hq-interop", "hq-32", "hq-31", "hq-30", "hq-29" };

/// Maximum request line length (GET /path\r\n).
const MAX_REQUEST_LINE = 4096;

/// A file is read on while fewer bytes of it than this wait to be sent.
const max_unsent = 64 * 1024;
const piece_len = 16 * 1024;

/// Event returned by poll().
pub const H0Event = union(enum) {
    /// A complete request was received on a bidi stream (server-side).
    request: struct {
        stream_id: u64,
        path: []const u8, // e.g. "/largefile"
    },
    /// Response data received on a stream (client-side).
    data: struct {
        stream_id: u64,
        data: []const u8,
    },
    /// Client: the response is complete.
    finished: u64,
};

/// Joins `root_dir` and a request path into `out`: null for a path with a
/// `..` segment or a NUL, or one that does not fit. On Windows, for one with
/// a `\` or a `:` too, which separate segments and name drives there. Leading
/// slashes are dropped and an empty path names `index.html`. Symlinks under
/// the root are still followed.
pub fn resolvePath(out: []u8, root_dir: []const u8, request_path: []const u8) ?[]const u8 {
    return resolvePathOn(builtin.target.os.tag, out, root_dir, request_path);
}

fn resolvePathOn(os: std.Target.Os.Tag, out: []u8, root_dir: []const u8, request_path: []const u8) ?[]const u8 {
    var rel = mem.trimStart(u8, request_path, "/");
    if (rel.len == 0) rel = "index.html";
    if (mem.indexOfAny(u8, rel, if (os == .windows) "\x00\\:" else "\x00") != null) return null;
    var parts = mem.splitScalar(u8, rel, '/');
    while (parts.next()) |part| {
        if (mem.eql(u8, part, "..")) return null;
    }
    const sep: []const u8 = if (root_dir.len > 0 and root_dir[root_dir.len - 1] != '/') "/" else "";
    return std.fmt.bufPrint(out, "{s}{s}{s}", .{ root_dir, sep, rel }) catch null;
}

/// A file read a piece at a time, as whoever it goes to takes it. It is open
/// only while read: one client can ask for a thousand, and a process has
/// fewer descriptors than that to give.
pub const PiecewiseFile = struct {
    path: []const u8,
    size: u64,
    at: u64 = 0,

    pub fn init(gpa: Allocator, path: []const u8) !PiecewiseFile {
        const file = try sys.openFileRead(path);
        defer file.close();
        if (try file.kind() != .file) return error.NotAFile;
        const size = (try file.stat()).size;
        return .{ .path = try gpa.dupe(u8, path), .size = size };
    }

    pub fn deinit(self: *PiecewiseFile, gpa: Allocator) void {
        gpa.free(self.path);
    }

    /// The next bytes of it, `at` short of `size`. Fails if the file no
    /// longer has the size it began with.
    pub fn next(self: *PiecewiseFile, buf: []u8) ![]const u8 {
        const file = try sys.openFileRead(self.path);
        defer file.close();
        if ((try file.stat()).size != self.size) return error.FileChanged;
        const n = try file.readAt(buf[0..@min(buf.len, self.size - self.at)], self.at);
        if (n == 0) return error.FileChanged;
        self.at += n;
        return buf[0..n];
    }
};

const Answer = struct { stream_id: u64, file: PiecewiseFile };

/// HTTP/0.9 connection layer over QUIC.
pub const H0Connection = struct {
    allocator: Allocator,
    quic_conn: *quic_connection.Connection,
    is_server: bool,

    // Per-stream request buffers (accumulate partial "GET /path\r\n")
    stream_bufs: std.AutoHashMap(u64, std.ArrayList(u8)),
    finished_streams: std.AutoHashMap(u64, void),
    /// Answers with more of their file to read.
    files: std.ArrayList(Answer) = .empty,

    // Scratch buffer for path extraction
    path_buf: [MAX_REQUEST_LINE]u8 = undefined,
    path_len: usize = 0,

    pub fn init(allocator: Allocator, quic_conn: *quic_connection.Connection, is_server: bool) H0Connection {
        return .{
            .allocator = allocator,
            .quic_conn = quic_conn,
            .is_server = is_server,
            .stream_bufs = std.AutoHashMap(u64, std.ArrayList(u8)).init(allocator),
            .finished_streams = std.AutoHashMap(u64, void).init(allocator),
        };
    }

    pub fn deinit(self: *H0Connection) void {
        var it = self.stream_bufs.iterator();
        while (it.next()) |entry| {
            entry.value_ptr.deinit(self.allocator);
        }
        self.stream_bufs.deinit();
        self.finished_streams.deinit();
        for (self.files.items) |*a| a.file.deinit(self.allocator);
        self.files.deinit(self.allocator);
    }

    /// Open a bidi stream and send an HTTP/0.9 GET request.
    /// Returns the stream ID.
    pub fn sendRequest(self: *H0Connection, path: []const u8) !u64 {
        const stream = try self.quic_conn.openStream();
        const stream_id = stream.stream_id;

        // Write "GET /path\r\n"
        var req_buf: [MAX_REQUEST_LINE]u8 = undefined;
        var pos: usize = 0;
        @memcpy(req_buf[pos..][0..4], "GET ");
        pos += 4;
        if (path.len > MAX_REQUEST_LINE - 6) return error.PathTooLong;
        @memcpy(req_buf[pos..][0..path.len], path);
        pos += path.len;
        req_buf[pos] = '\r';
        pos += 1;
        req_buf[pos] = '\n';
        pos += 1;

        try stream.send.writeData(req_buf[0..pos]);
        stream.send.close();

        return stream_id;
    }

    /// Send response data on a stream (server-side).
    pub fn sendResponse(self: *H0Connection, stream_id: u64, data: []const u8) !void {
        const streams_map = &self.quic_conn.streams;
        const stream = streams_map.getStream(stream_id) orelse return error.StreamNotFound;
        // Mark as incremental so the priority scheduler packs multiple
        // streams into a single packet (critical for multiplexing tests).
        stream.send.incremental = true;
        try stream.send.writeData(data);
        stream.send.close();
    }

    /// Serve a file from the given root directory on the specified stream.
    /// It is read as the client takes it, on each `poll` from here on; if it
    /// changes size meanwhile, or on an error here, the stream is reset.
    pub fn serveFile(self: *H0Connection, stream_id: u64, root_dir: []const u8, path: []const u8) !void {
        errdefer if (self.quic_conn.streams.getStream(stream_id)) |s| s.send.reset(0);
        try self.files.ensureUnusedCapacity(self.allocator, 1);
        var full_path_buf: [std.fs.max_path_bytes]u8 = undefined;
        const full_path = resolvePath(&full_path_buf, root_dir, path) orelse return self.answerNothing(stream_id);
        var file = PiecewiseFile.init(self.allocator, full_path) catch |err| {
            if (err == error.OutOfMemory) return err;
            std.log.err("H0: failed to read file '{f}': {any}", .{ std.zig.fmtString(full_path), err });
            return self.answerNothing(stream_id);
        };

        std.log.info("H0: serving {d} bytes on stream {d}", .{ file.size, stream_id });
        if (!self.sendFile(stream_id, &file)) return file.deinit(self.allocator);
        self.files.appendAssumeCapacity(.{ .stream_id = stream_id, .file = file });
    }

    /// Queue as much of `file` as may wait and its client has given credit
    /// for. False once there is no more to come.
    fn sendFile(self: *H0Connection, stream_id: u64, file: *PiecewiseFile) bool {
        const stream = self.quic_conn.streams.getStream(stream_id) orelse return false;
        const send = &stream.send;
        send.incremental = true; // as in `sendResponse`
        var buf: [piece_len]u8 = undefined;
        while (!send.resetRequested()) {
            if (file.at == file.size) {
                send.close();
                return false;
            }
            if (send.unsent() >= max_unsent or self.quic_conn.streamSendCapacity(stream_id) == 0) return true;
            const piece = file.next(&buf) catch |err| {
                std.log.warn("H0: lost '{f}' on the way: {any}", .{ std.zig.fmtString(file.path), err });
                send.reset(0);
                return false;
            };
            send.writeData(piece) catch send.reset(0);
        }
        return false;
    }

    fn sendFiles(self: *H0Connection) void {
        var i: usize = 0;
        while (i < self.files.items.len) {
            const a = &self.files.items[i];
            if (self.sendFile(a.stream_id, &a.file)) {
                i += 1;
            } else {
                a.file.deinit(self.allocator);
                _ = self.files.swapRemove(i);
            }
        }
    }

    /// Close the stream with an empty response.
    fn answerNothing(self: *H0Connection, stream_id: u64) void {
        const stream = self.quic_conn.streams.getStream(stream_id) orelse return;
        stream.send.close();
    }

    /// Stop reading a stream whose request we will not serve.
    fn refuse(self: *H0Connection, stream_id: u64) !void {
        try self.finished_streams.put(stream_id, {});
        self.dropRequestBuf(stream_id);
        self.answerNothing(stream_id);
    }

    /// Let go of what is kept for streams about to be removed. Before
    /// `StreamsMap.drainDisposalQueue`, which empties the queue.
    pub fn drainDisposalQueue(self: *H0Connection) void {
        for (self.quic_conn.streams.disposal_queue.items) |id| {
            _ = self.finished_streams.remove(id);
            self.dropRequestBuf(id);
        }
    }

    fn dropRequestBuf(self: *H0Connection, stream_id: u64) void {
        if (self.stream_bufs.fetchRemove(stream_id)) |kv| {
            var buf = kv.value;
            buf.deinit(self.allocator);
        }
    }

    /// Poll for HTTP/0.9 events. An error has closed the connection.
    pub fn poll(self: *H0Connection) !?H0Event {
        return self.nextEvent() catch |err| {
            self.quic_conn.outOfMemory(); // it fails for nothing else
            return err;
        };
    }

    fn nextEvent(self: *H0Connection) error{OutOfMemory}!?H0Event {
        const streams_map = &self.quic_conn.streams;

        // HTTP/0.9 has no uni streams: the peer's are refused.
        var uni_it = streams_map.recv_streams.valueIterator();
        while (uni_it.next()) |rs| if (!rs.*.released) {
            rs.*.stopSending(0);
            streams_map.releaseRecvStream(rs.*.stream_id);
        };

        // Check bidi streams for data
        var it = streams_map.streams.iterator();
        while (it.next()) |kv| {
            const stream = kv.value_ptr.*;
            const stream_id = stream.stream_id;

            // Skip already-finished streams
            if (self.finished_streams.get(stream_id) != null) continue;

            if (self.is_server) {
                if (try self.readRequest(stream)) |ev| return ev;
                continue;
            }
            if (stream.recv.read()) |data| return .{ .data = .{ .stream_id = stream_id, .data = data } };
            if (stream.recv.finished) {
                try self.finished_streams.put(stream_id, {});
                return .{ .finished = stream_id };
            }
        }

        self.sendFiles();
        return null;
    }

    /// Server: reads a stream up to the end of its request line.
    fn readRequest(self: *H0Connection, stream: *stream_mod.Stream) error{OutOfMemory}!?H0Event {
        const stream_id = stream.stream_id;
        while (stream.recv.read()) |data| {
            defer self.allocator.free(data);
            const buf_entry = try self.stream_bufs.getOrPut(stream_id);
            if (!buf_entry.found_existing) buf_entry.value_ptr.* = .empty;
            try buf_entry.value_ptr.appendSlice(self.allocator, data);

            const buf_data = buf_entry.value_ptr.items;
            const idx = mem.indexOf(u8, buf_data, "\r\n") orelse {
                if (buf_data.len <= MAX_REQUEST_LINE) continue;
                try self.refuse(stream_id);
                return null;
            };
            // "GET /path"
            const line = buf_data[0..idx];
            if (!mem.startsWith(u8, line, "GET ") or line.len - 4 > self.path_buf.len) {
                try self.refuse(stream_id);
                return null;
            }
            const path = line[4..];
            @memcpy(self.path_buf[0..path.len], path);
            self.path_len = path.len;
            // The rest of the stream says nothing.
            try self.finished_streams.put(stream_id, {});
            self.dropRequestBuf(stream_id);
            return .{ .request = .{ .stream_id = stream_id, .path = self.path_buf[0..self.path_len] } };
        }
        // Over before its request line was: nobody was told of it, and only
        // we would end our half.
        if (stream.recv.finished or stream.recv.reset_err != null) try self.refuse(stream_id);
        return null;
    }
};

const testing = std.testing;

/// A connection with one bidi stream open and `request` received on it.
fn testStream(conn: *quic_connection.Connection, request: []const u8) !*stream_mod.Stream {
    try quic_connection.connectInto(conn, testing.allocator, "example.com", .{}, null, null);
    conn.streams.setMaxStreams(10, 10);
    const s = try conn.openStream();
    try s.recv.handleStreamFrame(0, request, false);
    return s;
}

test "a request line past MAX_REQUEST_LINE is refused, not copied" {
    const conn = try testing.allocator.create(quic_connection.Connection);
    defer testing.allocator.destroy(conn);
    var line: [MAX_REQUEST_LINE + 1000]u8 = undefined;
    @memcpy(line[0..4], "GET ");
    @memset(line[4 .. line.len - 2], 'a');
    @memcpy(line[line.len - 2 ..], "\r\n");
    _ = try testStream(conn, &line);
    defer conn.deinit();

    var h0 = H0Connection.init(testing.allocator, conn, true);
    defer h0.deinit();
    while (try h0.poll()) |ev| try testing.expect(ev != .request);
}

test "a request line with no end in sight is not buffered past MAX_REQUEST_LINE" {
    const conn = try testing.allocator.create(quic_connection.Connection);
    defer testing.allocator.destroy(conn);
    const s = try testStream(conn, "GET /");
    defer conn.deinit();

    var h0 = H0Connection.init(testing.allocator, conn, true);
    defer h0.deinit();
    var chunk: [1000]u8 = @splat('a');
    var offset: u64 = 5;
    for (0..10) |_| {
        try s.recv.handleStreamFrame(offset, &chunk, false);
        offset += chunk.len;
        while (try h0.poll()) |ev| try testing.expect(ev != .request);
        if (h0.stream_bufs.get(s.stream_id)) |buf| try testing.expect(buf.items.len <= MAX_REQUEST_LINE);
    }
}

test "a peer's uni streams are refused: HTTP/0.9 has none" {
    const conn = try testing.allocator.create(quic_connection.Connection);
    defer testing.allocator.destroy(conn);
    _ = try testStream(conn, "");
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);

    var h0 = H0Connection.init(testing.allocator, conn, false);
    defer h0.deinit();
    const id = 3; // a server's
    var x = "x".*;
    try conn.processFrame(&.{ .stream = .{ .stream_id = id, .offset = 0, .length = 1, .data = &x, .fin = false } }, .application, 0);
    try testing.expectEqual(null, try h0.poll());
    try testing.expect(conn.streams.recv_streams.get(id).?.stop_sending_err != null);

    try conn.processFrame(&.{ .reset_stream = .{ .stream_id = id, .error_code = 0, .final_size = 1 } }, .application, 0);
    conn.streams.drainDisposalQueue();
    try testing.expectEqual(@as(u32, 0), conn.streams.recv_streams.count());
    try testing.expectEqual(@as(u64, 1), conn.streams.consumed_uni_streams);
}

test "serveFile answers nothing for a path outside the root or too long to build" {
    const conn = try testing.allocator.create(quic_connection.Connection);
    defer testing.allocator.destroy(conn);
    const s = try testStream(conn, "");
    defer conn.deinit();

    var h0 = H0Connection.init(testing.allocator, conn, true);
    defer h0.deinit();
    var long: [std.fs.max_path_bytes + 1]u8 = @splat('a');
    long[0] = '/';
    for ([_][]const u8{ "/../etc/hosts", "/a/../../etc/hosts", "..", &long }) |path| {
        h0.serveFile(s.stream_id, "/tmp", path) catch {};
        try testing.expectEqual(@as(u64, 0), s.send.write_offset);
    }
}

test "resolvePath joins paths under the root and refuses the rest" {
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("/www/index.html", resolvePath(&buf, "/www", "/").?);
    try testing.expectEqualStrings("/www/a/b.txt", resolvePath(&buf, "/www/", "//a/b.txt").?);
    try testing.expectEqualStrings("/www/a..b", resolvePath(&buf, "/www", "/a..b").?);
    try testing.expectEqual(null, resolvePath(&buf, "/www", "/a/../../etc/passwd"));
    try testing.expectEqual(null, resolvePath(&buf, "/www", "/.."));
    try testing.expectEqual(null, resolvePath(&buf, "/www", "/a\x00b"));
    try testing.expectEqual(null, resolvePath(&buf, "/www", "/" ++ &@as([64]u8, @splat('a'))));
}

test "resolvePath on Windows: no backslash or drive leads out of the root" {
    var buf: [64]u8 = undefined;
    for ([_][]const u8{ "/..\\..\\secret", "/a\\..\\..\\secret", "/a\\b.txt", "/C:/secret", "/file.txt::$DATA" }) |path| {
        try testing.expectEqual(null, resolvePathOn(.windows, &buf, "C:/www", path));
        try testing.expect(resolvePathOn(.linux, &buf, "/www", path) != null);
    }
    try testing.expectEqualStrings("C:/www/a/b.txt", resolvePathOn(.windows, &buf, "C:/www", "/a/b.txt").?);
}

/// A server's connection, its peer free to open streams.
fn testServer(conn: *quic_connection.Connection) !void {
    try quic_connection.connectInto(conn, testing.allocator, "example.com", .{}, null, null);
    conn.is_server = true;
    conn.streams.is_server = true;
    conn.streams.next_peer_bidi_to_open = 0;
    conn.streams.next_peer_uni_to_open = 2;
}

test "a request leaves nothing behind once its stream is gone" {
    const conn = try testing.allocator.create(quic_connection.Connection);
    defer testing.allocator.destroy(conn);
    try testServer(conn);
    defer conn.deinit();
    var h0 = H0Connection.init(testing.allocator, conn, true);
    defer h0.deinit();
    // One the server answers, and one that ends before its line does.
    for ([_][]const u8{ "GET /x\r\n", "GET /x" }, 0..) |request, i| {
        const id = 4 * i;
        conn.streams.setMaxIncomingStreams(10, 10);
        const s = try conn.streams.getOrCreateStream(id);
        try s.recv.handleStreamFrame(0, request, true);
        while (try h0.poll()) |_| {}
        s.send.close();
        _ = s.send.popStreamFrame(100);
        s.send.fin_acked = true;
        conn.streams.closeIfDone(s);
        h0.drainDisposalQueue();
        conn.streams.drainDisposalQueue();
        try testing.expectEqual(null, conn.streams.getStream(id));
        try testing.expectEqual(@as(u32, 0), h0.finished_streams.count());
        try testing.expectEqual(@as(u32, 0), h0.stream_bufs.count());
    }
}

test "a stream that ends before its request does is closed, and nobody is told" {
    const Frame = @import("../quic/frame.zig").Frame;
    var line = "GET /x".*;
    const part: Frame = .{ .stream = .{ .stream_id = 0, .offset = 0, .length = line.len, .data = &line, .fin = false } };
    const whole: Frame = .{ .stream = .{ .stream_id = 0, .offset = 0, .length = line.len, .data = &line, .fin = true } };
    const reset: Frame = .{ .reset_stream = .{ .stream_id = 0, .error_code = 0, .final_size = line.len } };
    for ([_][]const Frame{ &.{reset}, &.{ part, reset }, &.{whole} }) |frames| {
        const conn = try testing.allocator.create(quic_connection.Connection);
        defer testing.allocator.destroy(conn);
        try testServer(conn);
        defer conn.deinit();
        conn.streams.setMaxIncomingStreams(1, 1);
        var h0 = H0Connection.init(testing.allocator, conn, true);
        defer h0.deinit();
        for (frames) |f| {
            try conn.processFrame(&f, .application, 0);
            try testing.expectEqual(null, try h0.poll());
        }
        const s = conn.streams.getStream(0).?;
        try testing.expect(s.send.fin_queued);
        _ = s.send.popStreamFrame(100);
        conn.streams.closeIfDone(s);
        try testing.expectEqual(@as(u64, 1), conn.streams.consumed_bidi_streams); // the client may have another
    }
}

test "serveFile holds a piece of the file at a time, and sends all of it" {
    const conn = try testing.allocator.create(quic_connection.Connection);
    defer testing.allocator.destroy(conn);
    try testServer(conn);
    defer conn.deinit();
    conn.streams.setMaxIncomingStreams(10, 10);
    var h0 = H0Connection.init(testing.allocator, conn, true);
    defer h0.deinit();

    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    var root_buf: [64]u8 = undefined;
    const root = try std.fmt.bufPrint(&root_buf, ".zig-cache/tmp/{s}", .{tmp.sub_path});
    var content: [300_000]u8 = undefined;
    for (&content, 0..) |*b, i| b.* = @truncate(i / 7);
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = &content });
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "empty", .data = "" });

    conn.conn_flow_ctrl.base.send_window = 4 << 20;
    const Case = enum { whole, cut_short, stopped };
    for ([_]Case{ .whole, .cut_short, .stopped }, 0..) |case, i| {
        const s = try conn.streams.getOrCreateStream(4 * i);
        s.send.send_window = 0;
        try h0.serveFile(s.stream_id, root, "/f");
        try testing.expectEqual(@as(u64, 0), s.send.write_offset); // no credit yet
        s.send.updateSendWindow(1 << 20);
        try testing.expectEqual(null, try h0.poll());
        var got: std.ArrayList(u8) = .empty;
        defer got.deinit(testing.allocator);
        while (true) {
            try testing.expect(s.send.unsent() <= max_unsent + piece_len);
            const f = (s.send.popStreamFrame(1200) orelse break).stream;
            try got.appendSlice(testing.allocator, f.data);
            if (f.fin) break;
            if (got.items.len > content.len / 2) switch (case) {
                .whole => {},
                // An end would say this is all of it.
                .cut_short => try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = "shorter" }),
                .stopped => s.send.reset(0),
            };
            try testing.expectEqual(null, try h0.poll());
        }
        try testing.expectEqual(case == .whole, s.send.fin_sent);
        try testing.expectEqual(case != .whole, s.send.reset_err != null);
        if (case == .whole) try testing.expectEqualSlices(u8, &content, got.items);
        try testing.expectEqual(null, try h0.poll());
        try testing.expectEqual(@as(usize, 0), h0.files.items.len);
        try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = &content });
    }

    const s = try conn.streams.getOrCreateStream(12);
    try h0.serveFile(s.stream_id, root, "/empty");
    try testing.expect(s.send.fin_queued and s.send.write_offset == 0);
}

test "out of memory a request is heard once, or its connection is closed" {
    for ([_]bool{ true, false }) |is_server| {
        var k: usize = 0;
        while (true) : (k += 1) {
            errdefer std.debug.print("allocation {d} failed, server: {}\n", .{ k, is_server });
            const conn = try testing.allocator.create(quic_connection.Connection);
            defer testing.allocator.destroy(conn);
            const s = try testStream(conn, "GET /a\r\n");
            defer conn.deinit();
            try s.recv.handleStreamFrame(8, "", true);
            var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = k });
            var h0 = H0Connection.init(failing.allocator(), conn, is_server);
            defer h0.deinit();

            var requests: usize = 0;
            var ends: usize = 0;
            for (0..20) |_| {
                const ev = h0.poll() catch {
                    failing.fail_index = std.math.maxInt(usize);
                    continue;
                } orelse continue;
                switch (ev) {
                    .request => requests += 1,
                    .finished => ends += 1,
                    .data => |d| testing.allocator.free(d.data),
                }
            }
            const closed = conn.local_err != null;
            try testing.expect(closed or requests == @intFromBool(is_server));
            try testing.expect(closed or ends == @intFromBool(!is_server));
            if (!failing.has_induced_failure) break;
        }
        try testing.expect(k > 0);
    }
}

test "a file there is no memory to serve resets its stream" {
    var tmp = testing.tmpDir(.{});
    defer tmp.cleanup();
    try tmp.dir.writeFile(testing.io, .{ .sub_path = "f", .data = "what it holds" });
    var root_buf: [std.fs.max_path_bytes]u8 = undefined;
    const root = root_buf[0..try tmp.dir.realPath(testing.io, &root_buf)];

    var k: usize = 0;
    while (true) : (k += 1) {
        errdefer std.debug.print("allocation {d} failed\n", .{k});
        const conn = try testing.allocator.create(quic_connection.Connection);
        defer testing.allocator.destroy(conn);
        const s = try testStream(conn, "GET /f\r\n");
        defer conn.deinit();
        var failing = std.testing.FailingAllocator.init(testing.allocator, .{ .fail_index = k });
        var h0 = H0Connection.init(failing.allocator(), conn, true);
        defer h0.deinit();
        const served = h0.serveFile(s.stream_id, root, "/f");
        // An empty answer would pass for an empty file.
        try testing.expectEqual(failing.has_induced_failure, std.meta.isError(served));
        try testing.expectEqual(failing.has_induced_failure, s.send.resetRequested());
        if (!failing.has_induced_failure) break;
    }
    try testing.expect(k > 0);
}
