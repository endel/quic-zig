// Throughput and latency over raw QUIC, the workload bench/quic-perf runs
// against quic-go and quiche too. One bidirectional stream per request:
//
//   client: 8-byte big-endian response size, then the upload, FIN
//   server: that many bytes, FIN
//
//   perf server --port P [--cert C --key K]
//   perf client --port P --workload download|upload|rr|handshake [--mb N] [--count N] [--resp N] [--dump FILE]
//
// rr is --count requests in turn on one connection; handshake is --count
// connections in turn, timed from the socket to the handshake's end.
//
// The client prints one JSON line.

const std = @import("std");
const quic = @import("quic");
const sys = quic.sys;
const event_loop = quic.event_loop;

const alpn = "perf";
const Workload = enum { download, upload, rr, handshake };

/// Bytes kept queued on a stream being fed.
const high_water = 1 << 20;

var chunk: [64 * 1024]u8 = @splat(0x5a);

fn fail(comptime fmt: []const u8, args: anytype) noreturn {
    std.debug.print("FAIL: " ++ fmt ++ "\n", args);
    std.process.exit(1);
}

fn now() u64 {
    return @intCast(sys.nanoTimestamp());
}

const Server = struct {
    pub const protocol: event_loop.Protocol = .quic;

    const Key = struct { conn: u64, stream: u64 };
    const Request = struct { hdr: [8]u8 = undefined, have: u8 = 0, left: u64 = 0 };
    const Feeding = struct { session: event_loop.Session, stream: u64 };

    gpa: std.mem.Allocator,
    requests: std.AutoHashMapUnmanaged(Key, Request) = .empty,
    /// Responses with bytes still to queue.
    feeding: std.ArrayList(Feeding) = .empty,

    pub fn onStreamData(self: *Server, session: *event_loop.Session, id: u64, data: []const u8, fin: bool) void {
        const key: Key = .{ .conn = session.id(), .stream = id };
        const gop = self.requests.getOrPut(self.gpa, key) catch fail("out of memory", .{});
        if (!gop.found_existing) gop.value_ptr.* = .{};
        const req = gop.value_ptr;
        if (req.have < 8) {
            const n = @min(8 - req.have, data.len);
            @memcpy(req.hdr[req.have..][0..n], data[0..n]);
            req.have += @intCast(n);
        }
        if (!fin) return;
        req.left = if (req.have == 8) std.mem.readInt(u64, &req.hdr, .big) else 0;
        if (!self.feed(session, key, req)) {
            self.feeding.append(self.gpa, .{ .session = session.*, .stream = id }) catch fail("out of memory", .{});
        }
    }

    /// True once the whole response is queued.
    fn feed(self: *Server, session: *event_loop.Session, key: Key, req: *Request) bool {
        while (req.left > 0) {
            if ((session.streamBufferedBytes(key.stream) orelse 0) >= high_water) return false;
            const n: usize = @intCast(@min(req.left, chunk.len));
            session.writeStream(key.stream, chunk[0..n]) catch |err| fail("writeStream: {t}", .{err});
            req.left -= n;
        }
        session.closeQuicStream(key.stream);
        _ = self.requests.remove(key);
        return true;
    }

    /// Once a pass rather than `onPollComplete` once a connection: only the
    /// responses under way are looked at, however many connections are idle.
    pub fn onPass(self: *Server, _: i64) ?i64 {
        var i: usize = 0;
        while (i < self.feeding.items.len) {
            const f = &self.feeding.items[i];
            const key: Key = .{ .conn = f.session.id(), .stream = f.stream };
            if (self.feed(&f.session, key, self.requests.getPtr(key).?)) {
                _ = self.feeding.swapRemove(i);
            } else i += 1;
        }
        return null;
    }

    pub fn onConnectionClosed(self: *Server, session: *event_loop.Session) void {
        const conn = session.id();
        var i: usize = 0;
        while (i < self.feeding.items.len) {
            if (self.feeding.items[i].session.id() == conn) _ = self.feeding.swapRemove(i) else i += 1;
        }
        var it = self.requests.iterator();
        while (it.next()) |e| {
            if (e.key_ptr.conn == conn) {
                self.requests.removeByPtr(e.key_ptr);
                it = self.requests.iterator();
            }
        }
    }
};

const Client = struct {
    pub const protocol: event_loop.Protocol = .quic;

    workload: Workload,
    /// Set once the client exists: sends the close and ends `run`, as the
    /// other two implementations' clients return without sitting out the
    /// closing period.
    halt: *const fn (*anyopaque) void = undefined,
    halt_ctx: *anyopaque = undefined,
    bytes: u64,
    resp: u64,
    samples: []u64,
    start: u64,
    hs_ns: u64 = 0,
    total_ns: u64 = 0,
    id: ?u64 = null,
    sent: u64 = 0,
    fin_sent: bool = false,
    received: u64 = 0,
    n: usize = 0,
    t_first: u64 = 0,
    finished: bool = false,

    pub fn onConnected(self: *Client, s: *event_loop.ClientSession) void {
        self.hs_ns = now() - self.start;
        self.t_first = now();
        if (self.workload == .handshake) {
            self.finished = true;
            return self.halt(self.halt_ctx);
        }
        self.request(s);
    }

    fn request(self: *Client, s: *event_loop.ClientSession) void {
        self.start = now();
        const id = s.openStream() catch |err| fail("openStream: {t}", .{err});
        self.id = id;
        var hdr: [8]u8 = undefined;
        std.mem.writeInt(u64, &hdr, switch (self.workload) {
            .download => self.bytes,
            .upload, .handshake => 0,
            .rr => self.resp,
        }, .big);
        s.writeStream(id, &hdr) catch |err| fail("writeStream: {t}", .{err});
        if (self.workload == .upload) {
            self.sent = 0;
            self.fin_sent = false;
            self.pump(s);
        } else s.closeQuicStream(id);
    }

    pub fn onPollComplete(self: *Client, s: *event_loop.ClientSession) void {
        if (self.workload == .upload and self.id != null and !self.finished) self.pump(s);
    }

    fn pump(self: *Client, s: *event_loop.ClientSession) void {
        const id = self.id.?;
        while (self.sent < self.bytes and (s.conn.streamBufferedBytes(id) orelse 0) < high_water) {
            const n: usize = @intCast(@min(self.bytes - self.sent, chunk.len));
            s.writeStream(id, chunk[0..n]) catch |err| fail("writeStream: {t}", .{err});
            self.sent += n;
        }
        if (self.sent == self.bytes and !self.fin_sent) {
            s.closeQuicStream(id);
            self.fin_sent = true;
        }
    }

    pub fn onStreamData(self: *Client, s: *event_loop.ClientSession, id: u64, data: []const u8, fin: bool) void {
        if (self.finished or id != self.id.?) return;
        self.received += data.len;
        if (!fin) return;
        const t = now();
        switch (self.workload) {
            .download => if (self.received != self.bytes) fail("got {d} of {d} bytes", .{ self.received, self.bytes }),
            .upload, .handshake => {},
            .rr => {
                if (self.received != self.resp) fail("got {d} of {d} bytes", .{ self.received, self.resp });
                self.received = 0;
                self.samples[self.n] = t - self.start;
                self.n += 1;
                if (self.n < self.samples.len) return self.request(s);
            },
        }
        self.total_ns = t - self.t_first;
        self.finished = true;
        self.halt(self.halt_ctx);
    }
};

fn haltClient(ctx: *anyopaque) void {
    const client: *event_loop.Client(Client) = @ptrCast(@alignCast(ctx));
    client.stop();
    client.own_loop.stop();
}

fn percentile(sorted: []const u64, p: f64) f64 {
    const i: usize = @intFromFloat(@as(f64, @floatFromInt(sorted.len - 1)) * p);
    return @as(f64, @floatFromInt(sorted[i])) / 1000.0;
}

pub fn main(init: std.process.Init.Minimal) !void {
    const gpa = std.heap.smp_allocator;
    var args = sys.argsIterator(init.args);
    _ = args.next();
    const role = args.next() orelse fail("perf server|client", .{});

    var address: []const u8 = "127.0.0.1";
    var port: u16 = 4433;
    var cert: []const u8 = "interop/certs/server.crt";
    var key: []const u8 = "interop/certs/server.key";
    var workload: Workload = .download;
    var mb: u64 = 256;
    var count: usize = 10_000;
    var resp: u64 = 64;
    var dump: ?[]const u8 = null;
    var qlog: ?[]const u8 = null;
    while (args.next()) |arg| {
        const v = args.next() orelse fail("{s} needs a value", .{arg});
        if (std.mem.eql(u8, arg, "--addr")) address = v //
        else if (std.mem.eql(u8, arg, "--port")) port = try std.fmt.parseInt(u16, v, 10) //
        else if (std.mem.eql(u8, arg, "--cert")) cert = v //
        else if (std.mem.eql(u8, arg, "--key")) key = v //
        else if (std.mem.eql(u8, arg, "--workload")) workload = std.meta.stringToEnum(Workload, v) orelse fail("--workload download|upload|rr|handshake", .{}) //
        else if (std.mem.eql(u8, arg, "--mb")) mb = try std.fmt.parseInt(u64, v, 10) //
        else if (std.mem.eql(u8, arg, "--count")) count = try std.fmt.parseInt(usize, v, 10) //
        else if (std.mem.eql(u8, arg, "--resp")) resp = try std.fmt.parseInt(u64, v, 10) //
        else if (std.mem.eql(u8, arg, "--dump")) dump = v //
        else if (std.mem.eql(u8, arg, "--qlog")) qlog = v //
        else fail("unknown option {s}", .{arg});
    }

    if (std.mem.eql(u8, role, "server")) {
        var handler: Server = .{ .gpa = gpa };
        var server = try event_loop.Server(Server).init(gpa, &handler, .{
            .address = address,
            .port = port,
            .cert_path = cert,
            .key_path = key,
            .alpn = &.{alpn},
            // Closed connections linger for their draining period, and the
            // handshake workload opens them faster than that.
            .max_connections = 1 << 16,
        });
        defer server.deinit();
        std.debug.print("listening on {s}:{d}\n", .{ address, port });
        return server.run();
    }
    if (!std.mem.eql(u8, role, "client")) fail("perf server|client", .{});

    const samples = try gpa.alloc(u64, if (workload == .rr or workload == .handshake) count else 0);
    var handler: Client = undefined;
    var hs_total: u64 = 0;
    for (0..if (workload == .handshake) count else 1) |i| {
        handler = .{
            .workload = workload,
            .bytes = mb << 20,
            .resp = resp,
            .samples = if (workload == .rr) samples else &.{},
            .start = now(),
        };
        var client = try event_loop.Client(Client).init(gpa, &handler, .{
            .address = address,
            .port = port,
            .alpn = alpn,
            .skip_cert_verify = true,
            .conn_config = if (qlog) |dir| .{ .qlog_dir = dir, .max_datagram_frame_size = 65536 } else null,
        });
        defer client.deinit();
        handler.halt = haltClient;
        handler.halt_ctx = &client;
        try client.run();
        if (!handler.finished) fail("connection ended before the workload did", .{});
        if (workload == .handshake) {
            samples[i] = handler.hs_ns;
            hs_total += handler.hs_ns;
        }
    }
    handler.samples = samples;
    if (workload == .handshake) handler.total_ns = hs_total;

    const secs = @as(f64, @floatFromInt(handler.total_ns)) / 1e9;
    var out_buf: [512]u8 = undefined;
    const line = switch (workload) {
        .download, .upload => try std.fmt.bufPrint(&out_buf, "{{\"impl\":\"quic-zig\",\"workload\":\"{t}\",\"mb\":{d},\"secs\":{d:.4},\"mbps\":{d:.1},\"handshake_us\":{d}}}\n", .{
            workload, mb, secs, @as(f64, @floatFromInt(mb << 20)) * 8 / 1e6 / secs, handler.hs_ns / 1000,
        }),
        .rr, .handshake => blk: {
            if (dump) |path| {
                // One round trip per line, in nanoseconds.
                var text: std.ArrayList(u8) = .empty;
                for (handler.samples) |v| try text.print(gpa, "{d}\n", .{v});
                const file = try sys.createFile(path);
                defer file.close();
                try file.writeAll(text.items);
            }
            std.mem.sort(u64, handler.samples, {}, std.sort.asc(u64));
            var sum: u64 = 0;
            for (handler.samples) |v| sum += v;
            const n: f64 = @floatFromInt(handler.samples.len);
            break :blk try std.fmt.bufPrint(&out_buf, "{{\"impl\":\"quic-zig\",\"workload\":\"{t}\",\"count\":{d},\"rps\":{d:.0},\"mean_us\":{d:.1},\"p50_us\":{d:.1},\"p90_us\":{d:.1},\"p99_us\":{d:.1},\"handshake_us\":{d}}}\n", .{
                workload,                         handler.samples.len,              n / secs,                          @as(f64, @floatFromInt(sum)) / n / 1000.0,
                percentile(handler.samples, 0.5), percentile(handler.samples, 0.9), percentile(handler.samples, 0.99), handler.hs_ns / 1000,
            });
        },
    };
    try sys.stdout().writeAll(line);
    std.process.exit(0);
}
