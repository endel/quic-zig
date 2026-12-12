//! WebTransport benchmark of one message per unidirectional stream: the
//! shape of a datagram too large for a packet. A real `event_loop.Server`
//! and `Client` share one loop and one thread over loopback. The client
//! keeps `window` messages in flight; the server answers each stream's FIN
//! with a message of the same size on a stream of its own.
//!
//! Timed is the thread's CPU over `rounds` round trips after a warm-up,
//! syscalls included, so both ends' cost of opening, writing, reading and
//! disposing of a stream is in it. One line per size goes to stdout:
//!   size=8192 cpu_ns_per_round_trip=31000 round_trips_per_s=30000 allocs_per_round_trip=40 alloc_bytes_per_round_trip=60000 rounds=20000
//! The allocation counts are both ends' together, and the same every run.
//!
//! Run from the repo's root, for its certificates:
//!   zig build bench-wt-messages
//! It builds against a tree that predates `sendUniMessage` too, falling
//! back to open, write and close. To A/B trees, build a binary from each
//! (`$XEV` is the pinned libxev under zig-pkg/) and alternate their runs:
//!   zig build-exe -OReleaseFast -lc -femit-bin=/tmp/bench-a --dep quic \
//!     -Mroot=tools/bench_wt_messages.zig --dep xev -Mquic=src/lib.zig \
//!     -Mxev=$XEV/src/main.zig
//! Runs vary by a few percent: compare medians of five or more.

const std = @import("std");
const quic = @import("quic");
const sys = quic.sys;
const event_loop = quic.event_loop;

pub const std_options: std.Options = .{ .log_level = .err };

/// A server's allocator, counting what is asked of it.
const alloc: std.mem.Allocator = .{ .ptr = undefined, .vtable = &.{
    .alloc = countedAlloc,
    .resize = std.heap.smp_allocator.vtable.resize,
    .remap = std.heap.smp_allocator.vtable.remap,
    .free = std.heap.smp_allocator.vtable.free,
} };
var allocations: u64 = 0;
var allocated: u64 = 0;

fn countedAlloc(ctx: *anyopaque, len: usize, alignment: std.mem.Alignment, ra: usize) ?[*]u8 {
    allocations += 1;
    allocated += len;
    return std.heap.smp_allocator.vtable.alloc(ctx, len, alignment, ra);
}
const sizes = [_]usize{ 2 * 1024, 8 * 1024, 32 * 1024 };
const warmup = 2_000;
const rounds = 20_000;
const window = 4;

var payload: [32 * 1024]u8 = @splat('m');

/// A whole message on a stream of its own, by the one call where the tree
/// has it.
fn sendMessage(session: anytype, session_id: u64, data: []const u8) void {
    if (@hasDecl(@TypeOf(session.*), "sendUniMessage")) {
        _ = session.sendUniMessage(session_id, null, data) catch @panic("send refused");
        return;
    }
    const id = session.openUniStream(session_id, null) catch @panic("open refused");
    session.sendStreamData(id, data) catch @panic("write refused");
    session.closeStream(id);
}

const Echo = struct {
    pub const protocol: event_loop.Protocol = .webtransport;
    session_id: u64 = 0,
    size: usize = 0,
    received: u64 = 0,

    pub fn onConnectRequest(self: *Echo, session: *event_loop.Session, session_id: u64, _: []const u8) void {
        self.session_id = session_id;
        session.acceptSession(session_id) catch @panic("accept failed");
    }
    pub fn onSessionReady(_: *Echo, _: *event_loop.Session, _: u64) void {}
    pub fn onStreamData(self: *Echo, session: *event_loop.Session, _: u64, data: []const u8, fin: bool) void {
        self.received += data.len;
        if (fin) sendMessage(session, self.session_id, payload[0..self.size]);
    }
    pub fn onDatagram(_: *Echo, _: *event_loop.Session, _: u64, _: []const u8) void {}
    pub fn onSessionClosed(_: *Echo, _: *event_loop.Session, _: u64, _: u32, _: []const u8) void {}
};

const Sender = struct {
    pub const protocol: event_loop.Protocol = .webtransport;
    session_id: ?u64 = null,
    size: usize = 0,
    sent: u64 = 0,
    done: u64 = 0,
    received: u64 = 0,
    target: u64 = 0,

    pub fn onSessionReady(self: *Sender, _: *event_loop.ClientSession, session_id: u64) void {
        self.session_id = session_id;
    }
    pub fn onStreamData(self: *Sender, session: *event_loop.ClientSession, _: u64, data: []const u8, fin: bool) void {
        self.received += data.len;
        if (!fin) return;
        self.done += 1;
        self.fill(session);
    }
    pub fn onDatagram(_: *Sender, _: *event_loop.ClientSession, _: u64, _: []const u8) void {}

    fn fill(self: *Sender, session: *event_loop.ClientSession) void {
        while (self.sent < self.target and self.sent - self.done < window) : (self.sent += 1) {
            sendMessage(session, self.session_id.?, payload[0..self.size]);
        }
    }
};

fn threadCpuNs() i64 {
    var ts: std.c.timespec = undefined;
    _ = std.c.clock_gettime(std.c.CLOCK.THREAD_CPUTIME_ID, &ts);
    return @as(i64, ts.sec) * std.time.ns_per_s + ts.nsec;
}

pub fn main(init: std.process.Init.Minimal) !void {
    var port: u16 = 45117;
    var args = sys.argsIterator(init.args);
    _ = args.next();
    if (args.next()) |v| port = try std.fmt.parseInt(u16, v, 10);

    var loop = try quic.xev_backend.xev.Loop.init(.{});
    defer loop.deinit();
    var echo: Echo = .{};
    var sender: Sender = .{};
    var server = try event_loop.Server(Echo).init(alloc, &echo, .{
        .port = port,
        .cert_path = "interop/certs/server.crt",
        .key_path = "interop/certs/server.key",
        .loop = &loop,
    });
    var client = try event_loop.Client(Sender).init(alloc, &sender, .{ .port = port, .skip_cert_verify = true, .loop = &loop });
    server.start();
    client.start();
    while (sender.session_id == null) try loop.run(.once);
    var session = client.clientSession();

    for (sizes) |size| {
        echo.size = size;
        sender.size = size;
        sender.target += warmup;
        sender.fill(&session);
        while (sender.done < sender.target) try loop.run(.once);

        const bytes = .{ echo.received, sender.received };
        const allocs = .{ allocations, allocated };
        const cpu = threadCpuNs();
        const wall = sys.nanoTimestamp();
        sender.target += rounds;
        sender.fill(&session);
        while (sender.done < sender.target) try loop.run(.once);
        const cpu_ns = threadCpuNs() - cpu;
        const wall_ns = sys.nanoTimestamp() - wall;
        // Every byte of every message, both ways, or the trees did different work.
        if (echo.received - bytes[0] != rounds * size or sender.received - bytes[1] != rounds * size) return error.Undelivered;

        var buf: [240]u8 = undefined;
        const line = try std.fmt.bufPrint(&buf, "size={d} cpu_ns_per_round_trip={d} round_trips_per_s={d} allocs_per_round_trip={d} alloc_bytes_per_round_trip={d} rounds={d}\n", .{
            size,
            @divTrunc(cpu_ns, rounds),
            @divTrunc(@as(i64, rounds) * std.time.ns_per_s, wall_ns),
            (allocations - allocs[0]) / rounds,
            (allocated - allocs[1]) / rounds,
            rounds,
        });
        _ = std.c.write(1, line.ptr, line.len);
    }
    std.process.exit(0);
}
