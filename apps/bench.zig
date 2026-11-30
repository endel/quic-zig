const std = @import("std");
const posix = std.posix;
const assert = std.debug.assert;
const net = @import("quic").sockaddr;

pub const std_options: std.Options = .{ .log_level = .err };

const quic = @import("quic");
const sys = quic.sys;
const connection = quic.connection;
const tls13 = quic.tls13;
const ecn_socket = quic.ecn_socket;
const h3 = quic.h3;
const qpack = quic.qpack;

const MAX_DATAGRAM_SIZE: usize = 1500;

const BenchConfig = struct {
    num_connections: u32 = 1,
    requests_per_conn: u32 = 100,
    port: u16 = 4434,
    zerortt: bool = false,
};

const ConnState = struct {
    conn: connection.Connection,
    sockfd: posix.socket_t,
    local_addr: net.Address,
    remote_addr: posix.sockaddr.storage,
    addr_size: posix.socklen_t,
    out: [MAX_DATAGRAM_SIZE]u8 = undefined,
    handshake_start: i64 = 0,
    handshake_end: i64 = 0,
};

fn recvAll(cs: *ConnState) void {
    while (true) {
        var bytes: [8192]u8 = undefined;
        const recv_result = ecn_socket.recvmsgEcn(cs.sockfd, &bytes) catch break;
        cs.remote_addr = recv_result.from_addr;
        cs.addr_size = recv_result.addr_len;
        cs.conn.handleDatagram(bytes[0..recv_result.bytes_read], .{
            .to = connection.sockaddrToStorage(&cs.local_addr.any),
            .from = cs.remote_addr,
            .ecn = recv_result.ecn,
            .datagram_size = recv_result.bytes_read,
        });
    }
}

fn sendAll(cs: *ConnState) void {
    var count: u32 = 0;
    while (count < 50) : (count += 1) {
        const n = cs.conn.send(&cs.out) catch break;
        if (n == 0) break;
        // ECN marking is best effort.
        ecn_socket.setEcnMark(cs.sockfd, cs.conn.getEcnMark()) catch {};
        _ = sys.sendto(cs.sockfd, cs.out[0..n], 0, @ptrCast(&cs.remote_addr), cs.addr_size) catch break;
    }
}

fn timestamp() i64 {
    return sys.nanoTimestamp();
}

fn doHandshake(cs: *ConnState) bool {
    var iter: u32 = 0;
    while (cs.conn.state != .connected and iter < 500) : (iter += 1) {
        cs.conn.onTimeout() catch {}; // a failed connection shows as no progress
        sendAll(cs);
        recvAll(cs);
        if (cs.conn.state == .connected) break;
        sys.sleepNs(200 * std.time.ns_per_us);
    }
    return cs.conn.state == .connected;
}

fn flushPostHandshake(cs: *ConnState) void {
    sendAll(cs);
    sys.sleepNs(1 * std.time.ns_per_ms);
    recvAll(cs);
    cs.conn.onTimeout() catch {}; // a failed connection shows as no progress
    sendAll(cs);
    cs.remote_addr = cs.conn.peerAddress().*;
}

fn doRequests(
    cs: *ConnState,
    h3_conn: *h3.H3Connection,
    count: u32,
    latencies: []i64,
    latency_offset: *u32,
    total_bytes: *u64,
) void {
    const req_headers = [_]qpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "localhost" },
        .{ .name = ":path", .value = "/" },
    };

    // Track per-stream send times for latency measurement
    var stream_send_time: [256]i64 = undefined;
    var req_idx: u32 = 0;
    var responses: u32 = 0;
    var in_flight: u32 = 0;
    const max_in_flight: u32 = 8; // pipeline up to 8 requests

    while (responses < count) {
        // Send requests up to pipeline limit
        while (req_idx < count and in_flight < max_in_flight) {
            const stream_id = h3_conn.sendRequest(&req_headers, null) catch break;
            const slot = (stream_id / 4) % stream_send_time.len;
            stream_send_time[slot] = timestamp();
            req_idx += 1;
            in_flight += 1;
        }
        sendAll(cs);

        // Poll for responses (tight loop, no sleep)
        var spins: u32 = 0;
        while (spins < 5000) : (spins += 1) {
            recvAll(cs);
            cs.conn.onTimeout() catch {}; // a failed connection shows as no progress
            sendAll(cs);

            var got_event = false;
            while (true) {
                const event = h3_conn.poll() catch break;
                if (event == null) break;
                got_event = true;
                switch (event.?) {
                    .data => |d| {
                        var body_buf: [8192]u8 = undefined;
                        while (h3_conn.recvBody(&body_buf) > 0) {}
                        total_bytes.* += d.len;
                    },
                    .finished => |stream_id| {
                        const slot = (stream_id / 4) % stream_send_time.len;
                        if (latency_offset.* < latencies.len) {
                            latencies[latency_offset.*] = timestamp() - stream_send_time[slot];
                            latency_offset.* += 1;
                        }
                        responses += 1;
                        in_flight -= 1;
                    },
                    .headers, .settings => {},
                    else => {},
                }
            }
            if (got_event) break; // got progress, send more
        }

        if (cs.conn.state == .draining or cs.conn.state == .closing) break;
    }
}

fn printResults(
    label: []const u8,
    config: BenchConfig,
    latencies: []i64,
    latency_count: u32,
    total_bytes: u64,
    handshake_total_ns: i64,
    handshakes_completed: u32,
    bench_duration_ns: i64,
) void {
    const bench_duration_s: f64 = @as(f64, @floatFromInt(bench_duration_ns)) / 1_000_000_000.0;

    std.debug.print("\n", .{});
    std.debug.print("═══════════════════════════════════════════\n", .{});
    std.debug.print("  {s}\n", .{label});
    std.debug.print("═══════════════════════════════════════════\n", .{});
    std.debug.print("  Connections:    {d}\n", .{config.num_connections});
    std.debug.print("  Requests/conn:  {d}\n", .{config.requests_per_conn});
    std.debug.print("  Total requests: {d} ({d} completed)\n", .{ config.num_connections * config.requests_per_conn, latency_count });
    std.debug.print("  Total time:     {d:.2}s\n", .{bench_duration_s});
    std.debug.print("───────────────────────────────────────────\n", .{});

    if (handshakes_completed > 0) {
        const avg_hs_us: f64 = @as(f64, @floatFromInt(handshake_total_ns)) / @as(f64, @floatFromInt(handshakes_completed)) / 1000.0;
        const hs_per_sec: f64 = @as(f64, @floatFromInt(handshakes_completed)) / bench_duration_s;
        std.debug.print("  Handshake avg:  {d:.0}µs\n", .{avg_hs_us});
        std.debug.print("  Handshakes/s:   {d:.0}\n", .{hs_per_sec});
    }

    if (latency_count > 0) {
        assert(latency_count <= latencies.len);
        const lc = latency_count;
        std.mem.sort(i64, latencies[0..lc], {}, std.sort.asc(i64));

        const p50 = latencies[lc / 2];
        const p99 = latencies[@min(lc - 1, lc * 99 / 100)];
        const p999 = latencies[@min(lc - 1, lc * 999 / 1000)];

        var sum: i128 = 0;
        for (latencies[0..lc]) |l| sum += l;
        const avg: f64 = @as(f64, @floatFromInt(sum)) / @as(f64, @floatFromInt(lc)) / 1000.0;

        const rps: f64 = @as(f64, @floatFromInt(lc)) / bench_duration_s;
        const throughput_mb: f64 = @as(f64, @floatFromInt(total_bytes)) / bench_duration_s / 1_048_576.0;

        std.debug.print("  Requests/s:     {d:.0}\n", .{rps});
        std.debug.print("  Throughput:     {d:.2} MB/s\n", .{throughput_mb});
        std.debug.print("───────────────────────────────────────────\n", .{});
        std.debug.print("  Latency (µs):\n", .{});
        std.debug.print("    min:   {d:.0}\n", .{@as(f64, @floatFromInt(latencies[0])) / 1000.0});
        std.debug.print("    avg:   {d:.0}\n", .{avg});
        std.debug.print("    p50:   {d:.0}\n", .{@as(f64, @floatFromInt(p50)) / 1000.0});
        std.debug.print("    p99:   {d:.0}\n", .{@as(f64, @floatFromInt(p99)) / 1000.0});
        std.debug.print("    p99.9: {d:.0}\n", .{@as(f64, @floatFromInt(p999)) / 1000.0});
        std.debug.print("    max:   {d:.0}\n", .{@as(f64, @floatFromInt(latencies[lc - 1])) / 1000.0});
    }
    std.debug.print("═══════════════════════════════════════════\n", .{});
}

/// What the benchmark accumulates across connections.
const BenchTotals = struct {
    latencies: []i64,
    latency_count: u32 = 0,
    total_bytes: u64 = 0,
    handshake_total_ns: i64 = 0,
    handshakes_completed: u32 = 0,
};

const WarmupResult = union(enum) {
    handshake_failed,
    /// Null when the server sent no NewSessionTicket in time.
    ticket: ?tls13.SessionTicket,
};

/// 0-RTT warmup: one throwaway connection to get a session ticket.
fn runBenchWarmup(
    alloc: std.mem.Allocator,
    alpn: []const []const u8,
    server_addr: net.Address,
) !WarmupResult {
    std.debug.print("  0-RTT warmup: establishing session...\n", .{});
    const warmup_tls: tls13.TlsConfig = .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = alpn,
        .server_name = "localhost",
        .skip_cert_verify = true,
    };

    const sockfd = try sys.udpSocket(posix.AF.INET, .{});
    defer sys.close(sockfd);
    const local_addr = try net.Address.parseIp4("127.0.0.1", 0);
    try sys.bind(sockfd, &local_addr.any, local_addr.getOsSockLen());
    ecn_socket.enableEcnRecv(sockfd) catch {}; // ECN is optional

    var cs = ConnState{
        .conn = try connection.connect(alloc, "localhost", .{}, warmup_tls, null),
        .sockfd = sockfd,
        .local_addr = local_addr,
        .remote_addr = connection.sockaddrToStorage(&server_addr.any),
        .addr_size = server_addr.getOsSockLen(),
    };

    if (!doHandshake(&cs)) {
        std.debug.print("  0-RTT warmup: handshake failed!\n", .{});
        return .handshake_failed;
    }
    flushPostHandshake(&cs);

    // Wait for NewSessionTicket
    var ticket_wait: u32 = 0;
    while (cs.conn.session_ticket == null and ticket_wait < 50) : (ticket_wait += 1) {
        sys.sleepNs(1 * std.time.ns_per_ms);
        recvAll(&cs);
        cs.conn.onTimeout() catch {}; // a dead connection shows as no ticket
        sendAll(&cs);
    }

    var saved_ticket: ?tls13.SessionTicket = null;
    if (cs.conn.session_ticket) |ticket| {
        saved_ticket = ticket;
        std.debug.print("  0-RTT warmup: got session ticket (lifetime={d}s)\n", .{ticket.lifetime});
    } else {
        std.debug.print("  0-RTT warmup: no session ticket received, falling back to 1-RTT\n", .{});
    }

    cs.conn.close(0, "warmup done");
    sendAll(&cs);
    sys.sleepNs(5 * std.time.ns_per_ms);
    return .{ .ticket = saved_ticket };
}

fn runBenchRefreshTicket(cs: *ConnState, saved_ticket: *?tls13.SessionTicket) void {
    var ticket_wait: u32 = 0;
    while (cs.conn.session_ticket == null and ticket_wait < 20) : (ticket_wait += 1) {
        sys.sleepNs(1 * std.time.ns_per_ms);
        recvAll(cs);
        cs.conn.onTimeout() catch {}; // a dead connection shows as no ticket
        sendAll(cs);
    }
    if (cs.conn.session_ticket) |ticket| {
        saved_ticket.* = ticket;
    }
}

/// One measured connection: handshake, then `requests_per_conn` H3 requests.
fn runBenchConnection(
    alloc: std.mem.Allocator,
    config: BenchConfig,
    alpn: []const []const u8,
    server_addr: net.Address,
    conn_idx: u32,
    saved_ticket: *?tls13.SessionTicket,
    totals: *BenchTotals,
) !void {
    const sockfd = try sys.udpSocket(posix.AF.INET, .{});
    defer sys.close(sockfd);
    const local_addr = try net.Address.parseIp4("127.0.0.1", 0);
    try sys.bind(sockfd, &local_addr.any, local_addr.getOsSockLen());
    ecn_socket.enableEcnRecv(sockfd) catch {}; // ECN is optional

    const tls_config: tls13.TlsConfig = .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = alpn,
        .server_name = "localhost",
        .skip_cert_verify = true,
        .session_ticket = if (saved_ticket.*) |*t| t else null,
    };

    var cs = ConnState{
        .conn = try connection.connect(alloc, "localhost", .{}, tls_config, null),
        .sockfd = sockfd,
        .local_addr = local_addr,
        .remote_addr = connection.sockaddrToStorage(&server_addr.any),
        .addr_size = server_addr.getOsSockLen(),
        .handshake_start = timestamp(),
    };

    if (!doHandshake(&cs)) {
        std.debug.print("  connection {d}: handshake failed\n", .{conn_idx});
        return;
    }

    cs.handshake_end = timestamp();
    totals.handshake_total_ns += cs.handshake_end - cs.handshake_start;
    totals.handshakes_completed += 1;
    flushPostHandshake(&cs);

    // Refresh session ticket from this connection
    if (config.zerortt) runBenchRefreshTicket(&cs, saved_ticket);

    // === H3 requests ===
    var h3_conn = h3.H3Connection.init(alloc, &cs.conn, false);
    defer h3_conn.deinit();
    h3_conn.initConnection() catch return;
    sendAll(&cs);
    sys.sleepNs(1 * std.time.ns_per_ms);
    recvAll(&cs);
    cs.conn.onTimeout() catch {}; // doRequests stops on a closed connection
    sendAll(&cs);

    doRequests(
        &cs,
        &h3_conn,
        config.requests_per_conn,
        totals.latencies,
        &totals.latency_count,
        &totals.total_bytes,
    );

    cs.conn.close(0, "bench done");
    sendAll(&cs);
}

fn runBench(alloc: std.mem.Allocator, config: BenchConfig) !void {
    const server_addr = try net.Address.parseIp4("127.0.0.1", config.port);

    const alpn = try alloc.alloc([]const u8, 1);
    alpn[0] = "h3";

    var saved_ticket: ?tls13.SessionTicket = null;
    const total_requests = config.num_connections * config.requests_per_conn;
    var totals: BenchTotals = .{ .latencies = try alloc.alloc(i64, total_requests) };

    // === 0-RTT warmup: get a session ticket ===
    if (config.zerortt) {
        switch (try runBenchWarmup(alloc, alpn, server_addr)) {
            .handshake_failed => return,
            .ticket => |ticket| saved_ticket = ticket,
        }
    }

    // === Main benchmark ===
    const bench_start = timestamp();

    var conn_idx: u32 = 0;
    while (conn_idx < config.num_connections) : (conn_idx += 1) {
        try runBenchConnection(alloc, config, alpn, server_addr, conn_idx, &saved_ticket, &totals);
    }

    const bench_end = timestamp();
    assert(totals.latency_count <= total_requests);
    assert(totals.handshakes_completed <= config.num_connections);
    const mode = if (config.zerortt) "0-RTT resumption" else "1-RTT full handshake";
    printResults(
        mode,
        config,
        totals.latencies,
        totals.latency_count,
        totals.total_bytes,
        totals.handshake_total_ns,
        totals.handshakes_completed,
        bench_end - bench_start,
    );
}

pub fn main(init: std.process.Init.Minimal) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    var config = BenchConfig{};

    var args = sys.argsIterator(init.args);
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |v| config.port = std.fmt.parseInt(u16, v, 10) catch 4434;
        } else if (std.mem.eql(u8, arg, "--connections") or std.mem.eql(u8, arg, "-c")) {
            if (args.next()) |v| config.num_connections = std.fmt.parseInt(u32, v, 10) catch 1;
        } else if (std.mem.eql(u8, arg, "--requests") or std.mem.eql(u8, arg, "-n")) {
            if (args.next()) |v| config.requests_per_conn = std.fmt.parseInt(u32, v, 10) catch 100;
        } else if (std.mem.eql(u8, arg, "--zerortt") or std.mem.eql(u8, arg, "-z")) {
            config.zerortt = true;
        } else if (std.mem.eql(u8, arg, "--help") or std.mem.eql(u8, arg, "-h")) {
            std.debug.print("Usage: bench [options]\n", .{});
            std.debug.print("  --port PORT        Server port (default: 4434)\n", .{});
            std.debug.print("  -c, --connections N Number of connections (default: 1)\n", .{});
            std.debug.print("  -n, --requests N   Requests per connection (default: 100)\n", .{});
            std.debug.print("  -z, --zerortt      Enable 0-RTT session resumption\n", .{});
            return;
        }
    }

    std.debug.print("quic-zig bench: {d} conn × {d} req, {s} → 127.0.0.1:{d}\n", .{
        config.num_connections,                                                     config.requests_per_conn,
        if (config.zerortt) @as([]const u8, "0-RTT") else @as([]const u8, "1-RTT"), config.port,
    });

    try runBench(alloc, config);
}
