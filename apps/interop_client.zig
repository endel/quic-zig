// QUIC Interop Runner - Client Endpoint
//
// Reads environment variables set by the interop runner:
//   TESTCASE      - which test to run (handshake, transfer, retry, etc.)
//   SSLKEYLOGFILE - path to write TLS key log
//   QLOGDIR       - path to write qlog files (.sqlog JSON-SEQ format)
//   REQUESTS      - space-separated URLs to download (CLI args)
//
// Downloads files via HTTP/0.9 (hq-interop) or HTTP/3 and saves to /downloads/.

const std = @import("std");
const posix = std.posix;
const net = @import("quic").sockaddr;
const mem = std.mem;
const assert = std.debug.assert;

const lib = @import("quic");
const sys = lib.sys;
const connection = lib.connection;
const quic_crypto = lib.crypto;
const tls13 = lib.tls13;
const ecn_socket = lib.ecn_socket;
const h3 = lib.h3;
const h0 = lib.h0;
const qpack = lib.qpack;

const MAX_DATAGRAM_SIZE: usize = 1500;

comptime {
    assert(MAX_DATAGRAM_SIZE >= 1200); // an Initial datagram is padded to 1200 bytes
}

/// Per-connection timeouts for multiconnect mode (handshakeloss/handshakecorruption).
/// 50 sequential connections must complete within the 60s test limit under 30% loss.
/// Each connection budget: ~1s, with generous margin for PTO retries.
const MULTICONNECT_HANDSHAKE_TIMEOUT_S: i128 = 10;
const MULTICONNECT_DOWNLOAD_TIMEOUT_S: i128 = 10;
const DEFAULT_TIMEOUT_S: i128 = 120;

const TestCase = enum {
    handshake,
    transfer,
    multiconnect,
    retry,
    resumption,
    zerortt,
    http3,
    keyupdate,
    ecn,
    connectionmigration,
    chacha20,
    v2,
    longrtt,
    multiplexing,
    blackhole,
    handshakeloss,
    transferloss,
    handshakecorruption,
    transfercorruption,
    amplificationlimit,
    ipv6,
    versionnegotiation,
    unsupported,
};

fn parseTestCase(name: []const u8) TestCase {
    if (mem.eql(u8, name, "handshake")) return .handshake;
    if (mem.eql(u8, name, "transfer")) return .transfer;
    if (mem.eql(u8, name, "multiconnect")) return .multiconnect;
    if (mem.eql(u8, name, "retry")) return .retry;
    if (mem.eql(u8, name, "resumption")) return .resumption;
    if (mem.eql(u8, name, "zerortt")) return .zerortt;
    if (mem.eql(u8, name, "http3")) return .http3;
    if (mem.eql(u8, name, "keyupdate")) return .keyupdate;
    if (mem.eql(u8, name, "ecn")) return .ecn;
    if (mem.eql(u8, name, "connectionmigration")) return .connectionmigration;
    if (mem.eql(u8, name, "chacha20")) return .chacha20;
    if (mem.eql(u8, name, "v2")) return .v2;
    if (mem.eql(u8, name, "longrtt")) return .longrtt;
    if (mem.eql(u8, name, "multiplexing")) return .multiplexing;
    if (mem.eql(u8, name, "blackhole")) return .blackhole;
    if (mem.eql(u8, name, "handshakeloss")) return .handshakeloss;
    if (mem.eql(u8, name, "transferloss")) return .transferloss;
    if (mem.eql(u8, name, "handshakecorruption")) return .handshakecorruption;
    if (mem.eql(u8, name, "transfercorruption")) return .transfercorruption;
    if (mem.eql(u8, name, "amplificationlimit")) return .amplificationlimit;
    if (mem.eql(u8, name, "ipv6")) return .ipv6;
    if (mem.eql(u8, name, "versionnegotiation")) return .versionnegotiation;
    return .unsupported;
}

/// Parsed URL components.
const ParsedUrl = struct {
    host: []const u8,
    port: u16,
    path: []const u8,
};

fn parseUrl(url: []const u8) ?ParsedUrl {
    // Expected format: https://host:port/path or https://host/path
    var rest = url;
    if (mem.startsWith(u8, rest, "https://")) {
        rest = rest[8..];
    } else if (mem.startsWith(u8, rest, "http://")) {
        rest = rest[7..];
    }

    // Find path separator
    const path_start = mem.indexOf(u8, rest, "/") orelse rest.len;
    const host_port = rest[0..path_start];
    const path = if (path_start < rest.len) rest[path_start..] else "/";

    // Parse host:port
    if (mem.indexOf(u8, host_port, ":")) |colon| {
        const port = std.fmt.parseInt(u16, host_port[colon + 1 ..], 10) catch 443;
        return .{ .host = host_port[0..colon], .port = port, .path = path };
    }
    return .{ .host = host_port, .port = 443, .path = path };
}

fn basename(path: []const u8) []const u8 {
    if (mem.lastIndexOf(u8, path, "/")) |idx| {
        return path[idx + 1 ..];
    }
    return path;
}

/// What every connection of one run shares.
const RunEnv = struct {
    alloc: std.mem.Allocator,
    use_h3: bool,
    keylog_file: ?sys.File,
    download_dir: []const u8,
    cipher_suite_only: ?quic_crypto.CipherSuite,
    qlog_dir: ?[]const u8,
};

/// What one connection does beyond a plain download.
const ConnOptions = struct {
    session_ticket: ?*const tls13.SessionTicket = null,
    force_key_update: bool = false,
    enable_v2: bool = false,
    allow_0rtt: bool = false,
    skip_ticket_and_drain: bool = false,
    do_migration: bool = false,
};

/// A connection with the socket and addresses it is driven over.
const Link = struct {
    conn: *connection.Connection,
    sockfd: posix.fd_t,
    local_addr: net.Address,
    remote_addr: posix.sockaddr.storage,
    addr_size: posix.socklen_t,
};

pub fn main(init: std.process.Init.Minimal) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    // Read environment variables
    const testcase_str = sys.getenv("TESTCASE") orelse "handshake";
    const testcase = parseTestCase(testcase_str);
    const sslkeylogfile_path = sys.getenv("SSLKEYLOGFILE");
    const qlog_dir = sys.getenv("QLOGDIR");
    const download_dir = sys.getenv("DOWNLOADS") orelse "/downloads";

    std.log.info("interop client: testcase={s}", .{testcase_str});

    if (testcase == .unsupported) {
        std.log.err("unsupported test case: {s}", .{testcase_str});
        std.process.exit(127);
    }

    // Open SSLKEYLOGFILE if requested
    var keylog_file: ?sys.File = null;
    if (sslkeylogfile_path) |path| {
        keylog_file = sys.createFile(path) catch null; // the key log is optional
    }
    defer if (keylog_file) |f| f.close();

    // Parse request URLs from CLI args
    var args_iter = sys.argsIterator(init.args);
    _ = args_iter.next(); // skip program name
    var urls: std.ArrayList(ParsedUrl) = .empty;
    while (args_iter.next()) |arg| {
        if (parseUrl(arg)) |url| {
            try urls.append(alloc, url);
        }
    }

    if (urls.items.len == 0) {
        std.log.err("no URLs provided", .{});
        std.process.exit(1);
    }

    const env: RunEnv = .{
        .alloc = alloc,
        .use_h3 = (testcase == .http3),
        .keylog_file = keylog_file,
        .download_dir = download_dir,
        .cipher_suite_only = if (testcase == .chacha20) .chacha20_poly1305_sha256 else null,
        .qlog_dir = qlog_dir,
    };
    try mainRunTestCase(&env, testcase, urls.items);

    std.log.info("interop client: all downloads complete", .{});
}

fn mainRunTestCase(env: *const RunEnv, testcase: TestCase, urls: []const ParsedUrl) !void {
    switch (testcase) {
        .handshake,
        .transfer,
        .ecn,
        .chacha20,
        .longrtt,
        .blackhole,
        .transferloss,
        .transfercorruption,
        .amplificationlimit,
        .ipv6,
        .versionnegotiation,
        .multiplexing,
        .retry,
        .http3,
        => {
            _ = try downloadAll(env, urls, .{});
        },
        .connectionmigration => {
            _ = try downloadAll(env, urls, .{ .do_migration = true });
        },
        .keyupdate => {
            _ = try downloadAll(env, urls, .{ .force_key_update = true });
        },
        .multiconnect, .handshakeloss, .handshakecorruption => {
            for (urls) |url| {
                const single = [_]ParsedUrl{url};
                _ = try downloadAll(env, &single, .{ .skip_ticket_and_drain = true });
            }
        },
        .resumption => try mainRunResumed(env, urls, false),
        .zerortt => try mainRunResumed(env, urls, true),
        .v2 => {
            _ = try downloadAll(env, urls, .{ .enable_v2 = true });
        },
        .unsupported => unreachable, // main exits 127 first
    }
}

/// Fetches the first URL for a session ticket, then the rest on a resumed
/// connection, with 0-RTT requests when `zero_rtt`.
fn mainRunResumed(env: *const RunEnv, urls: []const ParsedUrl, zero_rtt: bool) !void {
    assert(urls.len > 0);
    const first = [_]ParsedUrl{urls[0]};
    const ticket = try downloadAll(env, &first, .{});
    if (urls.len == 1) return;

    if (ticket) |*t| {
        if (zero_rtt) {
            std.log.info("resuming with 0-RTT (lifetime={d}s)", .{t.lifetime});
        } else {
            std.log.info("resuming with session ticket (lifetime={d}s)", .{t.lifetime});
        }
        _ = try downloadAll(env, urls[1..], .{
            .session_ticket = t,
            .allow_0rtt = zero_rtt,
            .do_migration = zero_rtt,
        });
    } else {
        std.log.warn("no session ticket received, falling back to full handshake", .{});
        _ = try downloadAll(env, urls[1..], .{});
    }
}

fn downloadAll(
    env: *const RunEnv,
    urls: []const ParsedUrl,
    opts: ConnOptions,
) !?tls13.SessionTicket {
    if (urls.len == 0) return null;

    const host = urls[0].host;
    const resolved_storage = try downloadAllResolve(host, urls[0].port);

    // Always create IPv6 dual-stack socket to support preferred_address migration across families.
    // If the initial server address is IPv4, sendto converts it to IPv4-mapped IPv6 automatically.
    const sockfd = try sys.udpSocket(posix.AF.INET6, .{});
    defer sys.close(sockfd);

    const local_addr = try net.Address.parseIp6("::", 0);
    try sys.bind(sockfd, &local_addr.any, local_addr.getOsSockLen());
    ecn_socket.enableEcnRecv(sockfd) catch {}; // ECN is optional

    const tls_config = try downloadAllTlsConfig(env, host, opts.session_ticket);
    var conn = try connection.connect(env.alloc, host, .{ .enable_v2 = opts.enable_v2, .disable_pmtud = true, .qlog_dir = env.qlog_dir }, tls_config, null);
    defer conn.deinit();

    var link: Link = .{
        .conn = &conn,
        .sockfd = sockfd,
        .local_addr = local_addr,
        .remote_addr = resolved_storage,
        .addr_size = 0,
    };
    // getaddrinfo returns the port in network byte order already, but in
    // case we went through the numeric fast path setPort() already did that.
    // Convert IPv4 to IPv4-mapped IPv6 for dual-stack socket compatibility.
    mapV4ToV6(&link.remote_addr);
    link.addr_size = connection.sockaddrLen(&link.remote_addr);

    // Send 0-RTT early data if we have a session ticket (before handshake completes)
    const early_data_sent = downloadAllSendEarlyData(env, &link, urls, opts);

    downloadAllHandshake(&link, opts.skip_ticket_and_drain);

    // Send pending handshake packets
    sendOne(&link, true);

    // Sync remote_addr from active path (may have changed due to preferred_address migration)
    link.remote_addr = conn.peerAddress().*;
    mapV4ToV6(&link.remote_addr);
    link.addr_size = connection.sockaddrLen(&link.remote_addr);

    if (env.use_h3) {
        try downloadH3(env, &link, urls, opts.force_key_update);
    } else {
        try downloadH0(env, &link, urls, opts, early_data_sent);
    }

    // Wait for NewSessionTicket if we don't have one yet.
    if (!opts.skip_ticket_and_drain and conn.session_ticket == null) {
        downloadAllAwaitTicket(&link);
    }

    // Capture session ticket before closing
    const result_ticket = conn.session_ticket;
    downloadAllClose(&link, opts.skip_ticket_and_drain);
    return result_ticket;
}

fn downloadAllTlsConfig(
    env: *const RunEnv,
    host: []const u8,
    session_ticket: ?*const tls13.SessionTicket,
) !tls13.TlsConfig {
    // Build TLS config
    const alpn = try env.alloc.alloc([]const u8, 1);
    alpn[0] = if (env.use_h3) "h3" else "hq-interop";

    return .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = alpn,
        .server_name = host,
        .skip_cert_verify = true,
        .keylog_file = env.keylog_file,
        .session_ticket = session_ticket,
        .cipher_suite_only = env.cipher_suite_only,
    };
}

fn downloadAllResolve(host: []const u8, port: u16) !posix.sockaddr.storage {
    // Resolve host → sockaddr. Try numeric-IP fast path first (same
    // semantics as pre-0.16), then fall back to getaddrinfo via sys.resolveHost
    // so the Docker interop runner's DNS names (e.g. "server4") keep working.
    if (net.Address.parseIp(host, port)) |a| {
        return connection.sockaddrToStorage(&a.any);
    } else |_| {}
    return sys.resolveHost(host, port) catch |err| {
        std.log.err("failed to resolve {s}:{d}: {any}", .{ host, port, err });
        return err;
    };
}

/// Queues the requests as 0-RTT data when the ticket allows it; returns
/// whether it did.
fn downloadAllSendEarlyData(
    env: *const RunEnv,
    link: *const Link,
    urls: []const ParsedUrl,
    opts: ConnOptions,
) bool {
    const conn = link.conn;
    if (!opts.allow_0rtt or opts.session_ticket == null) return false;
    if (conn.early_data_seal == null or env.use_h3) return false;

    // Open streams and send requests as 0-RTT data
    for (urls) |url| {
        const s = conn.openStream() catch break;
        const req = env.alloc.print("GET {s}\r\n", .{url.path}) catch break;
        s.send.writeData(req) catch break;
        s.send.close();
        std.log.info("0-RTT: sent early request for {s} on stream {d}", .{ url.path, s.stream_id });
    }

    // Flush all 0-RTT data immediately — send enough packets to drain all stream data
    // so that the interop test sees maximum data in 0-RTT packets (not 1-RTT).
    _ = sendBurst(conn, link.sockfd, &link.remote_addr, link.addr_size, 20, false);
    return true;
}

/// Drives the handshake to completion; exits the process when it fails.
fn downloadAllHandshake(link: *Link, quick_mode: bool) void {
    const conn = link.conn;
    // Handshake phase — shorter timeout for multiconnect (many sequential connections)
    var handshake_complete = false;
    const handshake_start = sys.nanoTimestamp();
    const handshake_timeout_ns: i128 = if (quick_mode) MULTICONNECT_HANDSHAKE_TIMEOUT_S * std.time.ns_per_s else DEFAULT_TIMEOUT_S * std.time.ns_per_s;

    while (!handshake_complete and !conn.isClosed() and (sys.nanoTimestamp() - handshake_start) < handshake_timeout_ns) {
        downloadAllHandshakeFireTimers(conn);

        // Send packets (burst up to 10 to handle coalesced Initial+Handshake)
        var sent_any = sendBurst(conn, link.sockfd, &link.remote_addr, link.addr_size, 10, false);

        // Read response packets
        const received = drainRecv(link);
        if (received.saw_connected) handshake_complete = true;

        // Flush immediately after recv: when the TLS handshake completes during recv(),
        // the Handshake Finished needs to be sent right away (before the loop exits or
        // the server's mini-connection times out under amplification limit scenarios).
        if (received.any) {
            if (sendBurst(conn, link.sockfd, &link.remote_addr, link.addr_size, 10, false)) {
                sent_any = true;
            }
        }

        // Only sleep when idle (nothing to send or receive)
        if (!sent_any and !received.any) sys.sleepNs(1 * std.time.ns_per_ms);
    }

    if (!handshake_complete) {
        const elapsed_ms = @divTrunc(sys.nanoTimestamp() - handshake_start, std.time.ns_per_ms);
        std.log.err("handshake failed after {d}ms", .{elapsed_ms});
        std.process.exit(1);
    }

    std.log.info("handshake complete", .{});
}

fn downloadAllHandshakeFireTimers(conn: *connection.Connection) void {
    // Fire ALL expired PTO timers (multiple spaces may expire simultaneously)
    var ti: u32 = 0;
    while (ti < 8) : (ti += 1) {
        conn.onTimeout() catch {}; // retried on the next pass
        if (conn.state == .terminated or conn.state == .closing) break;
        const next = conn.nextTimeoutNs();
        if (next == null) break;
        const now_check: i64 = sys.nanoTimestamp();
        if (next.? > now_check) break;
    }
}

fn downloadAllAwaitTicket(link: *Link) void {
    const conn = link.conn;
    var ticket_iter: u32 = 0;
    while (conn.session_ticket == null and ticket_iter < 200) : (ticket_iter += 1) {
        sys.sleepNs(5 * std.time.ns_per_ms);
        conn.onTimeout() catch {}; // retried on the next pass
        _ = drainRecv(link);
        sendOne(link, false);
    }
}

fn downloadAllClose(link: *Link, skip_drain: bool) void {
    const conn = link.conn;
    // Close connection
    conn.close(0, "done");
    sendOne(link, false);
    if (skip_drain) return;

    // Drain — brief drain to send CONNECTION_CLOSE, don't wait for full 3×PTO
    var drain_iter: u32 = 0;
    while (!conn.isClosed() and drain_iter < 3) : (drain_iter += 1) {
        sys.sleepNs(5 * std.time.ns_per_ms);
        conn.onTimeout() catch break;
        _ = drainRecv(link);
        sendOne(link, false);
    }
}

/// Response bodies being collected, keyed by request stream.
const Downloads = struct {
    alloc: std.mem.Allocator,
    dir: []const u8,
    /// How many responses the caller is waiting for.
    total: usize,
    bodies: std.AutoHashMap(u64, std.ArrayList(u8)),
    /// Stream ID to URL path mapping
    paths: std.AutoHashMap(u64, []const u8),
    completed: usize = 0,
    bytes_received: u64 = 0,

    fn init(alloc: std.mem.Allocator, dir: []const u8, total: usize) Downloads {
        return .{
            .alloc = alloc,
            .dir = dir,
            .total = total,
            .bodies = std.AutoHashMap(u64, std.ArrayList(u8)).init(alloc),
            .paths = std.AutoHashMap(u64, []const u8).init(alloc),
        };
    }

    fn deinit(self: *Downloads) void {
        var it = self.bodies.iterator();
        while (it.next()) |entry| {
            entry.value_ptr.deinit(self.alloc);
        }
        self.bodies.deinit();
        self.paths.deinit();
    }

    fn track(self: *Downloads, stream_id: u64, path: []const u8) !void {
        try self.bodies.put(stream_id, .empty);
        try self.paths.put(stream_id, path);
    }

    /// Counts the stream as done and writes its body to the download directory.
    fn finish(self: *Downloads, proto: []const u8, stream_id: u64) void {
        self.completed += 1;
        std.log.info("{s}: stream {d} finished ({d}/{d})", .{
            proto, stream_id, self.completed, self.total,
        });
        // Save file
        const path = self.paths.get(stream_id) orelse return;
        const buf = self.bodies.get(stream_id) orelse return;
        saveFile(self.dir, basename(path), buf.items) catch |err| {
            std.log.err("failed to save {s}: {any}", .{ path, err });
        };
    }
};

/// Received bytes before a forced key update or migration: not too early, so
/// in-flight old-key packets don't confuse tshark's QUIC decryption.
const MID_TRANSFER_BYTES: u64 = 100 * 1024;

fn downloadH0(
    env: *const RunEnv,
    link: *const Link,
    urls: []const ParsedUrl,
    opts: ConnOptions,
    requests_already_sent: bool,
) !void {
    var h0c = h0.H0Connection.init(env.alloc, link.conn, false);
    defer h0c.deinit();

    // Track downloads: stream_id -> file data accumulator
    var dl = Downloads.init(env.alloc, env.download_dir, urls.len);
    defer dl.deinit();

    // Track how many URLs have been opened as streams
    var next_url_idx: usize = 0;
    if (requests_already_sent) {
        try downloadH0TrackEarly(&dl, urls);
        next_url_idx = urls.len;
    } else {
        try downloadH0OpenStreams(&h0c, &dl, urls, &next_url_idx);
    }

    // Flush
    _ = sendBurst(link.conn, link.sockfd, &link.remote_addr, link.addr_size, 10, true);

    downloadH0Receive(link, &h0c, &dl, urls, opts, &next_url_idx);

    if (dl.completed < urls.len) {
        std.log.warn("H0: download timeout, completed {d}/{d}", .{ dl.completed, urls.len });
        // The runner checks the files too, but an exit of 0 here hid the failure.
        return error.DownloadIncomplete;
    }
}

/// Runs the connection until every response is in, it dies, or time runs out.
fn downloadH0Receive(
    link: *const Link,
    h0c: *h0.H0Connection,
    dl: *Downloads,
    urls: []const ParsedUrl,
    opts: ConnOptions,
    next_url_idx: *usize,
) void {
    const conn = link.conn;
    var sockfd = link.sockfd;
    var migrated_sockfd: ?posix.fd_t = null;
    defer if (migrated_sockfd) |fd| sys.close(fd);

    // Read responses — shorter timeout for multiconnect (many sequential connections)
    var key_update_done = false;
    var migration_done = false;
    var h0_last_progress: u64 = 0;
    const download_start = sys.nanoTimestamp();
    const download_timeout_ns: i128 = if (opts.skip_ticket_and_drain) MULTICONNECT_DOWNLOAD_TIMEOUT_S * std.time.ns_per_s else DEFAULT_TIMEOUT_S * std.time.ns_per_s;

    while (dl.completed < urls.len and (sys.nanoTimestamp() - download_start) < download_timeout_ns) {
        // Exit early if connection is dead
        if (conn.isClosed() or conn.isDraining()) {
            std.log.warn("H0: connection terminated during download, completed {d}/{d}", .{ dl.completed, urls.len });
            break;
        }

        // Try to open more streams as the limit increases (MAX_STREAMS from server)
        downloadH0OpenStreams(h0c, dl, urls, next_url_idx) catch {}; // retried on the next pass

        if (recvBatch(conn, sockfd, link.local_addr) == 0) sys.sleepNs(1 * std.time.ns_per_ms);

        // Connection migration: rebind to a new port after receiving some data
        if (opts.do_migration and !migration_done and dl.bytes_received > MID_TRANSFER_BYTES) {
            if (downloadH0Migrate(conn)) |nfd| {
                migrated_sockfd = nfd;
                sockfd = nfd;
                migration_done = true;
                std.log.info("connection migration: rebound to new socket", .{});
            }
        }

        if (opts.force_key_update and !key_update_done and dl.bytes_received > MID_TRANSFER_BYTES) {
            key_update_done = forceKeyUpdate(conn, dl.bytes_received);
        }

        // Fire PTO timer for loss detection and retransmission
        conn.onTimeout() catch {}; // retried on the next pass

        // Burst send ACKs + any queued data (including retransmissions)
        _ = sendBurst(conn, sockfd, &link.remote_addr, link.addr_size, 10, false);

        // Log progress periodically
        if (dl.bytes_received > h0_last_progress + 1_000_000) {
            std.log.info("H0 download progress: {d} bytes received, {d}/{d} complete", .{ dl.bytes_received, dl.completed, urls.len });
            h0_last_progress = dl.bytes_received;
        }

        downloadH0PollEvents(h0c, dl);
    }
}

fn downloadH0TrackEarly(dl: *Downloads, urls: []const ParsedUrl) !void {
    // 0-RTT: streams were already opened before handshake; register them for tracking
    for (urls, 0..) |url, idx| {
        const stream_id: u64 = @intCast(idx * 4); // client bidi stream IDs: 0, 4, 8, ...
        try dl.track(stream_id, url.path);
        std.log.info("H0: tracking 0-RTT stream {d} for {s}", .{ stream_id, url.path });
    }
}

/// Requests URLs from `next_url_idx` on, stopping at the server's stream limit.
fn downloadH0OpenStreams(
    h0c: *h0.H0Connection,
    dl: *Downloads,
    urls: []const ParsedUrl,
    next_url_idx: *usize,
) !void {
    assert(next_url_idx.* <= urls.len);
    while (next_url_idx.* < urls.len) {
        const url = urls[next_url_idx.*];
        const stream_id = h0c.sendRequest(url.path) catch break; // break on limit
        try dl.track(stream_id, url.path);
        next_url_idx.* += 1;
    }
}

/// Moves the connection to a new local socket; null when it could not.
fn downloadH0Migrate(conn: *connection.Connection) ?posix.fd_t {
    // Switch DCID before migrating (RFC 9000 §9.5)
    if (!conn.initiateClientMigration()) return null;
    // Create a new socket bound to a different port
    const nfd = sys.udpSocket(posix.AF.INET6, .{}) catch return null;
    const new_local = net.Address.parseIp6("::", 0) catch unreachable; // a literal always parses
    sys.bind(nfd, &new_local.any, new_local.getOsSockLen()) catch {
        sys.close(nfd);
    };
    ecn_socket.enableEcnRecv(nfd) catch {}; // ECN is optional
    return nfd;
}

fn downloadH0PollEvents(h0c: *h0.H0Connection, dl: *Downloads) void {
    // Poll H0 events
    while (h0c.poll() catch null) |event| {
        switch (event) {
            .data => |d| {
                if (dl.bodies.getPtr(d.stream_id)) |buf| {
                    // a short file fails the runner's comparison
                    buf.appendSlice(dl.alloc, d.data) catch {};
                    dl.bytes_received += d.data.len;
                }
            },
            .finished => |stream_id| dl.finish("H0", stream_id),
            .request => {},
        }
    }
}

fn downloadH3(
    env: *const RunEnv,
    link: *const Link,
    urls: []const ParsedUrl,
    force_key_update: bool,
) !void {
    const conn = link.conn;
    var h3c = h3.H3Connection.init(env.alloc, conn, false);
    defer h3c.deinit();
    try h3c.initConnection();

    // Track downloads
    var dl = Downloads.init(env.alloc, env.download_dir, urls.len);
    defer dl.deinit();

    // Send all requests
    for (urls) |url| {
        const req_headers = [_]qpack.Header{
            .{ .name = ":method", .value = "GET" },
            .{ .name = ":scheme", .value = "https" },
            .{ .name = ":authority", .value = url.host },
            .{ .name = ":path", .value = url.path },
        };
        const stream_id = h3c.sendRequest(&req_headers, null) catch |err| {
            std.log.err("H3: sendRequest error for {s}: {any}", .{ url.path, err });
            continue;
        };
        try dl.track(stream_id, url.path);
        std.log.info("H3: requested {s} on stream {d}", .{ url.path, stream_id });
    }

    // Flush
    _ = sendBurst(conn, link.sockfd, &link.remote_addr, link.addr_size, 10, true);

    // Read responses — use time-based timeout (60s)
    var key_update_done = false;
    const h3_download_start = sys.nanoTimestamp();
    const h3_download_timeout_ns: i128 = 120 * std.time.ns_per_s;

    while (dl.completed < urls.len and (sys.nanoTimestamp() - h3_download_start) < h3_download_timeout_ns) {
        // Exit early if connection is dead
        if (conn.isClosed() or conn.isDraining()) {
            std.log.warn("H3: connection terminated during download, completed {d}/{d}", .{ dl.completed, urls.len });
            break;
        }

        if (recvBatch(conn, link.sockfd, link.local_addr) == 0) sys.sleepNs(1 * std.time.ns_per_ms);

        if (force_key_update and !key_update_done and dl.bytes_received > MID_TRANSFER_BYTES) {
            key_update_done = forceKeyUpdate(conn, dl.bytes_received);
        }

        // Fire PTO timer for loss detection and retransmission
        conn.onTimeout() catch {}; // retried on the next pass

        // Burst send ACKs + any queued data (including retransmissions)
        _ = sendBurst(conn, link.sockfd, &link.remote_addr, link.addr_size, 10, false);

        downloadH3PollEvents(&h3c, &dl);
    }
    if (dl.completed < urls.len) return error.DownloadIncomplete;
}

fn downloadH3PollEvents(h3c: *h3.H3Connection, dl: *Downloads) void {
    // Poll H3 events
    while (h3c.poll() catch null) |event| {
        switch (event) {
            .data => |d| {
                if (dl.bodies.getPtr(d.stream_id)) |dl_buf| {
                    var body_buf: [8192]u8 = undefined;
                    var remaining = d.len;
                    while (remaining > 0) {
                        const n = h3c.recvBody(&body_buf);
                        if (n == 0) break;
                        // a short file fails the runner's comparison
                        dl_buf.appendSlice(dl.alloc, body_buf[0..n]) catch {};
                        dl.bytes_received += n;
                        remaining -= n;
                    }
                }
            },
            .finished => |stream_id| dl.finish("H3", stream_id),
            .headers => |hdr| {
                std.log.info("H3: response headers on stream {d}", .{hdr.stream_id});
            },
            .settings, .goaway, .connect_request, .shutdown_complete, .request_cancelled, .writable => {},
        }
    }
}

/// Forces a key update for the interop test; returns whether it started.
fn forceKeyUpdate(conn: *connection.Connection, bytes_received: u64) bool {
    if (!conn.initiateKeyUpdate()) return false;
    std.log.info("key update: forced for interop test after {d} bytes", .{bytes_received});
    return true;
}

/// Sends up to `max` datagrams and returns whether the connection produced
/// any. A failed sendto counts as a lost packet unless `stop_on_error`.
fn sendBurst(
    conn: *connection.Connection,
    sockfd: posix.fd_t,
    remote_addr: *const posix.sockaddr.storage,
    addr_size: posix.socklen_t,
    max: u32,
    stop_on_error: bool,
) bool {
    var out: [MAX_DATAGRAM_SIZE]u8 = undefined;
    var sent_any = false;
    var count: u32 = 0;
    while (count < max) : (count += 1) {
        const n = conn.send(&out) catch break;
        if (n == 0) break;
        assert(n <= out.len);
        ecn_socket.setEcnMark(sockfd, conn.getEcnMark()) catch {}; // ECN is optional
        if (sys.sendto(sockfd, out[0..n], 0, @ptrCast(remote_addr), addr_size)) |_| {} else |_| {
            if (stop_on_error) break;
        }
        sent_any = true;
    }
    return sent_any;
}

/// Sends at most one datagram; a send error counts as nothing to send.
fn sendOne(link: *const Link, mark_ecn: bool) void {
    var out: [MAX_DATAGRAM_SIZE]u8 = undefined;
    const n = link.conn.send(&out) catch 0;
    if (n == 0) return;
    assert(n <= out.len);
    // ECN is optional
    if (mark_ecn) ecn_socket.setEcnMark(link.sockfd, link.conn.getEcnMark()) catch {};
    // a failed sendto is a lost packet
    _ = sys.sendto(link.sockfd, out[0..n], 0, @ptrCast(&link.remote_addr), link.addr_size) catch {};
}

/// Feeds up to 100 waiting datagrams to the connection; returns how many.
fn recvBatch(conn: *connection.Connection, sockfd: posix.fd_t, local_addr: net.Address) u32 {
    var packets_received: u32 = 0;
    while (packets_received < 100) {
        var bytes: [MAX_DATAGRAM_SIZE]u8 = undefined;
        const recv_result = ecn_socket.recvmsgEcn(sockfd, &bytes) catch break;
        packets_received += 1;
        conn.handleDatagram(bytes[0..recv_result.bytes_read], .{
            .to = connection.sockaddrToStorage(&local_addr.any),
            .from = recv_result.from_addr,
            .ecn = recv_result.ecn,
            .datagram_size = recv_result.bytes_read,
        });
    }
    return packets_received;
}

fn saveFile(dir: []const u8, filename: []const u8, data: []const u8) !void {
    var path_buf: [4096]u8 = undefined;
    var pos: usize = 0;
    @memcpy(path_buf[pos..][0..dir.len], dir);
    pos += dir.len;
    if (dir.len > 0 and dir[dir.len - 1] != '/') {
        path_buf[pos] = '/';
        pos += 1;
    }
    @memcpy(path_buf[pos..][0..filename.len], filename);
    pos += filename.len;

    const path = path_buf[0..pos];
    const file = try sys.createFile(path);
    defer file.close();
    try file.writeAll(data);
    std.log.info("saved {s} ({d} bytes)", .{ path, data.len });
}

const Received = struct {
    any: bool = false,
    /// The connection was `.connected` after some datagram of the batch.
    saw_connected: bool = false,
};

/// Feeds every waiting datagram to the connection and follows the peer's
/// address; ends when the socket has nothing more.
fn drainRecv(link: *Link) Received {
    const conn = link.conn;
    var received: Received = .{};
    var bytes: [8192]u8 = undefined;
    while (ecn_socket.recvmsgEcn(link.sockfd, &bytes)) |recv_result| {
        received.any = true;
        link.remote_addr = recv_result.from_addr;
        link.addr_size = recv_result.addr_len;
        conn.handleDatagram(bytes[0..recv_result.bytes_read], .{
            .to = connection.sockaddrToStorage(&link.local_addr.any),
            .from = recv_result.from_addr,
            .ecn = recv_result.ecn,
            .datagram_size = recv_result.bytes_read,
        });
        if (conn.state == .connected) received.saw_connected = true;
    } else |_| {}
    return received;
}

const mapV4ToV6 = ecn_socket.mapV4ToV6;
