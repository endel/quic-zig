// WebTransport Interop Runner - Client Endpoint
//
// Reads environment variables set by the interop runner:
//   TESTCASE          - handshake, transfer, transfer-unidirectional-receive,
//                       transfer-bidirectional-receive, transfer-datagram-receive
//   SSLKEYLOGFILE     - optional path to write TLS key log
//   QLOGDIR           - optional path to write qlog files
//   PROTOCOLS         - space-separated sub-protocols for negotiation
//   REQUESTS          - space-separated URLs (passed as CLI args)
//
// Certs at /certs/cert.pem and /certs/priv.key.
// Client files at /www/. Downloads saved to /downloads/.
// Connects to server4:443.

const std = @import("std");
const posix = std.posix;
const net = @import("quic").sockaddr;
const mem = std.mem;
const assert = std.debug.assert;

const lib = @import("quic");
const io_compat = lib.io_compat;
const sys = lib.sys;
const connection = lib.connection;
const quic_crypto = lib.crypto;
const tls13 = lib.tls13;
const ecn_socket = lib.ecn_socket;
const h3 = lib.h3;
const qpack = lib.qpack;
const webtransport = lib.webtransport;

const MAX_DATAGRAM_SIZE: usize = 1500;

comptime {
    assert(MAX_DATAGRAM_SIZE >= 1200); // an Initial datagram is padded to 1200 bytes
}
const MAX_FILE_SIZE: usize = 4 * 1024 * 1024;
const TIMEOUT_NS: i128 = 120 * std.time.ns_per_s;

const TestCase = enum {
    handshake,
    transfer,
    transfer_unidirectional_receive,
    transfer_bidirectional_receive,
    transfer_datagram_receive,
    unsupported,
};

fn parseTestCase(name: []const u8) TestCase {
    if (mem.eql(u8, name, "handshake")) return .handshake;
    if (mem.eql(u8, name, "transfer")) return .transfer;
    if (mem.eql(u8, name, "transfer-unidirectional-receive")) return .transfer_unidirectional_receive;
    if (mem.eql(u8, name, "transfer-bidirectional-receive")) return .transfer_bidirectional_receive;
    if (mem.eql(u8, name, "transfer-datagram-receive")) return .transfer_datagram_receive;
    return .unsupported;
}

const ParsedUrl = struct {
    host: []const u8,
    port: u16,
    path: []const u8,
};

fn parseUrl(url: []const u8) ?ParsedUrl {
    var rest = url;
    if (mem.startsWith(u8, rest, "https://")) {
        rest = rest[8..];
    } else if (mem.startsWith(u8, rest, "http://")) {
        rest = rest[7..];
    }
    const path_start = mem.indexOf(u8, rest, "/") orelse rest.len;
    const host_port = rest[0..path_start];
    const path = if (path_start < rest.len) rest[path_start..] else "/";
    if (mem.indexOf(u8, host_port, ":")) |colon| {
        const port = std.fmt.parseInt(u16, host_port[colon + 1 ..], 10) catch 443;
        return .{ .host = host_port[0..colon], .port = port, .path = path };
    }
    return .{ .host = host_port, .port = 443, .path = path };
}

/// Group requests by endpoint (first path component).
/// Returns a list of (endpoint_path, [filenames]) tuples.
const EndpointGroup = struct {
    endpoint: []const u8, // e.g. "/webtransport1"
    files: std.ArrayList([]const u8), // e.g. ["file1.txt", "file2.txt"]
};

fn groupByEndpoint(alloc: std.mem.Allocator, urls: []const ParsedUrl) !std.ArrayList(EndpointGroup) {
    var groups: std.ArrayList(EndpointGroup) = .empty;
    for (urls) |url| {
        // path = "/endpoint/file.txt" or "/endpoint/" or "/endpoint"
        var path = url.path;
        // strip leading slash
        if (path.len > 0 and path[0] == '/') path = path[1..];
        // split into endpoint and filename
        const slash_pos = mem.indexOf(u8, path, "/");
        const endpoint_name = if (slash_pos) |sp| path[0..sp] else path;
        const filename = if (slash_pos) |sp| (if (sp + 1 < path.len) path[sp + 1 ..] else "") else "";

        // Build endpoint path as "/endpoint_name"
        var ep_buf: [256]u8 = undefined;
        ep_buf[0] = '/';
        @memcpy(ep_buf[1..][0..endpoint_name.len], endpoint_name);
        const ep_path = try alloc.dupe(u8, ep_buf[0 .. 1 + endpoint_name.len]);

        // Find existing group or create new one
        var found = false;
        for (groups.items) |*g| {
            if (mem.eql(u8, g.endpoint, ep_path)) {
                if (filename.len > 0) {
                    try g.files.append(alloc, filename);
                }
                found = true;
                break;
            }
        }
        if (!found) {
            var g = EndpointGroup{
                .endpoint = ep_path,
                .files = .empty,
            };
            if (filename.len > 0) {
                try g.files.append(alloc, filename);
            }
            try groups.append(alloc, g);
        }
    }
    return groups;
}

/// Per-session state for tracking pending operations.
const SessionState = struct {
    session_id: u64,
    endpoint: []const u8,
    files: []const []const u8,
    session_ready: bool = false,
    requests_sent: bool = false,
    // For transfer (responder) mode: track incoming GETs and pending responses
    bidi_bufs: std.AutoHashMap(u64, std.ArrayList(u8)),
    uni_bufs: std.AutoHashMap(u64, std.ArrayList(u8)),
    // Receive mode: track files by stream id
    pending_gets: std.AutoHashMap(u64, []const u8),
    // Deferred datagram replies (for pacing — avoid burst-sending all at once)
    pending_dgram_replies: std.ArrayList([]const u8),
    files_completed: usize = 0,
    files_expected: usize = 0,
    // Track drip-feed progress for datagram GET requests
    dgram_get_offset: usize = 0,
    // Timestamp of last GET datagram sent (for 20ms pacing like Go interop)
    last_dgram_get_time: i128 = 0,

    fn init(alloc: std.mem.Allocator, session_id: u64, endpoint: []const u8, files: []const []const u8) SessionState {
        return .{
            .session_id = session_id,
            .endpoint = endpoint,
            .files = files,
            .bidi_bufs = std.AutoHashMap(u64, std.ArrayList(u8)).init(alloc),
            .uni_bufs = std.AutoHashMap(u64, std.ArrayList(u8)).init(alloc),
            .pending_gets = std.AutoHashMap(u64, []const u8).init(alloc),
            .pending_dgram_replies = .empty,
        };
    }

    fn deinit(self: *SessionState, alloc: std.mem.Allocator) void {
        {
            var it = self.bidi_bufs.iterator();
            while (it.next()) |entry| entry.value_ptr.deinit(alloc);
            self.bidi_bufs.deinit();
        }
        {
            var it = self.uni_bufs.iterator();
            while (it.next()) |entry| entry.value_ptr.deinit(alloc);
            self.uni_bufs.deinit();
        }
        self.pending_gets.deinit();
    }
};

/// What `main` read from the environment and the command line.
const Options = struct {
    testcase: TestCase,
    qlog_dir: ?[]const u8,
    keylog_file: ?sys.File,
    host: []const u8,
    port: u16,
    groups: []const EndpointGroup,
    /// Sub-protocols to offer, from PROTOCOLS.
    protocols: []const []const u8,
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
    const protocols_str = sys.getenv("PROTOCOLS") orelse "";

    std.log.info("interop wt client: testcase={s}", .{testcase_str});

    if (testcase == .unsupported) {
        std.log.err("unsupported test case: {s}", .{testcase_str});
        std.process.exit(127);
    }

    // Parse client protocols
    var client_protocols: std.ArrayList([]const u8) = .empty;
    {
        var it = mem.splitScalar(u8, protocols_str, ' ');
        while (it.next()) |p| {
            if (p.len > 0) try client_protocols.append(alloc, p);
        }
    }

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

    // Group URLs by endpoint
    const groups = try groupByEndpoint(alloc, urls.items);
    std.log.info("parsed {d} endpoint group(s) from {d} URL(s)", .{ groups.items.len, urls.items.len });

    // Open SSLKEYLOGFILE if requested
    const keylog_file: ?sys.File = if (sslkeylogfile_path) |path|
        sys.createFile(path) catch null // the key log is optional
    else
        null;
    defer if (keylog_file) |f| f.close();

    try mainConnect(alloc, .{
        .testcase = testcase,
        .qlog_dir = qlog_dir,
        .keylog_file = keylog_file,
        .host = urls.items[0].host,
        .port = urls.items[0].port,
        .groups = groups.items,
        .protocols = client_protocols.items,
    });
}

/// Connects to the server and runs the test case; exits the process with its
/// result.
fn mainConnect(alloc: std.mem.Allocator, opts: Options) !void {
    // Resolve server address (numeric IP fast path + getaddrinfo fallback).
    const host = opts.host;
    const port = opts.port;
    const resolved_storage = blk: {
        if (net.Address.parseIp(host, port)) |a| {
            break :blk connection.sockaddrToStorage(&a.any);
        } else |_| {}
        break :blk sys.resolveHost(host, port) catch |err| {
            std.log.err("failed to resolve {s}:{d}: {any}", .{ host, port, err });
            return err;
        };
    };

    // Create dual-stack UDP socket
    const sockfd = try sys.udpSocket(posix.AF.INET6, .{});
    defer sys.close(sockfd);
    const local_addr = try net.Address.parseIp6("::", 0);
    try sys.bind(sockfd, &local_addr.any, local_addr.getOsSockLen());
    ecn_socket.enableEcnRecv(sockfd) catch {}; // ECN is optional

    // Build TLS config (h3 ALPN for WebTransport)
    const alpn = try alloc.alloc([]const u8, 1);
    alpn[0] = "h3";

    const tls_config: tls13.TlsConfig = .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = alpn,
        .server_name = host,
        .skip_cert_verify = true,
        .keylog_file = opts.keylog_file,
    };

    var conn = try connection.connect(alloc, host, .{
        .qlog_dir = opts.qlog_dir,
        .max_datagram_frame_size = 1452,
        .initial_max_stream_data_uni = 4_194_304,
        .initial_max_stream_data_bidi_local = 4_194_304,
        .initial_max_stream_data_bidi_remote = 4_194_304,
        .datagram_queue_capacity = 256,
    }, tls_config, null);
    defer conn.deinit();

    var link: Link = .{
        .conn = &conn,
        .sockfd = sockfd,
        .local_addr = local_addr,
        .remote_addr = resolved_storage,
        .addr_size = 0,
    };
    ecn_socket.mapV4ToV6(&link.remote_addr);
    link.addr_size = connection.sockaddrLen(&link.remote_addr);

    mainHandshake(&link);

    // Flush post-handshake
    burstSend(&link, 10);

    // Sync remote_addr from active path
    link.remote_addr = conn.peerAddress().*;
    ecn_socket.mapV4ToV6(&link.remote_addr);
    link.addr_size = connection.sockaddrLen(&link.remote_addr);

    try mainRunSessions(alloc, &link, opts);
}

/// Drives the QUIC handshake to completion; exits the process when it fails.
fn mainHandshake(link: *Link) void {
    const conn = link.conn;
    // ---- Handshake phase ----
    var handshake_complete = false;
    const handshake_start = sys.nanoTimestamp();
    while (!handshake_complete and (sys.nanoTimestamp() - handshake_start) < TIMEOUT_NS) {
        conn.onTimeout() catch {}; // retried on the next pass
        burstSend(link, 10);
        const received = drainRecv(link);
        if (received.saw_connected) handshake_complete = true;
        if (received.any) burstSend(link, 10);
        if (!received.any) sys.sleepNs(1 * std.time.ns_per_ms);
    }

    if (!handshake_complete) {
        std.log.err("handshake failed", .{});
        std.process.exit(1);
    }
    std.log.info("QUIC handshake complete", .{});
}

/// Opens one WebTransport session per endpoint group and runs the test case
/// on them. Exits the process: 0 when the test completed, 1 on timeout.
fn mainRunSessions(alloc: std.mem.Allocator, link: *Link, opts: Options) !void {
    const conn = link.conn;
    // ---- Initialize H3 + WT ----
    var h3c = h3.H3Connection.init(alloc, conn, false);
    defer h3c.deinit();
    h3c.local_settings.enable_connect_protocol = true;
    h3c.local_settings.h3_datagram = true;
    h3c.local_settings.enable_webtransport = true;
    h3c.local_settings.webtransport_max_sessions = 1;
    try h3c.initConnection();

    var wt = webtransport.WebTransportConnection.init(alloc, &h3c, conn, false);
    defer wt.deinit();

    // Flush H3 control streams
    burstSend(link, 100);

    // Wait for server's SETTINGS before opening sessions (need to know if WT is enabled)
    {
        const settings_start = sys.nanoTimestamp();
        while (!h3c.peer_settings_received and (sys.nanoTimestamp() - settings_start) < 10 * std.time.ns_per_s) {
            _ = drainRecv(link);
            conn.onTimeout() catch {}; // retried on the next pass
            _ = wt.poll() catch {}; // no session is open yet, so no event matters
            burstSend(link, 100);
            sys.sleepNs(1 * std.time.ns_per_ms);
        }
        if (!h3c.peer_settings_received) {
            std.log.warn("did not receive server SETTINGS, proceeding anyway", .{});
        }
    }

    // ---- Open WT sessions per endpoint group ----
    var session_states: std.ArrayList(SessionState) = .empty;
    defer {
        for (session_states.items) |*s| s.deinit(alloc);
        session_states.deinit(alloc);
    }
    try mainOpenSessions(alloc, &wt, opts, &session_states);

    burstSend(link, 100);

    if (mainEventLoop(alloc, link, &wt, session_states.items, opts.testcase)) {
        // Final flush
        burstSend(link, 100);
        sys.sleepNs(100 * std.time.ns_per_ms);
        burstSend(link, 100);
        std.log.info("interop wt client: test complete", .{});
        std.process.exit(0);
    }

    std.log.err("interop wt client: timeout", .{});
    std.process.exit(1);
}

/// Formats `protocols` as an HTTP Structured Fields list of quoted strings
/// (RFC 8941). Empty when there are none; what does not fit `buf` is left out.
fn mainProtocolHeader(buf: *[1024]u8, protocols: []const []const u8) []const u8 {
    if (protocols.len == 0) return buf[0..0];
    var fbs = io_compat.fixedBufferStream(buf);
    for (protocols, 0..) |p, idx| {
        // a full buffer truncates the list
        if (idx > 0) fbs.writeAll(", ") catch {};
        fbs.writeByte('"') catch {};
        fbs.writeAll(p) catch {};
        fbs.writeByte('"') catch {};
    }
    assert(fbs.seek <= buf.len);
    return buf[0..fbs.seek];
}

fn mainOpenSessions(
    alloc: std.mem.Allocator,
    wt: *webtransport.WebTransportConnection,
    opts: Options,
    session_states: *std.ArrayList(SessionState),
) !void {
    for (opts.groups) |*group| {
        // Build protocol header if we have protocols to negotiate
        var proto_header_buf: [1024]u8 = undefined;
        const proto_header = mainProtocolHeader(&proto_header_buf, opts.protocols);

        const session_id = blk: {
            if (proto_header.len > 0) {
                const extra = [_]qpack.Header{
                    .{ .name = "wt-available-protocols", .value = proto_header },
                };
                break :blk wt.connectWithHeaders("server4:443", group.endpoint, &extra) catch |err| {
                    std.log.err("failed to connect WT session to {s}: {any}", .{ group.endpoint, err });
                    continue;
                };
            } else {
                break :blk wt.connect("server4:443", group.endpoint) catch |err| {
                    std.log.err("failed to connect WT session to {s}: {any}", .{ group.endpoint, err });
                    continue;
                };
            }
        };

        var ss = SessionState.init(alloc, session_id, group.endpoint, group.files.items);
        ss.files_expected = group.files.items.len;
        try session_states.append(alloc, ss);
        std.log.info("opened WT session {d} to {s} ({d} files)", .{ session_id, group.endpoint, group.files.items.len });
    }
}

/// Runs the sessions until the test case is done, the connection ends, or
/// time runs out. Returns whether the test case is done.
fn mainEventLoop(
    alloc: std.mem.Allocator,
    link: *const Link,
    wt: *webtransport.WebTransportConnection,
    sessions: []SessionState,
    testcase: TestCase,
) bool {
    const conn = link.conn;
    // ---- Main event loop ----
    const start_time = sys.nanoTimestamp();
    var done = false;
    // transfer mode (responder) runs until killed; receive modes have a timeout
    const has_timeout = (testcase != .transfer);

    while (!done and (!has_timeout or (sys.nanoTimestamp() - start_time) < TIMEOUT_NS)) {
        if (conn.isClosed() or conn.isDraining()) {
            std.log.warn("connection terminated", .{});
            break;
        }

        const packets_received = recvBatch(link);

        conn.onTimeout() catch {}; // retried on the next pass

        // Poll WT events and handle per-session logic
        for (sessions) |*ss| {
            done = pollWtEvents(alloc, wt, ss, testcase) or done;
        }

        // Drip-feed deferred datagram replies and pending GET requests
        for (sessions) |*ss| {
            sendPendingDgramReplies(alloc, wt, ss, conn);
            if (testcase == .transfer_datagram_receive) mainEventLoopDripGet(wt, ss);
        }

        // Burst send
        burstSend(link, 100);

        if (packets_received == 0) sys.sleepNs(200 * std.time.ns_per_us);
    }
    return done;
}

fn mainEventLoopDripGet(wt: *webtransport.WebTransportConnection, ss: *SessionState) void {
    // Continue drip-feeding GET requests for datagram-receive test
    // Pace at 20ms intervals (matching Go interop's time.Sleep(20ms))
    if (ss.dgram_get_offset >= ss.files.len or !ss.session_ready) return;

    const now_ns = sys.nanoTimestamp();
    const elapsed = now_ns - ss.last_dgram_get_time;
    if (elapsed < 20 * std.time.ns_per_ms) return;
    if (wt.isDatagramSendQueueFull()) return;

    var get_buf: [1024]u8 = undefined;
    const get_msg = std.fmt.bufPrint(&get_buf, "GET {s}", .{ss.files[ss.dgram_get_offset]}) catch return;
    wt.sendDatagram(ss.session_id, get_msg) catch return; // retried on the next pass
    ss.dgram_get_offset += 1;
    ss.last_dgram_get_time = now_ns;
}

/// Poll WT events and handle test-case-specific logic.
/// Returns true when the test is done.
fn pollWtEvents(
    alloc: std.mem.Allocator,
    wt: *webtransport.WebTransportConnection,
    state: *SessionState,
    testcase: TestCase,
) bool {
    // Session ready: initiate requests for receive-mode tests
    if (state.session_ready and !state.requests_sent) {
        state.requests_sent = true;
        pollWtEventsSendRequests(wt, state, testcase);
    }

    while (wt.poll() catch null) |event| {
        if (pollWtEventsHandle(alloc, wt, state, testcase, event)) return true;
    }

    // Check completion for receive-mode tests
    if (state.files_expected > 0 and state.files_completed >= state.files_expected) {
        std.log.info("all {d} files received", .{state.files_expected});
        return true;
    }

    return false;
}

fn pollWtEventsSendRequests(
    wt: *webtransport.WebTransportConnection,
    state: *SessionState,
    testcase: TestCase,
) void {
    assert(state.session_ready);
    switch (testcase) {
        .handshake => {
            // Already handled in session_ready event
        },
        .transfer_unidirectional_receive => {
            for (state.files) |filename| {
                const stream_id = wt.openUniStream(state.session_id, null) catch |err| {
                    std.log.err("failed to open uni stream: {any}", .{err});
                    continue;
                };
                var get_buf: [1024]u8 = undefined;
                const get_msg = std.fmt.bufPrint(&get_buf, "GET {s}", .{filename}) catch continue;
                wt.sendStreamData(stream_id, get_msg) catch |err| {
                    std.log.err("failed to send GET: {any}", .{err});
                    continue;
                };
                wt.closeStream(stream_id);
                std.log.info("sent GET {s} on uni stream {d}", .{ filename, stream_id });
            }
        },
        .transfer_bidirectional_receive => {
            for (state.files) |filename| {
                const stream_id = wt.openBidiStream(state.session_id, null) catch |err| {
                    std.log.err("failed to open bidi stream: {any}", .{err});
                    continue;
                };
                var get_buf: [1024]u8 = undefined;
                const get_msg = std.fmt.bufPrint(&get_buf, "GET {s}", .{filename}) catch continue;
                wt.sendStreamData(stream_id, get_msg) catch |err| {
                    std.log.err("failed to send GET: {any}", .{err});
                    continue;
                };
                wt.closeStream(stream_id);
                // Track this bidi stream for reading response
                // untracked on OOM: the response is dropped and the run times out
                state.bidi_bufs.put(stream_id, .empty) catch {};
                state.pending_gets.put(stream_id, filename) catch {};
                std.log.info("sent GET {s} on bidi stream {d}", .{ filename, stream_id });
            }
        },
        .transfer_datagram_receive => {
            // Send GET datagrams paced at 20ms intervals (matching Go interop).
            // Send first one immediately, rest via drip-feed loop.
            if (state.files.len > 0) {
                var get_buf: [1024]u8 = undefined;
                if (std.fmt.bufPrint(&get_buf, "GET {s}", .{state.files[0]})) |get_msg| {
                    wt.sendDatagram(state.session_id, get_msg) catch {};
                    state.dgram_get_offset = 1;
                    state.last_dgram_get_time = sys.nanoTimestamp();
                } else |_| {}
            }
        },
        .transfer => {
            // Responder mode: wait for server to send GETs
        },
        .unsupported => {},
    }
}

/// Handles one event; returns true when it ends the test.
fn pollWtEventsHandle(
    alloc: std.mem.Allocator,
    wt: *webtransport.WebTransportConnection,
    state: *SessionState,
    testcase: TestCase,
    event: webtransport.WtEvent,
) bool {
    switch (event) {
        .session_ready => |sr| {
            std.log.info("WT session {d} ready", .{sr.session_id});
            if (sr.session_id == state.session_id) {
                state.session_ready = true;
                if (testcase == .handshake) {
                    pollWtEventsSaveProtocol(sr.headers);
                    return true;
                }
            }
        },

        .session_rejected => |sr| {
            std.log.err("WT session {d} rejected: {s}", .{ sr.session_id, sr.status });
        },

        .bidi_stream => |bs| {
            std.log.info("WT bidi stream: session={d} stream={d}", .{ bs.session_id, bs.stream_id });
            state.bidi_bufs.put(bs.stream_id, .empty) catch {}; // untracked: its data is dropped
        },

        .uni_stream => |us| {
            std.log.info("WT uni stream: session={d} stream={d}", .{ us.session_id, us.stream_id });
            state.uni_bufs.put(us.stream_id, .empty) catch {}; // untracked: its data is dropped
        },

        .stream_data => |sd| {
            pollWtEventsStreamData(alloc, wt, state, testcase, sd.stream_id, sd.data, sd.fin);
        },

        .datagram => |dg| {
            // dg.data is borrowed until the next poll: not ours to free.
            handleDatagram(alloc, wt, state, testcase, dg.session_id, dg.data);
        },

        .connect_request, .request, .request_data, .request_end, .request_cancelled => {}, // server-side only
        .session_closed => |sc| {
            std.log.info("WT session {d} closed (code={d})", .{ sc.session_id, sc.error_code });
            // In transfer (responder) mode, exit when the peer closes the session
            if (testcase == .transfer) return true;
        },
        .session_draining => |sd| {
            std.log.info("WT session {d} draining", .{sd.session_id});
            if (testcase == .transfer) return true;
        },

        .stream_reset => |rst| {
            std.log.info("WT stream {d} reset by peer, code {d}", .{ rst.stream_id, rst.error_code });
        },

        .stream_stop_sending => |ss| {
            std.log.info("WT stream {d} STOP_SENDING from peer, code {d}", .{ ss.stream_id, ss.error_code });
        },
        .writable => {}, // never asked for: no notifyWritable here
    }
    return false;
}

fn pollWtEventsSaveProtocol(headers: []const qpack.Header) void {
    // For handshake test: extract negotiated protocol from response headers
    var negotiated: []const u8 = "";
    for (headers) |hdr| {
        if (mem.eql(u8, hdr.name, "wt-protocol") or mem.eql(u8, hdr.name, "sec-webtransport-protocol")) {
            // Strip quotes from HTTP Structured Fields format
            negotiated = mem.trim(u8, hdr.value, "\"");
            break;
        }
    }
    saveFile("/downloads", "negotiated_protocol.txt", negotiated) catch |err| {
        std.log.err("failed to save negotiated_protocol.txt: {any}", .{err});
    };
    std.log.info("handshake: negotiated protocol = '{s}'", .{negotiated});
}

/// Buffers a stream's data and, on FIN, hands the whole of it to the test case.
/// Takes ownership of `data`.
fn pollWtEventsStreamData(
    alloc: std.mem.Allocator,
    wt: *webtransport.WebTransportConnection,
    state: *SessionState,
    testcase: TestCase,
    stream_id: u64,
    data: []const u8,
    fin: bool,
) void {
    // a short file fails the runner's comparison
    if (state.bidi_bufs.getPtr(stream_id)) |buf| {
        buf.appendSlice(alloc, data) catch {};
    } else if (state.uni_bufs.getPtr(stream_id)) |buf| {
        buf.appendSlice(alloc, data) catch {};
    }
    if (data.len > 0) alloc.free(data);
    if (!fin) return;

    if (state.bidi_bufs.get(stream_id)) |buf| {
        handleBidiStreamComplete(alloc, wt, state, testcase, stream_id, buf.items);
        if (state.bidi_bufs.getPtr(stream_id)) |buf_ptr| {
            buf_ptr.deinit(alloc);
            _ = state.bidi_bufs.remove(stream_id);
        }
    } else if (state.uni_bufs.get(stream_id)) |buf| {
        handleUniStreamComplete(alloc, wt, state, testcase, stream_id, buf.items);
        if (state.uni_bufs.getPtr(stream_id)) |buf_ptr| {
            buf_ptr.deinit(alloc);
            _ = state.uni_bufs.remove(stream_id);
        }
    }
}

/// Check for streams that have received FIN and process accumulated data.
/// Handle a completed bidi stream.
fn handleBidiStreamComplete(
    alloc: std.mem.Allocator,
    wt: *webtransport.WebTransportConnection,
    state: *SessionState,
    testcase: TestCase,
    stream_id: u64,
    data: []const u8,
) void {
    switch (testcase) {
        .transfer_bidirectional_receive => {
            // Server sent file contents back on same bidi stream
            if (state.pending_gets.get(stream_id)) |filename| {
                // Build save path: endpoint/filename (strip leading /)
                var ep = state.endpoint;
                if (ep.len > 0 and ep[0] == '/') ep = ep[1..];
                var path_buf: [1024]u8 = undefined;
                const save_path = std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ ep, filename }) catch return;
                saveFile("/downloads", save_path, data) catch |err| {
                    std.log.err("failed to save {s}: {any}", .{ save_path, err });
                };
                state.files_completed += 1;
                std.log.info("bidi-recv: saved {s} ({d}/{d})", .{ save_path, state.files_completed, state.files_expected });
            }
        },
        .transfer => {
            // Responder: server sent "GET filename" on bidi stream, we respond with file contents
            if (mem.startsWith(u8, data, "GET ")) {
                const filename = mem.trim(u8, data[4..], " \r\n");
                std.log.info("transfer bidi: GET {s} on stream {d}", .{ filename, stream_id });
                // Build www path: endpoint/filename
                var ep = state.endpoint;
                if (ep.len > 0 and ep[0] == '/') ep = ep[1..];
                const file_data = readFileFromWww(alloc, "/www", ep, filename) catch |err| {
                    std.log.err("transfer bidi: file not found: {s}: {any}", .{ filename, err });
                    return;
                };
                defer alloc.free(file_data);
                wt.sendStreamData(stream_id, file_data) catch |err| {
                    std.log.err("transfer bidi: send error: {any}", .{err});
                };
                wt.closeStream(stream_id);
            }
        },
        else => {},
    }
}

/// Handle a completed uni stream.
fn handleUniStreamComplete(
    alloc: std.mem.Allocator,
    wt: *webtransport.WebTransportConnection,
    state: *SessionState,
    testcase: TestCase,
    stream_id: u64,
    data: []const u8,
) void {
    _ = stream_id;
    switch (testcase) {
        .transfer_unidirectional_receive => {
            // Server sent "PUSH filename\n" + file contents on a new uni stream
            if (mem.startsWith(u8, data, "PUSH ")) {
                const newline_pos = mem.indexOf(u8, data, "\n") orelse return;
                const filename = mem.trim(u8, data[5..newline_pos], " \r");
                const file_data = data[newline_pos + 1 ..];
                // Build save path: endpoint/filename
                var ep = state.endpoint;
                if (ep.len > 0 and ep[0] == '/') ep = ep[1..];
                var path_buf: [1024]u8 = undefined;
                const save_path = std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ ep, filename }) catch return;
                saveFile("/downloads", save_path, file_data) catch |err| {
                    std.log.err("failed to save {s}: {any}", .{ save_path, err });
                    return;
                };
                state.files_completed += 1;
                std.log.info("uni-recv: saved {s} ({d}/{d})", .{ save_path, state.files_completed, state.files_expected });
            }
        },
        .transfer => {
            // Responder: server sent "GET filename" on uni stream, we open NEW uni stream with PUSH
            if (mem.startsWith(u8, data, "GET ")) {
                const filename = mem.trim(u8, data[4..], " \r\n");
                std.log.info("transfer uni: GET {s}", .{filename});
                var ep = state.endpoint;
                if (ep.len > 0 and ep[0] == '/') ep = ep[1..];
                const file_data = readFileFromWww(alloc, "/www", ep, filename) catch |err| {
                    std.log.err("transfer uni: file not found: {s}: {any}", .{ filename, err });
                    return;
                };
                defer alloc.free(file_data);

                const new_stream_id = wt.openUniStream(state.session_id, null) catch |err| {
                    std.log.err("transfer uni: open stream error: {any}", .{err});
                    return;
                };
                var push_buf: [1024]u8 = undefined;
                const push_header = std.fmt.bufPrint(&push_buf, "PUSH {s}\n", .{filename}) catch return;
                wt.sendStreamData(new_stream_id, push_header) catch |err| {
                    std.log.err("transfer uni: send push header error: {any}", .{err});
                    return;
                };
                wt.sendStreamData(new_stream_id, file_data) catch |err| {
                    std.log.err("transfer uni: send file data error: {any}", .{err});
                    return;
                };
                wt.closeStream(new_stream_id);
                std.log.info("transfer uni: sent PUSH {s} ({d} bytes)", .{ filename, file_data.len });
            }
        },
        else => {},
    }
}

/// Handle a received datagram.
fn handleDatagram(
    alloc: std.mem.Allocator,
    _: *webtransport.WebTransportConnection,
    state: *SessionState,
    testcase: TestCase,
    _: u64,
    data: []const u8,
) void {
    switch (testcase) {
        .transfer_datagram_receive => {
            // Server sent "PUSH filename\n" + file contents as datagram
            if (mem.startsWith(u8, data, "PUSH ")) {
                const newline_pos = mem.indexOf(u8, data, "\n") orelse return;
                const filename = mem.trim(u8, data[5..newline_pos], " \r");
                const file_data = data[newline_pos + 1 ..];
                var ep = state.endpoint;
                if (ep.len > 0 and ep[0] == '/') ep = ep[1..];
                var path_buf: [1024]u8 = undefined;
                const save_path = std.fmt.bufPrint(&path_buf, "{s}/{s}", .{ ep, filename }) catch return;
                // Skip duplicate saves (datagrams may be delivered more than once)
                if (fileExists("/downloads", save_path)) {
                    std.log.info("dgram-recv: skip duplicate {s}", .{save_path});
                    return;
                }
                saveFile("/downloads", save_path, file_data) catch |err| {
                    std.log.err("failed to save {s}: {any}", .{ save_path, err });
                    return;
                };
                state.files_completed += 1;
                std.log.info("dgram-recv: saved {s} ({d}/{d})", .{ save_path, state.files_completed, state.files_expected });
            }
        },
        .transfer => {
            // Responder: server sent "GET filename" datagram — defer reply to avoid burst
            if (mem.startsWith(u8, data, "GET ")) {
                const filename = mem.trim(u8, data[4..], " \r\n");
                std.log.info("transfer dgram: queued GET {s}", .{filename});
                const duped = alloc.dupe(u8, filename) catch return;
                state.pending_dgram_replies.append(alloc, duped) catch return;
            }
        },
        else => {},
    }
}

// ---- Utility functions ----

/// Send up to N pending datagram replies per call, to avoid bursting.
fn sendPendingDgramReplies(
    alloc: std.mem.Allocator,
    wt: *webtransport.WebTransportConnection,
    state: *SessionState,
    conn: *connection.Connection,
) void {
    // Drip-feed datagram replies to avoid bursting all at once.
    // Limit batch size and check QUIC queue depth to let the CC window
    // breathe between iterations.
    const max_batch: usize = 32;
    var sent: usize = 0;
    while (state.pending_dgram_replies.items.len > 0 and sent < max_batch) {
        // Don't queue more than a few datagrams at a time
        if (conn.isDatagramSendQueueFull()) break;

        const filename = state.pending_dgram_replies.orderedRemove(0);
        var ep = state.endpoint;
        if (ep.len > 0 and ep[0] == '/') ep = ep[1..];
        const file_data = readFileFromWww(alloc, "/www", ep, filename) catch |err| {
            std.log.err("transfer dgram: file not found: {s}: {any}", .{ filename, err });
            continue;
        };
        defer alloc.free(file_data);

        // Leave room for WT quarter_stream_id varint prefix (up to 8 bytes)
        var dgram_buf: [1192]u8 = undefined;
        var pos: usize = 0;
        const push_header = std.fmt.bufPrint(dgram_buf[pos..], "PUSH {s}\n", .{filename}) catch continue;
        pos += push_header.len;
        assert(pos <= dgram_buf.len);
        const copy_len = @min(file_data.len, dgram_buf.len - pos);
        @memcpy(dgram_buf[pos..][0..copy_len], file_data[0..copy_len]);
        pos += copy_len;

        wt.sendDatagram(state.session_id, dgram_buf[0..pos]) catch |err| {
            std.log.err("transfer dgram: send error: {any}", .{err});
            continue;
        };
        std.log.info("sent PUSH {s} ({d} bytes)", .{ filename, pos });
        sent += 1;
    }
}

fn readFileFromWww(alloc: std.mem.Allocator, www_dir: []const u8, endpoint: []const u8, filename: []const u8) ![]u8 {
    var path_buf: [4096]u8 = undefined;
    var pos: usize = 0;
    @memcpy(path_buf[pos..][0..www_dir.len], www_dir);
    pos += www_dir.len;
    if (www_dir.len > 0 and www_dir[www_dir.len - 1] != '/') {
        path_buf[pos] = '/';
        pos += 1;
    }
    if (endpoint.len > 0) {
        @memcpy(path_buf[pos..][0..endpoint.len], endpoint);
        pos += endpoint.len;
        path_buf[pos] = '/';
        pos += 1;
    }
    @memcpy(path_buf[pos..][0..filename.len], filename);
    pos += filename.len;

    return sys.readFileAlloc(alloc, path_buf[0..pos], MAX_FILE_SIZE);
}

fn fileExists(dir: []const u8, filename: []const u8) bool {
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
    const f = sys.openFileRead(path_buf[0..pos]) catch return false;
    f.close();
    return true;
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

    // Create parent directory if needed (best-effort; single level).
    if (mem.lastIndexOf(u8, path, "/")) |last_slash| {
        sys.makeDir(path[0..last_slash]) catch {};
    }

    const file = try sys.createFile(path);
    defer file.close();
    try file.writeAll(data);
    std.log.info("saved {s} ({d} bytes)", .{ path, data.len });
}

/// Sends up to `max` datagrams the connection has ready.
fn burstSend(link: *const Link, max: u32) void {
    const conn = link.conn;
    var out: [MAX_DATAGRAM_SIZE]u8 = undefined;
    var sc: u32 = 0;
    while (sc < max) : (sc += 1) {
        const bw = conn.send(&out) catch break;
        if (bw == 0) break;
        assert(bw <= out.len);
        ecn_socket.setEcnMark(link.sockfd, conn.getEcnMark()) catch {}; // ECN is optional
        // a failed sendto is a lost packet
        _ = sys.sendto(link.sockfd, out[0..bw], 0, @ptrCast(&link.remote_addr), link.addr_size) catch {};
    }
}

/// Feeds up to 100 waiting datagrams to the connection; returns how many.
fn recvBatch(link: *const Link) u32 {
    var packets_received: u32 = 0;
    while (packets_received < 100) {
        var bytes: [MAX_DATAGRAM_SIZE]u8 = undefined;
        const recv_result = ecn_socket.recvmsgEcn(link.sockfd, &bytes) catch break;
        packets_received += 1;
        link.conn.handleDatagram(bytes[0..recv_result.bytes_read], .{
            .to = connection.sockaddrToStorage(&link.local_addr.any),
            .from = recv_result.from_addr,
            .ecn = recv_result.ecn,
            .datagram_size = recv_result.bytes_read,
        });
    }
    return packets_received;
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
