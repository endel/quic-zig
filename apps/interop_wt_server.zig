// WebTransport Interop Runner - Server Endpoint
//
// Reads environment variables set by the interop runner:
//   TESTCASE          - handshake, transfer, transfer-unidirectional-send,
//                       transfer-bidirectional-send, transfer-datagram-send
//   SSLKEYLOGFILE     - optional path to write TLS key log
//   QLOGDIR           - optional path to write qlog files
//   PROTOCOLS         - space-separated sub-protocols for negotiation
//   REQUESTS          - space-separated file paths (for *-send tests)
//
// Certs at /certs/cert.pem and /certs/priv.key.
// Server files at /www/. Downloads saved to /downloads/.
// Listens on 0.0.0.0:443.

const std = @import("std");
const posix = std.posix;
const mem = std.mem;
const assert = std.debug.assert;

const lib = @import("quic");
const net = lib.sockaddr;
const sys = lib.sys;
const connection = lib.connection;
const connection_manager = lib.connection_manager;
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
const MAX_FILE_SIZE: usize = 4 * 1024 * 1024; // 4MB
const TIMEOUT_NS: i128 = 120 * std.time.ns_per_s;

const TestCase = enum {
    handshake,
    transfer,
    transfer_unidirectional_send,
    transfer_bidirectional_send,
    transfer_datagram_send,
    unsupported,
};

fn parseTestCase(name: []const u8) TestCase {
    if (mem.eql(u8, name, "handshake")) return .handshake;
    if (mem.eql(u8, name, "transfer")) return .transfer;
    if (mem.eql(u8, name, "transfer-unidirectional-send")) return .transfer_unidirectional_send;
    if (mem.eql(u8, name, "transfer-bidirectional-send")) return .transfer_bidirectional_send;
    if (mem.eql(u8, name, "transfer-datagram-send")) return .transfer_datagram_send;
    return .unsupported;
}

/// Per-connection state for tracking WT session and pending operations.
const ConnState = struct {
    wt_conn: ?webtransport.WebTransportConnection = null,
    session_id: ?u64 = null,
    session_ready: bool = false,
    send_requests_initiated: bool = false,
    // Session endpoint path (e.g. "/endpoint_slug" -> "endpoint_slug")
    session_path_buf: [256]u8 = undefined,
    session_path_len: usize = 0,

    // For transfer test: accumulated data per stream
    bidi_bufs: std.AutoHashMap(u64, std.ArrayList(u8)),
    uni_bufs: std.AutoHashMap(u64, std.ArrayList(u8)),
    // Track stream -> filename for incoming PUSH responses
    pending_gets: std.AutoHashMap(u64, []const u8),
    // Deferred datagram replies (for pacing — avoid burst-sending all at once)
    pending_dgram_replies: std.ArrayList([]const u8),
    // Track completed files count
    files_completed: usize = 0,
    files_expected: usize = 0,
    dgram_get_offset: usize = 0,
    // Timestamp of last GET datagram sent (for 20ms pacing like Go interop)
    last_dgram_get_time: i128 = 0,

    fn init(alloc: std.mem.Allocator) ConnState {
        return .{
            .bidi_bufs = std.AutoHashMap(u64, std.ArrayList(u8)).init(alloc),
            .uni_bufs = std.AutoHashMap(u64, std.ArrayList(u8)).init(alloc),
            .pending_gets = std.AutoHashMap(u64, []const u8).init(alloc),
            .pending_dgram_replies = .empty,
        };
    }

    fn sessionPath(self: *const ConnState) []const u8 {
        assert(self.session_path_len <= self.session_path_buf.len);
        return self.session_path_buf[0..self.session_path_len];
    }

    fn setSessionPath(self: *ConnState, path: []const u8) void {
        // Strip leading slash
        var clean = path;
        while (clean.len > 0 and clean[0] == '/') clean = clean[1..];
        const len = @min(clean.len, self.session_path_buf.len);
        @memcpy(self.session_path_buf[0..len], clean[0..len]);
        self.session_path_len = len;
    }

    fn deinit(self: *ConnState, alloc: std.mem.Allocator) void {
        if (self.wt_conn) |*wt| wt.deinit();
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

// One QPACK decode buffer for every connection this process serves: the
// header slices it hands back live only until the next decode.
var qpack_scratch: [qpack.SCRATCH_SIZE]u8 = undefined;

/// What the serving loop's steps share.
const Serving = struct {
    alloc: std.mem.Allocator,
    sockfd: posix.fd_t,
    local_addr: net.Address,
    conn_mgr: *connection_manager.ConnectionManager,
    /// Per-connection state map (keyed by conn pointer)
    conn_states: *std.AutoHashMap(usize, *ConnState),
    testcase: TestCase,
    server_protocols: []const []const u8,
    request_paths: []const []const u8,
    /// What the connection polled last said about the test being over.
    done: bool = false,
};

pub fn main(_: std.process.Init.Minimal) !void {
    // A server outlives its streams, so it needs an allocator that reuses what
    // they give back — an arena would grow for as long as the process runs.
    const alloc = std.heap.smp_allocator;

    // Read environment variables
    const testcase_str = sys.getenv("TESTCASE") orelse "handshake";
    const testcase = parseTestCase(testcase_str);
    const sslkeylogfile_path = sys.getenv("SSLKEYLOGFILE");
    const qlog_dir = sys.getenv("QLOGDIR");
    const protocols_str = sys.getenv("PROTOCOLS") orelse "";
    const requests_str = sys.getenv("REQUESTS") orelse "";

    std.log.info("interop wt server: testcase={s}", .{testcase_str});

    if (testcase == .unsupported) {
        std.log.err("unsupported test case: {s}", .{testcase_str});
        std.process.exit(127);
    }

    // Parse server protocols
    var server_protocols: std.ArrayList([]const u8) = .empty;
    {
        var it = mem.splitScalar(u8, protocols_str, ' ');
        while (it.next()) |p| {
            if (p.len > 0) try server_protocols.append(alloc, p);
        }
    }

    // Parse request file paths (for *-send tests)
    var request_paths: std.ArrayList([]const u8) = .empty;
    {
        var it = mem.splitScalar(u8, requests_str, ' ');
        while (it.next()) |p| {
            if (p.len > 0) try request_paths.append(alloc, p);
        }
    }

    // Open SSLKEYLOGFILE if requested
    const keylog_file: ?sys.File = if (sslkeylogfile_path) |path|
        sys.createFile(path) catch null // the key log is optional
    else
        null;
    defer if (keylog_file) |f| f.close();

    var key_der_buf: [4096]u8 = undefined;
    var tls_config = try mainLoadTlsConfig(alloc, &key_der_buf);
    tls_config.keylog_file = keylog_file;

    const protocols = server_protocols.items;
    try mainServe(alloc, testcase, tls_config, qlog_dir, protocols, request_paths.items);
}

/// Loads /certs/cert.pem and /certs/priv.key into a server TLS config with the
/// h3 ALPN and a fresh ticket key. The private key bytes live in `key_der_buf`.
fn mainLoadTlsConfig(alloc: std.mem.Allocator, key_der_buf: *[4096]u8) !tls13.TlsConfig {
    // Load certificates
    const cert_pem = loadFile(alloc, "/certs/cert.pem") catch |err| {
        std.log.err("failed to load /certs/cert.pem: {any}", .{err});
        return err;
    };
    const key_pem = loadFile(alloc, "/certs/priv.key") catch |err| {
        std.log.err("failed to load /certs/priv.key: {any}", .{err});
        return err;
    };

    const cert_chain = try tls13.parsePemCertChain(alloc, cert_pem);
    std.log.info("loaded {d} certificate(s)", .{cert_chain.len});

    const key_der = try tls13.parsePemPrivateKey(key_pem, key_der_buf);
    const key = try tls13.extractPrivateKey(key_der);

    // ALPN: h3 for WebTransport
    const alpn = try alloc.alloc([]const u8, 1);
    alpn[0] = "h3";

    var ticket_key: [16]u8 = undefined;
    sys.randomBytes(&ticket_key);

    return .{
        .cert_chain_der = cert_chain,
        .private_key_bytes = key.bytes,
        .private_key_algorithm = key.algorithm,
        .alpn = alpn,
        .ticket_key = ticket_key,
    };
}

fn mainBindSocket() !struct { posix.fd_t, net.Address } {
    // Create UDP socket: IPv6 dual-stack, or IPv4 where IPv6 is unavailable
    for ([_]net.Address{
        try net.Address.parseIp6("::", 443),
        try net.Address.parseIp4("0.0.0.0", 443),
    }) |addr| {
        const fd = sys.udpSocket(addr.any.family, .{}) catch continue;
        sys.bind(fd, &addr.any, addr.getOsSockLen()) catch {
            sys.close(fd);
            continue;
        };
        return .{ fd, addr };
    }
    return error.BindFailed;
}

/// Binds the socket and serves on it. Exits the process: 0 when the test
/// completed, 1 on timeout.
fn mainServe(
    alloc: std.mem.Allocator,
    testcase: TestCase,
    tls_config: tls13.TlsConfig,
    qlog_dir: ?[]const u8,
    server_protocols: []const []const u8,
    request_paths: []const []const u8,
) !void {
    var retry_token_key: [16]u8 = undefined;
    sys.randomBytes(&retry_token_key);

    var static_reset_key: [16]u8 = undefined;
    sys.randomBytes(&static_reset_key);

    const sockfd, const local_addr = try mainBindSocket();
    defer sys.close(sockfd);
    ecn_socket.enableEcnRecv(sockfd) catch {}; // ECN is optional
    std.log.info("interop wt server listening on [::]:{d}", .{@as(u16, 443)});

    // ConnectionManager for accepting connections
    var conn_mgr = connection_manager.ConnectionManager.init(
        alloc,
        tls_config,
        .{
            .token_key = retry_token_key,
            .qlog_dir = qlog_dir,
            .max_datagram_frame_size = 1452,
            .initial_max_stream_data_uni = 4_194_304,
            .initial_max_stream_data_bidi_local = 4_194_304,
            .initial_max_stream_data_bidi_remote = 4_194_304,
            .datagram_queue_capacity = 256,
        },
        retry_token_key,
        static_reset_key,
    );
    defer conn_mgr.deinit();

    var conn_states = std.AutoHashMap(usize, *ConnState).init(alloc);
    defer conn_states.deinit();

    var srv: Serving = .{
        .alloc = alloc,
        .sockfd = sockfd,
        .local_addr = local_addr,
        .conn_mgr = &conn_mgr,
        .conn_states = &conn_states,
        .testcase = testcase,
        .server_protocols = server_protocols,
        .request_paths = request_paths,
    };
    if (mainServeLoop(&srv)) {
        // Flush remaining data before exiting
        for (conn_mgr.entries.items) |entry| sendBurst(sockfd, entry.conn, 50);
        // Brief drain to let final packets be sent
        sys.sleepNs(100 * std.time.ns_per_ms);
        for (conn_mgr.entries.items) |entry| sendBurst(sockfd, entry.conn, 50);

        std.log.info("interop wt server: test complete, exiting", .{});
        std.process.exit(0);
    }

    std.log.err("interop wt server: timeout", .{});
    std.process.exit(1);
}

/// Serves until the test is done or time runs out; returns whether it is done.
fn mainServeLoop(srv: *Serving) bool {
    const start_time = sys.nanoTimestamp();

    // transfer test runs until killed by the runner; other tests have a timeout
    const has_timeout = (srv.testcase != .transfer);

    while (!srv.done and (!has_timeout or (sys.nanoTimestamp() - start_time) < TIMEOUT_NS)) {
        const packets_received = mainRecvPackets(srv);

        // Per-connection processing
        var i: usize = 0;
        while (i < srv.conn_mgr.entries.items.len) {
            if (mainServeEntry(srv, srv.conn_mgr.entries.items[i])) i += 1;
        }

        if (packets_received == 0) sys.sleepNs(200 * std.time.ns_per_us);
    }
    return srv.done;
}

/// Read loop: process all available UDP packets. Returns how many there were.
fn mainRecvPackets(srv: *const Serving) usize {
    const sockfd = srv.sockfd;
    var out: [MAX_DATAGRAM_SIZE]u8 = undefined;
    var packets_received: usize = 0;
    // Ends when the socket has nothing more to read.
    while (true) {
        var bytes: [MAX_DATAGRAM_SIZE]u8 = undefined;
        const recv_result = ecn_socket.recvmsgEcn(sockfd, &bytes) catch |err| {
            if (err == error.WouldBlock) break;
            std.log.err("recvmsg error: {any}", .{err});
            break;
        };
        packets_received += 1;
        const remote_addr = recv_result.from_addr;

        switch (srv.conn_mgr.recvDatagram(bytes[0..recv_result.bytes_read], remote_addr, connection.sockaddrToStorage(&srv.local_addr.any), recv_result.ecn, &out)) {
            .processed => |entry| {
                const bytes_written = entry.conn.send(&out) catch continue;
                if (bytes_written > 0) {
                    // ECN is optional
                    ecn_socket.setEcnMark(sockfd, entry.conn.getEcnMark()) catch {};
                    const send_addr = entry.conn.peerAddress();
                    // a failed sendto is a lost packet
                    _ = sys.sendto(sockfd, out[0..bytes_written], 0, @ptrCast(send_addr), connection.sockaddrLen(send_addr)) catch {};
                }
            },
            .send_response => |data| {
                // a failed sendto is a lost packet
                _ = sys.sendto(sockfd, data, 0, @ptrCast(&remote_addr), recv_result.addr_len) catch {};
            },
            .dropped, .foreign => {},
        }
    }
    return packets_received;
}

/// One pass over a connection. Returns false when the caller must not move on
/// to the next entry: this one was removed, or is to be served again at once.
fn mainServeEntry(srv: *Serving, entry: *connection_manager.ConnEntry) bool {
    const alloc = srv.alloc;
    const conn = entry.conn;
    const conn_key = @intFromPtr(conn);

    // Initialize H3 + WT when connection is established
    if (conn.isEstablished() and !entry.h3_initialized) {
        if (!mainServeEntryInit(srv, entry)) return true;
        entry.h3_initialized = true;
        std.log.info("connection established (total: {d})", .{srv.conn_mgr.connectionCount()});
    }

    // Poll WT events
    if (srv.conn_states.get(conn_key)) |state| {
        if (state.wt_conn != null) {
            srv.done = pollWtEvents(alloc, &state.wt_conn.?, state, srv.testcase, srv.server_protocols, srv.request_paths);
        }
    }

    // Reclaim streams that finished during this poll, in the same order
    // the event loop does: WebTransport first, then QUIC.
    if (srv.conn_states.get(conn_key)) |state| {
        if (state.wt_conn != null) state.wt_conn.?.drainDisposalQueue();
    }
    entry.conn.streams.drainDisposalQueue();

    // Timeouts + close check
    if (!srv.conn_mgr.tickEntry(entry)) {
        if (srv.conn_states.get(conn_key)) |state| {
            state.deinit(alloc);
            alloc.destroy(state);
            _ = srv.conn_states.remove(conn_key);
        }
        return false;
    }

    // Drip-feed deferred datagram replies
    if (srv.conn_states.get(conn_key)) |state| {
        sendPendingDgramReplies(alloc, state, conn);
        if (srv.testcase == .transfer_datagram_send) {
            if (!mainServeEntryDripGet(srv, state, conn)) return false;
        }
    }

    // Burst send
    sendBurst(srv.sockfd, conn, 100);
    return true;
}

/// Attaches H3, WebTransport and the per-connection state to a newly
/// established connection. Returns false when it could not, leaving the entry
/// to be retried on a later pass.
fn mainServeEntryInit(srv: *const Serving, entry: *connection_manager.ConnEntry) bool {
    const alloc = srv.alloc;
    const conn = entry.conn;
    const h3c = alloc.create(h3.H3Connection) catch return false;
    h3c.* = h3.H3Connection.init(alloc, conn, true);
    h3c.qpack_scratch = &qpack_scratch;
    h3c.local_settings.enable_connect_protocol = true;
    h3c.local_settings.h3_datagram = true;
    h3c.local_settings.enable_webtransport = true;
    h3c.local_settings.webtransport_max_sessions = 1;
    entry.h3_conn = h3c;
    h3c.initConnection() catch |err| {
        std.log.err("H3 init error: {any}", .{err});
        return false;
    };

    // Create per-connection state
    const state = alloc.create(ConnState) catch return false;
    state.* = ConnState.init(alloc);
    state.wt_conn = webtransport.WebTransportConnection.init(alloc, h3c, conn, true);
    srv.conn_states.put(@intFromPtr(conn), state) catch {};
    return true;
}

/// Sends the next GET datagram of the datagram-send test when one is due.
/// Returns false when it could not be sent.
fn mainServeEntryDripGet(
    srv: *const Serving,
    state: *ConnState,
    conn: *connection.Connection,
) bool {
    // Continue drip-feeding GET requests for datagram-send test
    // Pace at 20ms intervals (matching Go interop's time.Sleep(20ms))
    if (state.dgram_get_offset >= srv.request_paths.len or !state.session_ready) return true;
    assert(state.session_id != null);

    const now_ns = sys.nanoTimestamp();
    const elapsed = now_ns - state.last_dgram_get_time;
    if (elapsed < 20 * std.time.ns_per_ms) return true;
    if (conn.isDatagramSendQueueFull()) return true;

    const wt_for_dgram = if (state.wt_conn) |*wt| wt else return false;
    const filename = extractFilename(srv.request_paths[state.dgram_get_offset]);
    var get_buf: [1024]u8 = undefined;
    const get_msg = std.fmt.bufPrint(&get_buf, "GET {s}", .{filename}) catch return false;
    wt_for_dgram.sendDatagram(state.session_id.?, get_msg) catch return false;
    state.dgram_get_offset += 1;
    state.last_dgram_get_time = now_ns;
    return true;
}

/// Sends up to `max` datagrams the connection has ready, to its current peer
/// address.
fn sendBurst(sockfd: posix.fd_t, conn: *connection.Connection, max: u32) void {
    var out: [MAX_DATAGRAM_SIZE]u8 = undefined;
    var sc: u32 = 0;
    while (sc < max) : (sc += 1) {
        const bytes_written = conn.send(&out) catch break;
        if (bytes_written == 0) break;
        assert(bytes_written <= out.len);
        ecn_socket.setEcnMark(sockfd, conn.getEcnMark()) catch {}; // ECN is optional
        const send_addr = conn.peerAddress();
        // a failed sendto is a lost packet
        _ = sys.sendto(sockfd, out[0..bytes_written], 0, @ptrCast(send_addr), connection.sockaddrLen(send_addr)) catch {};
    }
}

/// Poll WT events and handle test-case-specific logic.
/// Returns true when the test is done and the server should exit.
fn pollWtEvents(
    alloc: std.mem.Allocator,
    wt: *webtransport.WebTransportConnection,
    state: *ConnState,
    testcase: TestCase,
    server_protocols: []const []const u8,
    request_paths: []const []const u8,
) bool {
    // For *-send tests: initiate requests after session is ready
    if (state.session_ready and !state.send_requests_initiated) {
        pollWtEventsSendRequests(wt, state, testcase, request_paths);
    }

    while (wt.poll() catch null) |event| {
        if (pollWtEventsHandle(alloc, wt, state, testcase, server_protocols, event)) return true;
    }

    // Check if *-send tests are done (all expected files received)
    if (state.files_expected > 0 and state.files_completed >= state.files_expected) {
        std.log.info("all {d} files received", .{state.files_expected});
        return true;
    }

    return false;
}

fn pollWtEventsSendRequests(
    wt: *webtransport.WebTransportConnection,
    state: *ConnState,
    testcase: TestCase,
    request_paths: []const []const u8,
) void {
    assert(state.session_ready);
    assert(state.session_id != null);
    assert(!state.send_requests_initiated);
    switch (testcase) {
        .transfer_unidirectional_send => {
            state.send_requests_initiated = true;
            state.files_expected = request_paths.len;
            pollWtEventsSendGets(wt, state, request_paths, false);
        },
        .transfer_bidirectional_send => {
            state.send_requests_initiated = true;
            state.files_expected = request_paths.len;
            pollWtEventsSendGets(wt, state, request_paths, true);
        },
        .transfer_datagram_send => {
            // Server sends GET datagrams (paced at 20ms intervals, matching Go interop).
            // Client's generic "transfer" handler responds with PUSH datagrams.
            state.send_requests_initiated = true;
            state.files_expected = request_paths.len;
            // Send first GET immediately
            if (request_paths.len > 0) {
                const filename = extractFilename(request_paths[0]);
                var get_buf: [1024]u8 = undefined;
                if (std.fmt.bufPrint(&get_buf, "GET {s}", .{filename})) |get_msg| {
                    wt.sendDatagram(state.session_id.?, get_msg) catch {};
                    std.log.info("sent GET {s} via datagram", .{filename});
                    state.dgram_get_offset = 1;
                    state.last_dgram_get_time = sys.nanoTimestamp();
                } else |_| {}
            }
        },
        else => {},
    }
}

/// Asks for every requested file with a "GET name" on a stream of its own:
/// bidirectional when `bidi`, where the reply comes back on the same stream.
fn pollWtEventsSendGets(
    wt: *webtransport.WebTransportConnection,
    state: *ConnState,
    request_paths: []const []const u8,
    bidi: bool,
) void {
    const kind = if (bidi) "bidi" else "uni";
    for (request_paths) |path| {
        const filename = extractFilename(path);
        const opened = if (bidi)
            wt.openBidiStream(state.session_id.?, null)
        else
            wt.openUniStream(state.session_id.?, null);
        const stream_id = opened catch |err| {
            std.log.err("failed to open {s} stream: {any}", .{ kind, err });
            continue;
        };
        var get_buf: [1024]u8 = undefined;
        const get_msg = std.fmt.bufPrint(&get_buf, "GET {s}", .{filename}) catch continue;
        wt.sendStreamData(stream_id, get_msg) catch |err| {
            std.log.err("failed to send GET on {s} stream: {any}", .{ kind, err });
            continue;
        };
        wt.closeStream(stream_id);
        // untracked on OOM: the response is dropped and the run times out
        if (bidi) {
            // Track this bidi stream for reading response
            state.bidi_bufs.put(stream_id, .empty) catch {};
        }
        state.pending_gets.put(stream_id, filename) catch {};
        std.log.info("sent GET {s} on {s} stream {d}", .{ filename, kind, stream_id });
    }
}

/// Handles one event; returns true when it ends the test.
fn pollWtEventsHandle(
    alloc: std.mem.Allocator,
    wt: *webtransport.WebTransportConnection,
    state: *ConnState,
    testcase: TestCase,
    server_protocols: []const []const u8,
    event: webtransport.WtEvent,
) bool {
    switch (event) {
        .connect_request => |req| {
            std.log.info("WT connect request: session_id={d}, path={s}", .{ req.session_id, req.path });
            const negotiated = pollWtEventsNegotiate(req.headers, server_protocols);
            return pollWtEventsAccept(wt, state, testcase, req.session_id, req.path, negotiated);
        },

        .bidi_stream => |bs| {
            std.log.info("WT bidi stream: session_id={d}, stream_id={d}", .{ bs.session_id, bs.stream_id });
            // Register for data tracking
            state.bidi_bufs.put(bs.stream_id, .empty) catch {}; // untracked: its data is dropped
        },

        .uni_stream => |us| {
            std.log.info("WT uni stream: session_id={d}, stream_id={d}", .{ us.session_id, us.stream_id });
            state.uni_bufs.put(us.stream_id, .empty) catch {}; // untracked: its data is dropped
        },

        .stream_data => |sd| {
            pollWtEventsStreamData(alloc, wt, state, testcase, sd.stream_id, sd.data, sd.fin);
        },

        .datagram => |dg| {
            // dg.data is borrowed until the next poll: not ours to free.
            handleDatagram(alloc, wt, state, testcase, dg.session_id, dg.data);
        },

        .session_ready => |sr| {
            std.log.info("WT session {d} ready", .{sr.session_id});
        },

        .session_closed => |sc| {
            std.log.info("WT session {d} closed (code={d})", .{ sc.session_id, sc.error_code });
        },

        .session_rejected => |sr| {
            std.log.info("WT session {d} rejected: {s}", .{ sr.session_id, sr.status });
        },

        .session_draining => |sd| {
            std.log.info("WT session {d} draining", .{sd.session_id});
        },

        .stream_reset => |rst| {
            std.log.info("WT stream {d} reset by peer, code {d}", .{ rst.stream_id, rst.error_code });
        },

        .stream_stop_sending => |ss| {
            std.log.info("WT stream {d} STOP_SENDING from peer, code {d}", .{ ss.stream_id, ss.error_code });
        },
        .writable => {}, // never asked for: no notifyWritable here
        // Plain HTTP/3 requests on the WebTransport listener: not served here.
        .request, .request_data, .request_end, .request_cancelled => {},
    }
    return false;
}

/// Sub-protocol negotiation: find first client protocol matching server protocols
fn pollWtEventsNegotiate(
    headers: []const qpack.Header,
    server_protocols: []const []const u8,
) ?[]const u8 {
    for (headers) |hdr| {
        if (mem.eql(u8, hdr.name, "wt-available-protocols") or mem.eql(u8, hdr.name, "sec-webtransport-protocol")) {
            // Client sends comma-separated protocols, possibly as HTTP Structured Fields
            // (quoted strings like: "proto1", "proto2"). Strip quotes if present.
            var proto_it = mem.splitScalar(u8, hdr.value, ',');
            while (proto_it.next()) |client_proto_raw| {
                const client_proto = mem.trim(u8, mem.trim(u8, client_proto_raw, " "), "\"");
                for (server_protocols) |sp| {
                    if (mem.eql(u8, client_proto, sp)) return sp;
                }
            }
        }
    }
    return null;
}

/// Accepts the session, with the sub-protocol header if one was negotiated.
/// Returns true when that ends the test, as it does for the handshake case.
fn pollWtEventsAccept(
    wt: *webtransport.WebTransportConnection,
    state: *ConnState,
    testcase: TestCase,
    session_id: u64,
    path: []const u8,
    negotiated: ?[]const u8,
) bool {
    if (negotiated) |proto| {
        // Format as HTTP Structured Fields Item (RFC 8941): quoted string
        var sfv_buf: [256]u8 = undefined;
        sfv_buf[0] = '"';
        @memcpy(sfv_buf[1..][0..proto.len], proto);
        sfv_buf[1 + proto.len] = '"';
        const sfv_value = sfv_buf[0 .. proto.len + 2];
        const extra = [_]qpack.Header{
            .{ .name = "wt-protocol", .value = sfv_value },
        };
        wt.acceptSessionWithHeaders(session_id, &extra) catch |err| {
            std.log.err("WT accept error: {any}", .{err});
            return false;
        };
        std.log.info("WT session accepted with protocol: {s}", .{proto});

        // For handshake test: write negotiated protocol and exit
        if (testcase == .handshake) {
            saveFile("/downloads", "negotiated_protocol.txt", proto) catch |err| {
                std.log.err("failed to save negotiated_protocol.txt: {any}", .{err});
            };
            state.session_id = session_id;
            state.session_ready = true;
            return true;
        }
    } else {
        wt.acceptSession(session_id) catch |err| {
            std.log.err("WT accept error: {any}", .{err});
            return false;
        };
        std.log.info("WT session accepted (no sub-protocol)", .{});

        // For handshake test with no protocol match: still write empty file and succeed
        if (testcase == .handshake) {
            // the runner reports the missing file
            saveFile("/downloads", "negotiated_protocol.txt", "") catch {};
            state.session_id = session_id;
            state.session_ready = true;
            return true;
        }
    }

    state.session_id = session_id;
    state.session_ready = true;
    state.setSessionPath(path);
    return false;
}

/// Buffers a stream's data and, on FIN, hands the whole of it to the test case.
/// Takes ownership of `data`.
fn pollWtEventsStreamData(
    alloc: std.mem.Allocator,
    wt: *webtransport.WebTransportConnection,
    state: *ConnState,
    testcase: TestCase,
    stream_id: u64,
    data: []const u8,
    fin: bool,
) void {
    // Accumulate data for the stream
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
/// Handle a completed bidi stream (client closed write side).
fn handleBidiStreamComplete(
    alloc: std.mem.Allocator,
    wt: *webtransport.WebTransportConnection,
    state: *ConnState,
    testcase: TestCase,
    stream_id: u64,
    data: []const u8,
) void {
    switch (testcase) {
        .transfer => {
            // Client sent "GET filename" on bidi stream. Server sends file contents back on same stream.
            if (mem.startsWith(u8, data, "GET ")) {
                const filename = mem.trim(u8, data[4..], " \r\n");
                std.log.info("transfer bidi: GET {s} on stream {d}", .{ filename, stream_id });
                const file_data = readFileFromWww(alloc, "/www", state.sessionPath(), filename) catch |err| {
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
        .transfer_bidirectional_send => {
            // Server initiated bidi GET; client sent file contents back on same stream.
            if (state.pending_gets.get(stream_id)) |filename| {
                var save_buf: [1024]u8 = undefined;
                const save_path = std.fmt.bufPrint(&save_buf, "{s}/{s}", .{ state.sessionPath(), filename }) catch filename;
                saveFile("/downloads", save_path, data) catch |err| {
                    std.log.err("failed to save {s}: {any}", .{ save_path, err });
                };
                state.files_completed += 1;
                std.log.info("bidi-send: saved {s} ({d}/{d})", .{ save_path, state.files_completed, state.files_expected });
            }
        },
        else => {},
    }
}

/// Handle a completed uni stream (client closed it).
fn handleUniStreamComplete(
    alloc: std.mem.Allocator,
    wt: *webtransport.WebTransportConnection,
    state: *ConnState,
    testcase: TestCase,
    stream_id: u64,
    data: []const u8,
) void {
    _ = stream_id;
    switch (testcase) {
        .transfer => {
            // Client sent "GET filename" on uni stream. Server opens NEW uni stream and sends "PUSH filename\n" + contents.
            if (mem.startsWith(u8, data, "GET ")) {
                const filename = mem.trim(u8, data[4..], " \r\n");
                std.log.info("transfer uni: GET {s}", .{filename});
                const file_data = readFileFromWww(alloc, "/www", state.sessionPath(), filename) catch |err| {
                    std.log.err("transfer uni: file not found: {s}: {any}", .{ filename, err });
                    return;
                };
                defer alloc.free(file_data);

                const new_stream_id = wt.openUniStream(state.session_id.?, null) catch |err| {
                    std.log.err("transfer uni: failed to open uni stream: {any}", .{err});
                    return;
                };

                // Send "PUSH filename\n" + file contents
                var push_header_buf: [1024]u8 = undefined;
                const push_header = std.fmt.bufPrint(&push_header_buf, "PUSH {s}\n", .{filename}) catch return;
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
        .transfer_unidirectional_send => {
            // Client sent "PUSH filename\n" + file contents on a new uni stream
            if (mem.startsWith(u8, data, "PUSH ")) {
                const newline_pos = mem.indexOf(u8, data, "\n") orelse return;
                const filename = mem.trim(u8, data[5..newline_pos], " \r");
                const file_data = data[newline_pos + 1 ..];
                var save_buf: [1024]u8 = undefined;
                const save_path = std.fmt.bufPrint(&save_buf, "{s}/{s}", .{ state.sessionPath(), filename }) catch filename;
                saveFile("/downloads", save_path, file_data) catch |err| {
                    std.log.err("failed to save {s}: {any}", .{ save_path, err });
                    return;
                };
                state.files_completed += 1;
                std.log.info("uni-send: saved {s} ({d}/{d})", .{ save_path, state.files_completed, state.files_expected });
            }
        },
        else => {},
    }
}

/// Handle a received datagram.
fn handleDatagram(
    alloc: std.mem.Allocator,
    _: *webtransport.WebTransportConnection,
    state: *ConnState,
    testcase: TestCase,
    _: u64,
    data: []const u8,
) void {
    switch (testcase) {
        .transfer => {
            // Client sent "GET filename" as datagram — defer reply to avoid burst
            if (mem.startsWith(u8, data, "GET ")) {
                const filename = mem.trim(u8, data[4..], " \r\n");
                std.log.info("transfer dgram: queued GET {s}", .{filename});
                const duped = alloc.dupe(u8, filename) catch return;
                state.pending_dgram_replies.append(alloc, duped) catch return;
            }
        },
        .transfer_datagram_send => {
            // Client sent "PUSH filename\n" + file contents as datagram
            if (mem.startsWith(u8, data, "PUSH ")) {
                const newline_pos = mem.indexOf(u8, data, "\n") orelse return;
                const filename = mem.trim(u8, data[5..newline_pos], " \r");
                const file_data = data[newline_pos + 1 ..];
                var save_buf: [1024]u8 = undefined;
                const save_path = std.fmt.bufPrint(&save_buf, "{s}/{s}", .{ state.sessionPath(), filename }) catch filename;
                // Skip duplicate saves (datagrams may be delivered more than once)
                if (fileExists("/downloads", save_path)) {
                    std.log.info("dgram-send: skip duplicate {s}", .{save_path});
                    return;
                }
                saveFile("/downloads", save_path, file_data) catch |err| {
                    std.log.err("failed to save {s}: {any}", .{ save_path, err });
                    return;
                };
                state.files_completed += 1;
                std.log.info("dgram-send: saved {s} ({d}/{d})", .{ save_path, state.files_completed, state.files_expected });
            }
        },
        else => {},
    }
}

/// Send up to N pending datagram replies per call, to avoid bursting.
fn sendPendingDgramReplies(
    alloc: std.mem.Allocator,
    state: *ConnState,
    conn: *connection.Connection,
) void {
    const wt = if (state.wt_conn) |*w| w else return;
    const session_id = state.session_id orelse return;

    const max_batch: usize = 32;
    var sent: usize = 0;
    while (state.pending_dgram_replies.items.len > 0 and sent < max_batch) {
        if (conn.isDatagramSendQueueFull()) break;

        const filename = state.pending_dgram_replies.orderedRemove(0);
        const file_data = readFileFromWww(alloc, "/www", state.sessionPath(), filename) catch |err| {
            std.log.err("transfer dgram: file not found: {s}: {any}", .{ filename, err });
            continue;
        };
        defer alloc.free(file_data);

        var dgram_buf: [1192]u8 = undefined;
        var pos: usize = 0;
        const push_header = std.fmt.bufPrint(dgram_buf[pos..], "PUSH {s}\n", .{filename}) catch continue;
        pos += push_header.len;
        assert(pos <= dgram_buf.len);
        const copy_len = @min(file_data.len, dgram_buf.len - pos);
        @memcpy(dgram_buf[pos..][0..copy_len], file_data[0..copy_len]);
        pos += copy_len;

        wt.sendDatagram(session_id, dgram_buf[0..pos]) catch |err| {
            std.log.err("transfer dgram: send error: {any}", .{err});
            continue;
        };
        std.log.info("sent PUSH {s} ({d} bytes)", .{ filename, pos });
        sent += 1;
    }
}

// ---- Utility functions ----

fn readFileFromWww(alloc: std.mem.Allocator, www_dir: []const u8, endpoint: []const u8, filename: []const u8) ![]u8 {
    var clean_name = filename;
    while (clean_name.len > 0 and clean_name[0] == '/') {
        clean_name = clean_name[1..];
    }
    if (clean_name.len == 0) clean_name = "index.html";

    var full_path_buf: [4096]u8 = undefined;
    var pos: usize = 0;
    @memcpy(full_path_buf[pos..][0..www_dir.len], www_dir);
    pos += www_dir.len;
    if (www_dir.len > 0 and www_dir[www_dir.len - 1] != '/') {
        full_path_buf[pos] = '/';
        pos += 1;
    }
    if (endpoint.len > 0) {
        @memcpy(full_path_buf[pos..][0..endpoint.len], endpoint);
        pos += endpoint.len;
        full_path_buf[pos] = '/';
        pos += 1;
    }
    @memcpy(full_path_buf[pos..][0..clean_name.len], clean_name);
    pos += clean_name.len;

    return sys.readFileAlloc(alloc, full_path_buf[0..pos], MAX_FILE_SIZE);
}

fn saveFile(dir: []const u8, filename: []const u8, data: []const u8) !void {
    // Ensure parent directories exist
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

    // Create parent directory if needed (best-effort; single level for now).
    if (mem.lastIndexOf(u8, path, "/")) |last_slash| {
        const parent = path[0..last_slash];
        sys.makeDir(parent) catch {};
    }

    const file = try sys.createFile(path);
    defer file.close();
    try file.writeAll(data);
    std.log.info("saved {s} ({d} bytes)", .{ path, data.len });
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

fn loadFile(alloc: std.mem.Allocator, path: []const u8) ![]u8 {
    return sys.readFileAlloc(alloc, path, 65536);
}

/// Extract the filename from a request path like "endpoint1/file1.txt".
/// Returns just "file1.txt" (the part after the first path component).
fn extractFilename(path: []const u8) []const u8 {
    var result = path;
    while (result.len > 0 and result[0] == '/') {
        result = result[1..];
    }
    // Skip the endpoint component (first path segment)
    if (mem.indexOf(u8, result, "/")) |slash| {
        return result[slash + 1 ..];
    }
    return result;
}

/// Extract the endpoint from a request path like "endpoint1/file1.txt".
/// Returns "endpoint1".
fn extractEndpoint(path: []const u8) []const u8 {
    var result = path;
    while (result.len > 0 and result[0] == '/') {
        result = result[1..];
    }
    if (mem.indexOf(u8, result, "/")) |slash| {
        return result[0..slash];
    }
    return result;
}
