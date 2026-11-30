// QUIC Interop Runner - Server Endpoint
//
// Reads environment variables set by the interop runner:
//   TESTCASE    - which test to run (handshake, transfer, retry, etc.)
//   SSLKEYLOGFILE - path to write TLS key log
//   QLOGDIR     - path to write qlog files (.sqlog JSON-SEQ format)
//
// Serves files from /www/ using HTTP/0.9 (hq-interop) or HTTP/3.
// Listens on 0.0.0.0:443.
// Loads certs from /certs/cert.pem and /certs/priv.key.

const std = @import("std");
const posix = std.posix;

const lib = @import("quic");
const sys = lib.sys;
const event_loop = lib.event_loop;
const connection = lib.connection;
const quic_crypto = lib.crypto;
const tls13 = lib.tls13;
const qpack = lib.qpack;
const transport_params = lib.transport_params;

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
    if (std.mem.eql(u8, name, "handshake")) return .handshake;
    if (std.mem.eql(u8, name, "transfer")) return .transfer;
    if (std.mem.eql(u8, name, "multiconnect")) return .multiconnect;
    if (std.mem.eql(u8, name, "retry")) return .retry;
    if (std.mem.eql(u8, name, "resumption")) return .resumption;
    if (std.mem.eql(u8, name, "zerortt")) return .zerortt;
    if (std.mem.eql(u8, name, "http3")) return .http3;
    if (std.mem.eql(u8, name, "keyupdate")) return .keyupdate;
    if (std.mem.eql(u8, name, "ecn")) return .ecn;
    if (std.mem.eql(u8, name, "connectionmigration")) return .connectionmigration;
    if (std.mem.eql(u8, name, "chacha20")) return .chacha20;
    if (std.mem.eql(u8, name, "v2")) return .v2;
    if (std.mem.eql(u8, name, "longrtt")) return .longrtt;
    if (std.mem.eql(u8, name, "multiplexing")) return .multiplexing;
    if (std.mem.eql(u8, name, "blackhole")) return .blackhole;
    if (std.mem.eql(u8, name, "handshakeloss")) return .handshakeloss;
    if (std.mem.eql(u8, name, "transferloss")) return .transferloss;
    if (std.mem.eql(u8, name, "handshakecorruption")) return .handshakecorruption;
    if (std.mem.eql(u8, name, "transfercorruption")) return .transfercorruption;
    if (std.mem.eql(u8, name, "amplificationlimit")) return .amplificationlimit;
    if (std.mem.eql(u8, name, "ipv6")) return .ipv6;
    if (std.mem.eql(u8, name, "versionnegotiation")) return .versionnegotiation;
    return .unsupported;
}

// --- H3 Handler ---

const H3InteropHandler = struct {
    pub const protocol: event_loop.Protocol = .h3;

    alloc: std.mem.Allocator,
    www_dir: []const u8,

    pub fn onRequest(self: *H3InteropHandler, session: *event_loop.Session, stream_id: u64, headers: []const qpack.Header) void {
        var path: []const u8 = "/";
        for (headers) |h_item| {
            if (std.mem.eql(u8, h_item.name, ":path")) path = h_item.value;
        }

        // Read file and send response
        const file_data = readFileFromWww(self.alloc, self.www_dir, path) catch {
            const resp_headers = [_]qpack.Header{
                .{ .name = ":status", .value = "404" },
            };
            // no way to answer
            session.sendResponse(stream_id, &resp_headers, "Not Found\n") catch {};
            return;
        };
        defer self.alloc.free(file_data);

        const resp_headers = [_]qpack.Header{
            .{ .name = ":status", .value = "200" },
        };
        session.sendResponse(stream_id, &resp_headers, file_data) catch {}; // no way to answer
    }
};

// --- H0 Handler ---

const H0InteropHandler = struct {
    pub const protocol: event_loop.Protocol = .h0;

    www_dir: []const u8,
    served_count: u32 = 0,
    close_when_served: bool = false,

    pub fn onH0Request(self: *H0InteropHandler, session: *event_loop.Session, stream_id: u64, path: []const u8) void {
        std.log.info("H0: request for {s} on stream {d}", .{ path, stream_id });
        session.serveFile(stream_id, self.www_dir, path) catch |err| {
            std.log.err("H0: serveFile error: {any}", .{err});
        };
        self.served_count += 1;
    }

    pub fn onH0Finished(self: *H0InteropHandler, session: *event_loop.Session, _: u64) void {
        // For multiconnect: close connection when the client closes its request
        // stream (FIN received). At this point, the server has already queued its
        // response. Close proactively to avoid the PTO PING→ACK→idle cycle.
        if (self.close_when_served and self.served_count > 0) {
            session.closeConnection();
        }
    }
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
    const www_dir = sys.getenv("WWW") orelse "/www";
    const certs_dir = sys.getenv("CERTS") orelse "/certs";
    const port_str = sys.getenv("PORT") orelse "443";

    std.log.info("interop server: testcase={s}", .{testcase_str});

    if (testcase == .unsupported) {
        std.log.err("unsupported test case: {s}", .{testcase_str});
        std.process.exit(127);
    }

    // Open SSLKEYLOGFILE if requested
    const keylog_file: ?sys.File = if (sslkeylogfile_path) |path|
        sys.createFile(path) catch null // the key log is optional
    else
        null;
    defer if (keylog_file) |f| f.close();

    const use_h3 = (testcase == .http3);
    const alpn = try alloc.alloc([]const u8, 1);
    alpn[0] = if (use_h3) "h3" else "hq-interop";

    var key_der_buf: [4096]u8 = undefined;
    var tls_config = try mainLoadTlsConfig(alloc, certs_dir, &key_der_buf);
    tls_config.alpn = alpn;
    tls_config.keylog_file = keylog_file;
    tls_config.cipher_suite_only = if (testcase == .chacha20) .chacha20_poly1305_sha256 else null;

    const listen_port: u16 = std.fmt.parseInt(u16, port_str, 10) catch 443;
    const config = mainServerConfig(testcase, listen_port, tls_config, qlog_dir);

    std.log.info("interop server listening on [::]:{d} (ALPN={s})", .{ listen_port, alpn[0] });

    if (use_h3) {
        var handler = H3InteropHandler{ .alloc = alloc, .www_dir = www_dir };
        var server = try event_loop.Server(H3InteropHandler).init(alloc, &handler, config);
        defer server.deinit();
        try server.run();
    } else {
        var handler = H0InteropHandler{
            .www_dir = www_dir,
            .close_when_served = (testcase == .multiconnect),
        };
        var server = try event_loop.Server(H0InteropHandler).init(alloc, &handler, config);
        defer server.deinit();
        try server.run();
    }
}

fn mainServerConfig(
    testcase: TestCase,
    listen_port: u16,
    tls_config: tls13.TlsConfig,
    qlog_dir: ?[]const u8,
) event_loop.Config {
    var retry_token_key: [16]u8 = undefined;
    sys.randomBytes(&retry_token_key);

    var static_reset_key: [16]u8 = undefined;
    sys.randomBytes(&static_reset_key);

    // Build preferred_address for connectionmigration test case
    // Use a DIFFERENT port (preferred_port) so clients actually migrate
    // (if we use the same port+address, clients see no difference and skip migration)
    const preferred_port: u16 = 4433;
    var preferred_addr: ?transport_params.PreferredAddress = null;
    if (testcase == .connectionmigration) {
        preferred_addr = mainPreferredAddress(static_reset_key, preferred_port);
    }

    const conn_config: connection.ConnectionConfig = .{
        .token_key = retry_token_key,
        .enable_v2 = (testcase == .v2),
        .disable_pmtud = true,
        .preferred_address = preferred_addr,
        .qlog_dir = qlog_dir,
        .initial_max_streams_bidi = 1000,
        .initial_max_streams_uni = 1000,
        // Shorter idle timeout for multiconnect (50 sequential connections under loss).
        // Under 30% loss, PTO retransmissions can take up to ~3.5s (5-6 retries
        // with exponential backoff: 115+230+460+920+1840ms). Use 5s to cover this.
        // quic-go enforces a minimum of 5s regardless, so smaller values are ignored.
        .max_idle_timeout = if (testcase == .multiconnect) 5_000 else 30_000,
        .close_when_idle = false,
    };

    return .{
        .port = listen_port,
        .ipv6 = true,
        .require_retry = (testcase == .retry),
        .tls_config = tls_config,
        .conn_config = conn_config,
        .retry_token_key = retry_token_key,
        .static_reset_key = static_reset_key,
        .preferred_port = if (testcase == .connectionmigration) preferred_port else null,
    };
}

/// Loads cert.pem and priv.key from `certs_dir` into a server TLS config with
/// a fresh ticket key. The private key bytes live in `key_der_buf`.
fn mainLoadTlsConfig(
    alloc: std.mem.Allocator,
    certs_dir: []const u8,
    key_der_buf: *[4096]u8,
) !tls13.TlsConfig {
    // Load certificates
    var cert_path_buf: [256]u8 = undefined;
    const cert_path = std.fmt.bufPrint(&cert_path_buf, "{s}/cert.pem", .{certs_dir}) catch "/certs/cert.pem";
    var key_path_buf: [256]u8 = undefined;
    const key_path = std.fmt.bufPrint(&key_path_buf, "{s}/priv.key", .{certs_dir}) catch "/certs/priv.key";

    const cert_pem = loadFile(alloc, cert_path) catch |err| {
        std.log.err("failed to load {s}: {any}", .{ cert_path, err });
        return err;
    };
    const key_pem = loadFile(alloc, key_path) catch |err| {
        std.log.err("failed to load {s}: {any}", .{ key_path, err });
        return err;
    };

    const cert_chain = try tls13.parsePemCertChain(alloc, cert_pem);
    std.log.info("loaded {d} certificate(s)", .{cert_chain.len});

    const key_der = try tls13.parsePemPrivateKey(key_pem, key_der_buf);
    const key = try tls13.extractPrivateKey(key_der);

    var ticket_key: [16]u8 = undefined;
    sys.randomBytes(&ticket_key);

    return .{
        .cert_chain_der = cert_chain,
        .private_key_bytes = key.bytes,
        .private_key_algorithm = key.algorithm,
        .alpn = &.{},
        .ticket_key = ticket_key,
    };
}

/// The preferred_address to advertise on `preferred_port`, or null when this
/// host has no usable address.
fn mainPreferredAddress(
    static_reset_key: [16]u8,
    preferred_port: u16,
) ?transport_params.PreferredAddress {
    const addrs = getServerAddresses();
    if (addrs.ipv4 == null and addrs.ipv6 == null) {
        std.log.warn("connectionmigration: could not determine server addresses for preferred_address", .{});
        return null;
    }
    var pref = transport_params.PreferredAddress{};
    if (addrs.ipv4) |v4| {
        pref.ipv4_addr = v4;
        pref.ipv4_port = preferred_port;
    }
    if (addrs.ipv6) |v6| {
        pref.ipv6_addr = v6;
        pref.ipv6_port = preferred_port;
    }
    pref.cid_len = 8;
    sys.randomBytes(pref.cid_buf[0..8]);
    const stateless_reset = lib.stateless_reset;
    pref.stateless_reset_token = stateless_reset.computeToken(static_reset_key, pref.cid_buf[0..8]);
    std.log.info("connectionmigration: preferred_address ipv4={any} ipv6={any} port={d} cid_len={d}", .{
        addrs.ipv4, addrs.ipv6, preferred_port, pref.cid_len,
    });
    return pref;
}

fn readFileFromWww(alloc: std.mem.Allocator, www_dir: []const u8, path: []const u8) ![]u8 {
    var full_path_buf: [std.fs.max_path_bytes]u8 = undefined;
    const full_path = lib.h0.resolvePath(&full_path_buf, www_dir, path) orelse return error.BadPathName;
    return sys.readFileAlloc(alloc, full_path, 10 * 1024 * 1024);
}

fn loadFile(alloc: std.mem.Allocator, path: []const u8) ![]u8 {
    return sys.readFileAlloc(alloc, path, 65536);
}

/// Discover the server's non-loopback IPv4 and IPv6 addresses from network interfaces.
fn getServerAddresses() struct { ipv4: ?[4]u8, ipv6: ?[16]u8 } {
    // getifaddrs is POSIX, and the interop runner only runs this in a Linux
    // container. Elsewhere it finds nothing.
    if (@import("builtin").os.tag == .windows) return .{ .ipv4 = null, .ipv6 = null };

    const IfAddrs = extern struct {
        ifa_next: ?*@This(),
        ifa_name: [*:0]const u8,
        ifa_flags: c_uint,
        ifa_addr: ?*posix.sockaddr.storage,
        ifa_netmask: ?*posix.sockaddr.storage,
        ifa_ifu: ?*posix.sockaddr.storage,
        ifa_data: ?*anyopaque,
    };

    const getifaddrs_c = struct {
        extern "c" fn getifaddrs(ifap: *?*IfAddrs) c_int;
        extern "c" fn freeifaddrs(ifa: *IfAddrs) void;
    };

    var ifap: ?*IfAddrs = null;
    if (getifaddrs_c.getifaddrs(&ifap) != 0) return .{ .ipv4 = null, .ipv6 = null };
    defer if (ifap) |p| getifaddrs_c.freeifaddrs(p);

    var ipv4: ?[4]u8 = null;
    var ipv6: ?[16]u8 = null;

    var ifa = ifap;
    while (ifa) |a| {
        defer ifa = a.ifa_next;
        const addr = a.ifa_addr orelse continue;
        if (addr.family == posix.AF.INET) {
            const in_addr: *const posix.sockaddr.in = @ptrCast(@alignCast(addr));
            const bytes: [4]u8 = @bitCast(in_addr.addr);
            if (bytes[0] != 127) {
                ipv4 = bytes;
            }
        } else if (addr.family == posix.AF.INET6) {
            const in6_addr: *const posix.sockaddr.in6 = @ptrCast(@alignCast(addr));
            if (in6_addr.addr[0] == 0 and in6_addr.addr[1] == 0 and
                in6_addr.addr[2] == 0 and in6_addr.addr[3] == 0 and
                in6_addr.addr[4] == 0 and in6_addr.addr[5] == 0 and
                in6_addr.addr[6] == 0 and in6_addr.addr[7] == 0 and
                in6_addr.addr[8] == 0 and in6_addr.addr[9] == 0 and
                in6_addr.addr[10] == 0 and in6_addr.addr[11] == 0 and
                in6_addr.addr[12] == 0 and in6_addr.addr[13] == 0 and
                in6_addr.addr[14] == 0)
            {
                continue;
            }
            if (in6_addr.addr[0] == 0xfe and (in6_addr.addr[1] & 0xc0) == 0x80) {
                continue;
            }
            ipv6 = in6_addr.addr;
        }
    }

    return .{ .ipv4 = ipv4, .ipv6 = ipv6 };
}
