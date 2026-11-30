const std = @import("std");
const quic = @import("quic");
const sys = quic.sys;
const event_loop = quic.event_loop;
const qpack = quic.qpack;
const wt_protocol = quic.webtransport_protocol;
const tls13 = quic.tls13;
const connection = quic.connection;
const quic_lb = quic.quic_lb;

pub const std_options: std.Options = .{
    .log_level = .err,
};

const EchoHandler = struct {
    pub const protocol: event_loop.Protocol = .webtransport;
    // Advertised in server preference order. "echo" is here so a browser
    // that is not a MoQ client still has something to agree on.
    const SUPPORTED_PROTOCOLS = [_][]const u8{ "moqt-18", "moqt-17", "echo" };

    pub fn onConnectRequest(
        _: *EchoHandler,
        session: *event_loop.Session,
        session_id: u64,
        _: []const u8,
        headers: []const qpack.Header,
    ) void {
        // draft-ietf-webtrans-http3-13 §3.3 application-protocol negotiation.
        var scratch: [256]u8 = undefined;
        var value_buf: [64]u8 = undefined;
        if (wt_protocol.findHeader(headers, wt_protocol.HEADER_AVAILABLE)) |offer| {
            if (wt_protocol.selectFromOffer(offer, &SUPPORTED_PROTOCOLS, &scratch)) |name| {
                std.debug.print("WT protocol negotiated: {s}\n", .{name});
                if (wt_protocol.encodeItem(name, &value_buf)) |encoded| {
                    const extra = [_]qpack.Header{
                        .{ .name = wt_protocol.HEADER_SELECTED, .value = encoded },
                    };
                    // unanswered, the CONNECT is the browser's to time out
                    session.acceptSessionWithHeaders(session_id, &extra) catch {};
                    return;
                } else |_| {}
            }
        }
        session.acceptSession(session_id) catch return;
    }

    pub fn onStreamData(_: *EchoHandler, session: *event_loop.Session, stream_id: u64, data: []const u8, fin: bool) void {
        if (data.len == 0) {
            if (fin) session.closeStream(stream_id);
            return;
        }
        var echo_buf: [1024]u8 = undefined;
        const echo_msg = std.fmt.bufPrint(&echo_buf, "Echo: {s}", .{data}) catch return;
        session.sendStreamData(stream_id, echo_msg) catch return;
        if (fin) session.closeStream(stream_id);
    }

    pub fn onDatagram(_: *EchoHandler, session: *event_loop.Session, session_id: u64, data: []const u8) void {
        var echo_buf: [1024]u8 = undefined;
        const echo_msg = std.fmt.bufPrint(&echo_buf, "Echo: {s}", .{data}) catch return;
        session.sendDatagram(session_id, echo_msg) catch return;
    }
};

pub fn main(init: std.process.Init.Minimal) !void {
    // A server outlives its streams, so it needs an allocator that reuses what
    // they give back — an arena would grow for as long as the process runs.
    const alloc = std.heap.smp_allocator;

    // Parse args
    var port: u16 = 4433;
    var cert_path: []const u8 = "interop/browser/certs/server.crt";
    var key_path: []const u8 = "interop/browser/certs/server.key";
    var server_id_hex: ?[]const u8 = null;
    var lb_key_hex: ?[]const u8 = null;
    var disable_pmtud = false;

    var args = sys.argsIterator(init.args);
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |v| port = std.fmt.parseInt(u16, v, 10) catch 4433;
        } else if (std.mem.eql(u8, arg, "--cert")) {
            if (args.next()) |v| cert_path = v;
        } else if (std.mem.eql(u8, arg, "--key")) {
            if (args.next()) |v| key_path = v;
        } else if (std.mem.eql(u8, arg, "--server-id")) {
            if (args.next()) |v| server_id_hex = v;
        } else if (std.mem.eql(u8, arg, "--lb-key")) {
            if (args.next()) |v| lb_key_hex = v;
        } else if (std.mem.eql(u8, arg, "--disable-pmtud")) {
            disable_pmtud = true;
        }
    }

    // Build QUIC-LB config if --server-id is provided
    var conn_config_value: connection.ConnectionConfig = .{
        .max_datagram_frame_size = 65536,
    };
    var conn_config: ?connection.ConnectionConfig = null;
    if (disable_pmtud) {
        conn_config_value.disable_pmtud = true;
        conn_config = conn_config_value;
    }
    if (server_id_hex) |sid_hex| {
        const cfg = mainQuicLbConfig(sid_hex, lb_key_hex) catch return; // logged already
        conn_config_value.quic_lb = cfg;
        conn_config = conn_config_value;
        std.debug.print("QUIC-LB: server_id={s}, nonce_len={d}, encrypted={}\n", .{
            sid_hex, cfg.nonce_len, cfg.key != null,
        });
    }

    try mainPrintCertHash(alloc, cert_path);

    var handler = EchoHandler{};
    var server = try event_loop.Server(EchoHandler).init(alloc, &handler, .{
        .address = "0.0.0.0",
        .port = port,
        .cert_path = cert_path,
        .key_path = key_path,
        .conn_config = conn_config,
        .http1 = .{ .static_dir = "interop/browser" },
    });
    defer server.deinit();

    std.debug.print("Listening on https://0.0.0.0:{d} (QUIC/WebTransport)\n", .{port});
    std.debug.print("Serving static files on https://0.0.0.0:{d} (HTTP/1.1+TLS)\n\n", .{port});
    try server.run();
}

/// Builds the QUIC-LB config from the --server-id and --lb-key hex. An invalid
/// one is logged and returned as an error.
fn mainQuicLbConfig(
    sid_hex: []const u8,
    lb_key_hex: ?[]const u8,
) error{InvalidArgument}!quic_lb.Config {
    var cfg = quic_lb.Config{
        .config_id = 0,
        .server_id_len = @intCast(sid_hex.len / 2),
        .nonce_len = 6,
    };
    _ = std.fmt.hexToBytes(cfg.server_id[0..cfg.server_id_len], sid_hex) catch {
        std.log.err("invalid --server-id hex: {s}", .{sid_hex});
        return error.InvalidArgument;
    };
    if (lb_key_hex) |khex| {
        if (khex.len != 32) {
            std.log.err("--lb-key must be 32 hex chars", .{});
            return error.InvalidArgument;
        }
        var key: [16]u8 = undefined;
        _ = std.fmt.hexToBytes(&key, khex) catch {
            std.log.err("invalid --lb-key hex", .{});
            return error.InvalidArgument;
        };
        cfg.key = key;
    }
    return cfg;
}

fn mainPrintCertHash(alloc: std.mem.Allocator, cert_path: []const u8) !void {
    // Print certificate SHA-256 hash for browser pinning
    const server_cert_pem = try sys.readFileAlloc(alloc, cert_path, 8192);
    var cert_der_buf: [4096]u8 = undefined;
    const cert_der = try tls13.parsePemCert(server_cert_pem, &cert_der_buf);

    var cert_hash: [32]u8 = undefined;
    std.crypto.hash.sha2.Sha256.hash(cert_der, &cert_hash, .{});
    std.debug.print("\n=== Browser WebTransport Server ===\n", .{});
    std.debug.print("Certificate SHA-256: ", .{});
    for (cert_hash) |byte| {
        std.debug.print("{x:0>2}", .{byte});
    }
    std.debug.print("\n", .{});

    std.debug.print("JS: new Uint8Array([", .{});
    for (cert_hash, 0..) |byte, idx| {
        if (idx > 0) std.debug.print(", ", .{});
        std.debug.print("{d}", .{byte});
    }
    std.debug.print("])\n\n", .{});
}
