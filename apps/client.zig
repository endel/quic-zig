const std = @import("std");
const posix = std.posix;
const assert = std.debug.assert;
const net = @import("quic").sockaddr;

const quic = @import("quic");
const sys = quic.sys;
const connection = quic.connection;
const tls13 = quic.tls13;
const ecn_socket = quic.ecn_socket;
const h3 = quic.h3;
const qpack = quic.qpack;
const Certificate = std.crypto.Certificate;

const MAX_DATAGRAM_SIZE: usize = 1500;

comptime {
    assert(MAX_DATAGRAM_SIZE >= 1200); // an Initial datagram is padded to 1200 bytes
}

/// A connection with the socket and addresses it is driven over.
const Link = struct {
    sockfd: posix.socket_t,
    conn: *connection.Connection,
    local_addr: net.Address,
    remote_addr: posix.sockaddr.storage,
    addr_size: posix.socklen_t,
};

/// Feeds every waiting datagram to the connection and follows the peer's
/// address; ends when the socket has nothing more.
fn recvAll(link: *Link) void {
    var bytes: [8192]u8 = undefined;
    while (ecn_socket.recvmsgEcn(link.sockfd, &bytes)) |recv_result| {
        link.remote_addr = recv_result.from_addr;
        link.addr_size = recv_result.addr_len;
        link.conn.handleDatagram(bytes[0..recv_result.bytes_read], .{
            .to = connection.sockaddrToStorage(&link.local_addr.any),
            .from = link.remote_addr,
            .ecn = recv_result.ecn,
            .datagram_size = recv_result.bytes_read,
        });
    } else |_| {}
}

fn sendAll(link: *const Link) void {
    const conn = link.conn;
    var out: [MAX_DATAGRAM_SIZE]u8 = undefined;
    var count: u32 = 0;
    while (count < 20) : (count += 1) {
        const n = conn.send(&out) catch break;
        if (n == 0) break;
        assert(n <= out.len);
        ecn_socket.setEcnMark(link.sockfd, conn.getEcnMark()) catch {}; // ECN is optional
        _ = sys.sendto(link.sockfd, out[0..n], 0, @ptrCast(&link.remote_addr), link.addr_size) catch break;
    }
}

pub fn main(init: std.process.Init.Minimal) !void {
    var arena = std.heap.ArenaAllocator.init(std.heap.page_allocator);
    defer arena.deinit();
    const alloc = arena.allocator();

    const port = mainParsePort(init.args);
    const server_addr = try net.Address.parseIp4("127.0.0.1", port);
    const sockfd = try sys.udpSocket(posix.AF.INET, .{});
    defer sys.close(sockfd);

    // Create a local socket with any available port
    const local_addr = try net.Address.parseIp4("127.0.0.1", 0);
    try sys.bind(sockfd, &local_addr.any, local_addr.getOsSockLen());
    ecn_socket.enableEcnRecv(sockfd) catch {}; // ECN is optional
    std.log.info("QUIC H3 client connecting to 127.0.0.1:{d}", .{port});

    // Create TLS config for the client
    const alpn = try alloc.alloc([]const u8, 1);
    alpn[0] = "h3";

    // TODO(zig-0.16): Certificate.Bundle.addCertsFromFilePath now requires
    // an Io instance (std.Io.Dir-based). Bypassing cert verification here
    // for the migration experiment; restore once Io is threaded through apps.
    var ca_bundle: Certificate.Bundle = .empty;
    defer ca_bundle.deinit(alloc);

    const tls_config: tls13.TlsConfig = .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = alpn,
        .server_name = "localhost",
        .skip_cert_verify = true,
        .ca_bundle = &ca_bundle,
    };

    // Create client connection with TLS config
    var conn = try connection.connect(
        alloc,
        "localhost",
        .{},
        tls_config,
        null, // no NEW_TOKEN from previous connection
    );

    var link: Link = .{
        .sockfd = sockfd,
        .conn = &conn,
        .local_addr = local_addr,
        .remote_addr = connection.sockaddrToStorage(&server_addr.any),
        .addr_size = 0,
    };
    link.addr_size = connection.sockaddrLen(&link.remote_addr);

    if (!mainHandshake(&link)) return;

    var h3_conn = h3.H3Connection.init(alloc, &conn, false);
    defer h3_conn.deinit();
    try mainFetch(&link, &h3_conn);

    mainClose(&link);
}

fn mainParsePort(process_args: std.process.Args) u16 {
    // Parse --port argument
    var port: u16 = 4434;
    var args = sys.argsIterator(process_args);
    _ = args.next(); // skip program name
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |port_str| {
                port = std.fmt.parseInt(u16, port_str, 10) catch 4434;
            }
        }
    }
    return port;
}

/// Completes the handshake; returns false, having logged it, when it does not.
fn mainHandshake(link: *Link) bool {
    const conn = link.conn;
    // === Handshake ===
    var iteration: u32 = 0;
    while (conn.state != .connected and iteration < 1000) : (iteration += 1) {
        conn.onTimeout() catch {}; // retried on the next pass
        sendAll(link);
        recvAll(link);
        if (conn.state == .connected) break;
        sys.sleepNs(1 * std.time.ns_per_ms);
    }

    if (conn.state != .connected) {
        std.log.err("handshake did not complete after {d} iterations", .{iteration});
        return false;
    }
    std.log.info("handshake complete, connection active", .{});

    // Send handshake completion packets (Finished, ACKs) and let server process them
    sendAll(link);
    sys.sleepNs(5 * std.time.ns_per_ms);
    recvAll(link);
    conn.onTimeout() catch {}; // the request loop fires timers again
    sendAll(link);

    // Sync remote_addr from active path (may have changed due to preferred address migration)
    link.remote_addr = conn.peerAddress().*;
    return true;
}

/// Sends `GET /` and logs what comes back.
fn mainFetch(link: *Link, h3_conn: *h3.H3Connection) !void {
    const conn = link.conn;
    // === HTTP/3 request ===
    try h3_conn.initConnection();

    const req_headers = [_]qpack.Header{
        .{ .name = ":method", .value = "GET" },
        .{ .name = ":scheme", .value = "https" },
        .{ .name = ":authority", .value = "localhost" },
        .{ .name = ":path", .value = "/" },
        .{ .name = "user-agent", .value = "quic-zig/1.0" },
    };
    const req_stream_id = try h3_conn.sendRequest(&req_headers, null);
    std.log.info("H3: sent GET / request on stream {d}", .{req_stream_id});

    // Flush all pending data (H3 control streams + request)
    sendAll(link);

    // === Read response ===
    var got_response = false;
    var response_iteration: u32 = 0;

    while (!got_response and response_iteration < 200) : (response_iteration += 1) {
        recvAll(link);
        conn.onTimeout() catch {}; // retried on the next pass
        sendAll(link);

        if (conn.state == .draining) break;

        if (mainFetchPollEvents(h3_conn)) got_response = true;

        if (!got_response) {
            sys.sleepNs(1 * std.time.ns_per_ms);
        }
    }

    if (!got_response) {
        std.log.warn("no H3 response received", .{});
    }

    // Check for session ticket (for 0-RTT resumption on next connection)
    if (conn.session_ticket) |ticket| {
        std.log.info("received session ticket (len={d}, lifetime={d}s) - can use for 0-RTT resumption", .{ ticket.ticket_len, ticket.lifetime });
    }
}

/// Logs every pending H3 event; returns whether a response body or the end of
/// the stream was among them.
fn mainFetchPollEvents(h3_conn: *h3.H3Connection) bool {
    var got_response = false;
    // Poll for H3 events
    while (h3_conn.poll() catch null) |event| {
        switch (event) {
            .settings => |settings| {
                std.log.info("H3: received peer SETTINGS (qpack_max_table_capacity={d})", .{settings.qpack_max_table_capacity});
            },
            .headers => |hdr| {
                std.log.info("H3: received response headers on stream {d}", .{hdr.stream_id});
                for (hdr.headers) |h_item| {
                    std.log.info("  {s}: {s}", .{ h_item.name, h_item.value });
                }
            },
            .data => |d| {
                std.log.info("H3: received response body ({d} bytes)", .{d.len});
                var body_buf: [8192]u8 = undefined;
                var n = h3_conn.recvBody(&body_buf);
                while (n > 0) : (n = h3_conn.recvBody(&body_buf)) {
                    std.debug.print("Response: {s}\n", .{body_buf[0..n]});
                }
                got_response = true;
            },
            .finished => |stream_id| {
                std.log.info("H3: stream {d} finished", .{stream_id});
                got_response = true;
            },
            .goaway => |id| {
                std.log.info("H3: received GOAWAY (id={d})", .{id});
            },
            .connect_request => {},
            .shutdown_complete => {},
            .request_cancelled, .writable => {},
        }
    }
    return got_response;
}

fn mainClose(link: *Link) void {
    const conn = link.conn;
    // === Close connection ===
    conn.close(0, "done");
    sendAll(link);

    // Drain: wait for connection to terminate (3×PTO)
    var drain_iter: u32 = 0;
    while (!conn.isClosed() and drain_iter < 30) : (drain_iter += 1) {
        sys.sleepNs(5 * std.time.ns_per_ms);
        conn.onTimeout() catch break;

        recvAll(link);
        sendAll(link);
    }
    std.log.info("connection closed cleanly", .{});
}
