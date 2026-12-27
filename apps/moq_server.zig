// MoQ Transport draft-17 server over raw QUIC.
//
// Accepts MoQ client connections, exchanges SETUP, handles SUBSCRIBE,
// publishes a synthetic clock track. For interop testing against moq-rs.
//
// Usage:
//   zig-out/bin/moq-server --port 4443

const std = @import("std");
const quic = @import("quic");
const io_compat = @import("quic").io_compat;
const sys = quic.sys;
const event_loop = quic.event_loop;
const tls13 = quic.tls13;

const moq_wire = quic.moq.wire;
const moq_msg = quic.moq.message;
const moq_codes = quic.moq.message_codes;
const moq_obj = quic.moq.object;
const moq_version = quic.moq.version;
const relay_test = @import("relay_test.zig");

pub const std_options: std.Options = .{ .log_level = .debug };

const StreamRole = enum { control, request, data, unknown };

const MAX_SUBSCRIBERS: usize = 16;
const Subscriber = struct {
    active: bool = false,
    track_alias: u64 = 0,
};

/// What the server knows of one connection.
const Client = struct {
    draft: moq_version.Draft,
    setup_sent: bool = false,
    subscribers: [MAX_SUBSCRIBERS]Subscriber = @splat(.{}),
    subscriber_count: usize = 0,
    group_id: u64 = 0,
    last_tick_ns: i128 = 0,

    stream_roles: [256]StreamRole = @splat(.unknown),

    fn setRole(self: *Client, sid: u64, role: StreamRole) void {
        if (sid < 256) self.stream_roles[@intCast(sid)] = role;
    }
    fn getRole(self: *Client, sid: u64) StreamRole {
        if (sid < 256) return self.stream_roles[@intCast(sid)];
        return .unknown;
    }

    fn handleNewStream(self: *Client, session: *event_loop.Session, stream_id: u64, data: []const u8) void {
        const parsed = moq_msg.parseEnvelope(data) catch return;

        if (parsed.env.type == moq_codes.MSG_SETUP) {
            self.setRole(stream_id, .control);
            const opts = moq_msg.decodeSetupPayload(parsed.env.payload) catch return;
            std.debug.print("[MoQ] Received SETUP", .{});
            if (opts.implementation) |impl| std.debug.print(" impl=\"{f}\"", .{std.zig.fmtString(impl)});
            std.debug.print("\n", .{});

            if (!self.setup_sent) {
                // Open our control uni stream and send SETUP back.
                const conn = session.entry.conn;
                const send_stream = conn.openUniStream() catch return;

                var buf: [256]u8 = undefined;
                var fbs = io_compat.fixedBufferStream(&buf);
                moq_msg.writeSetup(&fbs, .{
                    .implementation = "quic-zig/moq-server",
                }) catch return;
                send_stream.writeData(buf[0..fbs.seek]) catch return;
                self.setup_sent = true;
                std.debug.print("[MoQ] Sent SETUP on stream {d}\n", .{send_stream.stream_id});
            }
        } else {
            // Bidi request stream.
            self.setRole(stream_id, .request);
            self.handleRequest(session, stream_id, data);
        }
    }

    fn handleControl(stream_id: u64, data: []const u8) void {
        const parsed = moq_msg.parseEnvelope(data) catch return;
        std.debug.print("[MoQ] Control msg type=0x{x} on stream {d}\n", .{ parsed.env.type, stream_id });
    }

    fn handleRequest(self: *Client, session: *event_loop.Session, stream_id: u64, data: []const u8) void {
        const parsed = moq_msg.parseEnvelope(data) catch return;
        switch (parsed.env.type) {
            moq_codes.MSG_SUBSCRIBE => self.handleSubscribe(session, stream_id, parsed.env.payload),
            else => std.debug.print("[MoQ] Request type=0x{x} on stream {d}\n", .{ parsed.env.type, stream_id }),
        }
    }

    fn handleSubscribe(self: *Client, session: *event_loop.Session, stream_id: u64, payload: []const u8) void {
        var ns_buf: moq_msg.NamespaceBuf = undefined;
        const sub = moq_msg.decodeSubscribe(payload, &ns_buf, self.draft) catch |e| return refuse(session, stream_id, e);
        std.debug.print("[MoQ] SUBSCRIBE ns_parts={d} name=\"{f}\"\n", .{ sub.track_namespace.len, std.zig.fmtString(sub.track_name) });

        const alias: u64 = self.subscriber_count + 1;

        // Send SUBSCRIBE_OK on the same bidi stream.
        const conn = session.entry.conn;
        const stream = conn.streams.getStream(stream_id) orelse return;
        var buf: [256]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        moq_msg.writeSubscribeOk(&fbs, .{
            .track_alias = alias,
        }) catch return;
        stream.send.writeData(buf[0..fbs.seek]) catch return;

        if (self.subscriber_count < MAX_SUBSCRIBERS) {
            self.subscribers[self.subscriber_count] = .{ .active = true, .track_alias = alias };
            self.subscriber_count += 1;
        }
        std.debug.print("[MoQ] Sent SUBSCRIBE_OK alias={d}\n", .{alias});

        // Publish first object immediately.
        self.publishOneTick(conn);
    }

    fn refuse(session: *event_loop.Session, stream_id: u64, e: anyerror) void {
        const stream = session.entry.conn.streams.getStream(stream_id) orelse return;
        var buf: [64]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        moq_msg.writeRequestError(&fbs, .{
            .error_code = if (e == error.InvalidFilter) moq_codes.ERR_INVALID_FILTER else moq_codes.ERR_MALFORMED_TRACK,
        }) catch return;
        stream.send.writeData(buf[0..fbs.seek]) catch return;
        stream.send.close();
        std.debug.print("[MoQ] Refused SUBSCRIBE: {t}\n", .{e});
    }

    fn publishOneTick(self: *Client, conn: *@import("quic").connection.Connection) void {
        var payload_buf: [128]u8 = undefined;
        const payload = std.fmt.bufPrint(&payload_buf, "tick {d}", .{self.group_id}) catch return;

        for (self.subscribers[0..self.subscriber_count]) |*sub| {
            if (!sub.active) continue;

            const data_stream = conn.openUniStream() catch |e| {
                std.debug.print("[MoQ] openUniStream failed: {}\n", .{e});
                continue;
            };

            var buf: [256]u8 = undefined;
            var fbs = io_compat.fixedBufferStream(&buf);
            const w = &fbs;

            moq_obj.writeSubgroupHeader(w, .{
                .track_alias = sub.track_alias,
                .group = self.group_id,
                .subgroup = 0,
                .publisher_priority = 128,
                .end_of_group = true,
                .per_object_properties = false,
                .first_object = true,
            }, self.draft) catch continue;

            moq_wire.writeVarInt(w, 0) catch continue;
            moq_wire.writeVarInt(w, payload.len) catch continue;
            w.writeAll(payload) catch continue;

            data_stream.writeData(buf[0..fbs.seek]) catch |e| {
                std.debug.print("[MoQ] writeData failed: {}\n", .{e});
                continue;
            };
            data_stream.close();
        }

        std.debug.print("[MoQ] Published group {d}\n", .{self.group_id});
        self.group_id += 1;
    }

    fn tick(self: *Client, conn: *@import("quic").connection.Connection) void {
        if (self.subscriber_count == 0) return;

        const now: i128 = sys.nanoTimestamp();
        if (self.last_tick_ns == 0) self.last_tick_ns = now;
        if (now - self.last_tick_ns < 1_000_000_000) return;
        self.last_tick_ns = now;

        self.publishOneTick(conn);
    }
};

const MoqServerHandler = struct {
    pub const protocol: event_loop.Protocol = .quic;
    /// The publish tick is ours, not QUIC's, so the loop has to be woken
    /// on a cadence rather than only when the peer sends something.
    pub const poll_interval_ms: u64 = 100;

    alloc: std.mem.Allocator,
    /// By `Session.id`, from a connection's first data to its end.
    clients: std.AutoHashMapUnmanaged(u64, Client) = .empty,

    pub fn onStreamData(self: *MoqServerHandler, session: *event_loop.Session, stream_id: u64, data: []const u8, _: bool) void {
        if (data.len == 0) return;
        const slot = self.clients.getOrPut(self.alloc, session.id()) catch return;
        const client = slot.value_ptr;
        // The ALPN says which of the drafts we offer the client picked.
        if (!slot.found_existing) client.* = .{ .draft = moq_version.Draft.fromAlpn(session.alpn()) orelse moq_version.DEFAULT };

        switch (client.getRole(stream_id)) {
            .unknown => client.handleNewStream(session, stream_id, data),
            .control => Client.handleControl(stream_id, data),
            .request => client.handleRequest(session, stream_id, data),
            .data => {},
        }
    }

    pub fn onPollComplete(self: *MoqServerHandler, session: *event_loop.Session) void {
        const client = self.clients.getPtr(session.id()) orelse return;
        client.tick(session.entry.conn);
    }

    pub fn onConnectionClosed(self: *MoqServerHandler, session: *event_loop.Session) void {
        _ = self.clients.remove(session.id());
    }
};

pub fn main(init: std.process.Init.Minimal) !void {
    // A server outlives its streams, so it needs an allocator that reuses what
    // they give back — an arena would grow for as long as the process runs.
    const alloc = std.heap.smp_allocator;

    var port: u16 = 4443;
    var cert_path: []const u8 = "interop/certs/server.crt";
    var key_path: []const u8 = "interop/certs/server.key";

    var args = sys.argsIterator(init.args);
    _ = args.next();
    while (args.next()) |arg| {
        if (std.mem.eql(u8, arg, "--port")) {
            if (args.next()) |v| port = std.fmt.parseInt(u16, v, 10) catch 4443;
        } else if (std.mem.eql(u8, arg, "--cert")) {
            if (args.next()) |v| cert_path = v;
        } else if (std.mem.eql(u8, arg, "--key")) {
            if (args.next()) |v| key_path = v;
        }
    }

    // Build TLS config with both "moqt-17" and "h3" ALPNs.
    const server_cert_pem = try sys.readFileAlloc(alloc, cert_path, 8192);
    const server_key_pem = try sys.readFileAlloc(alloc, key_path, 8192);
    const cert_chain = try tls13.parsePemCertChain(alloc, server_cert_pem);
    var key_der_buf: [4096]u8 = undefined;
    const key_der = try tls13.parsePemPrivateKey(server_key_pem, &key_der_buf);
    const key = try tls13.extractPrivateKey(key_der);
    const key_owned = try alloc.dupe(u8, key.bytes);

    // Advertise every draft we implement; the peer chooses.
    const alpn = try alloc.alloc([]const u8, moq_version.PREFERRED.len);
    _ = moq_version.alpnOffer(moq_version.PREFERRED, alpn);

    var ticket_key: [16]u8 = undefined;
    sys.randomBytes(&ticket_key);

    std.debug.print("\n=== MoQ Server (draft-17, raw QUIC) ===\n", .{});
    std.debug.print("Listening on 0.0.0.0:{d}  ALPN:", .{port});
    for (alpn) |a| std.debug.print(" {s}", .{a});
    std.debug.print(", h3\n\n", .{});

    var handler: MoqServerHandler = .{ .alloc = alloc };
    var server = try event_loop.Server(MoqServerHandler).init(alloc, &handler, .{
        .address = "0.0.0.0",
        .port = port,
        .cert_path = cert_path,
        .key_path = key_path,
        .tls_config = .{
            .cert_chain_der = cert_chain,
            .private_key_bytes = key_owned,
            .private_key_algorithm = key.algorithm,
            .alpn = alpn,
            .ticket_key = ticket_key,
        },
    });
    defer server.deinit();
    try server.run();
}

test "a SUBSCRIBE the server can't do is refused, not left unanswered" {
    const testing = std.testing;
    const alloc = testing.allocator;
    const conn = try relay_test.conn();
    defer relay_test.free(conn);
    var entry: quic.connection_manager.ConnEntry = .{ .conn = conn };
    var session: event_loop.Session = .{ .entry = &entry };
    var handler: MoqServerHandler = .{ .alloc = alloc };
    defer handler.clients.deinit(alloc);
    try handler.clients.put(alloc, session.id(), .{ .draft = .draft_22 });

    // Request ID 0, namespace "n", track "t": a Range Filter, then no parameters where one is due.
    const head = [_]u8{ 0, 1, 1, 'n', 1, 't' };
    const Case = struct { params: []const u8, code: u64 };
    for ([_]Case{
        .{ .params = &.{ 1, moq_msg.ParamType.SUBGROUP_FILTER, 2, 0, 1 }, .code = moq_codes.ERR_INVALID_FILTER },
        .{ .params = &.{1}, .code = moq_codes.ERR_MALFORMED_TRACK },
    }, 0..) |c, i| {
        const sid = 4 * i;
        const stream = try conn.streams.getOrCreateStream(sid);
        var payload: [16]u8 = undefined;
        @memcpy(payload[0..head.len], &head);
        @memcpy(payload[head.len..][0..c.params.len], c.params);
        var buf: [32]u8 = undefined;
        var fbs = io_compat.fixedBufferStream(&buf);
        try moq_msg.writeEnvelope(&fbs, moq_codes.MSG_SUBSCRIBE, payload[0 .. head.len + c.params.len]);
        handler.onStreamData(&session, sid, buf[0..fbs.seek], false);

        const answer = try moq_msg.parseEnvelope(stream.send.write_buffer.items);
        try testing.expectEqual(moq_codes.MSG_REQUEST_ERROR, answer.env.type);
        try testing.expectEqual(c.code, (try moq_msg.decodeRequestError(answer.env.payload)).error_code);
        try testing.expect(stream.send.fin_queued);
    }
}
