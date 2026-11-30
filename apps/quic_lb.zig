// QUIC Load Balancer — standalone UDP packet forwarder
//
// Reads a config file, binds to a listen address, and routes
// incoming QUIC packets to backend servers based on the server_id
// extracted from QUIC-LB encoded connection IDs.
//
// Config file format (one directive per line):
//   listen 0.0.0.0:443
//   config_id 0
//   server_id_len 2
//   nonce_len 6
//   key 0123456789abcdef0123456789abcdef
//   server 0001 10.0.0.1:4433
//   server 0002 10.0.0.2:4433

const std = @import("std");
const posix = std.posix;
const assert = std.debug.assert;
const net = @import("quic").sockaddr;
const quic = @import("quic");
const sys = quic.sys;
const quic_lb = quic.quic_lb;

const MAX_PACKET_SIZE: usize = 1500;
const MAX_SERVERS: usize = 256;
const MAX_CLIENTS: usize = 4096;
comptime {
    // storeClientMapping evicts into slot 0 of a full table.
    assert(MAX_CLIENTS > 0);
    // A ClientMapping holds any QUIC v1 connection ID.
    assert(@sizeOf(@FieldType(ClientMapping, "cid")) == 20);
}

/// Mapping: server_id (hex) → backend address
const ServerMapping = struct {
    server_id: [15]u8 = @splat(0),
    server_id_len: u4 = 0,
    addr: net.Address,
};

/// Mapping: connection ID → client address (for return traffic)
/// We store the client's SCID (which becomes the server's DCID in responses)
const ClientMapping = struct {
    /// Client's SCID (the DCID the server will use when responding)
    cid: [20]u8 = @splat(0),
    cid_len: u8 = 0,
    client_addr: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage),
    backend_addr: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage),
    occupied: bool = false,
    last_seen: i64 = 0,
};

const LbConfig = struct {
    listen_addr: net.Address = net.Address.initIp4(.{ 0, 0, 0, 0 }, 443),
    lb_config: quic_lb.Config = .{
        .config_id = 0,
        .server_id_len = 2,
        .nonce_len = 6,
    },
    servers: [MAX_SERVERS]ServerMapping = undefined,
    server_count: u32 = 0,
};

fn parseConfigFileKey(config: *LbConfig, hex: []const u8) !void {
    if (hex.len != 32) {
        std.log.err("key must be 32 hex chars (16 bytes), got {d}", .{hex.len});
        return error.InvalidConfig;
    }
    var key: [16]u8 = undefined;
    _ = std.fmt.hexToBytes(&key, hex) catch {
        std.log.err("invalid hex key: {s}", .{hex});
        return error.InvalidConfig;
    };
    config.lb_config.key = key;
}

/// Parse: <server_id_hex> <backend_addr>
fn parseConfigFileServer(config: *LbConfig, rest: []const u8) !void {
    const space_idx = std.mem.indexOf(u8, rest, " ") orelse {
        std.log.err("invalid server line: {s}", .{rest});
        return error.InvalidConfig;
    };
    const sid_hex = rest[0..space_idx];
    const addr_str = std.mem.trim(u8, rest[space_idx + 1 ..], &std.ascii.whitespace);

    if (config.server_count >= MAX_SERVERS) {
        std.log.err("too many servers (max {d})", .{MAX_SERVERS});
        return error.InvalidConfig;
    }

    var mapping = &config.servers[config.server_count];
    const sid_len = config.lb_config.server_id_len;
    if (sid_hex.len != @as(usize, sid_len) * 2) {
        std.log.err("server_id hex length mismatch: expected {d} chars, got {d}", .{ @as(usize, sid_len) * 2, sid_hex.len });
        return error.InvalidConfig;
    }
    _ = std.fmt.hexToBytes(mapping.server_id[0..sid_len], sid_hex) catch {
        std.log.err("invalid server_id hex: {s}", .{sid_hex});
        return error.InvalidConfig;
    };
    mapping.server_id_len = sid_len;
    mapping.addr = parseAddress(addr_str) orelse {
        std.log.err("invalid server address: {s}", .{addr_str});
        return error.InvalidConfig;
    };
    config.server_count += 1;
    assert(config.server_count <= MAX_SERVERS);
}

fn parseConfigFile(path: []const u8, allocator: std.mem.Allocator) !LbConfig {
    var config = LbConfig{};

    const file_data = try sys.readFileAlloc(allocator, path, 64 * 1024);
    defer allocator.free(file_data);

    var line_iter = std.mem.splitScalar(u8, file_data, '\n');
    while (line_iter.next()) |line| {
        const trimmed = std.mem.trim(u8, line, &std.ascii.whitespace);
        if (trimmed.len == 0 or trimmed[0] == '#') continue;

        if (std.mem.startsWith(u8, trimmed, "listen ")) {
            const addr_str = std.mem.trim(u8, trimmed["listen ".len..], &std.ascii.whitespace);
            config.listen_addr = parseAddress(addr_str) orelse {
                std.log.err("invalid listen address: {s}", .{addr_str});
                return error.InvalidConfig;
            };
        } else if (std.mem.startsWith(u8, trimmed, "config_id ")) {
            const val = std.mem.trim(u8, trimmed["config_id ".len..], &std.ascii.whitespace);
            config.lb_config.config_id = std.fmt.parseInt(u3, val, 10) catch {
                std.log.err("invalid config_id: {s}", .{val});
                return error.InvalidConfig;
            };
        } else if (std.mem.startsWith(u8, trimmed, "server_id_len ")) {
            const val = std.mem.trim(u8, trimmed["server_id_len ".len..], &std.ascii.whitespace);
            config.lb_config.server_id_len = std.fmt.parseInt(u4, val, 10) catch {
                std.log.err("invalid server_id_len: {s}", .{val});
                return error.InvalidConfig;
            };
        } else if (std.mem.startsWith(u8, trimmed, "nonce_len ")) {
            const val = std.mem.trim(u8, trimmed["nonce_len ".len..], &std.ascii.whitespace);
            config.lb_config.nonce_len = std.fmt.parseInt(u5, val, 10) catch {
                std.log.err("invalid nonce_len: {s}", .{val});
                return error.InvalidConfig;
            };
        } else if (std.mem.startsWith(u8, trimmed, "key ")) {
            const hex = std.mem.trim(u8, trimmed["key ".len..], &std.ascii.whitespace);
            try parseConfigFileKey(&config, hex);
        } else if (std.mem.startsWith(u8, trimmed, "server ")) {
            const rest = std.mem.trim(u8, trimmed["server ".len..], &std.ascii.whitespace);
            try parseConfigFileServer(&config, rest);
        }
    }

    quic_lb.validate(&config.lb_config) catch {
        std.log.err("server_id_len + nonce_len must fit a 20-byte CID (at most 19), nonce_len at least 4, config_id at most 6", .{});
        return error.InvalidConfig;
    };
    return config;
}

fn parseAddress(addr_str: []const u8) ?net.Address {
    // Find last ':' for port separator
    const colon_idx = std.mem.lastIndexOf(u8, addr_str, ":") orelse return null;
    const host = addr_str[0..colon_idx];
    const port_str = addr_str[colon_idx + 1 ..];
    const port = std.fmt.parseInt(u16, port_str, 10) catch return null;

    // Try IPv4
    const ipv4 = net.Address.parseIp4(host, port) catch {
        // Try IPv6
        return net.Address.parseIp6(host, port) catch null;
    };
    return ipv4;
}

fn findBackend(config: *const LbConfig, server_id: []const u8) ?net.Address {
    const sid_len: usize = @as(usize, config.lb_config.server_id_len);
    assert(server_id.len >= sid_len);
    for (config.servers[0..config.server_count]) |mapping| {
        if (std.mem.eql(u8, mapping.server_id[0..sid_len], server_id[0..sid_len])) {
            return mapping.addr;
        }
    }
    return null;
}

pub fn main(init: std.process.Init.Minimal) !void {
    var gpa = std.heap.DebugAllocator(.{}){};
    defer _ = gpa.deinit();
    const allocator = gpa.allocator();

    // Parse command-line args
    var args = sys.argsIterator(init.args);
    _ = args.next(); // skip program name
    const config_path = args.next() orelse {
        std.log.err("usage: quic-lb <config-file>", .{});
        return;
    };

    const config = parseConfigFile(config_path, allocator) catch |err| {
        std.log.err("failed to parse config: {any}", .{err});
        return;
    };

    std.log.info("QUIC-LB: config_id={d}, server_id_len={d}, nonce_len={d}, encrypted={}", .{
        config.lb_config.config_id,
        config.lb_config.server_id_len,
        config.lb_config.nonce_len,
        config.lb_config.key != null,
    });
    std.log.info("QUIC-LB: {d} backend server(s) configured", .{config.server_count});

    // Create UDP socket
    const sock = try sys.udpSocket(posix.AF.INET, .{});
    defer sys.close(sock);

    // Bind to listen address
    try sys.bind(sock, &config.listen_addr.any, config.listen_addr.getOsSockLen());
    std.log.info("QUIC-LB: listening on port {d}", .{config.listen_addr.getPort()});

    // Client mappings for return traffic
    var client_mappings: [MAX_CLIENTS]ClientMapping = @splat(ClientMapping{});

    var next_rr: u32 = 0; // round-robin index for Initial packets
    var recv_buf: [MAX_PACKET_SIZE]u8 = undefined;
    var src_addr: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    var addr_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);

    // The forwarding loop runs until the process is killed.
    while (true) {
        // Try to receive a packet
        addr_len = @sizeOf(posix.sockaddr.storage);
        const recv_result = sys.recvfrom(sock, &recv_buf, 0, @ptrCast(&src_addr), &addr_len);
        const n = recv_result catch |err| {
            if (err == error.WouldBlock) {
                // No data, sleep briefly
                sys.sleepNs(1_000_000); // 1ms
                continue;
            }
            std.log.err("recvfrom error: {any}", .{err});
            continue;
        };

        if (n < 1) continue;

        const pkt = recv_buf[0..n];
        // Check if this is from a known backend (return traffic)
        if (isFromBackend(&config, &src_addr)) {
            mainForwardReturn(sock, &client_mappings, &src_addr, pkt);
        } else {
            mainForwardClient(sock, &config, &client_mappings, &next_rr, &src_addr, pkt);
        }
    }
}

/// Return traffic: backend to the client it is mapped to.
fn mainForwardReturn(
    sock: posix.socket_t,
    client_mappings: []ClientMapping,
    src_addr: *const posix.sockaddr.storage,
    pkt: []const u8,
) void {
    // Find client by: 1) DCID in response, 2) fallback to backend address
    const resp_dcid = extractDcid(pkt);
    const client_entry = if (resp_dcid) |dcid|
        findClientByCid(client_mappings, dcid) orelse findMappingForBackend(client_mappings, src_addr)
    else
        findMappingForBackend(client_mappings, src_addr);

    if (client_entry) |entry| {
        const client_sa: *const posix.sockaddr = @ptrCast(&entry.client_addr);
        const client_addr_len: posix.socklen_t = if (entry.client_addr.family == posix.AF.INET6)
            @sizeOf(posix.sockaddr.in6)
        else
            @sizeOf(posix.sockaddr.in);
        _ = sys.sendto(sock, pkt, 0, client_sa, client_addr_len) catch |err| {
            std.log.err("sendto client error: {any}", .{err});
            return;
        };
    }
}

/// Where a client packet's DCID sits; null when the packet is too short.
const DcidRange = struct { long: bool, offset: usize, len: usize };

fn mainDcidRange(config: *const LbConfig, pkt: []const u8) ?DcidRange {
    assert(pkt.len >= 1);
    // QUIC long header: byte 0 has form bit (1), then DCID starts at offset 6 (after version+len)
    // QUIC short header: byte 0 has form bit (0), DCID starts at offset 1
    const is_long_header = (pkt[0] & 0x80) != 0;
    const n = pkt.len;

    var dcid_offset: usize = undefined;
    var dcid_len: usize = undefined;

    if (is_long_header) {
        // Long header: byte 5 = DCID length, DCID starts at byte 6
        if (n < 6) return null;
        dcid_len = pkt[5];
        dcid_offset = 6;
        if (n < dcid_offset + dcid_len) return null;
    } else {
        // Short header: DCID starts at byte 1, length from config
        dcid_len = quic_lb.cidLength(&config.lb_config);
        dcid_offset = 1;
        if (n < dcid_offset + dcid_len) return null;
    }
    assert(dcid_offset + dcid_len <= n);
    return .{ .long = is_long_header, .offset = dcid_offset, .len = dcid_len };
}

fn mainPickBackend(
    config: *const LbConfig,
    client_mappings: []ClientMapping,
    next_rr: *u32,
    src_addr: *const posix.sockaddr.storage,
    dcid: []const u8,
) ?net.Address {
    // Try to extract server_id from CID for routing
    var backend_addr: ?net.Address = null;

    if (dcid.len >= quic_lb.cidLength(&config.lb_config)) {
        var server_id: [15]u8 = undefined;
        if (quic_lb.extractServerId(&config.lb_config, dcid, &server_id)) {
            backend_addr = findBackend(config, &server_id);
        }
    }

    // Fallback: Initial packets have random client-generated DCIDs.
    // Route by round-robin, or reuse existing client mapping.
    if (backend_addr == null) {
        // Check if we already have a mapping for this client
        if (findMappingForClient(client_mappings, src_addr)) |existing| {
            // Find the server entry matching this backend address
            for (config.servers[0..config.server_count]) |mapping| {
                if (sockaddrEql(&existing.backend_addr, &addrToStorage(&mapping.addr.any))) {
                    backend_addr = mapping.addr;
                    break;
                }
            }
        }
        if (backend_addr == null and config.server_count > 0) {
            // Round-robin for new clients
            assert(next_rr.* < config.server_count);
            backend_addr = config.servers[next_rr.*].addr;
            next_rr.* = (next_rr.* + 1) % config.server_count;
        }
    }
    return backend_addr;
}

/// Client traffic: route by the server_id in the CID, else round-robin.
fn mainForwardClient(
    sock: posix.socket_t,
    config: *const LbConfig,
    client_mappings: []ClientMapping,
    next_rr: *u32,
    src_addr: *const posix.sockaddr.storage,
    pkt: []const u8,
) void {
    const now: i64 = sys.nanoTimestamp();
    const n = pkt.len;

    // This is from a client — extract server_id from CID
    const range = mainDcidRange(config, pkt) orelse return;
    const is_long_header = range.long;
    const dcid_offset = range.offset;
    const dcid_len = range.len;
    const dcid = pkt[dcid_offset .. dcid_offset + dcid_len];

    const dest = mainPickBackend(config, client_mappings, next_rr, src_addr, dcid) orelse return;

    // Store client → backend mapping for return traffic
    // Extract client's SCID from long header (Initial/Handshake)
    if (is_long_header and n > dcid_offset + dcid_len + 1) {
        const scid_len_pos = dcid_offset + dcid_len;
        const scid_len_val = pkt[scid_len_pos];
        if (n > scid_len_pos + 1 + scid_len_val) {
            const scid = pkt[scid_len_pos + 1 .. scid_len_pos + 1 + scid_len_val];
            storeClientMapping(client_mappings, scid, src_addr, &dest.any, now);
        }
    }

    // Forward to backend
    _ = sys.sendto(sock, pkt, 0, &dest.any, dest.getOsSockLen()) catch |err| {
        std.log.err("sendto backend error: {any}", .{err});
        return;
    };
}

fn isFromBackend(config: *const LbConfig, addr: *const posix.sockaddr.storage) bool {
    const src_port = std.mem.readInt(u16, std.mem.asBytes(addr)[2..4], .big);
    for (config.servers[0..config.server_count]) |mapping| {
        if (mapping.addr.getPort() == src_port) {
            std.log.info("LB: return traffic from backend port {d}", .{src_port});
            return true;
        }
    }
    std.log.debug("LB: packet from port {d} (not a backend)", .{src_port});
    return false;
}

fn extractDcid(pkt: []const u8) ?[]const u8 {
    if (pkt.len < 2) return null;
    if (pkt[0] & 0x80 != 0) {
        // Long header: DCID len at byte 5, DCID at byte 6
        if (pkt.len < 6) return null;
        const dcid_len = pkt[5];
        if (pkt.len < 6 + dcid_len) return null;
        return pkt[6 .. 6 + dcid_len];
    } else {
        // Short header: DCID at byte 1, but we don't know the length.
        // Use the client's known CID length — typically 8 bytes for our implementation.
        const dcid_len: usize = @min(8, pkt.len - 1);
        return pkt[1 .. 1 + dcid_len];
    }
}

fn findClientByCid(mappings: []ClientMapping, dcid: []const u8) ?*ClientMapping {
    for (mappings) |*m| {
        if (m.occupied and m.cid_len > 0 and m.cid_len <= dcid.len) {
            if (std.mem.eql(u8, m.cid[0..m.cid_len], dcid[0..m.cid_len])) return m;
        }
    }
    if (dcid.len >= 4) {
        const stored_cid = if (countOccupied(mappings) > 0) blk: {
            for (mappings) |*m| {
                if (m.occupied and m.cid_len > 0) break :blk m.cid[0..@min(4, m.cid_len)];
            }
            break :blk @as([]const u8, &.{});
        } else @as([]const u8, &.{});
        std.log.debug("LB: CID mismatch, dcid={x}, stored={x}", .{ dcid[0..@min(4, dcid.len)], stored_cid });
    }
    return null;
}

fn countOccupied(mappings: []const ClientMapping) u32 {
    var n: u32 = 0;
    for (mappings) |m| {
        if (m.occupied) n += 1;
    }
    return n;
}

fn findMappingForClient(mappings: []ClientMapping, client_addr: *const posix.sockaddr.storage) ?*ClientMapping {
    for (mappings) |*m| {
        if (m.occupied and sockaddrEql(&m.client_addr, client_addr)) return m;
    }
    return null;
}

fn findMappingForBackend(mappings: []ClientMapping, backend_addr: *const posix.sockaddr.storage) ?*ClientMapping {
    const src_port = std.mem.readInt(u16, std.mem.asBytes(backend_addr)[2..4], .big);
    var best: ?*ClientMapping = null;
    var best_time: i64 = 0;
    for (mappings) |*m| {
        if (m.occupied and m.last_seen >= best_time) {
            const m_port = std.mem.readInt(u16, std.mem.asBytes(&m.backend_addr)[2..4], .big);
            if (m_port == src_port) {
                best = m;
                best_time = m.last_seen;
            }
        }
    }
    return best;
}

fn storeClientMapping(mappings: []ClientMapping, client_scid: []const u8, client_addr: *const posix.sockaddr.storage, backend_addr: *const posix.sockaddr, now: i64) void {
    assert(mappings.len > 0);
    var oldest_idx: usize = 0;
    var oldest_time: i64 = std.math.maxInt(i64);

    for (mappings, 0..) |*m, i| {
        // Update existing by CID match
        if (m.occupied and m.cid_len > 0 and m.cid_len == client_scid.len and
            std.mem.eql(u8, m.cid[0..m.cid_len], client_scid))
        {
            m.client_addr = client_addr.*;
            @memcpy(std.mem.asBytes(&m.backend_addr)[0..@sizeOf(posix.sockaddr)], std.mem.asBytes(backend_addr));
            m.last_seen = now;
            return;
        }
        if (!m.occupied) {
            m.occupied = true;
            m.cid_len = @intCast(@min(client_scid.len, 20));
            @memcpy(m.cid[0..m.cid_len], client_scid[0..m.cid_len]);
            m.client_addr = client_addr.*;
            @memcpy(std.mem.asBytes(&m.backend_addr)[0..@sizeOf(posix.sockaddr)], std.mem.asBytes(backend_addr));
            m.last_seen = now;
            return;
        }
        if (m.last_seen < oldest_time) {
            oldest_time = m.last_seen;
            oldest_idx = i;
        }
    }

    // Evict oldest
    const m = &mappings[oldest_idx];
    m.occupied = true;
    m.cid_len = @intCast(@min(client_scid.len, 20));
    @memcpy(m.cid[0..m.cid_len], client_scid[0..m.cid_len]);
    m.client_addr = client_addr.*;
    @memcpy(std.mem.asBytes(&m.backend_addr)[0..@sizeOf(posix.sockaddr)], std.mem.asBytes(backend_addr));
    m.last_seen = now;
}

fn addrToStorage(sa: *const posix.sockaddr) posix.sockaddr.storage {
    var storage: posix.sockaddr.storage = std.mem.zeroes(posix.sockaddr.storage);
    const src = std.mem.asBytes(sa);
    const dst = std.mem.asBytes(&storage);
    const len: usize = if (sa.family == posix.AF.INET6) @sizeOf(posix.sockaddr.in6) else @sizeOf(posix.sockaddr.in);
    @memcpy(dst[0..len], src[0..len]);
    return storage;
}

fn sockaddrEql(a: *const posix.sockaddr.storage, b: *const posix.sockaddr.storage) bool {
    if (a.family != b.family) return false;
    if (a.family == posix.AF.INET) {
        const sa: *const posix.sockaddr.in = @ptrCast(@alignCast(a));
        const sb: *const posix.sockaddr.in = @ptrCast(@alignCast(b));
        return sa.port == sb.port and sa.addr == sb.addr;
    } else if (a.family == posix.AF.INET6) {
        const sa: *const posix.sockaddr.in6 = @ptrCast(@alignCast(a));
        const sb: *const posix.sockaddr.in6 = @ptrCast(@alignCast(b));
        return sa.port == sb.port and std.mem.eql(u8, &sa.addr, &sb.addr);
    }
    return false;
}
