// QUIC Load Balancer — standalone UDP packet forwarder
//
// Reads a config file, binds to a listen address, and routes
// incoming QUIC packets to backend servers based on the server_id
// extracted from QUIC-LB encoded connection IDs. Each client address
// has a socket of its own towards the backends, and what comes back on
// it is for that client.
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
const builtin = @import("builtin");
const posix = std.posix;
const net = @import("quic").sockaddr;
const quic = @import("quic");
const sys = quic.sys;
const quic_lb = quic.quic_lb;
const connection = quic.connection;

const MAX_PACKET_SIZE: usize = 1500;
const MAX_SERVERS: usize = 256;
const MAX_CLIENTS: usize = 4096;
/// Datagrams read from a socket before the others get their turn.
const BURST: usize = 64;

/// Mapping: server_id (hex) → backend address
const ServerMapping = struct {
    server_id: [15]u8 = @splat(0),
    server_id_len: u4 = 0,
    addr: posix.sockaddr.storage,
};

/// A client address and its socket towards the backends. Connection IDs
/// wouldn't tell whose an answer is: browsers use an empty one, and those a
/// client issues once it is connected are encrypted.
const Client = struct {
    addr: posix.sockaddr.storage,
    sock: sys.socket_t,
    /// Which of `servers` gets the datagrams that name none.
    server: usize,
    /// `Balancer.received` at its latest datagram.
    last_seen: u64 = 0,
    readable: bool = false,
};

const LbConfig = struct {
    listen_addr: net.Address = net.Address.initIp4(.{ 0, 0, 0, 0 }, 443),
    lb_config: quic_lb.Config = .{
        .config_id = 0,
        .server_id_len = 2,
        .nonce_len = 6,
    },
    servers: [MAX_SERVERS]ServerMapping = undefined,
    server_count: usize = 0,
};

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
        } else if (std.mem.startsWith(u8, trimmed, "server ")) {
            const rest = std.mem.trim(u8, trimmed["server ".len..], &std.ascii.whitespace);
            // Parse: <server_id_hex> <backend_addr>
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
            const addr = parseAddress(addr_str) orelse {
                std.log.err("invalid server address: {s}", .{addr_str});
                return error.InvalidConfig;
            };
            mapping.addr = connection.sockaddrToStorage(&addr.any);
            config.server_count += 1;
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

/// The server a connection ID names, as an index in `servers`.
fn findBackend(config: *const LbConfig, cid: []const u8) ?usize {
    var server_id: [15]u8 = undefined;
    if (!quic_lb.extractServerId(&config.lb_config, cid, &server_id)) return null;
    const sid_len: usize = @as(usize, config.lb_config.server_id_len);
    for (config.servers[0..config.server_count], 0..) |*mapping, i| {
        if (std.mem.eql(u8, mapping.server_id[0..sid_len], server_id[0..sid_len])) return i;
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

    std.process.raiseFileDescriptorLimit(); // every client takes one
    var balancer: Balancer = try .init(allocator, &config, sock, MAX_CLIENTS);
    defer balancer.deinit();

    while (true) {
        balancer.wait(-1);
        balancer.pass();
    }
}

const Balancer = struct {
    allocator: std.mem.Allocator,
    config: *const LbConfig,
    /// The one the clients send to.
    sock: sys.socket_t,
    /// By address, see `clientAt`.
    clients: std.AutoArrayHashMapUnmanaged([18]u8, Client) = .empty,
    max_clients: usize,
    next_rr: usize = 0, // round-robin index for new clients
    /// Datagrams from clients so far.
    received: u64 = 0,
    /// The last pass found nothing to read.
    idle: bool = true,

    fn init(allocator: std.mem.Allocator, config: *const LbConfig, sock: sys.socket_t, max_clients: usize) !Balancer {
        var self: Balancer = .{ .allocator = allocator, .config = config, .sock = sock, .max_clients = max_clients };
        try self.clients.ensureTotalCapacity(allocator, max_clients);
        return self;
    }

    fn deinit(self: *Balancer) void {
        for (self.clients.values()) |client| sys.close(client.sock);
        self.clients.deinit(self.allocator);
    }

    /// Waits until a socket has something to read.
    fn wait(self: *Balancer, timeout_ms: i32) void {
        const clients = self.clients.values();
        if (builtin.os.tag == .windows) { // std has no poll there: every socket is tried
            if (self.idle) sys.sleepNs(std.time.ns_per_ms);
            for (clients) |*client| client.readable = true;
            return;
        }
        var buf: [MAX_CLIENTS + 1]posix.pollfd = undefined;
        const fds = buf[0 .. clients.len + 1];
        for (clients, fds[0..clients.len]) |client, *fd| fd.* = .{ .fd = client.sock, .events = posix.POLL.IN, .revents = 0 };
        fds[clients.len] = .{ .fd = self.sock, .events = posix.POLL.IN, .revents = 0 };
        _ = posix.poll(fds, timeout_ms) catch return sys.sleepNs(std.time.ns_per_ms);
        for (clients, fds[0..clients.len]) |*client, fd| client.readable = fd.revents != 0;
    }

    /// Passes on what has come. What the backends sent goes first: a new
    /// client can cost another its socket.
    fn pass(self: *Balancer) void {
        self.idle = true;
        for (self.clients.values()) |*client| {
            if (client.readable) self.fromBackends(client);
        }
        self.fromClients();
    }

    fn fromBackends(self: *Balancer, client: *const Client) void {
        var buf: [MAX_PACKET_SIZE]u8 = undefined;
        for (0..BURST) |_| {
            const datagram, const from = receive(client.sock, &buf) orelse return;
            self.idle = false;
            if (!isFromBackend(self.config, &from)) continue;
            // Lost, as on the way, if it can't be sent.
            _ = sys.sendto(self.sock, datagram, 0, @ptrCast(&client.addr), connection.sockaddrLen(&client.addr)) catch {};
        }
    }

    fn fromClients(self: *Balancer) void {
        var buf: [MAX_PACKET_SIZE]u8 = undefined;
        for (0..BURST) |_| {
            const datagram, const from = receive(self.sock, &buf) orelse return;
            self.idle = false;
            const dcid = destinationCid(datagram, quic_lb.cidLength(&self.config.lb_config)) orelse continue;
            // An Initial's is the client's own invention and names no server.
            const named = findBackend(self.config, dcid);
            const client = self.clientAt(&from, named) orelse continue;
            self.received += 1;
            client.last_seen = self.received;
            const dest = &self.config.servers[named orelse client.server].addr;
            _ = sys.sendto(client.sock, datagram, 0, @ptrCast(dest), connection.sockaddrLen(dest)) catch |err| {
                std.log.err("sendto backend error: {any}", .{err});
            };
        }
    }

    fn clientAt(self: *Balancer, addr: *const posix.sockaddr.storage, named: ?usize) ?*Client {
        const key = quic.packet.mappedIp(addr) ++ std.mem.toBytes(connection.sockaddrPort(addr));
        if (self.clients.getPtr(key)) |client| return client;
        if (self.config.server_count == 0) return null;

        const server = named orelse self.next_rr;
        const sock = self.newSocket(self.config.servers[server].addr.family) catch |err| {
            std.log.err("no socket for a new client: {any}", .{err});
            return null;
        };
        if (named == null) self.next_rr = (self.next_rr + 1) % self.config.server_count;
        const client = self.clients.getOrPutAssumeCapacity(key).value_ptr;
        client.* = .{ .addr = addr.*, .sock = sock, .server = server };
        return client;
    }

    /// With the table full or no descriptor left, the client that has been
    /// silent longest gives up its socket. Should it come back, its backend
    /// sees an address change and validates it, as after a NAT rebinding.
    fn newSocket(self: *Balancer, family: u32) !sys.socket_t {
        if (self.clients.count() < self.max_clients) {
            if (sys.udpSocket(family, .{})) |sock| return sock else |err| switch (err) {
                error.ProcessFdQuotaExceeded, error.SystemFdQuotaExceeded, error.SystemResources => {},
                else => return err,
            }
        }
        self.dropSilentLongest();
        return sys.udpSocket(family, .{});
    }

    fn dropSilentLongest(self: *Balancer) void {
        const clients = self.clients.values();
        if (clients.len == 0) return;
        var longest: usize = 0;
        for (clients, 0..) |*client, i| {
            if (client.last_seen < clients[longest].last_seen) longest = i;
        }
        sys.close(clients[longest].sock);
        self.clients.swapRemoveAt(longest);
    }
};

/// The next datagram on `sock`, if there is one, and where it is from.
fn receive(sock: sys.socket_t, buf: *[MAX_PACKET_SIZE]u8) ?struct { []u8, posix.sockaddr.storage } {
    var from: posix.sockaddr.storage = undefined;
    var from_len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    const n = sys.recvfrom(sock, buf, 0, @ptrCast(&from), &from_len) catch |err| {
        if (err != error.WouldBlock) std.log.err("recvfrom error: {any}", .{err});
        return null;
    };
    return .{ buf[0..n], from };
}

fn isFromBackend(config: *const LbConfig, addr: *const posix.sockaddr.storage) bool {
    for (config.servers[0..config.server_count]) |*mapping| {
        if (connection.sockaddrEql(&mapping.addr, addr)) return true;
    }
    return false;
}

/// The connection ID `datagram` is for, or null if it has none that QUIC allows.
/// A short header doesn't say how long its own is: that is `short_len`.
fn destinationCid(datagram: []const u8, short_len: usize) ?[]const u8 {
    if (datagram.len < 6) return null;
    const start: usize, const len: usize = if (datagram[0] & 0x80 != 0) .{ 6, datagram[5] } else .{ 1, short_len };
    if (len > quic.packet.CONNECTION_ID_MAX_SIZE or datagram.len - start < len) return null;
    return datagram[start..][0..len];
}

const testing = std.testing;

test "a connection ID longer than QUIC allows is refused" {
    var datagram: [1200]u8 = @splat(0xc0);
    for ([_]u8{ 250, 255, 21 }) |len| {
        datagram[5] = len;
        try testing.expectEqual(null, destinationCid(&datagram, 9));
    }
}

/// Two servers with a balancer in front of them, on loopback.
const TestNet = struct {
    config: LbConfig,
    servers: [2]sys.socket_t,
    balancer: Balancer,
    buf: [MAX_PACKET_SIZE]u8,

    fn init(self: *TestNet, max_clients: usize) !void {
        self.config = .{ .server_count = self.servers.len };
        for (&self.servers, self.config.servers[0..self.servers.len], 0..) |*sock, *mapping, i| {
            sock.* = try testSocket();
            mapping.* = .{ .server_id_len = 2, .addr = try testAddress(sock.*) };
            mapping.server_id[0] = @intCast(i);
        }
        self.balancer = try .init(testing.allocator, &self.config, try testSocket(), max_clients);
    }

    fn deinit(self: *TestNet) void {
        sys.close(self.balancer.sock);
        self.balancer.deinit();
        for (self.servers) |sock| sys.close(sock);
    }

    /// A client's datagram to one of the server's connection IDs. Its own, in
    /// a long header, is empty, as a browser's is. Returns the client's
    /// address as the server sees it.
    fn request(self: *TestNet, client: sys.socket_t, header: enum { long, short }, server: usize) !posix.sockaddr.storage {
        var lb_config = self.config.lb_config;
        lb_config.server_id = self.config.servers[server].server_id;
        var datagram: [32]u8 = @splat(0);
        if (header == .long) datagram[0..6].* = .{ 0xc0, 0, 0, 0, 1, quic_lb.cidLength(&lb_config) };
        quic_lb.generateCid(&lb_config, datagram[if (header == .long) 6 else 1..]);
        try testSend(client, &datagram, &try testAddress(self.balancer.sock));

        const received, const from = try self.next(self.servers[server]);
        try testing.expectEqualSlices(u8, &datagram, received);
        return from;
    }

    fn answer(self: *TestNet, server: usize, text: []const u8, to: *const posix.sockaddr.storage) !void {
        try testSend(self.servers[server], text, to);
    }

    fn expectAnswer(self: *TestNet, client: sys.socket_t, text: []const u8) !void {
        const received, _ = try self.next(client);
        try testing.expectEqualStrings(text, received);
    }

    /// The next datagram to reach `sock`, and its sender.
    fn next(self: *TestNet, sock: sys.socket_t) !struct { []const u8, posix.sockaddr.storage } {
        for (0..2000) |_| {
            self.balancer.wait(1);
            self.balancer.pass();
            return receive(sock, &self.buf) orelse continue;
        }
        return error.NothingReceived;
    }
};

fn testSocket() !sys.socket_t {
    const sock = try sys.udpSocket(posix.AF.INET, .{});
    errdefer sys.close(sock);
    const addr: net.Address = .initIp4(.{ 127, 0, 0, 1 }, 0);
    try sys.bind(sock, &addr.any, addr.getOsSockLen());
    return sock;
}

fn testAddress(sock: sys.socket_t) !posix.sockaddr.storage {
    var addr: posix.sockaddr.storage = undefined;
    var len: posix.socklen_t = @sizeOf(posix.sockaddr.storage);
    try sys.getsockname(sock, @ptrCast(&addr), &len);
    return addr;
}

fn testSend(sock: sys.socket_t, datagram: []const u8, to: *const posix.sockaddr.storage) !void {
    _ = try sys.sendto(sock, datagram, 0, @ptrCast(to), connection.sockaddrLen(to));
}

test "a server's answer goes to the client it is for" {
    var lb: TestNet = undefined;
    try lb.init(4);
    defer lb.deinit();
    const clients = [2]sys.socket_t{ try testSocket(), try testSocket() };
    defer for (clients) |client| sys.close(client);

    const first = try lb.request(clients[0], .long, 0);
    const second = try lb.request(clients[1], .long, 0);
    try lb.answer(0, "to the first", &first);
    try lb.answer(0, "to the second", &second);
    try lb.expectAnswer(clients[0], "to the first");
    try lb.expectAnswer(clients[1], "to the second");
}

test "a client that moves is answered where it is now, and its server sees that it moved" {
    var lb: TestNet = undefined;
    try lb.init(4);
    defer lb.deinit();
    const before, const after = .{ try testSocket(), try testSocket() };
    defer sys.close(before);
    defer sys.close(after);

    const old = try lb.request(before, .long, 1);
    const new = try lb.request(after, .short, 1);
    try lb.answer(1, "found you", &new);
    try lb.expectAnswer(after, "found you");
    try testing.expect(!connection.sockaddrEql(&old, &new));
}

test "a client gets nothing that isn't from a server" {
    var lb: TestNet = undefined;
    try lb.init(4);
    defer lb.deinit();
    const client, const stranger = .{ try testSocket(), try testSocket() };
    defer sys.close(client);
    defer sys.close(stranger);

    const addr = try lb.request(client, .long, 0);
    try testSend(stranger, "from a stranger", &addr);
    try lb.answer(0, "from its server", &addr);
    try lb.expectAnswer(client, "from its server");
}

test "a client too many takes the place of the one that has been silent longest" {
    var lb: TestNet = undefined;
    try lb.init(2);
    defer lb.deinit();
    const clients = [3]sys.socket_t{ try testSocket(), try testSocket(), try testSocket() };
    defer for (clients) |client| sys.close(client);

    const kept = try lb.request(clients[0], .long, 0);
    _ = try lb.request(clients[1], .long, 0);
    _ = try lb.request(clients[0], .short, 0);
    _ = try lb.request(clients[2], .long, 0);
    try lb.answer(0, "still here", &kept);
    try lb.expectAnswer(clients[0], "still here");

    const back = try lb.request(clients[1], .short, 0);
    try lb.answer(0, "welcome back", &back);
    try lb.expectAnswer(clients[1], "welcome back");
    try testing.expectEqual(2, lb.balancer.clients.count());
}

test "a client that finds no descriptor left takes over that of another" {
    if (builtin.os.tag == .windows) return error.SkipZigTest;
    var lb: TestNet = undefined;
    try lb.init(4);
    defer lb.deinit();
    const clients = [2]sys.socket_t{ try testSocket(), try testSocket() };
    defer for (clients) |client| sys.close(client);

    // The next socket is the last this process may open.
    const next = try testSocket();
    sys.close(next);
    const limit = try posix.getrlimit(.NOFILE);
    var low = limit;
    low.cur = @intCast(next + 1);
    try posix.setrlimit(.NOFILE, low);
    defer posix.setrlimit(.NOFILE, limit) catch {};

    for (clients) |client| {
        const addr = try lb.request(client, .long, 0);
        try lb.answer(0, "served", &addr);
        try lb.expectAnswer(client, "served");
    }
}
