//! Our TLS 1.3 handshake over a Linux kernel QUIC socket.
//!
//! The kernel owns the transport: packets, loss recovery, streams, flow
//! control. It has no TLS, so userspace runs the handshake and hands over
//! the result: handshake messages go through `sendmsg`/`recvmsg` tagged with
//! their encryption level, traffic secrets through a socket option, and the
//! transport parameters travel as opaque bytes in both directions.
//!
//! `Handshake` is that glue, written against any socket with the four calls
//! below so it runs here against a pipe as well as against the kernel.
//! Experimental, as the kernel's side is: see SPEC/LINUX_KERNEL_QUIC.md.

const std = @import("std");
const tls13 = @import("tls13.zig");
const quic_crypto = @import("crypto.zig");
const sys = @import("../sys.zig");
pub const abi = @import("../sys/linux_quic.zig");

pub const Error = abi.Error || tls13.HandshakeError || error{
    /// Handshake data at a level TLS is not reading (RFC 9001 4.1.3).
    UnexpectedCryptoLevel,
    /// Something other than handshake data before the handshake finished.
    UnexpectedData,
};

/// The kernel's socket, as the calls `Handshake` needs. `fd` is the
/// caller's to open, connect or accept, and close.
pub const Socket = struct {
    fd: sys.socket_t,

    pub fn localTransportParams(self: Socket, buf: []u8) abi.Error![]u8 {
        return abi.getOpt(self.fd, .transport_param_ext, buf);
    }

    pub fn setPeerTransportParams(self: Socket, encoded: []const u8) abi.Error!void {
        return abi.setOpt(self.fd, .transport_param_ext, encoded);
    }

    pub fn setSecret(self: Socket, secret: *const abi.CryptoSecret) abi.Error!void {
        return abi.setOpt(self.fd, .crypto_secret, std.mem.asBytes(secret));
    }

    pub fn sendHandshake(self: Socket, level: abi.CryptoLevel, data: []const u8) abi.Error!void {
        return abi.sendHandshake(self.fd, level, data);
    }

    pub fn recv(self: Socket, buf: []u8) abi.Error!abi.Received {
        return abi.recv(self.fd, buf, 0);
    }
};

fn kernelLevel(level: quic_crypto.EncryptionLevel) abi.CryptoLevel {
    return switch (level) {
        .initial => .initial,
        .early_data => .early,
        .handshake => .handshake,
        .application => .app,
    };
}

/// `Tls13Handshake.readLevel`'s CRYPTO stream numbers.
fn readLevelOf(level: abi.CryptoLevel) u8 {
    return switch (level) {
        .initial => 0,
        .early => 1,
        .handshake => 2,
        .app => 3,
    };
}

fn cipherOf(suite: quic_crypto.CipherSuite) abi.TlsCipher {
    return switch (suite) {
        .aes_128_gcm_sha256 => .aes_gcm_128,
        .chacha20_poly1305_sha256 => .chacha20_poly1305,
    };
}

pub const Progress = enum {
    /// Blocked on the peer: call `advance` again when the socket is readable.
    want_read,
    /// Blocked on the send buffer: call again when it is writable.
    want_write,
    done,
};

pub const Handshake = struct {
    tls: *tls13.Tls13Handshake,
    started: bool = false,
    done: bool = false,
    peer_tp_set: bool = false,
    /// Handshake data the socket would not take yet; `tls` owns the bytes
    /// until its next `step`.
    unsent: ?tls13.SendData = null,
    /// The 1-RTT receive secret, held back until TLS completes: with both
    /// 1-RTT secrets in, the kernel takes the handshake as finished, and a
    /// server drops the Handshake keys the client's Finished arrives under.
    app_recv: ?abi.CryptoSecret = null,
    peer_tp_buf: [max_transport_params]u8 = undefined,

    /// What a peer's quic_transport_parameters may run to.
    pub const max_transport_params = 1024;
    /// `tls` is initialised by the caller, its transport parameters left at
    /// their defaults: the kernel's replace them. Stays where it is put, as
    /// `tls` keeps a pointer into it.
    pub fn init(self: *Handshake, tls: *tls13.Tls13Handshake) void {
        self.* = .{ .tls = tls };
        tls.peer_tp_sink = &self.peer_tp_buf;
    }

    /// Run the handshake as far as the socket allows. On a blocking socket
    /// this returns `.done` or an error.
    pub fn advance(self: *Handshake, sock: anytype) Error!Progress {
        if (self.done) return .done;
        const tls = self.tls;

        if (!self.started) {
            var buf: [tls13.Tls13Handshake.max_encoded_transport_params]u8 = undefined;
            const local = try sock.localTransportParams(&buf);
            try tls.setRawTransportParams(local);
            self.started = true;
        }

        var in: [4096]u8 = undefined;
        while (true) {
            if (self.unsent) |sd| {
                sock.sendHandshake(kernelLevel(sd.level), sd.data) catch |err| switch (err) {
                    error.WouldBlock => return .want_write,
                    else => return err,
                };
                self.unsent = null;
            }

            const action = try tls.step();
            // The kernel checks the peer's parameters against the connection
            // IDs it saw, and needs them before any 1-RTT key.
            if (!self.peer_tp_set) if (tls.peerRawTransportParams()) |raw| {
                try sock.setPeerTransportParams(raw);
                self.peer_tp_set = true;
            };

            switch (action) {
                ._continue => {},
                .send_data => |sd| self.unsent = sd,
                .install_keys => |ik| try self.installSecrets(sock, ik.level),
                .wait_for_data => {
                    const got = sock.recv(&in) catch |err| switch (err) {
                        error.WouldBlock => return .want_read,
                        else => return err,
                    };
                    switch (got.kind) {
                        .handshake => |level| {
                            if (readLevelOf(level) != tls.readLevel()) return error.UnexpectedCryptoLevel;
                            tls.provideData(in[0..got.len]);
                        },
                        // Events and early stream data are the application's,
                        // and nothing here can hand them back to it.
                        else => return if (got.len == 0) error.ConnectionClosed else error.UnexpectedData,
                    }
                },
                .complete => {
                    if (self.app_recv) |*secret| {
                        defer std.crypto.secureZero(u8, &secret.secret);
                        try sock.setSecret(secret);
                        self.app_recv = null;
                    }
                    self.done = true;
                    return .done;
                },
            }
        }
    }

    fn installSecrets(self: *Handshake, sock: anytype, level: quic_crypto.EncryptionLevel) Error!void {
        const tls = self.tls;
        const ks = &tls.key_schedule;
        const client: *const [32]u8, const server: *const [32]u8 = switch (level) {
            .handshake => .{ &ks.client_handshake_traffic_secret, &ks.server_handshake_traffic_secret },
            .application => .{ &ks.client_app_traffic_secret, &ks.server_app_traffic_secret },
            // No 0-RTT here: resumption needs the kernel's ticket and token
            // options wired up first.
            .early_data, .initial => return,
        };
        var send: abi.CryptoSecret = .{
            .send = 1,
            .level = @backingInt(kernelLevel(level)),
            .type = @backingInt(cipherOf(tls.negotiated_cipher_suite)),
        };
        var recv = send;
        recv.send = 0;
        @memcpy(send.secret[0..32], if (tls.is_server) server else client);
        @memcpy(recv.secret[0..32], if (tls.is_server) client else server);
        defer std.crypto.secureZero(u8, &send.secret);

        try sock.setSecret(&send);
        if (level == .application) {
            self.app_recv = recv;
        } else {
            defer std.crypto.secureZero(u8, &recv.secret);
            try sock.setSecret(&recv);
        }
    }
};

/// The whole handshake on a blocking socket. `error.WouldBlock` is its
/// timeout, where the socket has one.
pub fn handshakeBlocking(fd: sys.socket_t, tls: *tls13.Tls13Handshake) Error!void {
    var hs: Handshake = undefined;
    hs.init(tls);
    if (try hs.advance(Socket{ .fd = fd }) != .done) return error.WouldBlock;
}

// --- tests ---

const testing = std.testing;
const test_certs = @import("../tls/test_certs.zig");

/// One end of a pretend kernel: handshake messages cross a queue to the
/// peer, and what was installed is kept for the test to check.
const FakeSocket = struct {
    peer: *FakeSocket = undefined,
    local_tp: []const u8,
    inbox: std.ArrayList(Msg) = .empty,
    secrets: std.ArrayList(abi.CryptoSecret) = .empty,
    peer_tp: ?[]u8 = null,
    secrets_before_peer_tp: usize = 0,
    /// Fail this many sends with WouldBlock first.
    send_blocks: usize = 0,
    /// Hand each message over in two reads.
    split_reads: bool = false,

    const Msg = struct { level: abi.CryptoLevel, data: []u8, read: usize = 0 };
    const gpa = testing.allocator;

    fn deinit(self: *FakeSocket) void {
        for (self.inbox.items) |m| gpa.free(m.data);
        self.inbox.deinit(gpa);
        self.secrets.deinit(gpa);
        if (self.peer_tp) |tp| gpa.free(tp);
    }

    pub fn localTransportParams(self: *FakeSocket, buf: []u8) abi.Error![]u8 {
        @memcpy(buf[0..self.local_tp.len], self.local_tp);
        return buf[0..self.local_tp.len];
    }

    pub fn setPeerTransportParams(self: *FakeSocket, encoded: []const u8) abi.Error!void {
        if (self.peer_tp != null) return error.InvalidArgument;
        self.peer_tp = gpa.dupe(u8, encoded) catch return error.SystemResources;
        self.secrets_before_peer_tp = self.secrets.items.len;
    }

    pub fn setSecret(self: *FakeSocket, secret: *const abi.CryptoSecret) abi.Error!void {
        // As the kernel does: one secret per level and direction.
        for (self.secrets.items) |s| {
            if (s.level == secret.level and s.send == secret.send) return error.InvalidArgument;
        }
        self.secrets.append(gpa, secret.*) catch return error.SystemResources;
    }

    pub fn sendHandshake(self: *FakeSocket, level: abi.CryptoLevel, data: []const u8) abi.Error!void {
        if (self.send_blocks > 0) {
            self.send_blocks -= 1;
            return error.WouldBlock;
        }
        // The kernel refuses a level it has no send key for.
        if (level != .initial and self.find(level, 1) == null) return error.InvalidArgument;
        const copy = gpa.dupe(u8, data) catch return error.SystemResources;
        self.peer.inbox.append(gpa, .{ .level = level, .data = copy }) catch return error.SystemResources;
    }

    pub fn recv(self: *FakeSocket, buf: []u8) abi.Error!abi.Received {
        if (self.inbox.items.len == 0) return error.WouldBlock;
        const m = &self.inbox.items[0];
        // With both 1-RTT secrets in, the kernel has dropped the Handshake
        // keys: what still arrives under them is lost.
        if (m.level == .handshake and self.find(.app, 1) != null and self.find(.app, 0) != null) {
            return error.ConnectionClosed;
        }
        const rest = m.data[m.read..];
        const n = if (self.split_reads and m.read == 0 and rest.len > 1) rest.len / 2 else @min(rest.len, buf.len);
        @memcpy(buf[0..n], rest[0..n]);
        m.read += n;
        const level = m.level;
        if (m.read == m.data.len) {
            gpa.free(m.data);
            _ = self.inbox.orderedRemove(0);
        }
        return .{ .len = n, .kind = .{ .handshake = level } };
    }

    fn find(self: *const FakeSocket, level: abi.CryptoLevel, send: u8) ?abi.CryptoSecret {
        for (self.secrets.items) |s| {
            if (s.level == @backingInt(level) and s.send == send) return s;
        }
        return null;
    }
};

const Pair = struct {
    client_tls: tls13.Tls13Handshake = undefined,
    server_tls: tls13.Tls13Handshake = undefined,
    client: Handshake = undefined,
    server: Handshake = undefined,
    client_sock: FakeSocket,
    server_sock: FakeSocket,
    certs: test_certs.TestCerts = undefined,
    /// Set, or a build without AES instructions would take the other.
    suite: quic_crypto.CipherSuite = .aes_128_gcm_sha256,

    // Parameters as a kernel would encode them, one of them (0x3f01) unknown
    // to us: it has to reach the peer all the same.
    const client_tp = [_]u8{ 0x04, 0x04, 0x80, 0x10, 0x00, 0x00, 0x7f, 0x01, 0x02, 0xab, 0xcd };
    const server_tp = [_]u8{ 0x04, 0x04, 0x80, 0x20, 0x00, 0x00, 0x08, 0x01, 0x10 };

    const alpn = [_][]const u8{"h3"};

    fn setUp(self: *Pair) !void {
        try self.certs.load();
        const cert = self.certs.entries[0].cert;
        tls13.Tls13Handshake.initClientInto(&self.client_tls, .{
            .cert_chain_der = &.{},
            .private_key_bytes = &.{},
            .alpn = &alpn,
            .skip_cert_verify = true,
            .cipher_suite_only = self.suite,
        }, .{});
        tls13.Tls13Handshake.initServerInto(&self.server_tls, .{
            .cert_chain_der = cert.cert_chain_der,
            .private_key_bytes = cert.private_key_bytes,
            .alpn = &alpn,
        }, .{});
        self.client.init(&self.client_tls);
        self.server.init(&self.server_tls);
        self.client_sock.peer = &self.server_sock;
        self.server_sock.peer = &self.client_sock;
    }

    fn deinit(self: *Pair) void {
        self.client_sock.deinit();
        self.server_sock.deinit();
    }

    fn run(self: *Pair) !void {
        var rounds: usize = 0;
        while (!(self.client.done and self.server.done)) : (rounds += 1) {
            if (rounds > 200) return error.HandshakeStalled;
            _ = try self.client.advance(&self.client_sock);
            _ = try self.server.advance(&self.server_sock);
        }
    }
};

fn newPair() Pair {
    return .{
        .client_sock = .{ .local_tp = &Pair.client_tp },
        .server_sock = .{ .local_tp = &Pair.server_tp },
    };
}

fn expectSecretsPaired(a: *const FakeSocket, b: *const FakeSocket, cipher: abi.TlsCipher) !void {
    for ([_]abi.CryptoLevel{ .handshake, .app }) |level| {
        const sent = a.find(level, 1) orelse return error.MissingSecret;
        const read = b.find(level, 0) orelse return error.MissingSecret;
        try testing.expectEqualSlices(u8, &sent.secret, &read.secret);
        try testing.expectEqual(@backingInt(cipher), sent.type);
        // A 32-byte secret, not an all-zero buffer.
        try testing.expect(!std.mem.allEqual(u8, sent.secret[0..32], 0));
        try testing.expect(std.mem.allEqual(u8, sent.secret[32..], 0));
    }
}

test "Handshake: both ends finish with matching secrets and each other's parameters" {
    const suites = [_]quic_crypto.CipherSuite{ .aes_128_gcm_sha256, .chacha20_poly1305_sha256 };
    for (suites, [_]abi.TlsCipher{ .aes_gcm_128, .chacha20_poly1305 }) |suite, cipher| {
        var pair = newPair();
        defer pair.deinit();
        pair.suite = suite;
        try pair.setUp();
        try pair.run();

        try testing.expect(pair.client_tls.isComplete() and pair.server_tls.isComplete());
        try expectSecretsPaired(&pair.client_sock, &pair.server_sock, cipher);
        try expectSecretsPaired(&pair.server_sock, &pair.client_sock, cipher);
        try testing.expectEqual(4, pair.client_sock.secrets.items.len);
        try testing.expectEqual(4, pair.server_sock.secrets.items.len);

        // Byte for byte, the unknown parameter included.
        try testing.expectEqualSlices(u8, &Pair.client_tp, pair.server_sock.peer_tp.?);
        try testing.expectEqualSlices(u8, &Pair.server_tp, pair.client_sock.peer_tp.?);
    }
}

test "Handshake: a server installs the 1-RTT receive secret last" {
    var pair = newPair();
    defer pair.deinit();
    try pair.setUp();
    try pair.run();

    // `FakeSocket.recv` loses the client's Finished otherwise, as the kernel
    // would, and `run` fails before getting here.
    const last = pair.server_sock.secrets.getLast();
    try testing.expectEqual(@backingInt(abi.CryptoLevel.app), last.level);
    try testing.expectEqual(0, last.send);
    // And the peer's parameters came before any secret.
    try testing.expectEqual(0, pair.server_sock.secrets_before_peer_tp);
}

test "Handshake: a blocked send is retried, a split read reassembled" {
    var pair = newPair();
    defer pair.deinit();
    try pair.setUp();
    pair.client_sock.send_blocks = 2;
    pair.server_sock.send_blocks = 3;
    pair.client_sock.split_reads = true;
    pair.server_sock.split_reads = true;

    try testing.expectEqual(Progress.want_write, try pair.client.advance(&pair.client_sock));
    try pair.run();
    try expectSecretsPaired(&pair.client_sock, &pair.server_sock, .aes_gcm_128);
    try expectSecretsPaired(&pair.server_sock, &pair.client_sock, .aes_gcm_128);
}

test "Handshake: data at a level TLS is not reading is refused" {
    var pair = newPair();
    defer pair.deinit();
    try pair.setUp();

    _ = try pair.client.advance(&pair.client_sock);
    // The ClientHello, relabelled as Handshake-level data.
    pair.server_sock.inbox.items[0].level = .handshake;
    try testing.expectError(error.UnexpectedCryptoLevel, pair.server.advance(&pair.server_sock));
}
