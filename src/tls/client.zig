//! Sans-IO TLS 1.3 client connection (RFC 8446) for TLS over TCP.
//!
//! The counterpart of `tls_server`: `init` queues the ClientHello, the caller
//! flushes `pendingOutput()` to the socket, feeds `feed` the ciphertext it
//! reads, and moves plaintext with `read` / `write`. Nothing blocks, so it
//! runs from any event loop.
//!
//! Supported:
//! - TLS 1.3 only; a server that answers with an older version fails with
//!   `error.ProtocolVersion`.
//! - TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256,
//!   TLS_AES_256_GCM_SHA384.
//! - X25519 and secp256r1 key exchange, with one HelloRetryRequest (cookie
//!   echoed).
//! - Server authentication against a caller-supplied CA bundle: each link's
//!   signature and validity dates, CA:TRUE / keyCertSign / pathLenConstraint
//!   on issuers, digitalSignature / serverAuth on the server's own, its name
//!   (a dNSName in subjectAltName, an iPAddress for an IP literal), and
//!   CertificateVerify with ECDSA P-256 / P-384, Ed25519 or RSA-PSS.
//! - SNI, ALPN, middlebox compatibility mode, KeyUpdate in both directions.
//! - A client certificate (`Config.client_certificate`), presented when the
//!   server asks and its key can sign with a scheme the server offers;
//!   otherwise a CertificateRequest gets an empty Certificate.
//!
//! Not supported, by design: TLS 1.2 and earlier, session resumption and
//! 0-RTT (NewSessionTicket is ignored), revocation checks.
const std = @import("std");
const sys = @import("../sys.zig");
const tls13 = @import("../quic/tls13.zig");
const ca_bundle = @import("../quic/ca_bundle.zig");
const common = @import("common.zig");

const crypto = std.crypto;
const tls = crypto.tls;
const mem = std.mem;
const Allocator = mem.Allocator;
const Certificate = crypto.Certificate;
const X25519 = crypto.dh.X25519;
const P256 = crypto.ecc.P256;
const EcdsaP256Sha256 = crypto.sign.ecdsa.EcdsaP256Sha256;

pub const CipherSuite = common.CipherSuite;
pub const Group = common.Group;

const max_plaintext = common.max_plaintext;
const max_handshake_msg = common.max_handshake_msg;
const key_update_after = common.key_update_after;
const hs_client_hello = common.hs_client_hello;
const hs_server_hello = common.hs_server_hello;
const hs_new_session_ticket = common.hs_new_session_ticket;
const hs_encrypted_extensions = common.hs_encrypted_extensions;
const hs_certificate = common.hs_certificate;
const hs_certificate_verify = common.hs_certificate_verify;
const hs_finished = common.hs_finished;
const hs_key_update = common.hs_key_update;
const hs_message_hash = common.hs_message_hash;
const hs_certificate_request: u8 = @backingInt(tls.HandshakeType.certificate_request);
const ct_ccs = common.ct_ccs;
const ct_alert = common.ct_alert;
const ct_handshake = common.ct_handshake;
const ct_app_data = common.ct_app_data;
const ext = common.ext;
const tls13_version = common.tls13_version;
const hashLen = common.hashLen;
const Secret = common.Secret;
const Transcript = common.Transcript;
const TrafficKeys = common.TrafficKeys;
const Parser = common.Parser;
const Builder = common.Builder;

pub const Config = struct {
    /// Host name sent as SNI and matched against the certificate. An IP
    /// address is matched against the certificate's IP addresses instead,
    /// and never sent as SNI (RFC 6066 §3). Required unless
    /// `skip_cert_verify`.
    server_name: ?[]const u8 = null,
    /// Offered in this order. A server that picks none leaves `alpn()` null.
    alpn: []const []const u8 = &.{},
    /// Trust anchors for authenticating the server. Null trusts the
    /// platform's CA store, loaded once per process; `init` fails with
    /// `NoTrustAnchors` when there is none.
    ca_bundle: ?*const Certificate.Bundle = null,
    /// Accept any certificate, whatever `ca_bundle` says: the connection is
    /// encrypted, but to whoever answered.
    skip_cert_verify: bool = false,
    /// Offered in this order.
    cipher_suites: []const CipherSuite = &common.default_cipher_suites,
    /// The first gets a key share in the ClientHello; the server may ask for
    /// another through HelloRetryRequest.
    groups: []const Group = &.{ .x25519, .secp256r1 },
    /// Chain (leaf first) and key presented when the server asks for a
    /// client certificate.
    client_certificate: ?tls13.ServerCertificate = null,
};

pub const Error = error{
    // Protocol violations by the peer; each queues the matching alert.
    DecodeError,
    IllegalParameter,
    UnexpectedMessage,
    UnsupportedExtension,
    ProtocolVersion,
    MissingExtension,
    BadRecordMac,
    RecordOverflow,
    DecryptError,
    InternalError,
    /// The chain is malformed, breaks a constraint, or uses an algorithm we
    /// cannot check.
    BadCertificate,
    /// The chain does not lead to a certificate in `Config.ca_bundle`.
    UnknownCa,
    /// A certificate in the chain is expired or not yet valid.
    CertificateExpired,
    /// The certificate is not for `Config.server_name`.
    CertificateHostMismatch,
    /// No `Config.ca_bundle`, and the platform's CA store couldn't be loaded.
    NoTrustAnchors,
    /// The peer sent a fatal alert, or gave up before the handshake was done;
    /// see `peerAlert()`.
    PeerAlert,
    /// An earlier `feed` already failed; the connection is dead.
    ConnectionFailed,
    /// `write` after `close` or a failure.
    NotConnected,
    OutOfMemory,
};

/// Offered in signature_algorithms. The rsa_pkcs1 entries cover certificate
/// signatures only; TLS 1.3 never uses them for CertificateVerify.
const signature_schemes = [_]tls.SignatureScheme{
    .ecdsa_secp256r1_sha256,
    .ecdsa_secp384r1_sha384,
    .ed25519,
    .rsa_pss_rsae_sha256,
    .rsa_pss_rsae_sha384,
    .rsa_pss_rsae_sha512,
    .rsa_pkcs1_sha256,
    .rsa_pkcs1_sha384,
    .rsa_pkcs1_sha512,
};

const State = enum {
    wait_server_hello,
    wait_encrypted_extensions,
    wait_certificate,
    wait_certificate_verify,
    wait_finished,
    connected,
    failed,
};

pub const Conn = struct {
    allocator: Allocator,
    config: *const Config,
    state: State = .wait_server_hello,

    suite: CipherSuite = .aes_128_gcm_sha256,
    /// Group of the key share we sent.
    group: Group = .x25519,
    key_secret: [32]u8 = @splat(0),
    /// Our key share; empty until generated for `group`.
    key_public: [65]u8 = undefined,
    key_public_len: usize = 0,
    /// Both stay the same after a HelloRetryRequest (RFC 8446 §4.1.2).
    random: [32]u8 = undefined,
    session_id: [32]u8 = undefined,
    /// The first ClientHello, until the ServerHello names the transcript hash.
    client_hello: std.ArrayList(u8) = .empty,
    hrr_seen: bool = false,
    transcript: Transcript = .{ .sha256 = .init(.{}) },
    read_keys: ?TrafficKeys = null,
    write_keys: ?TrafficKeys = null,
    handshake_secret: Secret = @splat(0),
    client_hs_secret: Secret = @splat(0),
    server_hs_secret: Secret = @splat(0),
    certificate_requested: bool = false,
    /// How we sign our CertificateVerify; null sends an empty Certificate.
    client_sig_scheme: ?tls.SignatureScheme = null,
    leaf_key_buf: [1100]u8 = undefined,
    leaf_key_len: usize = 0,
    leaf_key_algo: Certificate.AlgorithmCategory = undefined,
    /// What the server's chain must lead to; null under `skip_cert_verify`.
    anchors: ?*const Certificate.Bundle = null,

    records: common.Records = .{},
    hs_in: std.ArrayList(u8) = .empty,
    hs_out: std.ArrayList(u8) = .empty,
    app_in: std.ArrayList(u8) = .empty,
    app_in_pos: usize = 0,
    out: std.ArrayList(u8) = .empty,
    out_pos: usize = 0,
    /// Written before the handshake finished; sealed once it does.
    early_app: std.ArrayList(u8) = .empty,

    idle_records: common.IdleRecords = .{},
    ccs_sent: bool = false,
    peer_closed: bool = false,
    close_sent: bool = false,
    /// The peer asked for a KeyUpdate; one is sent before our next record.
    key_update_owed: bool = false,
    peer_alert: ?tls.Alert.Description = null,
    selected_alpn: ?[]const u8 = null,

    /// Starts a handshake: the ClientHello is in `pendingOutput()` on return.
    /// `config` must outlive the connection.
    pub fn init(allocator: Allocator, config: *const Config) Error!Conn {
        if (config.cipher_suites.len == 0 or config.groups.len == 0) return error.InternalError;
        if (!config.skip_cert_verify and config.server_name == null) return error.InternalError;
        for (config.alpn) |proto| if (proto.len == 0 or proto.len > 255) return error.InternalError;
        if (config.server_name) |name| if (name.len == 0 or name.len > 255) return error.InternalError;

        var self: Conn = .{ .allocator = allocator, .config = config, .group = config.groups[0] };
        if (!config.skip_cert_verify) self.anchors = config.ca_bundle orelse ca_bundle.system() catch |err| switch (err) {
            error.OutOfMemory => return error.OutOfMemory,
            error.LoadFailed => return error.NoTrustAnchors,
        };
        errdefer self.deinit();
        sys.randomBytes(&self.random);
        sys.randomBytes(&self.session_id);
        try self.sendClientHello(null);
        return self;
    }

    pub fn deinit(self: *Conn) void {
        const gpa = self.allocator;
        self.records.deinit(gpa);
        self.client_hello.deinit(gpa);
        self.hs_in.deinit(gpa);
        self.hs_out.deinit(gpa);
        self.app_in.deinit(gpa);
        self.out.deinit(gpa);
        crypto.secureZero(u8, self.early_app.items);
        self.early_app.deinit(gpa);
        crypto.secureZero(u8, &self.key_secret);
        crypto.secureZero(u8, &self.handshake_secret);
        crypto.secureZero(u8, &self.client_hs_secret);
        crypto.secureZero(u8, &self.server_hs_secret);
        if (self.read_keys) |*k| crypto.secureZero(u8, mem.asBytes(k));
        if (self.write_keys) |*k| crypto.secureZero(u8, mem.asBytes(k));
        self.* = undefined;
    }

    /// Feed ciphertext read from the socket. Partial records are buffered.
    /// On a protocol or certificate error the matching alert is queued in
    /// `pendingOutput()`: flush it, then close the socket.
    pub fn feed(self: *Conn, data: []const u8) Error!void {
        if (self.state == .failed) return error.ConnectionFailed;
        self.feedRecords(data) catch |err| {
            self.fail(err);
            return err;
        };
    }

    /// Copies out decrypted application data; returns 0 when none is buffered.
    pub fn read(self: *Conn, buf: []u8) usize {
        const avail = self.app_in.items[self.app_in_pos..];
        const n = @min(avail.len, buf.len);
        @memcpy(buf[0..n], avail[0..n]);
        self.app_in_pos += n;
        if (self.app_in_pos == self.app_in.items.len) {
            common.emptied(self.allocator, &self.app_in);
            self.app_in_pos = 0;
        }
        return n;
    }

    /// Encrypts application data into the output queue, in records of at
    /// most 16 KiB. Before the handshake completes the data is held and sent
    /// right after our Finished. Out of memory, nothing is queued.
    pub fn write(self: *Conn, data: []const u8) Error!void {
        if (self.state == .failed or self.close_sent) return error.NotConnected;
        if (self.state != .connected) return self.early_app.appendSlice(self.allocator, data);
        try self.ensureOutput(common.sealedDataLen(self.suite, data.len));
        var records = mem.window(u8, data, max_plaintext, max_plaintext);
        while (records.next()) |record| {
            try self.maybeRotateWriteKeys();
            try self.sealRecord(.application_data, record);
        }
    }

    /// Ciphertext waiting to be sent to the socket.
    pub fn pendingOutput(self: *const Conn) []const u8 {
        return self.out.items[self.out_pos..];
    }

    /// Marks the first `n` bytes of `pendingOutput()` as sent.
    pub fn consumeOutput(self: *Conn, n: usize) void {
        std.debug.assert(n <= self.out.items.len - self.out_pos);
        self.out_pos += n;
        if (self.out_pos == self.out.items.len) {
            common.emptied(self.allocator, &self.out);
            self.out_pos = 0;
        }
    }

    /// Frees the buffers that hold nothing. Each otherwise keeps up to
    /// 512 KiB for what comes next: call it on a connection gone quiet.
    pub fn releaseBuffers(self: *Conn) void {
        if (self.app_in.items.len == 0) self.app_in.clearAndFree(self.allocator);
        if (self.out.items.len == 0) self.out.clearAndFree(self.allocator);
        self.records.release(self.allocator);
    }

    /// Queues a close_notify alert; data written before the handshake
    /// completed is dropped. Reading may continue until the peer answers
    /// with its own (`peerClosed()`).
    pub fn close(self: *Conn) void {
        if (self.close_sent or self.state == .failed) return;
        self.queueAlert(.warning, .close_notify) catch {};
        self.close_sent = true;
    }

    pub fn handshakeComplete(self: *const Conn) bool {
        return self.state == .connected;
    }

    /// The peer sent close_notify; no more application data will arrive.
    pub fn peerClosed(self: *const Conn) bool {
        return self.peer_closed;
    }

    /// The alert behind an `error.PeerAlert`.
    pub fn peerAlert(self: *const Conn) ?tls.Alert.Description {
        return self.peer_alert;
    }

    /// The protocol the server picked, pointing into `Config.alpn`.
    pub fn alpn(self: *const Conn) ?[]const u8 {
        return self.selected_alpn;
    }

    /// The negotiated cipher suite, once the ServerHello arrived.
    pub fn cipherSuite(self: *const Conn) ?CipherSuite {
        return if (self.read_keys != null) self.suite else null;
    }

    /// The negotiated key exchange group, once the ServerHello arrived.
    pub fn keyExchangeGroup(self: *const Conn) ?Group {
        return if (self.read_keys != null) self.group else null;
    }

    // ─── Record layer ────────────────────────────────────────────────

    fn feedRecords(self: *Conn, data: []const u8) Error!void {
        var rest = data;
        // RFC 8446 §6.1: anything after close_notify is ignored.
        while (!self.peer_closed) try self.processRecord(try self.records.next(self.allocator, &rest) orelse return);
    }

    fn processRecord(self: *Conn, record: []const u8) Error!void {
        const payload = record[tls.record_header_len..];
        // RFC 8446 §5.1: nothing comes between a handshake message's records.
        if (self.hs_in.items.len > 0 and record[0] != ct_handshake and
            (record[0] != ct_app_data or self.read_keys == null)) return error.UnexpectedMessage;
        switch (record[0]) {
            ct_ccs => {
                // Middlebox compat (RFC 8446 §5): the server's comes after its
                // first hello; ignored until the handshake is done.
                const in_handshake = self.state != .connected and (self.read_keys != null or self.hrr_seen);
                if (!in_handshake or payload.len != 1 or payload[0] != 1) return error.UnexpectedMessage;
                try self.idle_records.count(false);
            },
            ct_alert => {
                // Unprotected alerts only before the server has keys.
                if (self.read_keys != null) return error.UnexpectedMessage;
                if (payload.len > max_plaintext) return error.RecordOverflow;
                try self.handleAlert(payload);
            },
            ct_handshake => {
                if (self.read_keys != null) return error.UnexpectedMessage;
                if (payload.len == 0) return error.UnexpectedMessage;
                if (payload.len > max_plaintext) return error.RecordOverflow;
                try self.handleHandshakeBytes(payload);
            },
            ct_app_data => {
                if (self.read_keys == null) return error.UnexpectedMessage;
                const plain = try common.openWith(self.suite, &self.read_keys.?, record, try self.appRoom(record.len));
                var end = plain.len;
                while (end > 0 and plain[end - 1] == 0) end -= 1;
                if (end == 0) return error.UnexpectedMessage;
                const content = plain[0 .. end - 1];
                if (self.hs_in.items.len > 0 and plain[end - 1] != ct_handshake) return error.UnexpectedMessage;
                switch (plain[end - 1]) {
                    ct_handshake => {
                        if (content.len == 0) return error.UnexpectedMessage;
                        try self.idle_records.count(self.state != .connected);
                        try self.handleHandshakeBytes(content);
                    },
                    ct_alert => try self.handleAlert(content),
                    ct_app_data => {
                        if (self.state != .connected) return error.UnexpectedMessage;
                        try self.idle_records.count(content.len > 0);
                        self.app_in.items.len += content.len; // opened there
                    },
                    else => return error.UnexpectedMessage,
                }
            },
            else => return error.UnexpectedMessage,
        }
    }

    /// Room for `n` bytes after what `app_in` holds, compacted first where
    /// half of it is read. A record is opened there: application data then
    /// lies where it's read from, and anything else is left uncounted.
    fn appRoom(self: *Conn, n: usize) Error![]u8 {
        if (self.app_in_pos > 0 and self.app_in_pos >= self.app_in.items.len / 2) {
            const live = self.app_in.items[self.app_in_pos..];
            @memmove(self.app_in.items[0..live.len], live);
            self.app_in.shrinkRetainingCapacity(live.len);
            self.app_in_pos = 0;
        }
        try self.app_in.ensureUnusedCapacity(self.allocator, n);
        return self.app_in.unusedCapacitySlice();
    }

    fn handleAlert(self: *Conn, payload: []const u8) Error!void {
        if (payload.len != 2) return error.DecodeError;
        const desc: tls.Alert.Description = @fromBackingInt(@intCast(payload[1]));
        if (desc == .user_canceled) return self.idle_records.count(false);
        // Before the handshake is done there is no data for it to be the end of.
        if (desc == .close_notify and self.state == .connected) {
            self.peer_closed = true;
            return;
        }
        self.peer_alert = desc;
        return error.PeerAlert;
    }

    fn sealRecord(self: *Conn, inner: tls.ContentType, content: []const u8) Error!void {
        const keys = &self.write_keys.?;
        if (keys.seq == std.math.maxInt(u64)) return error.InternalError;
        const dst = try self.reserveOutput(common.sealedLen(self.suite, content.len));
        common.sealInto(self.suite, keys, inner, content, dst);
    }

    fn writePlainRecords(self: *Conn, content_type: u8, data: []const u8) Error!void {
        var records = mem.window(u8, data, max_plaintext, max_plaintext);
        while (records.next()) |record| {
            const dst = try self.reserveOutput(tls.record_header_len + record.len);
            // RFC 8446 §5.1: 0x0301 in the first ClientHello's record, for old middleboxes.
            const minor: u8 = if (content_type == ct_handshake and !self.hrr_seen) 1 else 3;
            dst[0..3].* = .{ content_type, 0x03, minor };
            mem.writeInt(u16, dst[3..5], @intCast(record.len), .big);
            @memcpy(dst[tls.record_header_len..], record);
        }
    }

    fn writeProtected(self: *Conn, inner: tls.ContentType, data: []const u8) Error!void {
        var records = mem.window(u8, data, max_plaintext, max_plaintext);
        while (records.next()) |record| try self.sealRecord(inner, record);
    }

    fn reserveOutput(self: *Conn, n: usize) Error![]u8 {
        try self.ensureOutput(n);
        return self.out.addManyAsSliceAssumeCapacity(n);
    }

    fn ensureOutput(self: *Conn, n: usize) Error!void {
        if (self.out_pos > 0 and self.out_pos >= self.out.items.len / 2) {
            const live = self.out.items[self.out_pos..];
            @memmove(self.out.items[0..live.len], live);
            self.out.shrinkRetainingCapacity(live.len);
            self.out_pos = 0;
        }
        try self.out.ensureUnusedCapacity(self.allocator, n);
    }

    fn queueAlert(self: *Conn, level: tls.Alert.Level, desc: tls.Alert.Description) Error!void {
        const body = [2]u8{ @backingInt(level), @backingInt(desc) };
        if (self.write_keys != null) {
            try self.sealRecord(.alert, &body);
        } else {
            try self.writePlainRecords(ct_alert, &body);
        }
    }

    fn fail(self: *Conn, err: Error) void {
        self.state = .failed;
        if (alertFor(err)) |desc| self.queueAlert(.fatal, desc) catch {};
    }

    fn maybeRotateWriteKeys(self: *Conn) Error!void {
        if (!self.key_update_owed and self.write_keys.?.seq < key_update_after) return;
        self.key_update_owed = false;
        const msg = [5]u8{ hs_key_update, 0, 0, 1, 0 };
        try self.sealRecord(.handshake, &msg);
        self.write_keys = self.write_keys.?.next(self.suite);
    }

    // ─── Handshake ───────────────────────────────────────────────────

    fn handleHandshakeBytes(self: *Conn, bytes: []const u8) Error!void {
        if (self.hs_in.items.len + bytes.len > max_handshake_msg + 4) return error.DecodeError;
        try self.hs_in.appendSlice(self.allocator, bytes);
        var pos: usize = 0;
        defer {
            const rest = self.hs_in.items.len - pos;
            @memmove(self.hs_in.items[0..rest], self.hs_in.items[pos..]);
            self.hs_in.shrinkRetainingCapacity(rest);
            // Only tickets and KeyUpdates follow.
            if (self.state == .connected and rest == 0) {
                self.hs_in.clearAndFree(self.allocator);
                self.hs_out.clearAndFree(self.allocator);
            }
        }
        while (self.hs_in.items.len - pos >= 4) {
            const len = mem.readInt(u24, self.hs_in.items[pos + 1 ..][0..3], .big);
            if (len > max_handshake_msg) return error.DecodeError;
            if (self.hs_in.items.len - pos < 4 + len) break;
            const msg = self.hs_in.items[pos..][0 .. 4 + len];
            pos += 4 + len;
            const keys_changed = try self.handleHandshakeMessage(msg);
            // RFC 8446 §5.1: a message may not share a record across a key change.
            if (keys_changed and pos != self.hs_in.items.len) return error.UnexpectedMessage;
        }
    }

    /// True when the message changed the read keys.
    fn handleHandshakeMessage(self: *Conn, msg: []const u8) Error!bool {
        const kind = msg[0];
        switch (self.state) {
            .wait_server_hello => {
                if (kind != hs_server_hello) return error.UnexpectedMessage;
                return self.onServerHello(msg);
            },
            .wait_encrypted_extensions => {
                if (kind != hs_encrypted_extensions) return error.UnexpectedMessage;
                try self.onEncryptedExtensions(msg);
            },
            .wait_certificate => {
                if (kind == hs_certificate_request and !self.certificate_requested) {
                    const offered = try tls13.parseCertificateRequest(msg[4..]);
                    self.certificate_requested = true;
                    if (self.config.client_certificate) |c| self.client_sig_scheme = tls13.signatureSchemeFor(c.private_key_algorithm, offered);
                    self.transcript.update(msg);
                } else if (kind == hs_certificate) {
                    try self.onCertificate(msg);
                } else return error.UnexpectedMessage;
            },
            .wait_certificate_verify => {
                if (kind != hs_certificate_verify) return error.UnexpectedMessage;
                try self.onCertificateVerify(msg);
            },
            .wait_finished => {
                if (kind != hs_finished) return error.UnexpectedMessage;
                try self.onServerFinished(msg);
                return true;
            },
            .connected => switch (kind) {
                hs_new_session_ticket => {},
                hs_key_update => {
                    try self.onKeyUpdate(msg[4..]);
                    return true;
                },
                else => return error.UnexpectedMessage,
            },
            .failed => return error.ConnectionFailed,
        }
        return false;
    }

    fn sendClientHello(self: *Conn, cookie: ?[]const u8) Error!void {
        const cfg = self.config;
        // RFC 8446 §4.1.2: a retry keeps the share unless the group changed.
        if (self.key_public_len == 0) try self.newKeyShare();
        const public = self.key_public[0..self.key_public_len];

        self.hs_out.clearRetainingCapacity();
        var b: Builder = .{ .list = &self.hs_out, .gpa = self.allocator };
        try b.u8_(hs_client_hello);
        const msg = try b.begin(u24);
        try b.u16_(0x0303);
        try b.bytes(&self.random);
        // A session id makes this middlebox compatibility mode (RFC 8446 §D.4).
        try b.u8_(self.session_id.len);
        try b.bytes(&self.session_id);
        const suites = try b.begin(u16);
        for (cfg.cipher_suites) |cs| try b.u16_(@backingInt(cs));
        try b.end(u16, suites);
        try b.bytes(&.{ 1, 0 }); // null compression only

        const exts = try b.begin(u16);
        if (tls13.sniName(cfg.server_name)) |name| {
            try b.u16_(ext.server_name);
            const e = try b.begin(u16);
            const list = try b.begin(u16);
            try b.u8_(0); // host_name
            try b.u16_(@intCast(name.len));
            try b.bytes(name);
            try b.end(u16, list);
            try b.end(u16, e);
        }
        try b.u16_(ext.supported_versions);
        try b.bytes(&.{ 0, 3, 2 });
        try b.u16_(tls13_version);
        {
            try b.u16_(ext.supported_groups);
            const e = try b.begin(u16);
            const list = try b.begin(u16);
            for (cfg.groups) |g| try b.u16_(@backingInt(g));
            try b.end(u16, list);
            try b.end(u16, e);
        }
        {
            try b.u16_(ext.signature_algorithms);
            const e = try b.begin(u16);
            const list = try b.begin(u16);
            for (signature_schemes) |s| try b.u16_(@backingInt(s));
            try b.end(u16, list);
            try b.end(u16, e);
        }
        {
            try b.u16_(ext.key_share);
            const e = try b.begin(u16);
            const list = try b.begin(u16);
            try b.u16_(@backingInt(self.group));
            try b.u16_(@intCast(public.len));
            try b.bytes(public);
            try b.end(u16, list);
            try b.end(u16, e);
        }
        if (cfg.alpn.len > 0) {
            try b.u16_(ext.alpn);
            const e = try b.begin(u16);
            const list = try b.begin(u16);
            for (cfg.alpn) |proto| {
                try b.u8_(@intCast(proto.len));
                try b.bytes(proto);
            }
            try b.end(u16, list);
            try b.end(u16, e);
        }
        if (cookie) |c| {
            try b.u16_(ext.cookie);
            const e = try b.begin(u16);
            try b.u16_(@intCast(c.len));
            try b.bytes(c);
            try b.end(u16, e);
        }
        try b.end(u16, exts);
        try b.end(u24, msg);

        if (self.hrr_seen) {
            self.transcript.update(self.hs_out.items);
        } else {
            try self.client_hello.appendSlice(self.allocator, self.hs_out.items);
        }
        try self.writePlainRecords(ct_handshake, self.hs_out.items);
        self.hs_out.clearRetainingCapacity();
    }

    fn newKeyShare(self: *Conn) Error!void {
        var seed: [32]u8 = undefined;
        sys.randomBytes(&seed);
        defer crypto.secureZero(u8, &seed);
        switch (self.group) {
            .x25519 => {
                const kp = X25519.KeyPair.generateDeterministic(seed);
                self.key_secret = kp.secret_key;
                self.key_public[0..32].* = kp.public_key;
                self.key_public_len = 32;
            },
            .secp256r1 => {
                const kp = EcdsaP256Sha256.KeyPair.generateDeterministic(seed) catch return error.InternalError;
                self.key_secret = kp.secret_key.bytes;
                self.key_public = kp.public_key.toUncompressedSec1();
                self.key_public_len = 65;
            },
        }
    }

    fn sharedSecret(self: *Conn, server_key: []const u8) Error![32]u8 {
        defer crypto.secureZero(u8, &self.key_secret);
        switch (self.group) {
            .x25519 => {
                if (server_key.len != X25519.public_length) return error.IllegalParameter;
                return X25519.scalarmult(self.key_secret, server_key[0..32].*) catch error.IllegalParameter;
            },
            .secp256r1 => {
                // RFC 8446 §4.2.8.2: uncompressed points only.
                if (server_key.len != 65 or server_key[0] != 0x04) return error.IllegalParameter;
                const peer = P256.fromSec1(server_key) catch return error.IllegalParameter;
                const point = peer.mul(self.key_secret, .big) catch return error.IllegalParameter;
                return point.toUncompressedSec1()[1..33].*;
            },
        }
    }

    /// True for a ServerHello (read keys installed), false for a HelloRetryRequest.
    fn onServerHello(self: *Conn, msg: []const u8) Error!bool {
        var p: Parser = .{ .buf = msg[4..] };
        if (try p.int(u16) != 0x0303) return error.ProtocolVersion;
        const random = try p.take(32);
        const session_id = try p.vec(u8);
        const suite_id = try p.int(u16);
        const compression = try p.int(u8);
        const exts = try p.vec(u16);
        if (p.rest() != 0) return error.DecodeError;

        const hrr = mem.eql(u8, random, &tls.hello_retry_request_sequence);
        var version: ?u16 = null;
        var share_group: ?u16 = null;
        var share_key: ?[]const u8 = null;
        var cookie: ?[]const u8 = null;
        var e: Parser = .{ .buf = exts };
        while (e.rest() > 0) {
            const kind = try e.int(u16);
            var body: Parser = .{ .buf = try e.vec(u16) };
            if (kind == ext.supported_versions) {
                if (version != null) return error.IllegalParameter;
                version = try body.int(u16);
            } else if (kind == ext.key_share) {
                if (share_group != null) return error.IllegalParameter;
                share_group = try body.int(u16);
                if (!hrr) share_key = try body.vec(u16);
            } else if (kind == ext.cookie and hrr) {
                if (cookie != null) return error.IllegalParameter;
                cookie = try body.vec(u16);
                if (cookie.?.len == 0) return error.DecodeError;
            } else return tls13.strayExtension(kind);
            if (body.rest() != 0) return error.DecodeError;
        }

        // Without supported_versions the server speaks TLS 1.2 or older.
        if (version != tls13_version) return error.ProtocolVersion;
        if (!mem.eql(u8, session_id, &self.session_id)) return error.IllegalParameter;
        if (compression != 0) return error.IllegalParameter;
        const suite = for (self.config.cipher_suites) |cs| {
            if (@backingInt(cs) == suite_id) break cs;
        } else return error.IllegalParameter;
        if (self.hrr_seen and suite != self.suite) return error.IllegalParameter;

        if (hrr) {
            if (self.hrr_seen) return error.UnexpectedMessage;
            self.hrr_seen = true;
            self.suite = suite;
            if (share_group) |id| {
                // RFC 8446 §4.1.4: a group we offered, and not the one we sent.
                const g = for (self.config.groups) |g| {
                    if (@backingInt(g) == id) break g;
                } else return error.IllegalParameter;
                if (g == self.group) return error.IllegalParameter;
                self.group = g;
                self.key_public_len = 0;
            } else if (cookie == null) {
                // A retry that changes nothing.
                return error.IllegalParameter;
            }
            // RFC 8446 §4.4.1: ClientHello1 enters the transcript as its hash.
            self.transcript = .init(suite);
            var ch_hash = Transcript.init(suite);
            ch_hash.update(self.client_hello.items);
            const h = ch_hash.peek();
            const len = hashLen(suite);
            self.transcript.update(&.{ hs_message_hash, 0, 0, @intCast(len) });
            self.transcript.update(h[0..len]);
            self.transcript.update(msg);
            self.client_hello.clearAndFree(self.allocator);

            if (!self.ccs_sent) try self.writePlainRecords(ct_ccs, &.{1});
            self.ccs_sent = true;
            try self.sendClientHello(cookie);
            return false;
        }

        if (share_group != @backingInt(self.group)) return error.IllegalParameter;
        const key = share_key orelse return error.MissingExtension;
        self.suite = suite;
        if (!self.hrr_seen) {
            self.transcript = .init(suite);
            self.transcript.update(self.client_hello.items);
            self.client_hello.clearAndFree(self.allocator);
        }
        self.transcript.update(msg);

        var shared = try self.sharedSecret(key);
        defer crypto.secureZero(u8, &shared);
        const secrets = common.handshakeSecrets(suite, null, self.transcript.peek(), &shared);
        self.handshake_secret = secrets.handshake;
        self.client_hs_secret = secrets.client;
        self.server_hs_secret = secrets.server;
        self.read_keys = .derive(suite, secrets.server);
        self.state = .wait_encrypted_extensions;
        return true;
    }

    fn onEncryptedExtensions(self: *Conn, msg: []const u8) Error!void {
        var exts: tls13.Extensions = try .init(msg[4..]);
        while (try exts.next()) |e| {
            if (e.kind != ext.alpn) {
                try tls13.checkAnswer(e, self.config.server_name);
                continue;
            }
            if (self.config.alpn.len == 0) return error.UnsupportedExtension;
            // Exactly one protocol, and one we offered.
            var b: Parser = .{ .buf = e.data };
            var list: Parser = .{ .buf = try b.vec(u16) };
            const proto = try list.vec(u8);
            if (b.rest() != 0 or list.rest() != 0) return error.DecodeError;
            self.selected_alpn = for (self.config.alpn) |offered| {
                if (mem.eql(u8, offered, proto)) break offered;
            } else return error.IllegalParameter;
        }
        self.transcript.update(msg);
        self.state = .wait_certificate;
    }

    fn onCertificate(self: *Conn, msg: []const u8) Error!void {
        var chain_buf: [tls13.max_client_chain][]const u8 = undefined;
        // RFC 8446 §4.4.2.4: a server has one.
        const chain = try tls13.parseCertificateList(msg[4..], &chain_buf) orelse return error.DecodeError;
        if (self.anchors) |bundle| try self.verifyChain(chain, bundle);
        self.transcript.update(msg);
        self.state = .wait_certificate_verify;
    }

    fn verifyChain(self: *Conn, chain: []const []const u8, bundle: *const Certificate.Bundle) Error!void {
        const leaf = try tls13.verifyPeerChainFor(.server_auth, chain, bundle, sys.realtimeSeconds());
        try tls13.verifyServerName(leaf, self.config.server_name.?);
        const key = leaf.pubKey();
        if (key.len > self.leaf_key_buf.len) return error.BadCertificate;
        @memcpy(self.leaf_key_buf[0..key.len], key);
        self.leaf_key_len = key.len;
        self.leaf_key_algo = std.meta.activeTag(leaf.pub_key_algo);
    }

    fn onCertificateVerify(self: *Conn, msg: []const u8) Error!void {
        if (self.anchors != null) {
            var p: Parser = .{ .buf = msg[4..] };
            const scheme = try p.int(u16);
            const sig = try p.vec(u16);
            if (p.rest() != 0) return error.DecodeError;

            const context = "TLS 1.3, server CertificateVerify";
            const len = hashLen(self.suite);
            var content: [64 + context.len + 1 + 48]u8 = undefined;
            @memset(content[0..64], 0x20);
            content[64..][0..context.len].* = context.*;
            content[64 + context.len] = 0;
            const th = self.transcript.peek();
            @memcpy(content[64 + context.len + 1 ..][0..len], th[0..len]);
            tls13.verifyCertificateVerifySignature(
                self.leaf_key_buf[0..self.leaf_key_len],
                self.leaf_key_algo,
                scheme,
                sig,
                content[0 .. 64 + context.len + 1 + len],
            ) catch return error.DecryptError;
        }
        self.transcript.update(msg);
        self.state = .wait_finished;
    }

    fn onServerFinished(self: *Conn, msg: []const u8) Error!void {
        const len = hashLen(self.suite);
        if (msg.len != 4 + len) return error.DecodeError;
        const expected = common.finishedMac(self.suite, &self.server_hs_secret, self.transcript.peek());
        var got: Secret = @splat(0);
        @memcpy(got[0..len], msg[4..]);
        if (!crypto.timing_safe.eql(Secret, got, expected)) return error.DecryptError;
        self.transcript.update(msg);
        var app = common.appSecrets(self.suite, self.handshake_secret, self.transcript.peek());
        defer crypto.secureZero(u8, mem.asBytes(&app));

        // Our second flight, under the client handshake keys.
        if (!self.ccs_sent) try self.writePlainRecords(ct_ccs, &.{1});
        self.ccs_sent = true;
        self.write_keys = .derive(self.suite, self.client_hs_secret);
        self.hs_out.clearRetainingCapacity();
        var b: Builder = .{ .list = &self.hs_out, .gpa = self.allocator };
        if (self.certificate_requested) {
            if (self.client_sig_scheme) |scheme| {
                try self.writeClientCertificate(&b, scheme);
            } else {
                // No client certificate: an empty list, context echoed (always empty here).
                try b.bytes(&.{ hs_certificate, 0, 0, 4, 0, 0, 0, 0 });
                self.transcript.update(self.hs_out.items);
            }
        }
        const verify_data = common.finishedMac(self.suite, &self.client_hs_secret, self.transcript.peek());
        try b.u8_(hs_finished);
        try b.u24_(@intCast(len));
        try b.bytes(verify_data[0..len]);
        try self.writeProtected(.handshake, self.hs_out.items);
        crypto.secureZero(u8, self.hs_out.items);
        self.hs_out.clearRetainingCapacity();

        self.write_keys = .derive(self.suite, app.client);
        self.read_keys = .derive(self.suite, app.server);
        crypto.secureZero(u8, &self.handshake_secret);
        crypto.secureZero(u8, &self.client_hs_secret);
        crypto.secureZero(u8, &self.server_hs_secret);
        self.state = .connected;

        if (self.early_app.items.len > 0 and !self.close_sent) {
            try self.write(self.early_app.items);
            crypto.secureZero(u8, self.early_app.items);
            self.early_app.clearAndFree(self.allocator);
        }
    }

    /// Our Certificate and CertificateVerify, into the transcript as built.
    fn writeClientCertificate(self: *Conn, b: *Builder, scheme: tls.SignatureScheme) Error!void {
        const cert = self.config.client_certificate.?;
        var start = b.list.items.len;
        try b.u8_(hs_certificate);
        const msg = try b.begin(u24);
        try b.u8_(0); // certificate_request_context
        const list = try b.begin(u24);
        for (cert.cert_chain_der) |der| {
            if (der.len > std.math.maxInt(u24)) return error.InternalError;
            try b.u24_(@intCast(der.len));
            try b.bytes(der);
            try b.u16_(0);
        }
        try b.end(u24, list);
        try b.end(u24, msg);
        self.transcript.update(b.list.items[start..]);

        start = b.list.items.len;
        const context = "TLS 1.3, client CertificateVerify";
        const len = hashLen(self.suite);
        var content: [64 + context.len + 1 + 48]u8 = undefined;
        @memset(content[0..64], 0x20);
        content[64..][0..context.len].* = context.*;
        content[64 + context.len] = 0;
        const th = self.transcript.peek();
        @memcpy(content[64 + context.len + 1 ..][0..len], th[0..len]);
        var sig_buf: [tls13.rsa.max_signature_len]u8 = undefined;
        const sig = try tls13.signCertificateVerify(scheme, cert.private_key_bytes, content[0 .. 64 + context.len + 1 + len], &sig_buf);
        try b.u8_(hs_certificate_verify);
        const cv = try b.begin(u24);
        try b.u16_(@backingInt(scheme));
        try b.u16_(@intCast(sig.len));
        try b.bytes(sig);
        try b.end(u24, cv);
        self.transcript.update(b.list.items[start..]);
    }

    fn onKeyUpdate(self: *Conn, body: []const u8) Error!void {
        if (body.len != 1) return error.DecodeError;
        if (body[0] > 1) return error.IllegalParameter;
        self.read_keys = self.read_keys.?.next(self.suite);
        if (body[0] == 1) self.key_update_owed = true;
    }
};

fn alertFor(err: Error) ?tls.Alert.Description {
    return switch (err) {
        error.DecodeError => .decode_error,
        error.IllegalParameter => .illegal_parameter,
        error.UnexpectedMessage => .unexpected_message,
        error.UnsupportedExtension => .unsupported_extension,
        error.ProtocolVersion => .protocol_version,
        error.MissingExtension => .missing_extension,
        error.BadRecordMac => .bad_record_mac,
        error.RecordOverflow => .record_overflow,
        error.DecryptError => .decrypt_error,
        error.BadCertificate, error.CertificateHostMismatch => .bad_certificate,
        error.UnknownCa => .unknown_ca,
        error.CertificateExpired => .certificate_expired,
        error.InternalError, error.OutOfMemory => .internal_error,
        error.PeerAlert, error.ConnectionFailed, error.NotConnected, error.NoTrustAnchors => null,
    };
}

// ─── Tests ───────────────────────────────────────────────────────────

const testing = std.testing;
const tls_server = @import("server.zig");
const test_certs = @import("test_certs.zig");

/// A client and a `tls_server` wired back to back in memory.
const Pair = struct {
    client: Conn,
    server: tls_server.Conn,

    fn init(client_config: *const Config, server_config: *const tls_server.Config) !Pair {
        return .{
            .client = try Conn.init(testing.allocator, client_config),
            .server = tls_server.Conn.init(testing.allocator, server_config),
        };
    }

    fn deinit(p: *Pair) void {
        p.client.deinit();
        p.server.deinit();
    }

    /// Moves bytes both ways until neither side has anything to send.
    fn pump(p: *Pair) !void {
        while (true) {
            const to_server = p.client.pendingOutput();
            const to_client = p.server.pendingOutput();
            if (to_server.len == 0 and to_client.len == 0) return;
            if (to_server.len > 0) {
                const n = to_server.len;
                const res = p.server.feed(to_server);
                p.client.consumeOutput(n);
                try res;
            }
            const out = p.server.pendingOutput();
            if (out.len > 0) {
                const n = out.len;
                const res = p.client.feed(out);
                p.server.consumeOutput(n);
                try res;
            }
        }
    }

    /// Everything the server received, as plaintext.
    fn serverRead(p: *Pair, buf: []u8) []u8 {
        var total: usize = 0;
        while (true) {
            const n = p.server.read(buf[total..]);
            if (n == 0) return buf[0..total];
            total += n;
        }
    }

    fn clientRead(p: *Pair, buf: []u8) []u8 {
        var total: usize = 0;
        while (true) {
            const n = p.client.read(buf[total..]);
            if (n == 0) return buf[0..total];
            total += n;
        }
    }
};

/// A bundle trusting exactly `pem`.
fn testBundle(pem: []const u8) !Certificate.Bundle {
    const gpa = testing.allocator;
    var bundle: Certificate.Bundle = .empty;
    errdefer bundle.deinit(gpa);
    var der_buf: [2048]u8 = undefined;
    const der = try tls13.parsePemCert(pem, &der_buf);
    const start: u32 = @intCast(bundle.bytes.items.len);
    try bundle.bytes.appendSlice(gpa, der);
    try bundle.parseCert(gpa, start, sys.realtimeSeconds());
    return bundle;
}

fn expectRoundTrip(p: *Pair) !void {
    const gpa = testing.allocator;
    try p.pump();
    try testing.expect(p.client.handshakeComplete());
    try testing.expect(p.server.handshakeComplete());

    const big = try gpa.alloc(u8, 40_000);
    defer gpa.free(big);
    for (big, 0..) |*b, i| b.* = @truncate(i *% 7);
    const got = try gpa.alloc(u8, big.len);
    defer gpa.free(got);

    try p.client.write(big);
    try p.pump();
    try testing.expectEqualSlices(u8, big, p.serverRead(got));

    try p.server.write(big);
    try p.pump();
    try testing.expectEqualSlices(u8, big, p.clientRead(got));
}

test "a handshake with tls_server for every suite and group, HelloRetryRequest included" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    for ([_]CipherSuite{ .aes_128_gcm_sha256, .chacha20_poly1305_sha256, .aes_256_gcm_sha384 }) |cs| {
        for ([_]Group{ .x25519, .secp256r1 }) |g| {
            const server_config: tls_server.Config = .{ .certs = &certs.entries, .cipher_suites = &.{cs}, .groups = &.{g} };
            const client_config: Config = .{ .server_name = "localhost", .skip_cert_verify = true };
            var p = try Pair.init(&client_config, &server_config);
            defer p.deinit();
            try expectRoundTrip(&p);
            try testing.expectEqual(cs, p.client.cipherSuite().?);
            try testing.expectEqual(g, p.client.keyExchangeGroup().?);
            // Our first share is X25519, so a P-256-only server retries.
            try testing.expectEqual(g == .secp256r1, p.client.hrr_seen);
        }
    }
}

test "the ClientHello after a HelloRetryRequest is the first with another share" {
    // RFC 8446 §4.1.2.
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const server_config: tls_server.Config = .{ .certs = &certs.entries, .groups = &.{.secp256r1} };
    const config: Config = .{ .server_name = "localhost", .skip_cert_verify = true, .alpn = &.{"http/1.1"} };
    var p = try Pair.init(&config, &server_config);
    defer p.deinit();

    const header = tls.record_header_len + 4;
    const first = try tls13.keptOnRetry(p.client.pendingOutput()[header..]);
    try p.server.feed(p.client.pendingOutput());
    p.client.consumeOutput(p.client.pendingOutput().len);
    try p.client.feed(p.server.pendingOutput());
    try testing.expect(p.client.hrr_seen);
    const ccs = tls.record_header_len + 1;
    try testing.expectEqual(first, try tls13.keptOnRetry(p.client.pendingOutput()[ccs + header ..]));
}

test "the certificate is verified against the CA bundle, P-256 and Ed25519" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const server_config: tls_server.Config = .{ .certs = &certs.entries };
    const cases = [_]struct { pem: []const u8, name: []const u8 }{
        .{ .pem = test_certs.test_localhost_pem, .name = "localhost" },
        .{ .pem = test_certs.test_wildcard_pem, .name = "api.example.com" },
        .{ .pem = test_certs.test_ed25519_pem, .name = "ed.test" },
    };
    for (cases) |c| {
        var bundle = try testBundle(c.pem);
        defer bundle.deinit(testing.allocator);
        const client_config: Config = .{ .server_name = c.name, .ca_bundle = &bundle };
        var p = try Pair.init(&client_config, &server_config);
        defer p.deinit();
        try expectRoundTrip(&p);
    }
}

test "an RSA certificate verifies, with a PKCS#1 or a PKCS#8 key behind it" {
    var bundle = try testBundle(test_certs.test_rsa_pem);
    defer bundle.deinit(testing.allocator);
    for ([_]bool{ true, false }) |pkcs1| {
        var rsa_cert: test_certs.RsaCert = undefined;
        try rsa_cert.load(pkcs1);
        const entries = [_]tls_server.CertEntry{.{ .server_names = &.{"rsa.test"}, .cert = rsa_cert.cert }};
        const server_config: tls_server.Config = .{ .certs = &entries };
        var p = try Pair.init(&.{ .server_name = "rsa.test", .ca_bundle = &bundle }, &server_config);
        defer p.deinit();
        try expectRoundTrip(&p);
    }
}

test "a CA-signed chain, and IP literals matched against IP SANs" {
    var der_buf: [1024]u8 = undefined;
    var key_buf: [256]u8 = undefined;
    const chain = [_][]const u8{try tls13.parsePemCert(test_certs.interop_server_pem, &der_buf)};
    const key = try tls13.extractEcPrivateKey(try tls13.parsePemPrivateKey(test_certs.interop_server_key_pem, &key_buf));
    const entries = [_]tls_server.CertEntry{.{ .server_names = &.{"localhost"}, .cert = .{ .cert_chain_der = &chain, .private_key_bytes = key } }};
    const server_config: tls_server.Config = .{ .certs = &entries };
    var bundle = try testBundle(test_certs.interop_ca_pem);
    defer bundle.deinit(testing.allocator);
    for ([_][]const u8{ "localhost", "127.0.0.1", "::1" }) |name| {
        var p = try Pair.init(&.{ .server_name = name, .ca_bundle = &bundle }, &server_config);
        defer p.deinit();
        try expectRoundTrip(&p);
    }
    var p = try Pair.init(&.{ .server_name = "127.0.0.2", .ca_bundle = &bundle }, &server_config);
    defer p.deinit();
    try testing.expectError(error.CertificateHostMismatch, p.pump());
}

test "KeyUpdate both ways, at the AES-GCM record limit" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const server_config: tls_server.Config = .{ .certs = &certs.entries };
    var p = try Pair.init(&.{ .server_name = "localhost", .skip_cert_verify = true }, &server_config);
    defer p.deinit();
    try p.pump();
    // Both ends agree on the sequence numbers, as if that many records had passed.
    p.client.write_keys.?.seq = key_update_after;
    p.server.read_keys.?.seq = key_update_after;
    p.server.write_keys.?.seq = key_update_after;
    p.client.read_keys.?.seq = key_update_after;
    try expectRoundTrip(&p);
    try testing.expect(p.client.write_keys.?.seq < 10);
    try testing.expect(p.client.read_keys.?.seq < 10);
}

fn expectRejected(client_config: *const Config, want: Error, alert: tls.Alert.Description) !void {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const server_config: tls_server.Config = .{ .certs = &certs.entries };
    var p = try Pair.init(client_config, &server_config);
    defer p.deinit();
    // The client fails first; the alert it queued then fails the server.
    try testing.expectError(want, p.pump());
    try testing.expect(!p.client.handshakeComplete());
    try testing.expectError(error.PeerAlert, p.server.feed(p.client.pendingOutput()));
    try testing.expectEqual(alert, p.server.peerAlert().?);
    try testing.expectError(error.ConnectionFailed, p.client.feed("x"));
}

test "a close_notify before the handshake is done is an error, not the end of the data" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const server_config: tls_server.Config = .{ .certs = &certs.entries };
    var p = try Pair.init(&.{ .server_name = "localhost", .skip_cert_verify = true }, &server_config);
    defer p.deinit();
    p.server.close();
    try testing.expectError(error.PeerAlert, p.client.feed(p.server.pendingOutput()));
    try testing.expectEqual(tls.Alert.Description.close_notify, p.client.peerAlert().?);
    try testing.expect(!p.client.peerClosed());
}

test "too many records from the server that bring nothing end the connection" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const server_config: tls_server.Config = .{ .certs = &certs.entries };
    const Record = struct { tls.ContentType, []const u8 };
    const ticket = [_]u8{ hs_new_session_ticket, 0, 0, 15 } ++ @as([8]u8, @splat(0)) ++ .{ 0, 0, 2, 0xaa, 0xbb, 0, 0 };
    for ([_]Record{
        .{ .handshake, &.{ hs_key_update, 0, 0, 1, 0 } },
        .{ .handshake, &ticket },
        .{ .application_data, "" },
        .{ .alert, &.{ 1, @backingInt(tls.Alert.Description.user_canceled) } },
    }) |record| {
        errdefer std.debug.print("{t} {x}\n", .{ record[0], record[1] });
        var p = try Pair.init(&.{ .server_name = "localhost", .skip_cert_verify = true }, &server_config);
        defer p.deinit();
        try p.pump();
        const T = struct {
            fn send(pair: *Pair, inner: tls.ContentType, content: []const u8) !void {
                var buf: [64]u8 = undefined;
                const sealed = buf[0..common.sealedLen(pair.server.suite, content.len)];
                const keys = &pair.server.write_keys.?;
                common.sealInto(pair.server.suite, keys, inner, content, sealed);
                if (inner == .handshake and content[0] == hs_key_update) keys.* = keys.next(pair.server.suite);
                try pair.client.feed(sealed);
            }
        };
        for (0..3) |_| {
            for (0..common.IdleRecords.max) |_| try T.send(&p, record[0], record[1]);
            try T.send(&p, .application_data, "x");
        }
        for (0..common.IdleRecords.max) |_| try T.send(&p, record[0], record[1]);
        try testing.expectError(error.UnexpectedMessage, T.send(&p, record[0], record[1]));
    }
}

test "a write that runs out of memory queues nothing, and goes out whole when tried again" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const server_config: tls_server.Config = .{ .certs = &certs.entries };
    const data: [40_000]u8 = @splat('d');
    inline for (.{ "client", "server" }) |name| {
        errdefer std.debug.print("{s}\n", .{name});
        var p = try Pair.init(&.{ .server_name = "localhost", .skip_cert_verify = true }, &server_config);
        defer p.deinit();
        try p.pump();
        const from = &@field(p, name);
        from.key_update_owed = true;
        const old = from.write_keys.?.secret;

        var failed: usize = 0;
        while (true) : (failed += 1) {
            var failing: testing.FailingAllocator = .init(testing.allocator, .{ .fail_index = failed, .resize_fail_index = 0 });
            from.allocator = failing.allocator();
            defer from.allocator = testing.allocator;
            if (from.write(&data)) break else |err| try testing.expectEqual(error.OutOfMemory, err);
            try testing.expectEqual(@as(usize, 0), from.pendingOutput().len);
        }
        try testing.expect(failed > 0);
        try testing.expect(!mem.eql(u8, &old, &from.write_keys.?.secret)); // the KeyUpdate it owed

        try p.pump();
        var buf: [data.len + 1]u8 = undefined;
        try testing.expectEqualSlices(u8, &data, if (comptime mem.eql(u8, name, "client")) p.serverRead(&buf) else p.clientRead(&buf));
    }
}

test "a large message's room goes with it, a quiet connection's all, and nothing that's still needed" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const server_config: tls_server.Config = .{ .certs = &certs.entries };
    var p = try Pair.init(&.{ .server_name = "localhost", .skip_cert_verify = true }, &server_config);
    defer p.deinit();
    try p.pump();

    const gpa = testing.allocator;
    const msg = try gpa.alloc(u8, 1 << 20);
    defer gpa.free(msg);
    @memset(msg, 'm');
    const buf = try gpa.alloc(u8, msg.len + 1);
    defer gpa.free(buf);
    try p.client.write(msg);
    try p.pump();
    try testing.expectEqualSlices(u8, msg, p.serverRead(buf));
    try p.server.write(msg);
    try p.pump();
    try testing.expectEqualSlices(u8, msg, p.clientRead(buf));

    inline for (.{ "client", "server" }) |end| {
        const conn = &@field(p, end);
        inline for (.{ "hs_in", "hs_out", "app_in", "out" }, .{ 0, 0, common.keep_capacity, common.keep_capacity }) |name, most| {
            const held = @field(conn, name).capacity;
            errdefer std.debug.print("{s}'s {s} keeps {d} bytes\n", .{ end, name, held });
            try testing.expect(held <= most);
        }
    }

    inline for (.{ .{ &p.client, &p.server }, .{ &p.server, &p.client } }) |ends| {
        const from, const to = ends;
        try from.write("one, ");
        try from.write("two");
        const n = from.pendingOutput().len;
        // One is in but not read, two is short of a byte, and that byte not sent.
        try to.feed(from.pendingOutput()[0 .. n - 1]);
        from.consumeOutput(n - 1);
        from.releaseBuffers();
        to.releaseBuffers();
        try to.feed(from.pendingOutput());
        from.consumeOutput(1);
        try testing.expectEqualStrings("one, two", buf[0..to.read(buf)]);

        from.releaseBuffers();
        to.releaseBuffers();
        try testing.expectEqual(@as(usize, 0), from.out.capacity);
        try testing.expectEqual(@as(usize, 0), to.app_in.capacity + to.records.part.capacity);
    }
}

test "a certificate from another CA is unknown_ca" {
    var bundle = try testBundle(test_certs.test_wildcard_pem);
    defer bundle.deinit(testing.allocator);
    try expectRejected(&.{ .server_name = "localhost", .ca_bundle = &bundle }, error.UnknownCa, .unknown_ca);
}

test "a certificate for another host name is bad_certificate" {
    var bundle = try testBundle(test_certs.test_localhost_pem);
    defer bundle.deinit(testing.allocator);
    // Unknown SNI: the server falls back to its localhost certificate.
    try expectRejected(&.{ .server_name = "other.test", .ca_bundle = &bundle }, error.CertificateHostMismatch, .bad_certificate);
    // An IP literal needs an IP SAN, which the test certificate lacks.
    try expectRejected(&.{ .server_name = "127.0.0.1", .ca_bundle = &bundle }, error.CertificateHostMismatch, .bad_certificate);
}

test "a server is named by its subjectAltName, not its Common Name" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const root = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = &.{b.isCa()} });
    const bundle = try b.bundle(&.{root});
    const key = test_certs.CertBuilder.keyPair(2).secret_key.toBytes();
    for ([_]bool{ true, false }) |has_san| {
        const extensions: []const []const u8 = if (has_san) &.{b.dnsName("a.test")} else &.{};
        const leaf = b.certificate(.{ .subject = "a.test", .issuer = "root", .key = 2, .signer = 1, .extensions = extensions });
        const entries = [_]tls_server.CertEntry{.{ .server_names = &.{"a.test"}, .cert = .{ .cert_chain_der = &.{leaf}, .private_key_bytes = &key } }};
        const server_config: tls_server.Config = .{ .certs = &entries };
        var p = try Pair.init(&.{ .server_name = "a.test", .ca_bundle = &bundle }, &server_config);
        defer p.deinit();
        if (has_san) try expectRoundTrip(&p) else try testing.expectError(error.CertificateHostMismatch, p.pump());
    }
}

test "a server's certificate has to be good for a server" {
    var arena: std.heap.ArenaAllocator = .init(testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const root = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = &.{b.isCa()} });
    const bundle = try b.bundle(&.{root});
    const key = test_certs.CertBuilder.keyPair(2).secret_key.toBytes();
    for ([_]u8{ 1, 2 }) |purpose| {
        const leaf = b.certificate(.{ .subject = "leaf", .issuer = "root", .key = 2, .signer = 1, .extensions = &.{ b.dnsName("a.test"), b.extendedKeyUsage(true, &.{purpose}) } });
        const entries = [_]tls_server.CertEntry{.{ .server_names = &.{"a.test"}, .cert = .{ .cert_chain_der = &.{leaf}, .private_key_bytes = &key } }};
        const server_config: tls_server.Config = .{ .certs = &entries };
        var p = try Pair.init(&.{ .server_name = "a.test", .ca_bundle = &bundle }, &server_config);
        defer p.deinit();
        if (purpose == 1) try expectRoundTrip(&p) else try testing.expectError(error.BadCertificate, p.pump());
    }
}

test "a verified client needs a server name" {
    var bundle = try testBundle(test_certs.test_localhost_pem);
    defer bundle.deinit(testing.allocator);
    try testing.expectError(error.InternalError, Conn.init(testing.allocator, &.{ .ca_bundle = &bundle }));
    try testing.expectError(error.InternalError, Conn.init(testing.allocator, &.{}));
}

test "with no ca_bundle the system's roots decide, and a self-signed server fails them" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const server_config: tls_server.Config = .{ .certs = &certs.entries };
    var p = Pair.init(&.{ .server_name = "localhost" }, &server_config) catch |err| {
        // A host with no CA store fails closed at init instead.
        return testing.expectEqual(error.NoTrustAnchors, err);
    };
    defer p.deinit();
    try testing.expectError(error.UnknownCa, p.pump());
}

test "an IP literal is not sent as SNI" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const server_config: tls_server.Config = .{ .certs = &certs.entries };
    inline for (.{ "127.0.0.1", "::1", "localhost" }) |name| {
        var p = try Pair.init(&.{ .server_name = name, .skip_cert_verify = true }, &server_config);
        defer p.deinit();
        try p.pump();
        try testing.expect(p.client.handshakeComplete());
        const want: ?[]const u8 = if (comptime mem.eql(u8, name, "localhost")) name else null;
        if (want) |w| try testing.expectEqualStrings(w, p.server.serverName().?) else try testing.expect(p.server.serverName() == null);
    }
}

test "ALPN: the server's pick among ours, none when it has none" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const client_config: Config = .{ .server_name = "localhost", .skip_cert_verify = true, .alpn = &.{ "h2", "http/1.1" } };
    {
        const server_config: tls_server.Config = .{ .certs = &certs.entries, .alpn = &.{"http/1.1"} };
        var p = try Pair.init(&client_config, &server_config);
        defer p.deinit();
        try p.pump();
        try testing.expectEqualStrings("http/1.1", p.client.alpn().?);
    }
    {
        const server_config: tls_server.Config = .{ .certs = &certs.entries };
        var p = try Pair.init(&client_config, &server_config);
        defer p.deinit();
        try p.pump();
        try testing.expect(p.client.handshakeComplete());
        try testing.expect(p.client.alpn() == null);
    }
}

test "a server answers only extensions we sent, each in its message" {
    // RFC 8446 §4.2: status_request, which we don't send, and signature_algorithms, which has no answer.
    const unasked = "\x00\x05\x00\x00";
    const misplaced = "\x00\x0d\x00\x04\x00\x02\x04\x03";
    const sni = "\x00\x00\x00\x00";
    const alpn = "\x00\x10\x00\x05\x00\x03\x02h2";
    const T = struct { exts: []const u8, name: []const u8 = "localhost", err: ?Error };
    for ([_]T{
        .{ .exts = alpn ++ sni ++ "\x00\x0a\x00\x04\x00\x02\x00\x1d", .err = null }, // and its groups
        .{ .exts = sni, .name = "127.0.0.1", .err = error.UnsupportedExtension },
        .{ .exts = "\x00\x00\x00\x01a", .err = error.DecodeError },
        .{ .exts = sni ++ alpn ++ sni, .err = error.IllegalParameter }, // twice
        .{ .exts = unasked, .err = error.UnsupportedExtension },
        .{ .exts = misplaced, .err = error.IllegalParameter },
    }, 0..) |t, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var conn = try Conn.init(testing.allocator, &.{ .server_name = t.name, .skip_cert_verify = true, .alpn = &.{"h2"} });
        defer conn.deinit();
        const n: u8 = @intCast(t.exts.len);
        var buf: [64]u8 = undefined;
        buf[0..6].* = .{ hs_encrypted_extensions, 0, 0, 2 + n, 0, n };
        @memcpy(buf[6..][0..n], t.exts);
        const got = conn.onEncryptedExtensions(buf[0 .. 6 + n]);
        if (t.err) |err| try testing.expectError(err, got) else try got;
    }

    var conn = try Conn.init(testing.allocator, &.{ .server_name = "localhost", .skip_cert_verify = true });
    defer conn.deinit();
    const cert = "\x0b\x00\x00\x0e\x00\x00\x00\x0a\x00\x00\x01\xaa\x00\x04" ++ unasked;
    try testing.expectError(error.UnsupportedExtension, conn.onCertificate(cert));
}

test "data written before the handshake completes follows the client Finished" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const server_config: tls_server.Config = .{ .certs = &certs.entries };
    var p = try Pair.init(&.{ .server_name = "localhost", .skip_cert_verify = true }, &server_config);
    defer p.deinit();
    try p.client.write("GET / HTTP/1.1\r\n");
    try p.client.write("\r\n");
    try p.pump();
    var buf: [64]u8 = undefined;
    try testing.expectEqualStrings("GET / HTTP/1.1\r\n\r\n", p.serverRead(&buf));
}

test "close_notify in both directions, and a closed client refuses writes" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const server_config: tls_server.Config = .{ .certs = &certs.entries };
    var p = try Pair.init(&.{ .server_name = "localhost", .skip_cert_verify = true }, &server_config);
    defer p.deinit();
    try p.pump();
    try p.server.write("bye");
    p.server.close();
    try p.pump();
    var buf: [8]u8 = undefined;
    try testing.expectEqualStrings("bye", p.clientRead(&buf));
    try testing.expect(p.client.peerClosed());
    p.client.close();
    try p.pump();
    try testing.expect(p.server.peerClosed());
    try testing.expectError(error.NotConnected, p.client.write("late"));
}

test "a tampered server record is bad_record_mac" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const server_config: tls_server.Config = .{ .certs = &certs.entries };
    var p = try Pair.init(&.{ .server_name = "localhost", .skip_cert_verify = true }, &server_config);
    defer p.deinit();
    try p.pump();
    try p.server.write("hello");
    const out = p.server.pendingOutput();
    var copy: [64]u8 = undefined;
    @memcpy(copy[0..out.len], out);
    copy[out.len - 1] ^= 1;
    try testing.expectError(error.BadRecordMac, p.client.feed(copy[0..out.len]));
}

test "a TLS 1.2 ServerHello is protocol_version" {
    var client = try Conn.init(testing.allocator, &.{ .server_name = "localhost", .skip_cert_verify = true });
    defer client.deinit();
    // Echo our session id in a ServerHello with no supported_versions.
    var sh: [5 + 4 + 2 + 32 + 1 + 32 + 2 + 1 + 2]u8 = undefined;
    sh[0..5].* = .{ ct_handshake, 3, 3, 0, sh.len - 5 };
    sh[5..9].* = .{ hs_server_hello, 0, 0, sh.len - 9 };
    sh[9..11].* = .{ 3, 3 };
    @memset(sh[11..43], 0x42);
    sh[43] = 32;
    @memcpy(sh[44..76], &client.session_id);
    sh[76..78].* = .{ 0x13, 0x01 };
    sh[78] = 0;
    sh[79..81].* = .{ 0, 0 };
    client.consumeOutput(client.pendingOutput().len);
    try testing.expectError(error.ProtocolVersion, client.feed(&sh));
    try testing.expectEqualSlices(u8, &.{ ct_alert, 3, 3, 0, 2, 2, @backingInt(tls.Alert.Description.protocol_version) }, client.pendingOutput());
}

test "a server flight fed one byte at a time" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const server_config: tls_server.Config = .{ .certs = &certs.entries };
    var p = try Pair.init(&.{ .server_name = "localhost", .skip_cert_verify = true }, &server_config);
    defer p.deinit();
    try p.server.feed(p.client.pendingOutput());
    p.client.consumeOutput(p.client.pendingOutput().len);
    for (p.server.pendingOutput()) |byte| try p.client.feed(&.{byte});
    p.server.consumeOutput(p.server.pendingOutput().len);
    try testing.expect(p.client.handshakeComplete());
    try p.pump();
    try testing.expect(p.server.handshakeComplete());
}

/// Makes `dst` the client that sent `src`'s ClientHello, so it can take the reply.
fn copyHelloState(dst: *Conn, src: *const Conn) !void {
    dst.session_id = src.session_id;
    dst.key_secret = src.key_secret;
    dst.client_hello.clearRetainingCapacity();
    try dst.client_hello.appendSlice(testing.allocator, src.client_hello.items);
}

test "mutated server flights never crash the client" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    var bundle = try testBundle(test_certs.test_localhost_pem);
    defer bundle.deinit(testing.allocator);
    const server_config: tls_server.Config = .{ .certs = &certs.entries };
    const client_config: Config = .{ .server_name = "localhost", .ca_bundle = &bundle, .alpn = &.{"http/1.1"} };

    // One real server flight; each mutation replays it into a fresh client,
    // which fails on the Finished MAC at the latest, never on a crash.
    var p = try Pair.init(&client_config, &server_config);
    defer p.deinit();
    try p.server.feed(p.client.pendingOutput());
    const flight = try testing.allocator.dupe(u8, p.server.pendingOutput());
    defer testing.allocator.free(flight);

    {
        var client = try Conn.init(testing.allocator, &client_config);
        defer client.deinit();
        try copyHelloState(&client, &p.client);
        try client.feed(flight);
        try testing.expect(client.handshakeComplete());
    }

    var prng: std.Random.DefaultPrng = .init(0x7c11);
    const rand = prng.random();
    const mutated = try testing.allocator.dupe(u8, flight);
    defer testing.allocator.free(mutated);
    for (0..2000) |_| {
        @memcpy(mutated, flight);
        for (0..rand.intRangeAtMost(usize, 1, 4)) |_| {
            mutated[rand.uintLessThan(usize, mutated.len)] = rand.int(u8);
        }
        const cut = if (rand.boolean()) mutated.len else rand.uintLessThan(usize, mutated.len);
        var client = try Conn.init(testing.allocator, &client_config);
        defer client.deinit();
        try copyHelloState(&client, &p.client);
        client.feed(mutated[0..cut]) catch {};
    }
}

// ─── Client certificates ─────────────────────────────────────────────

const ClientAuthSetup = struct {
    certs: test_certs.TestCerts,
    clients: test_certs.ClientCerts,
    auth: tls13.ClientAuth,

    /// `certs.entries[0]` (localhost) asks for a certificate in `mode`.
    fn init(self: *ClientAuthSetup, mode: tls13.ClientAuth.Mode) !void {
        try self.certs.load();
        try self.clients.load(testing.allocator);
        self.auth = .{ .ca_bundle = &self.clients.bundle, .mode = mode };
        self.certs.entries[0].client_auth = &self.auth;
    }

    fn deinit(self: *ClientAuthSetup) void {
        self.clients.deinit(testing.allocator);
    }
};

test "a client certificate is verified and handed to the server" {
    var s: ClientAuthSetup = undefined;
    try s.init(.required);
    defer s.deinit();
    for ([_]test_certs.ClientCerts.Which{ .valid, .rsa }) |which| {
        const server_config: tls_server.Config = .{ .certs = &s.certs.entries };
        const client_config: Config = .{ .server_name = "localhost", .skip_cert_verify = true, .client_certificate = s.clients.certificate(which) };
        var p = try Pair.init(&client_config, &server_config);
        defer p.deinit();
        try expectRoundTrip(&p);
        try testing.expectEqualSlices(u8, s.clients.certificate(which).cert_chain_der[0], p.server.peerCertificate().?);
        try testing.expectEqual(&s.auth, p.server.clientAuth().?);
    }
}

/// The server refuses the client's certificate (or its absence) with `alert`
/// after the client, which doesn't wait for a verdict, thinks it is done.
fn expectClientRefused(mode: tls13.ClientAuth.Mode, which: ?test_certs.ClientCerts.Which, want: anyerror, alert: tls.Alert.Description) !void {
    var s: ClientAuthSetup = undefined;
    try s.init(mode);
    defer s.deinit();
    const server_config: tls_server.Config = .{ .certs = &s.certs.entries };
    const client_config: Config = .{
        .server_name = "localhost",
        .skip_cert_verify = true,
        .client_certificate = if (which) |w| s.clients.certificate(w) else null,
    };
    var p = try Pair.init(&client_config, &server_config);
    defer p.deinit();
    try testing.expectError(want, p.pump());
    try testing.expect(!p.server.handshakeComplete());
    try testing.expectEqual(null, p.server.peerCertificate());
    try testing.expectError(error.PeerAlert, p.client.feed(p.server.pendingOutput()));
    try testing.expectEqual(alert, p.client.peerAlert().?);
}

test "a missing, foreign, expired or server-only client certificate is refused" {
    try expectClientRefused(.required, null, error.CertificateRequired, .certificate_required);
    try expectClientRefused(.required, .foreign, error.UnknownCa, .unknown_ca);
    try expectClientRefused(.required, .expired, error.CertificateExpired, .certificate_expired);
    try expectClientRefused(.required, .server_only, error.BadCertificate, .bad_certificate);
    // Optional only forgives a missing certificate, never a bad one.
    try expectClientRefused(.optional, .foreign, error.UnknownCa, .unknown_ca);
}

test "optional client auth completes without a certificate" {
    var s: ClientAuthSetup = undefined;
    try s.init(.optional);
    defer s.deinit();
    const server_config: tls_server.Config = .{ .certs = &s.certs.entries };
    const client_config: Config = .{ .server_name = "localhost", .skip_cert_verify = true };
    var p = try Pair.init(&client_config, &server_config);
    defer p.deinit();
    try expectRoundTrip(&p);
    try testing.expectEqual(null, p.server.peerCertificate());
    try testing.expectEqual(&s.auth, p.server.clientAuth().?);
}

test "client auth follows the certificate SNI picks" {
    var s: ClientAuthSetup = undefined;
    try s.init(.required);
    defer s.deinit();
    // *.example.com asks for nothing, so a client without a certificate gets in.
    const server_config: tls_server.Config = .{ .certs = &s.certs.entries };
    const client_config: Config = .{ .server_name = "a.example.com", .skip_cert_verify = true };
    var p = try Pair.init(&client_config, &server_config);
    defer p.deinit();
    try expectRoundTrip(&p);
    try testing.expectEqual(null, p.server.clientAuth());
    try testing.expectEqual(null, p.server.peerCertificate());
}

test "no session ticket under client auth" {
    var s: ClientAuthSetup = undefined;
    try s.init(.required);
    defer s.deinit();
    for ([_]bool{ false, true }) |with_auth| {
        if (!with_auth) s.certs.entries[0].client_auth = null;
        defer s.certs.entries[0].client_auth = &s.auth;
        const server_config: tls_server.Config = .{ .certs = &s.certs.entries, .ticket_key = @splat(3) };
        const client_config: Config = .{ .server_name = "localhost", .skip_cert_verify = true, .client_certificate = s.clients.certificate(.valid) };
        var p = try Pair.init(&client_config, &server_config);
        defer p.deinit();
        // ClientHello, the server's flight, then the client's.
        for (0..2) |_| {
            const out = p.client.pendingOutput();
            const n = out.len;
            try p.server.feed(out);
            p.client.consumeOutput(n);
            if (p.server.handshakeComplete()) break;
            p.server.psk_dhe_ke = true; // our client can't resume, and says so
            const back = p.server.pendingOutput();
            const m = back.len;
            try p.client.feed(back);
            p.server.consumeOutput(m);
        }
        try testing.expect(p.server.handshakeComplete());
        try testing.expectEqual(!with_auth, p.server.pendingOutput().len > 0);
    }
}

test "the client answers a CertificateRequest it can't satisfy with an empty Certificate" {
    var s: ClientAuthSetup = undefined;
    try s.init(.optional);
    defer s.deinit();
    const server_config: tls_server.Config = .{ .certs = &s.certs.entries };
    // An Ed25519 key the server offers no scheme for would do the same; a
    // client without a certificate is the common case.
    const client_config: Config = .{ .server_name = "localhost", .skip_cert_verify = true };
    var p = try Pair.init(&client_config, &server_config);
    defer p.deinit();
    try p.pump();
    try testing.expect(p.client.certificate_requested);
    try testing.expectEqual(null, p.client.client_sig_scheme);
}

test "certificate_authorities lists the bundle's subjects" {
    var s: ClientAuthSetup = undefined;
    try s.init(.required);
    defer s.deinit();
    const list = try tls13.certificateAuthorities(testing.allocator, &s.clients.bundle);
    defer testing.allocator.free(list);
    try testing.expect(list.len > 4);
    try testing.expectEqual(list.len - 2, std.mem.readInt(u16, list[0..2], .big));
    s.auth.authorities = list;
    const server_config: tls_server.Config = .{ .certs = &s.certs.entries };
    const client_config: Config = .{ .server_name = "localhost", .skip_cert_verify = true, .client_certificate = s.clients.certificate(.valid) };
    var p = try Pair.init(&client_config, &server_config);
    defer p.deinit();
    try expectRoundTrip(&p);
    try testing.expect(p.server.peerCertificate() != null);
}
