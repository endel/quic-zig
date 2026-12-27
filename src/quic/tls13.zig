// TLS 1.3 handshake for QUIC (RFC 8446 + RFC 9001)
//
// Supports TLS_AES_128_GCM_SHA256 (0x1301) only.
// ECDSA P-256, Ed25519 or RSA-PSS for signatures, X25519 for key exchange.
// X.509 certificate chain validation via std.crypto.Certificate.

const std = @import("std");
const sys = @import("../sys.zig");
const io = @import("../io_compat.zig");
const crypto = std.crypto;
const tls = std.crypto.tls;
const quic_crypto = @import("crypto.zig");
const protocol = @import("protocol.zig");
const transport_params = @import("transport_params.zig");
const limits = @import("limits.zig");
const ja4 = @import("../tls/ja4.zig");
pub const rsa = @import("rsa.zig");

const Certificate = std.crypto.Certificate;

const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const HmacSha256 = crypto.auth.hmac.sha2.HmacSha256;
const Sha256 = crypto.hash.sha2.Sha256;
const Sha384 = crypto.hash.sha2.Sha384;
const Sha512 = crypto.hash.sha2.Sha512;
const X25519 = crypto.dh.X25519;
const EcdsaP256Sha256 = crypto.sign.ecdsa.EcdsaP256Sha256;
const ecdsa_p256 = @import("ecdsa_p256.zig");
const Ed25519 = crypto.sign.Ed25519;
const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;

// Handshake message types, extension types, signature schemes, named groups,
// cipher suites and protocol version all come from std.crypto.tls enums
// (HandshakeType, ExtensionType, SignatureScheme, NamedGroup, CipherSuite,
// ProtocolVersion) at their use sites.

const P256 = crypto.ecc.P256;

pub const EncryptionLevel = quic_crypto.EncryptionLevel;

pub const PrivateKeyAlgorithm = enum {
    ecdsa_p256_sha256,
    ed25519,
    /// Signs with RSA-PSS (rsa_pss_rsae_*), SHA-256 unless the client offers
    /// only SHA-384 or SHA-512.
    rsa,
};

/// The suite a server picks from a ClientHello's cipher_suites list, null
/// when there is none in common. RFC 8446 4.1.1 leaves the choice to the
/// server: AES-128-GCM when AES runs in hardware, unless the client lists
/// ChaCha20 ahead of every AES-GCM suite, the sign of a client without.
/// AES-256-GCM counts though we don't offer it: OpenSSL lists it, then
/// ChaCha20, then AES-128-GCM.
fn selectCipherSuite(list: []const u8, only: ?quic_crypto.CipherSuite) ?quic_crypto.CipherSuite {
    var client_first: ?u16 = null;
    var aes = false;
    var chacha = false;
    var i: usize = 0;
    while (i + 2 <= list.len) : (i += 2) {
        const id = readU16(list[i..]);
        const suite: quic_crypto.CipherSuite = switch (id) {
            @backingInt(tls.CipherSuite.AES_128_GCM_SHA256) => .aes_128_gcm_sha256,
            @backingInt(tls.CipherSuite.CHACHA20_POLY1305_SHA256) => .chacha20_poly1305_sha256,
            @backingInt(tls.CipherSuite.AES_256_GCM_SHA384) => {
                if (client_first == null) client_first = id;
                continue;
            },
            else => continue,
        };
        if (client_first == null) client_first = id;
        if (only) |o| if (suite != o) continue;
        if (suite == .aes_128_gcm_sha256) aes = true else chacha = true;
    }
    const client_prefers_chacha = client_first == @backingInt(tls.CipherSuite.CHACHA20_POLY1305_SHA256);
    if (aes and (!chacha or (std.crypto.core.aes.has_hardware_support and !client_prefers_chacha))) return .aes_128_gcm_sha256;
    if (chacha) return .chacha20_poly1305_sha256;
    return null;
}

/// What a client offers in signature_algorithms, and so all a server's
/// CertificateVerify may use.
const client_signature_schemes = [_]tls.SignatureScheme{
    .ed25519,
    .ecdsa_secp256r1_sha256,
    .ecdsa_secp384r1_sha384,
    .rsa_pss_rsae_sha256,
    .rsa_pss_rsae_sha384,
    .rsa_pss_rsae_sha512,
};

/// The CertificateVerify scheme for a key, from the client's
/// signature_algorithms (the list body: big-endian u16s). Null when the
/// client offers none that fits.
pub fn signatureSchemeFor(alg: PrivateKeyAlgorithm, offered: []const u8) ?tls.SignatureScheme {
    const ours: []const tls.SignatureScheme = switch (alg) {
        .ecdsa_p256_sha256 => &.{.ecdsa_secp256r1_sha256},
        .ed25519 => &.{.ed25519},
        // rsa_pss_pss_* needs an RSASSA-PSS certificate; ours are rsaEncryption.
        .rsa => &.{ .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 },
    };
    for (ours) |scheme| {
        var i: usize = 0;
        while (i + 2 <= offered.len) : (i += 2) {
            if (std.mem.readInt(u16, offered[i..][0..2], .big) == @backingInt(scheme)) return scheme;
        }
    }
    return null;
}

// ─── CertificateVerify signature verification ────────────────────────

/// Checks a CertificateVerify signature made with the leaf's public key.
pub fn verifyCertificateVerifySignature(
    pub_key_bytes: []const u8,
    pub_key_algo: Certificate.AlgorithmCategory,
    sig_algo: u16,
    sig_bytes: []const u8,
    signed_content: []const u8,
) HandshakeError!void {
    const scheme: tls.SignatureScheme = @fromBackingInt(@intCast(sig_algo));
    switch (scheme) {
        .ecdsa_secp256r1_sha256 => {
            if (pub_key_algo != .X9_62_id_ecPublicKey) return error.BadCertificateVerify;
            const pub_key = EcdsaP256Sha256.PublicKey.fromSec1(pub_key_bytes) catch return error.BadCertificateVerify;
            const sig = EcdsaP256Sha256.Signature.fromDer(sig_bytes) catch return error.BadCertificateVerify;
            sig.verify(signed_content, pub_key) catch return error.BadCertificateVerify;
        },
        .ecdsa_secp384r1_sha384 => {
            if (pub_key_algo != .X9_62_id_ecPublicKey) return error.BadCertificateVerify;
            const P384 = crypto.sign.ecdsa.EcdsaP384Sha384;
            const pub_key = P384.PublicKey.fromSec1(pub_key_bytes) catch return error.BadCertificateVerify;
            const sig = P384.Signature.fromDer(sig_bytes) catch return error.BadCertificateVerify;
            sig.verify(signed_content, pub_key) catch return error.BadCertificateVerify;
        },
        .ed25519 => {
            if (pub_key_algo != .curveEd25519) return error.BadCertificateVerify;
            if (pub_key_bytes.len != Ed25519.PublicKey.encoded_length) return error.BadCertificateVerify;
            if (sig_bytes.len != Ed25519.Signature.encoded_length) return error.BadCertificateVerify;
            const pub_key = Ed25519.PublicKey.fromBytes(pub_key_bytes[0..Ed25519.PublicKey.encoded_length].*) catch return error.BadCertificateVerify;
            const sig = Ed25519.Signature.fromBytes(sig_bytes[0..Ed25519.Signature.encoded_length].*);
            sig.verify(signed_content, pub_key) catch return error.BadCertificateVerify;
        },
        .rsa_pss_rsae_sha256 => verifyRsaPss(pub_key_bytes, pub_key_algo, sig_bytes, signed_content, Sha256) catch return error.BadCertificateVerify,
        .rsa_pss_rsae_sha384 => verifyRsaPss(pub_key_bytes, pub_key_algo, sig_bytes, signed_content, Sha384) catch return error.BadCertificateVerify,
        .rsa_pss_rsae_sha512 => verifyRsaPss(pub_key_bytes, pub_key_algo, sig_bytes, signed_content, Sha512) catch return error.BadCertificateVerify,
        else => return error.BadCertificateVerify,
    }
}

fn verifyRsaPss(
    pub_key_bytes: []const u8,
    pub_key_algo: Certificate.AlgorithmCategory,
    sig_bytes: []const u8,
    signed_content: []const u8,
    comptime Hash: type,
) !void {
    if (pub_key_algo != .rsaEncryption) return error.BadCertificateVerify;
    const std_rsa = Certificate.rsa;
    const pk_components = std_rsa.PublicKey.parseDer(pub_key_bytes) catch return error.BadCertificateVerify;
    const public_key = std_rsa.PublicKey.fromBytes(pk_components.exponent, pk_components.modulus) catch return error.BadCertificateVerify;

    switch (pk_components.modulus.len) {
        inline 128, 256, 384, 512 => |modulus_len| {
            if (sig_bytes.len != modulus_len) return error.BadCertificateVerify;
            std_rsa.PSSSignature.verify(modulus_len, sig_bytes[0..modulus_len], signed_content, public_key, Hash) catch return error.BadCertificateVerify;
        },
        else => return error.BadCertificateVerify,
    }
}

// ─── Certificate structure check ─────────────────────────────────────

/// Whether a peer's DER certificate has the X.509 shape std's parser and
/// our extension walkers assume, every length within bounds. std's
/// `der.Element.parse` checks none, so a truncated or lying certificate
/// would index out of bounds; run this on every certificate a peer sends
/// before `Certificate.parse`.
pub fn certificateWellFormed(b: []const u8) bool {
    const cert = readTlv(b, 0, b.len) orelse return false;
    if (cert.tag != 0x30 or cert.end != b.len) return false;
    if (!tlvsWellFormed(b, cert.start, cert.end, 0)) return false;
    var top: [4]Tlv = undefined;
    if (tlvChildren(b, cert, &top) != 3) return false;
    const tbs = top[0];
    if (tbs.tag != 0x30 or !algorithmIdOk(b, top[1])) return false;
    if (top[2].tag != 0x03 or top[2].end == top[2].start) return false;

    var f: [10]Tlv = undefined;
    const n = tlvChildren(b, tbs, &f);
    if (n > f.len) return false;
    var i: usize = 0;
    if (n > 0 and f[0].tag == 0xa0) {
        var v: [2]Tlv = undefined;
        if (tlvChildren(b, f[0], &v) != 1 or v[0].tag != 0x02) return false;
        i = 1;
    }
    if (n < i + 6) return false;
    if (f[i].tag != 0x02) return false; // serialNumber
    if (!algorithmIdOk(b, f[i + 1])) return false;
    if (!nameOk(b, f[i + 2])) return false; // issuer
    var validity: [3]Tlv = undefined;
    if (f[i + 3].tag != 0x30 or tlvChildren(b, f[i + 3], &validity) != 2) return false;
    for (validity[0..2]) |t| if (t.tag != 0x17 and t.tag != 0x18) return false;
    if (!nameOk(b, f[i + 4])) return false; // subject
    if (!subjectPublicKeyInfoOk(b, f[i + 5])) return false;
    var last: u8 = 0;
    for (f[i + 6 .. n]) |t| {
        // Each once, in order: of two lists of extensions, one would go unread.
        if (t.tag & 0x1f <= last) return false;
        last = t.tag & 0x1f;
        switch (t.tag) {
            0x81, 0xa1, 0x82, 0xa2 => {}, // unique identifiers
            0xa3 => if (!extensionsOk(b, t)) return false,
            else => return false,
        }
    }
    return true;
}

const Tlv = struct { tag: u8, start: usize, end: usize };

/// One element at `pos`, its contents within `limit`. Single-byte tags only,
/// as std reads them; definite lengths of up to four bytes.
fn readTlv(b: []const u8, pos: usize, limit: usize) ?Tlv {
    if (pos >= limit or limit - pos < 2) return null;
    const tag = b[pos];
    if (tag & 0x1f == 0x1f) return null;
    const first = b[pos + 1];
    var i = pos + 2;
    var len: usize = first;
    if (first >= 0x80) {
        const n: usize = first & 0x7f;
        if (n == 0 or n > 4 or n > limit - i) return null;
        len = 0;
        for (b[i..][0..n]) |x| len = (len << 8) | x;
        i += n;
    }
    if (len > limit - i) return null;
    return .{ .tag = tag, .start = i, .end = i + len };
}

/// The range is a sequence of elements, constructed ones recursively so.
fn tlvsWellFormed(b: []const u8, start: usize, end: usize, depth: u8) bool {
    if (depth > 16) return false;
    var pos = start;
    while (pos < end) {
        const t = readTlv(b, pos, end) orelse return false;
        if (t.tag & 0x20 != 0 and !tlvsWellFormed(b, t.start, t.end, depth + 1)) return false;
        pos = t.end;
    }
    return true;
}

/// Children of a well-formed element, up to `out.len`; a count above
/// `out.len` means there were more.
fn tlvChildren(b: []const u8, parent: Tlv, out: []Tlv) usize {
    var n: usize = 0;
    var pos = parent.start;
    while (pos < parent.end) : (n += 1) {
        const t = readTlv(b, pos, parent.end) orelse return out.len + 1;
        if (n == out.len) return out.len + 1;
        out[n] = t;
        pos = t.end;
    }
    return n;
}

fn algorithmIdOk(b: []const u8, t: Tlv) bool {
    var k: [3]Tlv = undefined;
    const n = tlvChildren(b, t, &k);
    return t.tag == 0x30 and n >= 1 and n <= 2 and k[0].tag == 0x06;
}

fn nameOk(b: []const u8, t: Tlv) bool {
    if (t.tag != 0x30) return false;
    var pos = t.start;
    while (pos < t.end) {
        const rdn = readTlv(b, pos, t.end).?;
        pos = rdn.end;
        if (rdn.tag != 0x31 or rdn.start == rdn.end) return false;
        var apos = rdn.start;
        while (apos < rdn.end) {
            const atv = readTlv(b, apos, rdn.end).?;
            apos = atv.end;
            var kv: [3]Tlv = undefined;
            if (atv.tag != 0x30 or tlvChildren(b, atv, &kv) != 2 or kv[0].tag != 0x06) return false;
        }
    }
    return true;
}

fn subjectPublicKeyInfoOk(b: []const u8, t: Tlv) bool {
    var k: [3]Tlv = undefined;
    if (t.tag != 0x30 or tlvChildren(b, t, &k) != 2) return false;
    if (!algorithmIdOk(b, k[0])) return false;
    if (k[1].tag != 0x03 or k[1].end == k[1].start) return false;
    var alg: [3]Tlv = undefined;
    _ = tlvChildren(b, k[0], &alg);
    const oid = b[alg[0].start..alg[0].end];
    const rsa_encryption = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x01 };
    const rsassa_pss = [_]u8{ 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A };
    if (!std.mem.eql(u8, oid, &rsa_encryption) and !std.mem.eql(u8, oid, &rsassa_pss)) return true;
    // RSAPublicKey ::= SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    const key = b[k[1].start + 1 .. k[1].end];
    const seq = readTlv(key, 0, key.len) orelse return false;
    if (seq.tag != 0x30 or seq.end != key.len or !tlvsWellFormed(key, seq.start, seq.end, 0)) return false;
    var ints: [3]Tlv = undefined;
    return tlvChildren(key, seq, &ints) == 2 and ints[0].tag == 0x02 and ints[1].tag == 0x02;
}

fn extensionsOk(b: []const u8, t: Tlv) bool {
    var outer: [2]Tlv = undefined;
    if (tlvChildren(b, t, &outer) != 1 or outer[0].tag != 0x30) return false;
    var pos = outer[0].start;
    while (pos < outer[0].end) {
        const ext = readTlv(b, pos, outer[0].end).?;
        pos = ext.end;
        var k: [4]Tlv = undefined;
        const n = tlvChildren(b, ext, &k);
        if (ext.tag != 0x30 or n < 2 or n > 3 or k[0].tag != 0x06) return false;
        if (n == 3 and (k[1].tag != 0x01 or k[1].end - k[1].start != 1)) return false;
        const value = k[n - 1];
        if (value.tag != 0x04) return false;
        // Extension values are DER themselves, and get walked like it.
        if (!tlvsWellFormed(b, value.start, value.end, 0)) return false;
        for (sequence_extensions) |oid| {
            if (!std.mem.eql(u8, b[k[0].start..k[0].end], &oid)) continue;
            const seq = readTlv(b, value.start, value.end) orelse return false;
            if (seq.tag != 0x30 or seq.end != value.end) return false;
        }
    }
    return true;
}

/// subjectAltName (and its old OID), basicConstraints and extKeyUsage. std
/// and our readers walk these as a SEQUENCE without looking at the whole
/// tag, and one not marked constructed has had nothing inside it checked.
const sequence_extensions = [_][3]u8{
    .{ 0x55, 0x1D, 0x11 }, .{ 0x55, 0x1D, 0x07 },
    .{ 0x55, 0x1D, 0x13 }, .{ 0x55, 0x1D, 0x25 },
};

// ─── X.509 extension parsing for chain validation (RFC 5280) ─────────

/// What a certificate is for in a handshake, as extendedKeyUsage has it
/// (RFC 5280 §4.2.1.12).
pub const Purpose = enum { server_auth, client_auth };

const X509Extensions = struct {
    /// basicConstraints: CA flag (RFC 5280 §4.2.1.9)
    is_ca: ?bool = null,
    /// basicConstraints: pathLenConstraint
    path_len_constraint: ?u32 = null,
    /// keyUsage bit field (RFC 5280 §4.2.1.3), MSB-first
    key_usage: ?u16 = null,
    /// What extendedKeyUsage lists, when there is one; anyExtendedKeyUsage
    /// is all of them.
    purposes: ?std.EnumSet(Purpose) = null,
    /// subjectAltName, a SEQUENCE of names; `verifyServerName` reads them.
    subject_alt_name: ?Tlv = null,
    /// The certificate can't be taken for what it says: a critical extension
    /// is none that we act on (RFC 5280 §4.2), or one that we do act on can't
    /// be read or is there twice.
    unusable: bool = false,

    /// Whether the key may sign certificates: keyCertSign, bit 5, where
    /// there is a keyUsage.
    fn hasKeyCertSign(self: X509Extensions) bool {
        return if (self.key_usage) |ku| ku & 0x0400 != 0 else true;
    }

    /// Whether a leaf's key may sign a handshake: digitalSignature, bit 0,
    /// where there is a keyUsage (RFC 8446 §4.4.2.2).
    fn hasDigitalSignature(self: X509Extensions) bool {
        return if (self.key_usage) |ku| ku & 0x8000 != 0 else true;
    }

    /// Whether extendedKeyUsage, where there is one, lists `purpose`. RFC 5280
    /// has it on leaves; on a CA it limits what that CA may issue, as the
    /// CA/Browser Forum's rules, Go and OpenSSL have it.
    fn allows(self: X509Extensions, purpose: Purpose) bool {
        return if (self.purposes) |listed| listed.contains(purpose) else true;
    }

    /// Whether a CA with these may sign certificates `depth` above the leaf.
    fn mayIssueAt(self: X509Extensions, depth: usize) bool {
        if (!self.hasKeyCertSign()) return false;
        // `depth - 1` intermediates sit below this issuer.
        if (self.path_len_constraint) |max_len| if (depth > @as(u64, max_len) + 1) return false;
        return true;
    }
};

/// RFC 5280 constraints on a certificate that signed the one below it in a
/// peer's chain, `depth` certificates above the leaf (1 for the leaf's
/// issuer): CA:TRUE in basicConstraints (§4.2.1.9), pathLenConstraint, and
/// keyCertSign in keyUsage when it has one (§4.2.1.3). One that doesn't say
/// is no CA, X.509 v1 included (§6.1.4 (k)), and one that says something
/// critical we don't act on may not be used (§4.2).
pub fn issuerConstraintsOk(issuer_der: []const u8, depth: usize) bool {
    const exts = parseX509Extensions(issuer_der);
    return !exts.unusable and exts.is_ca == true and exts.mayIssueAt(depth);
}

// ─── Client certificates (RFC 8446 §4.3.2, §4.4.2) ───────────────────

/// A server's policy for client certificates: the CertificateRequest it
/// sends and how it judges the answer. Shared by the QUIC server
/// (`TlsConfig.client_auth`, `CertEntry.client_auth`) and `tls_server`.
///
/// A certificate that fails to verify always fails the handshake (with
/// bad_certificate, unknown_ca or certificate_expired); `mode` only decides
/// what happens when the client sends none. Session tickets are neither
/// issued nor accepted while a policy is in force, so every connection
/// proves its certificate afresh.
pub const ClientAuth = struct {
    /// Trust anchors a client certificate has to chain to.
    ca_bundle: *const Certificate.Bundle,
    mode: Mode = .required,
    /// Body of the certificate_authorities extension sent with the
    /// CertificateRequest, so a client holding several certificates picks
    /// one of ours; build it with `certificateAuthorities`. Empty sends none.
    authorities: []const u8 = &.{},

    pub const Mode = enum {
        /// No certificate: the handshake fails with certificate_required.
        required,
        /// No certificate: the handshake completes without a client identity.
        optional,
    };

    /// Whether both let the same clients in.
    fn agree(a: ?*const ClientAuth, b: ?*const ClientAuth) bool {
        const x = a orelse return b == null;
        const y = b orelse return false;
        return x == y or (x.mode == y.mode and std.mem.eql(u8, x.ca_bundle.bytes.items, y.ca_bundle.bytes.items));
    }
};

/// Signature schemes a client may sign its CertificateVerify with, as the
/// signature_algorithms body of our CertificateRequest. The rsa_pkcs1
/// entries cover certificate signatures only (RFC 8446 §4.2.3);
/// `verifyCertificateVerifySignature` refuses them for CertificateVerify.
pub const client_auth_signature_schemes = blk: {
    const schemes = [_]tls.SignatureScheme{
        .ecdsa_secp256r1_sha256, .ecdsa_secp384r1_sha384, .ed25519,
        .rsa_pss_rsae_sha256,    .rsa_pss_rsae_sha384,    .rsa_pss_rsae_sha512,
        .rsa_pkcs1_sha256,       .rsa_pkcs1_sha384,       .rsa_pkcs1_sha512,
    };
    var out: [schemes.len * 2]u8 = undefined;
    for (schemes, 0..) |s, i| std.mem.writeInt(u16, out[i * 2 ..][0..2], @backingInt(s), .big);
    break :blk out;
};

/// Longest certificate_authorities body `certificateAuthorities` builds; a
/// larger bundle (a system store) sends none rather than a flight that
/// dwarfs the rest of the handshake.
pub const max_authorities_len = 8 * 1024;

/// The certificate_authorities extension body for `bundle`: the subject of
/// every certificate in it, as DER Names (RFC 8446 §4.2.4). Empty when they
/// don't fit in `max_authorities_len`. Caller owns the result.
pub fn certificateAuthorities(gpa: std.mem.Allocator, bundle: *const Certificate.Bundle) error{OutOfMemory}![]u8 {
    var out: std.ArrayList(u8) = .empty;
    errdefer out.deinit(gpa);
    try out.appendSlice(gpa, &.{ 0, 0 });
    var it = bundle.map.keyIterator();
    while (it.next()) |subject| {
        const contents = bundle.bytes.items[subject.start..subject.end];
        // The map keys the Name's contents; a DistinguishedName is the whole SEQUENCE.
        var header: [6]u8 = undefined;
        const h = derHeader(0x30, contents.len, &header);
        const name_len = h.len + contents.len;
        if (out.items.len + 2 + name_len > max_authorities_len) {
            out.clearRetainingCapacity();
            return out.toOwnedSlice(gpa);
        }
        var len_buf: [2]u8 = undefined;
        std.mem.writeInt(u16, &len_buf, @intCast(name_len), .big);
        try out.appendSlice(gpa, &len_buf);
        try out.appendSlice(gpa, h);
        try out.appendSlice(gpa, contents);
    }
    if (out.items.len == 2) {
        out.clearRetainingCapacity();
        return out.toOwnedSlice(gpa);
    }
    std.mem.writeInt(u16, out.items[0..2], @intCast(out.items.len - 2), .big);
    return out.toOwnedSlice(gpa);
}

fn derHeader(tag: u8, len: usize, buf: *[6]u8) []const u8 {
    buf[0] = tag;
    if (len < 0x80) {
        buf[1] = @intCast(len);
        return buf[0..2];
    }
    var n: u8 = 0;
    var v = len;
    while (v > 0) : (v >>= 8) n += 1;
    buf[1] = 0x80 | n;
    var i: u8 = 0;
    while (i < n) : (i += 1) buf[2 + i] = @truncate(len >> @intCast(8 * (n - 1 - i)));
    return buf[0 .. 2 + n];
}

/// A CertificateRequest (RFC 8446 §4.3.2) with an empty context, offering
/// `client_auth_signature_schemes`. Returns a slice of `buf`.
pub fn buildCertificateRequest(buf: []u8, auth: *const ClientAuth) error{BufferTooSmall}![]const u8 {
    const sig = client_auth_signature_schemes;
    var exts_len: usize = 4 + 2 + sig.len;
    if (auth.authorities.len > 0) exts_len += 4 + auth.authorities.len;
    const total = 4 + 1 + 2 + exts_len;
    if (buf.len < total or exts_len > std.math.maxInt(u16)) return error.BufferTooSmall;
    buf[0] = @backingInt(tls.HandshakeType.certificate_request);
    std.mem.writeInt(u24, buf[1..4], @intCast(total - 4), .big);
    buf[4] = 0; // certificate_request_context
    writeU16(buf[5..], @intCast(exts_len));
    var pos: usize = 7;
    pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.signature_algorithms), 2 + sig.len);
    writeU16(buf[pos..], sig.len);
    pos += 2;
    @memcpy(buf[pos..][0..sig.len], &sig);
    pos += sig.len;
    if (auth.authorities.len > 0) {
        pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.certificate_authorities), auth.authorities.len);
        @memcpy(buf[pos..][0..auth.authorities.len], auth.authorities);
        pos += auth.authorities.len;
    }
    return buf[0..pos];
}

/// The signature_algorithms list body from a CertificateRequest's body (the
/// message without its 4-byte header); `DecodeError` on a malformed one.
/// RFC 8446 §4.3.2 makes the extension mandatory.
pub fn parseCertificateRequest(body: []const u8) error{ DecodeError, MissingExtension, IllegalParameter }![]const u8 {
    if (body.len < 1) return error.DecodeError;
    const ctx_len = body[0];
    // Only post-handshake auth may carry a context, and we never do that.
    if (ctx_len != 0) return error.IllegalParameter;
    if (body.len < 3) return error.DecodeError;
    const exts_len = readU16(body[1..]);
    if (3 + @as(usize, exts_len) != body.len) return error.DecodeError;
    var pos: usize = 3;
    var sig_algs: ?[]const u8 = null;
    while (pos < body.len) {
        if (pos + 4 > body.len) return error.DecodeError;
        const kind = readU16(body[pos..]);
        const len = readU16(body[pos + 2 ..]);
        pos += 4;
        if (pos + len > body.len) return error.DecodeError;
        const data = body[pos..][0..len];
        pos += len;
        if (kind == @backingInt(tls.ExtensionType.signature_algorithms)) {
            if (sig_algs != null) return error.IllegalParameter;
            if (data.len < 2 or readLen(data) + 2 != data.len or data.len % 2 != 0) return error.DecodeError;
            sig_algs = data[2..];
        }
    }
    return sig_algs orelse error.MissingExtension;
}

pub const ChainError = error{
    /// Malformed, breaks a constraint, or uses an algorithm we can't check.
    BadCertificate,
    /// Doesn't lead to a certificate in the trust anchors.
    UnknownCa,
    /// A certificate in the chain is expired or not yet valid.
    CertificateExpired,
};

/// Verifies a peer's chain (leaf first) against `bundle`: each certificate's
/// place in it and dates, and CA:TRUE / keyCertSign / pathLenConstraint on
/// the issuers, up to the first one that a trusted CA signed; then the
/// signatures, from that one down to the leaf. Certificates the peer sent
/// beyond it (a cross-signed root, say) are not needed. SHA-1 signatures and
/// RSA keys under 2048 bits are refused, though a trust anchor's signature on
/// itself isn't looked at.
///
/// Returns the parsed leaf, whose slices point into `chain[0]`. Its names are
/// not checked, nor what it is for: `verifyPeerChainFor` does the latter.
pub fn verifyPeerChain(chain: []const []const u8, bundle: *const Certificate.Bundle, now_s: i64) ChainError!Certificate.Parsed {
    return walkChain(null, chain, bundle, now_s);
}

/// `verifyPeerChain` for a chain that has to be good for `purpose`:
/// digitalSignature in the leaf's keyUsage, and the purpose (or
/// anyExtendedKeyUsage) in the extendedKeyUsage of every certificate, the
/// trust anchor's included, each when the extension is present. Keeps a CA's
/// client certificates from passing for servers', and the other way round.
pub fn verifyPeerChainFor(purpose: Purpose, chain: []const []const u8, bundle: *const Certificate.Bundle, now_s: i64) ChainError!Certificate.Parsed {
    return walkChain(purpose, chain, bundle, now_s);
}

fn walkChain(purpose: ?Purpose, chain: []const []const u8, bundle: *const Certificate.Bundle, now_s: i64) ChainError!Certificate.Parsed {
    var certs: [max_client_chain]Certificate.Parsed = undefined;
    if (chain.len == 0 or chain.len > certs.len) return error.BadCertificate;
    var refused: usize = 0;
    var verdict: ChainError = error.UnknownCa;
    for (chain, certs[0..chain.len], 0..) |der, *cert, i| {
        if (!certificateWellFormed(der)) return error.BadCertificate;
        cert.* = (Certificate{ .buffer = der, .index = 0 }).parse() catch return error.BadCertificate;
        if (!inDate(cert.*, now_s)) return error.CertificateExpired;
        const exts = parseX509Extensions(der);
        if (exts.unusable) return error.BadCertificate;
        if (purpose) |p| if (!exts.allows(p)) return error.BadCertificate;
        if (i > 0) {
            if (!std.mem.eql(u8, certs[i - 1].issuer(), cert.subject())) return error.BadCertificate;
            if (exts.is_ca != true or !exts.mayIssueAt(i)) return error.BadCertificate;
        } else {
            if (!keyLongEnough(cert.*)) return error.BadCertificate;
            if (purpose != null and !exts.hasDigitalSignature()) return error.BadCertificate;
        }
        verifyAnchored(purpose, bundle, cert.*, i, now_s) catch |err| {
            if (err == error.UnknownCa) continue;
            verdict = err;
            if (err == error.BadCertificate) refused += 1;
            if (refused < max_anchor_refusals) continue;
            break;
        };
        // Downwards, so no key is used before something vouched for it.
        var below = i;
        while (below > 0) : (below -= 1) try verifyLink(certs[below - 1], certs[below], now_s);
        return certs[0];
    }
    return verdict;
}

/// Signatures that may turn out not to be the anchor's before the chain is
/// given up. A stranger's chain costs no more than these, and one for each
/// real CA certificate it borrows. A real chain has such a signature only
/// where a CA got a new key and kept its name.
const max_anchor_refusals = 3;

/// Checks that the trust anchor `cert` names as its issuer signed it, `depth`
/// certificates above the leaf. Before any signature is looked at: UnknownCa
/// when there is no such anchor or it may not issue certificates,
/// CertificateExpired outside its dates.
fn verifyAnchored(purpose: ?Purpose, bundle: *const Certificate.Bundle, cert: Certificate.Parsed, depth: usize, now_s: i64) ChainError!void {
    const at = bundle.find(cert.issuer()) orelse return error.UnknownCa;
    const bytes = bundle.bytes.items[at..];
    const der = bytes[0..(readTlv(bytes, 0, bytes.len) orelse return error.UnknownCa).end];
    // Trusted as it stands: what it says of itself adds nothing.
    if (std.mem.eql(u8, der, cert.certificate.buffer)) return;

    if (!certificateWellFormed(der)) return error.UnknownCa;
    const anchor = (Certificate{ .buffer = der, .index = 0 }).parse() catch return error.UnknownCa;
    const exts = parseX509Extensions(der);
    // X.509 v1 can't say it is a CA; whoever trusts one here has said so.
    const is_ca = exts.is_ca orelse (anchor.version != .v3);
    if (exts.unusable or !is_ca or !exts.mayIssueAt(depth + 1)) return error.UnknownCa;
    if (purpose) |p| if (!exts.allows(p)) return error.UnknownCa;
    if (!inDate(anchor, now_s)) return error.CertificateExpired;
    return verifyLink(cert, anchor, now_s);
}

/// Checks that a server's certificate, as `verifyPeerChain` returns it, is for
/// `name`: a DNS name is looked for among the dNSName entries of its
/// subjectAltName (`*.` stands for one label), an IP address among the
/// iPAddress ones (RFC 9525 §6). Its Common Name doesn't count.
pub fn verifyServerName(leaf: Certificate.Parsed, name: []const u8) error{CertificateHostMismatch}!void {
    const der = leaf.certificate.buffer;
    const san = parseX509Extensions(der).subject_alt_name orelse return error.CertificateHostMismatch;
    var ip = std.Io.net.IpAddress.parse(name, 0) catch {
        // std would also read the names in an obsolete extension.
        var named = leaf;
        named.subject_alt_name_slice = .{ .start = @intCast(san.start), .end = @intCast(san.end) };
        return named.verifyHostName(name) catch error.CertificateHostMismatch;
    };
    const address: []const u8 = switch (ip) {
        .ip4 => |*a| &a.bytes,
        .ip6 => |*a| &a.bytes,
    };
    const names = readTlv(der, san.start, san.end) orelse return error.CertificateHostMismatch;
    var pos = names.start;
    while (readTlv(der, pos, names.end)) |entry| : (pos = entry.end) {
        // [7] iPAddress, the raw octets (RFC 5280 §4.2.1.6).
        if (entry.tag == 0x87 and std.mem.eql(u8, der[entry.start..entry.end], address)) return;
    }
    return error.CertificateHostMismatch;
}

fn inDate(cert: Certificate.Parsed, now_s: i64) bool {
    return now_s >= cert.validity.not_before and now_s <= cert.validity.not_after;
}

/// Checks `issuer`'s signature on `cert`. Every signature a chain rests on
/// comes by here, because std accepts two kinds that prove nothing: over
/// SHA-1, where one signature can be made to fit two certificates, and with
/// an RSA key short enough to be factored.
fn verifyLink(cert: Certificate.Parsed, issuer: Certificate.Parsed, now_s: i64) ChainError!void {
    if (cert.signature_algorithm == .sha1WithRSAEncryption) return error.BadCertificate;
    if (!keyLongEnough(issuer)) return error.BadCertificate;
    cert.verify(issuer, now_s) catch |err| return chainError(err);
}

/// RSA keys need 2048 bits, the least public CAs have certified since 2014.
fn keyLongEnough(cert: Certificate.Parsed) bool {
    if (cert.pub_key_algo != .rsaEncryption) return true;
    const key = Certificate.rsa.PublicKey.parseDer(cert.pubKey()) catch return false;
    if (key.modulus.len == 0) return false;
    return key.modulus.len * 8 - @clz(key.modulus[0]) >= rsa.min_bits;
}

pub fn chainError(err: anyerror) ChainError {
    return switch (err) {
        error.CertificateIssuerNotFound => error.UnknownCa,
        error.CertificateExpired, error.CertificateNotYetValid => error.CertificateExpired,
        else => error.BadCertificate,
    };
}

/// A client certificate's leaf may be used for TLS client authentication:
/// digitalSignature in keyUsage and clientAuth (or anyExtendedKeyUsage) in
/// extendedKeyUsage, each when the extension is present (RFC 5280 §4.2.1.3,
/// §4.2.1.12). Keeps a server certificate from the same CA out.
pub fn clientLeafUsageOk(leaf_der: []const u8) bool {
    if (!certificateWellFormed(leaf_der)) return false;
    const exts = parseX509Extensions(leaf_der);
    return !exts.unusable and exts.hasDigitalSignature() and exts.allows(.client_auth);
}

/// The leaf of a Certificate message body (RFC 8446 §4.4.2) and up to
/// `out.len` certificates, leaf first, in `out`. Null for an empty list.
/// The context must be empty, as we never send one, and so must each
/// certificate's extensions: we send none that is answered there.
pub fn parseCertificateList(body: []const u8, out: [][]const u8) error{ DecodeError, IllegalParameter, UnsupportedExtension, BadCertificate }!?[]const []const u8 {
    if (body.len < 4) return error.DecodeError;
    if (body[0] != 0) return error.IllegalParameter;
    const list_len = std.mem.readInt(u24, body[1..4], .big);
    if (4 + @as(usize, list_len) != body.len) return error.DecodeError;
    var pos: usize = 4;
    var n: usize = 0;
    while (pos < body.len) {
        if (pos + 3 > body.len) return error.DecodeError;
        const len = std.mem.readInt(u24, body[pos..][0..3], .big);
        pos += 3;
        if (len == 0 or pos + len + 2 > body.len) return error.DecodeError;
        if (n == out.len) return error.BadCertificate;
        out[n] = body[pos..][0..len];
        n += 1;
        pos += len;
        const ext_len = readLen(body[pos..]);
        if (pos + 2 + ext_len > body.len) return error.DecodeError;
        var exts: Extensions = try .init(body[pos..][0 .. 2 + ext_len]);
        if (try exts.next()) |e| return strayExtension(e.kind);
        pos += 2;
    }
    return if (n == 0) null else out[0..n];
}

/// Longest chain we walk, a client's or a server's, leaf included.
pub const max_client_chain = 10;

/// The extensions we act on, each by its number under id-ce (2.5.29).
const KnownExtension = enum(u8) {
    key_usage = 15,
    subject_alt_name = 17,
    basic_constraints = 19,
    certificate_policies = 32,
    ext_key_usage = 37,
};

/// What a certificate that `certificateWellFormed` accepts says about its use.
fn parseX509Extensions(b: []const u8) X509Extensions {
    var out: X509Extensions = .{};
    const list = extensionList(b) orelse return out;
    var seen: std.EnumSet(KnownExtension) = .empty;
    var pos = list.start;
    while (readTlv(b, pos, list.end)) |ext| {
        pos = ext.end;
        // extnID, critical DEFAULT FALSE, extnValue
        var k: [3]Tlv = undefined;
        const n = tlvChildren(b, ext, &k);
        if (n < 2 or n > 3) break;
        const oid = b[k[0].start..k[0].end];
        const known = if (oid.len == 3 and oid[0] == 0x55 and oid[1] == 0x1D) std.enums.fromInt(KnownExtension, oid[2]) else null;
        const id = known orelse {
            if (n == 3 and b[k[1].start] != 0) out.unusable = true;
            continue;
        };
        if (seen.contains(id)) out.unusable = true;
        seen.insert(id);
        (switch (id) {
            .basic_constraints => readBasicConstraints(b, k[n - 1], &out),
            .key_usage => readKeyUsage(b, k[n - 1], &out),
            .ext_key_usage => readPurposes(b, k[n - 1], &out),
            .subject_alt_name => out.subject_alt_name = k[n - 1],
            // We require none, so any will do.
            .certificate_policies => {},
        }) catch {
            out.unusable = true;
        };
    }
    if (pos != list.end) out.unusable = true;
    return out;
}

/// A well-formed certificate's SEQUENCE of extensions, if it has any.
fn extensionList(b: []const u8) ?Tlv {
    const cert = readTlv(b, 0, b.len) orelse return null;
    const tbs = readTlv(b, cert.start, cert.end) orelse return null;
    var pos = tbs.start;
    while (readTlv(b, pos, tbs.end)) |field| : (pos = field.end) {
        if (field.tag == 0xa3) return readTlv(b, field.start, field.end);
    }
    return null;
}

/// SEQUENCE { cA BOOLEAN DEFAULT FALSE, pathLenConstraint INTEGER (0..MAX) OPTIONAL }
fn readBasicConstraints(b: []const u8, value: Tlv, out: *X509Extensions) error{Malformed}!void {
    const seq = readTlv(b, value.start, value.end) orelse return error.Malformed;
    var k: [2]Tlv = undefined;
    const n = tlvChildren(b, seq, &k);
    if (n > k.len) return error.Malformed;
    var fields = k[0..n];
    out.is_ca = false;
    if (fields.len > 0 and fields[0].tag == 0x01) {
        if (fields[0].end - fields[0].start != 1) return error.Malformed;
        out.is_ca = b[fields[0].start] != 0;
        fields = fields[1..];
    }
    if (fields.len > 0 and fields[0].tag == 0x02) {
        const v = b[fields[0].start..fields[0].end];
        if (v.len == 0 or v[0] & 0x80 != 0) return error.Malformed;
        if (v.len > 1 and v[0] == 0 and v[1] & 0x80 == 0) return error.Malformed; // not in its shortest form
        out.path_len_constraint = if (v.len > 4) std.math.maxInt(u32) else std.mem.readVarInt(u32, v, .big);
        fields = fields[1..];
    }
    if (fields.len > 0) return error.Malformed;
}

/// BIT STRING, its first bit digitalSignature; at least one is set.
fn readKeyUsage(b: []const u8, value: Tlv, out: *X509Extensions) error{Malformed}!void {
    const bits = readTlv(b, value.start, value.end) orelse return error.Malformed;
    if (bits.tag != 0x03 or bits.end != value.end or bits.end - bits.start < 2) return error.Malformed;
    const unused = b[bits.start];
    if (unused > 7 or @ctz(b[bits.end - 1]) < unused) return error.Malformed;
    const octets = b[bits.start + 1 .. bits.end];
    const usage = @as(u16, octets[0]) << 8 | if (octets.len > 1) octets[1] else 0;
    if (usage == 0) return error.Malformed;
    out.key_usage = usage;
}

/// SEQUENCE OF KeyPurposeId, at least one.
fn readPurposes(b: []const u8, value: Tlv, out: *X509Extensions) error{Malformed}!void {
    const seq = readTlv(b, value.start, value.end) orelse return error.Malformed;
    if (seq.start == seq.end) return error.Malformed;
    var listed: std.EnumSet(Purpose) = .empty;
    var pos = seq.start;
    while (pos < seq.end) {
        const purpose = readTlv(b, pos, seq.end) orelse return error.Malformed;
        pos = purpose.end;
        if (purpose.tag != 0x06) return error.Malformed;
        const oid = b[purpose.start..purpose.end];
        const id_kp = [_]u8{ 0x2B, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03 }; // 1.3.6.1.5.5.7.3
        if (std.mem.eql(u8, oid, &(id_kp ++ .{1}))) listed.insert(.server_auth);
        if (std.mem.eql(u8, oid, &(id_kp ++ .{2}))) listed.insert(.client_auth);
        if (std.mem.eql(u8, oid, &.{ 0x55, 0x1D, 0x25, 0x00 })) listed = .full; // anyExtendedKeyUsage
    }
    out.purposes = listed;
}

/// Load system root CA certificates into a Certificate.Bundle.
/// The caller owns the returned bundle and must call bundle.deinit(allocator).
// ─── TranscriptHash ──────────────────────────────────────────────────

pub const TranscriptHash = struct {
    state: Sha256,

    pub fn init() TranscriptHash {
        return .{ .state = Sha256.init(.{}) };
    }

    // Update with a raw TLS handshake message (type + 3-byte length + body).
    pub fn update(self: *TranscriptHash, msg: []const u8) void {
        self.state.update(msg);
    }

    pub fn current(self: *const TranscriptHash) [32]u8 {
        // Copy the state to get a snapshot without consuming it
        var copy = self.state;
        return copy.finalResult();
    }

    /// `current()` in hex, for `{f}`: worked out only when the line is printed.
    pub fn format(self: *const TranscriptHash, w: *std.Io.Writer) std.Io.Writer.Error!void {
        try w.print("{x}", .{self.current()});
    }
};

// ─── KeySchedule ─────────────────────────────────────────────────────

pub const KeySchedule = struct {
    early_secret: [32]u8,
    handshake_secret: [32]u8,
    master_secret: [32]u8,
    client_handshake_traffic_secret: [32]u8,
    server_handshake_traffic_secret: [32]u8,
    client_app_traffic_secret: [32]u8,
    server_app_traffic_secret: [32]u8,
    resumption_master_secret: [32]u8 = @splat(0),
    /// RFC 8446 §7.5, valid once `computed_app`.
    exporter_master_secret: [32]u8 = @splat(0),
    client_early_traffic_secret: [32]u8 = @splat(0),
    computed_handshake: bool = false,
    computed_app: bool = false,

    pub fn init() KeySchedule {
        var ks: KeySchedule = undefined;
        ks.computed_handshake = false;
        ks.computed_app = false;
        ks.resumption_master_secret = @splat(0);
        ks.exporter_master_secret = @splat(0);
        ks.client_early_traffic_secret = @splat(0);
        // early_secret = HKDF-Extract(salt=0, IKM=0)
        const zero_key: [32]u8 = @splat(0);
        ks.early_secret = HkdfSha256.extract(&@as([1]u8, @splat(0)), &zero_key);
        return ks;
    }

    // Initialize with a PSK (for session resumption)
    pub fn initWithPsk(psk: [32]u8) KeySchedule {
        var ks: KeySchedule = undefined;
        ks.computed_handshake = false;
        ks.computed_app = false;
        ks.resumption_master_secret = @splat(0);
        ks.exporter_master_secret = @splat(0);
        ks.client_early_traffic_secret = @splat(0);
        // early_secret = HKDF-Extract(salt=0, IKM=PSK)
        ks.early_secret = HkdfSha256.extract(&@as([1]u8, @splat(0)), &psk);
        return ks;
    }

    // Derive client early traffic secret for 0-RTT data
    pub fn deriveEarlyDataSecret(self: *KeySchedule, transcript_hash: [32]u8) void {
        self.client_early_traffic_secret = deriveSecret(self.early_secret, "c e traffic", transcript_hash);
    }

    // Derive resumption master secret (after full handshake transcript)
    pub fn deriveResumptionMasterSecret(self: *KeySchedule, transcript_hash: [32]u8) void {
        self.resumption_master_secret = deriveSecret(self.master_secret, "res master", transcript_hash);
    }

    // Derive handshake secrets from the shared secret and transcript hash.
    pub fn deriveHandshakeSecrets(self: *KeySchedule, shared_secret: []const u8, transcript_hash: [32]u8) void {
        // derived1 = Derive-Secret(early_secret, "derived", Hash(""))
        const empty_hash = tls.emptyHash(Sha256);
        const derived1 = deriveSecret(self.early_secret, "derived", empty_hash);

        // handshake_secret = HKDF-Extract(derived1, shared_secret)
        self.handshake_secret = HkdfSha256.extract(&derived1, shared_secret);

        // c_hs_traffic = Derive-Secret(handshake_secret, "c hs traffic", transcript)
        self.client_handshake_traffic_secret = deriveSecret(self.handshake_secret, "c hs traffic", transcript_hash);

        // s_hs_traffic = Derive-Secret(handshake_secret, "s hs traffic", transcript)
        self.server_handshake_traffic_secret = deriveSecret(self.handshake_secret, "s hs traffic", transcript_hash);

        self.computed_handshake = true;
    }

    // Derive application secrets from the transcript hash after server Finished.
    pub fn deriveAppSecrets(self: *KeySchedule, transcript_hash: [32]u8) void {
        // derived2 = Derive-Secret(handshake_secret, "derived", Hash(""))
        const empty_hash = tls.emptyHash(Sha256);
        const derived2 = deriveSecret(self.handshake_secret, "derived", empty_hash);

        // master_secret = HKDF-Extract(derived2, 0)
        const zero_key: [32]u8 = @splat(0);
        self.master_secret = HkdfSha256.extract(&derived2, &zero_key);

        // c_ap_traffic = Derive-Secret(master_secret, "c ap traffic", transcript)
        self.client_app_traffic_secret = deriveSecret(self.master_secret, "c ap traffic", transcript_hash);

        // s_ap_traffic = Derive-Secret(master_secret, "s ap traffic", transcript)
        self.server_app_traffic_secret = deriveSecret(self.master_secret, "s ap traffic", transcript_hash);

        // exp_master = Derive-Secret(master_secret, "exp master", transcript)
        self.exporter_master_secret = deriveSecret(self.master_secret, "exp master", transcript_hash);

        self.computed_app = true;
    }

    // Derive QUIC Open/Seal keys from a traffic secret (AES-128-GCM, 16-byte keys).
    pub fn deriveQuicKeys(traffic_secret: [32]u8) struct { key: [16]u8, iv: [12]u8, hp: [16]u8 } {
        return .{
            .key = quic_crypto.hkdfExpandLabel(traffic_secret, "quic key", "", 16),
            .iv = quic_crypto.hkdfExpandLabel(traffic_secret, "quic iv", "", 12),
            .hp = quic_crypto.hkdfExpandLabel(traffic_secret, "quic hp", "", 16),
        };
    }

    pub fn makeOpen(traffic_secret: [32]u8) quic_crypto.Open {
        return makeOpenWithCipher(traffic_secret, .aes_128_gcm_sha256);
    }

    pub fn makeSeal(traffic_secret: [32]u8) quic_crypto.Seal {
        return makeSealWithCipher(traffic_secret, .aes_128_gcm_sha256);
    }

    pub fn makeOpenWithCipher(traffic_secret: [32]u8, cipher: quic_crypto.CipherSuite) quic_crypto.Open {
        return makeOpenFull(traffic_secret, cipher, protocol.QUIC_V1);
    }

    pub fn makeSealWithCipher(traffic_secret: [32]u8, cipher: quic_crypto.CipherSuite) quic_crypto.Seal {
        return makeSealFull(traffic_secret, cipher, protocol.QUIC_V1);
    }

    pub fn makeOpenFull(traffic_secret: [32]u8, cipher: quic_crypto.CipherSuite, version: u32) quic_crypto.Open {
        const kl = cipher.keyLen();
        const label_iv = protocol.quicLabel(version, .iv);
        var open: quic_crypto.Open = .{
            .key = quic_crypto.deriveKeyPaddedV(traffic_secret, kl, version),
            .nonce = quic_crypto.hkdfExpandLabel(traffic_secret, label_iv, "", 12),
            .hp_key = quic_crypto.deriveHpKeyPaddedV(traffic_secret, cipher.hpKeyLen(), version),
            .cipher_suite = cipher,
        };
        open.prepareCtx();
        return open;
    }

    pub fn makeSealFull(traffic_secret: [32]u8, cipher: quic_crypto.CipherSuite, version: u32) quic_crypto.Seal {
        const kl = cipher.keyLen();
        const label_iv = protocol.quicLabel(version, .iv);
        var seal: quic_crypto.Seal = .{
            .key = quic_crypto.deriveKeyPaddedV(traffic_secret, kl, version),
            .nonce = quic_crypto.hkdfExpandLabel(traffic_secret, label_iv, "", 12),
            .hp_key = quic_crypto.deriveHpKeyPaddedV(traffic_secret, cipher.hpKeyLen(), version),
            .cipher_suite = cipher,
        };
        seal.prepareCtx();
        return seal;
    }

    // Compute the Finished verify_data.
    pub fn computeFinishedVerifyData(base_key: [32]u8, transcript_hash: [32]u8) [32]u8 {
        const finished_key = quic_crypto.hkdfExpandLabel(base_key, "finished", "", 32);
        return tls.hmac(HmacSha256, &transcript_hash, finished_key);
    }

    fn deriveSecret(secret: [32]u8, comptime label: []const u8, transcript_hash: [32]u8) [32]u8 {
        return quic_crypto.hkdfExpandLabel(secret, label, &transcript_hash, 32);
    }
};

/// The longest keying material one export gives: HKDF-Expand's limit.
pub const max_exported_len = 255 * Sha256.digest_length;

/// RFC 8446 §7.5's TLS-Exporter, from a connection's `exporter_master_secret`:
/// HKDF-Expand-Label(Derive-Secret(secret, label, ""), "exporter", Hash(context), out.len).
/// Both ends of a connection get the same bytes for the same label and context.
pub fn exportKeyingMaterial(exporter_master_secret: [32]u8, label: []const u8, context: []const u8, out: []u8) error{ LabelTooLong, OutputTooLong }!void {
    // HkdfLabel's label is one length byte's worth, "tls13 " included.
    if (label.len > 255 - "tls13 ".len) return error.LabelTooLong;
    if (out.len > max_exported_len) return error.OutputTooLong;
    const derived = quic_crypto.hkdfExpandLabel(exporter_master_secret, label, &tls.emptyHash(Sha256), 32);
    var context_hash: [Sha256.digest_length]u8 = undefined;
    Sha256.hash(context, &context_hash, .{});

    // HkdfLabel: uint16 length, opaque label<7..255> = "tls13 exporter", opaque context<0..255>
    const exporter_label = "tls13 exporter";
    var info: [2 + 1 + exporter_label.len + 1 + Sha256.digest_length]u8 = undefined;
    std.mem.writeInt(u16, info[0..2], @intCast(out.len), .big);
    info[2] = exporter_label.len;
    @memcpy(info[3..][0..exporter_label.len], exporter_label);
    info[3 + exporter_label.len] = Sha256.digest_length;
    @memcpy(info[4 + exporter_label.len ..], &context_hash);
    HkdfSha256.expand(out, &info, derived);
}

test "exportKeyingMaterial: RFC 8446 section 7.5's two steps" {
    // Any secret will do. The expected bytes are the two HKDF steps written
    // out with std's HKDF-Expand-Label, apart from the code under test.
    const exp_master = [_]u8{
        0xfe, 0x22, 0xf8, 0x81, 0x17, 0x6e, 0xda, 0x18, 0xeb, 0x8f, 0x44, 0x52, 0x9e, 0x67, 0x92, 0xc5,
        0x0c, 0x9a, 0x3f, 0x89, 0x45, 0x2f, 0x68, 0xd8, 0xae, 0x31, 0x1b, 0x43, 0x09, 0xd3, 0xcf, 0x50,
    };
    var out: [100]u8 = undefined;
    try exportKeyingMaterial(exp_master, "EXPORTER-test", "ctx", &out);

    const derived = tls.hkdfExpandLabel(HkdfSha256, exp_master, "EXPORTER-test", &tls.emptyHash(Sha256), 32);
    var context_hash: [32]u8 = undefined;
    Sha256.hash("ctx", &context_hash, .{});
    const want = tls.hkdfExpandLabel(HkdfSha256, derived, "exporter", &context_hash, 100);
    try std.testing.expectEqualSlices(u8, &want, &out);

    // The length is in the label, so a longer export shares no prefix.
    var longer: [max_exported_len]u8 = undefined;
    try exportKeyingMaterial(exp_master, "EXPORTER-test", "ctx", &longer);
    try std.testing.expect(!std.mem.eql(u8, &out, longer[0..100]));

    // Another label or context exports apart.
    var other: [100]u8 = undefined;
    try exportKeyingMaterial(exp_master, "EXPORTER-other", "ctx", &other);
    try std.testing.expect(!std.mem.eql(u8, &out, &other));
    try exportKeyingMaterial(exp_master, "EXPORTER-test", "", &other);
    try std.testing.expect(!std.mem.eql(u8, &out, &other));

    var too_long: [max_exported_len + 1]u8 = undefined;
    try std.testing.expectError(error.OutputTooLong, exportKeyingMaterial(exp_master, "EXPORTER-test", "", &too_long));
    const long_label: [250]u8 = @splat('x');
    try std.testing.expectError(error.LabelTooLong, exportKeyingMaterial(exp_master, &long_label, "", &out));
}

// ─── Session Ticket (0-RTT resumption) ───────────────────────────────

/// What a client keeps of a connection to resume it in another, through
/// `TlsConfig.session_ticket`. One that is stored has to come back with every
/// field as it was: they say which connections it is good for.
pub const SessionTicket = struct {
    psk: [32]u8, // Pre-shared key derived from resumption_master_secret
    ticket: [max_len]u8 = @splat(0), // Opaque ticket data (encrypted by server)
    ticket_len: u16 = 0,
    ticket_age_add: u32 = 0, // Age obfuscation value
    creation_time: i64 = 0, // Seconds since epoch
    lifetime: u32 = 0, // Seconds
    max_early_data_size: u32 = 0, // From early_data extension
    alpn: [32]u8 = @splat(0), // Negotiated ALPN
    alpn_len: u8 = 0,
    quic_version: u32 = protocol.QUIC_V1,
    cipher_suite: quic_crypto.CipherSuite = .aes_128_gcm_sha256,
    /// SHA-256 of the server's name in lower case.
    server_name: [32]u8 = @splat(0),
    proof: ServerProof = .{},

    // RFC 9000 §7.4.1: remembered transport parameters for 0-RTT
    initial_max_data: u64 = 0,
    initial_max_stream_data_bidi_local: u64 = 0,
    initial_max_stream_data_bidi_remote: u64 = 0,
    initial_max_stream_data_uni: u64 = 0,
    initial_max_streams_bidi: u64 = 0,
    initial_max_streams_uni: u64 = 0,
    active_connection_id_limit: u64 = 2,

    const max_len = 512;

    pub fn getTicket(self: *const SessionTicket) []const u8 {
        return self.ticket[0..self.ticket_len];
    }

    pub fn getAlpn(self: *const SessionTicket) []const u8 {
        return self.alpn[0..self.alpn_len];
    }

    /// Past its lifetime, or its server due to show its certificate again.
    pub fn isExpired(self: *const SessionTicket) bool {
        const now_sec = sys.realtimeSeconds();
        return (now_sec - self.creation_time) > @as(i64, self.lifetime) or now_sec > self.proof.until;
    }

    /// Whether a client set up as `config` may resume with it (RFC 8446
    /// §4.6.1, RFC 9369 §5): it won't see a certificate then, so the one this
    /// session began with has to pass in its place.
    fn fits(self: *const SessionTicket, config: *const TlsConfig) bool {
        if (self.isExpired() or self.quic_version != config.quic_version) return false;
        if (!std.mem.eql(u8, &self.server_name, &hashServerName(config.server_name orelse ""))) return false;
        if (config.cert_hashes) |pins| {
            const proven = self.proof.cert_sha256 orelse return false;
            for (pins) |pin| {
                if (std.mem.eql(u8, &pin, &proven)) return true;
            }
            return false;
        }
        return config.skip_cert_verify or self.proof.chain_verified;
    }

    /// Whether data can go with it as 0-RTT: only for the protocol it is
    /// written for, in the cipher suite of the session (RFC 8446 §4.2.10).
    fn allowsEarlyData(self: *const SessionTicket, config: *const TlsConfig) bool {
        if (!config.enable_early_data or self.max_early_data_size != max_early_data) return false;
        if (config.cipher_suite_only) |only| if (only != self.cipher_suite) return false;
        if (config.alpn.len == 0) return self.alpn_len == 0;
        for (config.alpn) |ours| {
            if (std.mem.eql(u8, ours, self.getAlpn())) return true;
        }
        return false;
    }
};

/// What a client knows of the server from the handshake it saw a certificate
/// in. A session resumed from that one knows no more, nor for longer.
pub const ServerProof = struct {
    /// SHA-256 of the certificate the server showed to have the key of; null
    /// when that wasn't checked (`skip_cert_verify`).
    cert_sha256: ?[32]u8 = null,
    /// It was the certificate of the name asked for, from a CA we trust.
    chain_verified: bool = false,
    /// Seconds since epoch: a week from then, or the certificate's end.
    until: i64 = 0,
};

/// As long as RFC 8446 §4.6.1 allows.
const ticket_lifetime_s = std.time.s_per_week;
/// The one max_early_data_size there is in QUIC (RFC 9001 §4.6.1): how much
/// 0-RTT a client sends is for flow control to limit.
pub const max_early_data = 0xffffffff;
/// How far a client's word for its ticket's age may be from ours for 0-RTT:
/// what RFC 8446 §8.3 suggests for clients on the Internet.
const early_data_window_ms = 10 * std.time.ms_per_s;

/// The longest cookie of a HelloRetryRequest we send back.
const max_retry_cookie = 512;

/// What a server gives a client to keep: the session's PSK, and what has to
/// be the same for the session, or its 0-RTT, to go on.
const SealedSession = extern struct {
    /// Sealed as it lies in memory: this tells a ticket of another version
    /// of the struct, or from a machine of the other byte order.
    layout: u32 = current_layout,
    quic_version: u32,
    began_s: i64, // with a full handshake
    issued_s: i64,
    limits: EarlyDataLimits,
    age_add: u32,
    cipher_suite: u32,
    alpn: [32]u8, // `hashAlpn`
    server_name: [32]u8, // `hashServerName`
    psk: [32]u8,

    comptime {
        // No padding, which would be sealed unset.
        var fields: usize = 0;
        for (@typeInfo(SealedSession).@"struct".field_types) |T| fields += @sizeOf(T);
        std.debug.assert(fields == @sizeOf(SealedSession));
    }

    const current_layout = 3;
    const purpose = "quic-zig QUIC ticket";
    const nonce_len = Aes128Gcm.nonce_length;
    const sealed_len = nonce_len + @sizeOf(SealedSession) + Aes128Gcm.tag_length;

    fn seal(self: *const SealedSession, key: [16]u8) [sealed_len]u8 {
        var out: [sealed_len]u8 = undefined;
        // The key outlives this connection, so every ticket needs its own nonce.
        sys.randomBytes(out[0..nonce_len]);
        const tag_at = nonce_len + @sizeOf(SealedSession);
        Aes128Gcm.encrypt(out[nonce_len..tag_at], out[tag_at..], std.mem.asBytes(self), purpose, out[0..nonce_len].*, key);
        return out;
    }

    /// Null for anything we didn't seal.
    fn open(ticket: []const u8, key: [16]u8) ?SealedSession {
        if (ticket.len != sealed_len) return null;
        const tag_at = nonce_len + @sizeOf(SealedSession);
        var self: SealedSession = undefined;
        Aes128Gcm.decrypt(std.mem.asBytes(&self), ticket[nonce_len..tag_at], ticket[tag_at..][0..Aes128Gcm.tag_length].*, purpose, ticket[0..nonce_len].*, key) catch return null;
        return if (self.layout == current_layout) self else null;
    }
};

/// The transport parameters that bound what a client sends in 0-RTT, going by
/// what they were when it got its ticket. A server that takes the 0-RTT can't
/// have lowered one (RFC 9000 §7.4.1, RFC 9221 §3, and for the last
/// draft-ietf-quic-reliable-stream-reset §3).
const EarlyDataLimits = [9]u64;

fn earlyDataLimits(tp: *const transport_params.TransportParams) EarlyDataLimits {
    return .{
        tp.initial_max_data,
        tp.initial_max_stream_data_bidi_local,
        tp.initial_max_stream_data_bidi_remote,
        tp.initial_max_stream_data_uni,
        tp.initial_max_streams_bidi,
        tp.initial_max_streams_uni,
        tp.active_connection_id_limit,
        tp.max_datagram_frame_size orelse 0,
        @intFromBool(tp.reset_stream_at),
    };
}

/// The protocol agreed on, "" for none, to keep and compare.
fn hashAlpn(name: []const u8) [32]u8 {
    var hash: [32]u8 = undefined;
    Sha256.hash(name, &hash, .{});
    return hash;
}

/// A server name to keep and compare, whatever its length and case.
fn hashServerName(name: []const u8) [32]u8 {
    var h: Sha256 = .init(.{});
    for (name) |c| h.update(&.{std.ascii.toLower(c)});
    return h.finalResult();
}

// ─── Server certificates / SNI ───────────────────────────────────────

/// A certificate chain and the private key for its leaf.
pub const ServerCertificate = struct {
    /// DER-encoded certificates, leaf first.
    cert_chain_der: []const []const u8,
    /// Raw P-256 scalar or Ed25519 seed (32 bytes), or an RSA key's PKCS#1
    /// DER, as `extractPrivateKey` returns them.
    private_key_bytes: []const u8,
    private_key_algorithm: PrivateKeyAlgorithm = .ecdsa_p256_sha256,
};

/// A certificate served for a set of host names. Shared by the QUIC server
/// (`TlsConfig.certs`) and the TCP TLS server (`tls_server.Config.certs`).
pub const CertEntry = struct {
    /// Host names this certificate is served for. `"*.example.com"` matches
    /// exactly one label (`a.example.com`, not `example.com` or
    /// `a.b.example.com`). Matching is ASCII case-insensitive.
    server_names: []const []const u8,
    cert: ServerCertificate,
    /// Ask clients that reach this certificate for one of their own. Entries
    /// for the same name have to agree (`checkClientAuth`).
    client_auth: ?*const ClientAuth = null,

    fn sharesName(a: *const CertEntry, b: *const CertEntry) bool {
        for (a.server_names) |x| {
            for (b.server_names) |y| if (std.ascii.eqlIgnoreCase(x, y)) return true;
        }
        return false;
    }
};

/// Fails if two entries for one name differ in `client_auth`. Which of them a
/// client gets follows the signature algorithms it offers, so it could choose
/// not to be asked. `event_loop.Server` and the TCP server check it at init;
/// whoever drives a `Connection` or `tls_server.Conn` directly has to.
pub fn checkClientAuth(entries: []const CertEntry) error{ClientAuthDiffers}!void {
    for (entries) |*a| {
        if (a.client_auth == null) continue; // most servers have none
        for (entries) |*b| {
            if (!ClientAuth.agree(a.client_auth, b.client_auth) and a.sharesName(b)) return error.ClientAuthDiffers;
        }
    }
}

/// Whether a request for `host`, a name without its port, belongs on a
/// connection that asked for `server_name` and came in under `client_auth`.
/// Not when `host`'s clients owe a certificate this one wasn't asked for: a 421
/// (RFC 9110 §15.5.20) sends it to a connection of its own, where it is.
pub fn servesHost(entries: []const CertEntry, server_name: ?[]const u8, client_auth: ?*const ClientAuth, host: []const u8) bool {
    if (host.len == 0) return true;
    if (server_name) |name| if (std.ascii.eqlIgnoreCase(name, host)) return true;
    const selection = selectCertificate(entries, host) orelse return true;
    const asks = selection.entry.client_auth orelse return true;
    return ClientAuth.agree(asks, client_auth);
}

pub const CertSelection = struct {
    entry: *const CertEntry,
    /// False when the client sent no SNI or nothing matched it, so the first
    /// entry was used as the default.
    matched: bool,
};

/// Picks the certificate for a ClientHello's SNI: an exact name first, then a
/// one-label wildcard, then `entries[0]`. Returns null only when `entries` is
/// empty.
pub fn selectCertificate(entries: []const CertEntry, sni: ?[]const u8) ?CertSelection {
    return selectCertificateFor(entries, sni, null);
}

/// `selectCertificate`, preferring within each step (exact, wildcard,
/// default) the first entry whose key can sign with one of `sig_algs`, the
/// client's signature_algorithms list body. The default step considers every
/// entry that agrees with `entries[0]` on `client_auth`, so a client that
/// cannot verify `entries[0]` gets another certificate rather than a failed
/// handshake.
pub fn selectCertificateFor(entries: []const CertEntry, sni: ?[]const u8, sig_algs: ?[]const u8) ?CertSelection {
    if (entries.len == 0) return null;
    const Pick = struct {
        sig_algs: ?[]const u8,
        first: ?*const CertEntry = null,
        usable: ?*const CertEntry = null,

        fn add(pick: *@This(), e: *const CertEntry) void {
            if (pick.first == null) pick.first = e;
            if (pick.usable != null) return;
            const offered = pick.sig_algs orelse return;
            if (signatureSchemeFor(e.cert.private_key_algorithm, offered) != null) pick.usable = e;
        }

        fn best(pick: @This()) ?*const CertEntry {
            return pick.usable orelse pick.first;
        }
    };

    // A trailing dot names the same host (RFC 6066 forbids it, clients still send it).
    const raw = sni orelse "";
    const name = if (raw.len > 0 and raw[raw.len - 1] == '.') raw[0 .. raw.len - 1] else raw;
    if (name.len > 0) {
        var exact: Pick = .{ .sig_algs = sig_algs };
        for (entries) |*e| {
            for (e.server_names) |n| {
                if (std.ascii.eqlIgnoreCase(n, name)) {
                    exact.add(e);
                    break;
                }
            }
        }
        if (exact.best()) |e| return .{ .entry = e, .matched = true };

        if (std.mem.indexOfScalar(u8, name, '.')) |dot| {
            if (dot > 0) {
                const parent = name[dot..]; // ".example.com"
                var wildcard: Pick = .{ .sig_algs = sig_algs };
                for (entries) |*e| {
                    for (e.server_names) |n| {
                        if (n.len > 2 and n[0] == '*' and n[1] == '.' and std.ascii.eqlIgnoreCase(n[1..], parent)) {
                            wildcard.add(e);
                            break;
                        }
                    }
                }
                if (wildcard.best()) |e| return .{ .entry = e, .matched = true };
            }
        }
    }
    var default: Pick = .{ .sig_algs = sig_algs };
    for (entries) |*e| {
        if (ClientAuth.agree(e.client_auth, entries[0].client_auth)) default.add(e);
    }
    return .{ .entry = default.best().?, .matched = false };
}

/// Parses the host_name out of a server_name extension body (RFC 6066 §3).
/// Returns null for a list with no host_name entry.
pub fn parseServerNameExtension(data: []const u8) error{DecodeError}!?[]const u8 {
    if (data.len < 2) return error.DecodeError;
    const list_len = readLen(data);
    if (list_len + 2 != data.len or list_len == 0) return error.DecodeError;
    var pos: usize = 2;
    var host: ?[]const u8 = null;
    while (pos < data.len) {
        if (pos + 3 > data.len) return error.DecodeError;
        const name_type = data[pos];
        const len = readU16(data[pos + 1 ..]);
        pos += 3;
        if (pos + len > data.len) return error.DecodeError;
        if (name_type == 0) {
            if (host != null or len == 0 or len > max_server_name) return error.DecodeError;
            host = data[pos..][0..len];
        }
        pos += len;
    }
    return host;
}

// ─── TLS Config ──────────────────────────────────────────────────────

pub const TlsConfig = struct {
    cert_chain_der: []const []const u8, // DER-encoded certificates
    private_key_bytes: []const u8, // See ServerCertificate.private_key_bytes
    private_key_algorithm: PrivateKeyAlgorithm = .ecdsa_p256_sha256,
    /// Server only: certificates chosen by the ClientHello's SNI (see
    /// `selectCertificate`). When non-empty, this replaces `cert_chain_der` /
    /// `private_key_bytes` / `private_key_algorithm`, with `certs[0]` as the
    /// default for a client that sends no SNI or an unknown name.
    certs: []const CertEntry = &.{},
    /// What a client offers, most preferred first, and what a server takes
    /// the client's first match from. With none agreed on there is no
    /// connection (RFC 9001 §8.1). Empty leaves ALPN out; the peer has to
    /// do the same.
    alpn: []const []const u8,
    /// Server only: ask for a client certificate. With `certs`, the
    /// selected entry's `client_auth` applies instead.
    client_auth: ?*const ClientAuth = null,
    /// Client only: presented when the server asks for a certificate;
    /// without one the client answers with an empty Certificate.
    client_certificate: ?ServerCertificate = null,
    /// Client only: who the server's certificate has to be for, sent as SNI.
    /// Without it no chain passes, only `cert_hashes` or `skip_cert_verify`.
    server_name: ?[]const u8 = null,
    /// Client only: accept any certificate, unchecked; `cert_hashes`, if set,
    /// still hold. Otherwise the server must chain to `ca_bundle` or match
    /// `cert_hashes`, and with neither the handshake fails.
    skip_cert_verify: bool = false,
    /// SHA-256 fingerprints of acceptable leaf certificates — the
    /// `serverCertificateHashes` bargain from the W3C WebTransport API. When
    /// set, the fingerprint stands in for the chain, the hostname and the
    /// validity dates, and none of those are checked. The server still has to
    /// prove it has the certificate's key, `skip_cert_verify` or not: anyone
    /// can send a copy of a certificate.
    cert_hashes: ?[]const [32]u8 = null,
    ca_bundle: ?*const Certificate.Bundle = null, // Caller-owned CA bundle for trust anchor verification
    /// Client: the ticket of an earlier connection, to resume it. Offered only
    /// to the server it is from, in its time, and when what was checked of
    /// that server would pass here too; if not, the handshake is a full one.
    /// Any two `ca_bundle`s count as equal in that. Has to outlive the
    /// handshake.
    session_ticket: ?*const SessionTicket = null,
    ticket_key: ?[16]u8 = null, // AES-128-GCM key for encrypting/decrypting tickets (server)
    /// Server: keys whose tickets are accepted besides `ticket_key`'s, so that
    /// replacing that one costs no client its session: the old key stays here
    /// for a week. Where several servers share the key, the new one comes here
    /// first, on all of them.
    accepted_ticket_keys: []const [16]u8 = &.{},
    /// Send stream data as 0-RTT when resuming (client), or take it (server).
    /// Off until an application asks, as RFC 8446 E.5 has it: 0-RTT has no
    /// forward secrecy, and whoever saw it can send it to a server again. What
    /// a server refuses, the client sends again as 1-RTT. Without 0-RTT a
    /// ticket still resumes.
    enable_early_data: bool = false,
    keylog_file: ?@import("../sys.zig").File = null, // SSLKEYLOGFILE output (NSS Key Log format)
    cipher_suite_only: ?quic_crypto.CipherSuite = null, // If set, offer ONLY this cipher suite
    /// Client: the groups the first ClientHello sends key shares for. The
    /// others we support (X25519, P-256) are only listed in supported_groups,
    /// and a server that wants one asks for it with a HelloRetryRequest.
    /// Empty leaves the choice to the server, at the cost of a round trip.
    /// A share is a key pair made whether or not the server picks it, so the
    /// default sends the one nearly every server takes.
    key_share_groups: []const tls.NamedGroup = &.{.x25519},
    quic_version: u32 = protocol.QUIC_V1, // QUIC version (affects HKDF labels)
    /// Server only: asked with the JA4 fingerprint of each connection's
    /// first ClientHello, before any key exchange; false fails the
    /// handshake. When set, `Connection.fingerprint()` keeps it. The
    /// HTTP/1.1 listener of an `event_loop.Server` asks it too, about
    /// clients over TCP: theirs begins with a `t`, not a `q`.
    fingerprint_filter: ?ja4.Filter = null,
};

// ─── SSLKEYLOGFILE support (NSS Key Log format) ─────────────────────

fn hexByte(b: u8) [2]u8 {
    const hex = "0123456789abcdef";
    return .{ hex[b >> 4], hex[b & 0x0f] };
}

fn writeKeylogLine(file: @import("../sys.zig").File, label: []const u8, client_random: *const [32]u8, secret: *const [32]u8) void {
    // Format: "LABEL <client_random_hex> <secret_hex>\n"
    var buf: [256]u8 = undefined;
    var pos: usize = 0;

    @memcpy(buf[pos..][0..label.len], label);
    pos += label.len;
    buf[pos] = ' ';
    pos += 1;

    for (client_random) |b| {
        const h = hexByte(b);
        buf[pos] = h[0];
        buf[pos + 1] = h[1];
        pos += 2;
    }
    buf[pos] = ' ';
    pos += 1;

    for (secret) |b| {
        const h = hexByte(b);
        buf[pos] = h[0];
        buf[pos + 1] = h[1];
        pos += 2;
    }
    buf[pos] = '\n';
    pos += 1;

    file.writeAll(buf[0..pos]) catch {};
}

// ─── Handshake state machine ─────────────────────────────────────────

pub const HandshakeError = error{
    UnexpectedMessage,
    DecodeError,
    BadCertificate,
    BadCertificateVerify,
    BadFinished,
    InternalError,
    KeyScheduleError,
    NoKeyShare,
    UnsupportedVersion,
    NoApplicationProtocol,
    MissingExtension,
    /// The client offers no signature scheme our certificate can use.
    HandshakeFailure,
    TransportParameterError,
    /// The peer's chain doesn't lead to a trust anchor.
    UnknownCa,
    /// A certificate in the peer's chain is expired or not yet valid.
    CertificateExpired,
    /// `ClientAuth.mode` is `.required` and the client sent no certificate.
    CertificateRequired,
    /// The client offers a ticket of ours without having its key.
    BadPskBinder,
    /// More handshake data than there is room for (RFC 9000 §7.5).
    CryptoBufferExceeded,
    IllegalParameter,
    /// The server answered an extension the client hadn't sent.
    UnsupportedExtension,
};

pub const Action = union(enum) {
    send_data: SendData,
    install_keys: InstallKeys,
    wait_for_data,
    complete,
    // Internal: signal to continue processing
    _continue,
};

pub const SendData = struct {
    level: EncryptionLevel,
    data: []const u8,
};

pub const InstallKeys = struct {
    level: EncryptionLevel,
    open: quic_crypto.Open,
    seal: quic_crypto.Seal,
};

const HandshakeState = enum {
    // Client states
    client_start,
    client_wait_server_hello,
    client_wait_encrypted_extensions,
    client_wait_certificate,
    client_wait_certificate_verify,
    client_wait_finished,
    client_send_finished,

    // Server states
    server_wait_client_hello,
    server_send_server_hello,
    server_send_encrypted_extensions,
    server_send_certificate_request,
    server_send_certificate,
    server_send_certificate_verify,
    server_send_finished,
    server_wait_client_certificate,
    server_wait_client_certificate_verify,
    server_wait_client_finished,
    server_send_ticket,

    // Shared
    connected,
};

pub const Tls13Handshake = struct {
    pub const max_encoded_transport_params = 256;

    state: HandshakeState,
    is_server: bool,
    transcript: TranscriptHash,
    key_schedule: KeySchedule,
    config: TlsConfig,
    local_transport_params: transport_params.TransportParams,
    peer_transport_params: ?transport_params.TransportParams = null,

    // X25519 key pair
    x25519_secret: [32]u8 = undefined,
    x25519_public: [32]u8 = undefined,
    peer_x25519_public: [32]u8 = undefined,

    // P-256 key exchange
    p256_secret: [32]u8 = undefined,
    p256_public: [65]u8 = undefined, // our uncompressed public point
    peer_p256_public: [65]u8 = undefined, // peer's uncompressed public point
    negotiated_group: tls.NamedGroup = .x25519,

    // Outgoing flight, built in place; see limits.tls_handshake_out.
    out_buf: [limits.tls_handshake_out]u8 = undefined,
    out_len: usize = 0,

    // Pending actions returned by step()
    pending_install_handshake: bool = false,
    pending_install_app: bool = false,
    handshake_keys_installed: bool = false,
    app_keys_installed: bool = false,

    // Pre-encoded transport params (avoids dangling slice issues after struct move)
    tp_encoded: [max_encoded_transport_params]u8 = undefined,
    tp_encoded_len: usize = 0,
    /// `tp_encoded` came from `setRawTransportParams`: never re-encoded.
    tp_external: bool = false,
    /// Where the peer's quic_transport_parameters are kept as sent, for a
    /// transport that parses them itself (`quic/kernel.zig`). Caller-owned.
    /// They still have to decode as ours do.
    peer_tp_sink: ?[]u8 = null,
    peer_tp_raw_len: usize = 0,

    // Peer flight being reassembled; see limits.tls_handshake_in.
    in_buf: [limits.tls_handshake_in]u8 = undefined,
    in_len: usize = 0,
    in_offset: usize = 0,
    /// What came didn't fit, so the rest of it means nothing any more.
    in_overflow: bool = false,

    // Client random for ServerHello matching
    client_random: [32]u8 = undefined,

    // Peer's legacy_session_id from ClientHello (must be echoed in ServerHello)
    peer_session_id: [32]u8 = @splat(0),
    peer_session_id_len: u8 = 0,

    // Server hello random
    server_random: [32]u8 = undefined,

    // Leaf certificate public key (extracted during Certificate processing)
    leaf_pub_key_buf: [600]u8 = undefined,
    leaf_pub_key_len: u16 = 0,
    leaf_pub_key_algo: Certificate.AlgorithmCategory = .X9_62_id_ecPublicKey,

    // Transcript hash at server Finished for app key derivation
    transcript_at_server_finished: [32]u8 = undefined,

    // Negotiated cipher suite (set during ServerHello processing)
    negotiated_cipher_suite: quic_crypto.CipherSuite = .aes_128_gcm_sha256,

    // PSK / 0-RTT fields
    using_psk: bool = false,
    /// Server: when the session a client resumes had its full handshake.
    session_began_s: ?i64 = null,
    /// Server: the client resumes with a key exchange, the only way we do it.
    psk_dhe_ke: bool = false,

    /// Client: the server asked for a client certificate. Without one to
    /// offer, RFC 8446 4.4.2 says the answer is still a Certificate message
    /// — an empty one — which has to be in the transcript before Finished.
    certificate_requested: bool = false,
    /// Client: how we sign our CertificateVerify; null sends an empty
    /// Certificate.
    client_sig_scheme: ?tls.SignatureScheme = null,

    /// Server: the client-auth policy in force, from the selected
    /// certificate entry or `config.client_auth`.
    client_auth: ?*const ClientAuth = null,
    /// Server: the client's verified leaf certificate (DER), owned by
    /// `allocator`.
    peer_cert: ?[]u8 = null,
    /// Holds `peer_cert`; the connection sets it. Without it a client-auth
    /// handshake fails with internal_error.
    allocator: ?std.mem.Allocator = null,
    /// Server: with `config.fingerprint_filter`, once the ClientHello is in.
    fp: ?ja4.Ja4 = null,

    /// The ClientHello in force carries early_data. RFC 8446 4.2.10 only lets
    /// EncryptedExtensions answer an extension the client offered, so
    /// accepting a PSK is not on its own a licence to send it.
    early_data_offered: bool = false,
    /// The one of `config.alpn` both sides named: the server's pick, which
    /// it echoes and the client reads back. RFC 7301 §3.1 gives it 255 bytes.
    selected_alpn: [255]u8 = @splat(0),
    selected_alpn_len: usize = 0,

    /// Server: `serverName`.
    client_sni: [max_server_name]u8 = undefined,
    client_sni_len: ?u8 = null,
    /// Server: the certificate we present — the config's single one, or the
    /// `config.certs` entry the ClientHello's SNI selected.
    server_cert: ServerCertificate = undefined,
    /// Server: the CertificateVerify scheme, picked from the ClientHello.
    server_sig_scheme: tls.SignatureScheme = .ecdsa_secp256r1_sha256,

    zero_rtt_accepted: bool = false,
    /// The QUIC version 0-RTT comes in: the one the ClientHello did, though
    /// the server may move to another right after (RFC 9369 §4.1).
    pending_install_early: ?u32 = null,
    received_ticket: ?SessionTicket = null,
    /// Client: for the tickets of this session. Counts once CertificateVerify
    /// has been checked, before any comes.
    server_proof: ServerProof = .{},
    ticket_nonce_counter: u32 = 0,

    /// A HelloRetryRequest went out (server) or came in (client).
    hrr_seen: bool = false,
    /// The group it named, which the second ClientHello carries the one
    /// share for, and the cipher suite it fixed (RFC 8446 4.1.4).
    hrr_group: ?tls.NamedGroup = null,
    hrr_cipher_suite: quic_crypto.CipherSuite = .aes_128_gcm_sha256,
    /// Server: `keptOnRetry` of the first ClientHello.
    first_hello: [32]u8 = undefined,
    /// Client: the HelloRetryRequest's cookie, echoed in the second ClientHello.
    hrr_cookie: [max_retry_cookie]u8 = undefined,
    hrr_cookie_len: u16 = 0,

    /// The protocol agreed on; "" until then, and when neither side has any.
    pub fn negotiatedAlpn(self: *const @This()) []const u8 {
        return self.selected_alpn[0..self.selected_alpn_len];
    }

    /// Builds the client handshake in place. Tls13Handshake is ~52 KB, and
    /// returning it by value is the single largest contributor to the stack
    /// frame of anything that opens a connection — see quic/limits.zig.
    pub fn initClientInto(
        out: *Tls13Handshake,
        config: TlsConfig,
        local_tp: transport_params.TransportParams,
    ) void {
        const self = out;
        self.state = .client_start;
        self.is_server = false;
        self.transcript = TranscriptHash.init();
        self.config = config;
        self.key_schedule = KeySchedule.init();
        self.server_proof = .{};
        self.early_data_offered = false;
        if (config.session_ticket) |ticket| {
            if (ticket.fits(&config)) {
                self.key_schedule = KeySchedule.initWithPsk(ticket.psk);
                self.server_proof = ticket.proof;
                self.early_data_offered = ticket.allowsEarlyData(&config);
            } else self.config.session_ticket = null;
        }
        self.local_transport_params = local_tp;
        self.peer_transport_params = null;
        self.out_len = 0;
        self.in_len = 0;
        self.in_offset = 0;
        self.in_overflow = false;
        self.pending_install_handshake = false;
        self.pending_install_app = false;
        self.pending_install_early = null;
        self.handshake_keys_installed = false;
        self.app_keys_installed = false;
        self.leaf_pub_key_len = 0;
        self.negotiated_cipher_suite = .aes_128_gcm_sha256;
        self.using_psk = false;
        self.session_began_s = null;
        self.psk_dhe_ke = false;
        self.certificate_requested = false;
        self.client_sig_scheme = null;
        self.client_auth = null;
        self.peer_cert = null;
        self.allocator = null;
        self.fp = null;
        self.client_sni_len = null;
        self.selected_alpn_len = 0;
        self.zero_rtt_accepted = false;
        self.received_ticket = null;
        self.ticket_nonce_counter = 0;
        self.peer_session_id_len = 0;
        self.peer_session_id = @splat(0);
        self.hrr_seen = false;
        self.hrr_group = null;
        self.hrr_cipher_suite = .aes_128_gcm_sha256;
        self.hrr_cookie_len = 0;

        self.tp_external = false;
        self.peer_tp_sink = null;
        self.peer_tp_raw_len = 0;

        // Pre-encode transport params to avoid dangling slices after struct move
        var tp_fbs = io.fixedBufferStream(&self.tp_encoded);
        local_tp.encode(&tp_fbs) catch {};
        self.tp_encoded_len = tp_fbs.seek;

        // Generate X25519 key pair
        sys.randomBytes(&self.x25519_secret);
        self.x25519_public = X25519.recoverPublicKey(self.x25519_secret);

        // The P-256 pair costs four X25519 ones: made only for a ClientHello
        // that carries its share.
        for (config.key_share_groups) |g| {
            if (g == .secp256r1) self.newP256KeyPair();
        }
        self.negotiated_group = .x25519;
    }

    fn newP256KeyPair(self: *Tls13Handshake) void {
        while (true) {
            sys.randomBytes(&self.p256_secret);
            const public = P256.basePoint.mul(self.p256_secret, .big) catch continue;
            self.p256_public = public.toUncompressedSec1();
            return;
        }
    }

    /// What our key and the peer's share make in the group agreed on. A share
    /// that is no point of it, or one of small order, is the peer's mistake
    /// (RFC 8446 §4.2.8.2, §7.4.2).
    fn sharedSecret(self: *const Tls13Handshake) error{IllegalParameter}![32]u8 {
        if (self.negotiated_group == .secp256r1) {
            const theirs = P256.fromSec1(&self.peer_p256_public) catch return error.IllegalParameter;
            const point = theirs.mul(self.p256_secret, .big) catch return error.IllegalParameter;
            return point.toUncompressedSec1()[1..33].*; // its x coordinate
        }
        return X25519.scalarmult(self.x25519_secret, self.peer_x25519_public) catch error.IllegalParameter;
    }

    pub fn initClient(config: TlsConfig, local_tp: transport_params.TransportParams) Tls13Handshake {
        var self: Tls13Handshake = undefined;
        initClientInto(&self, config, local_tp);
        return self;
    }

    pub fn initServer(config: TlsConfig, local_tp: transport_params.TransportParams) Tls13Handshake {
        var self: Tls13Handshake = undefined;
        initServerInto(&self, config, local_tp);
        return self;
    }

    /// Builds the server handshake in place — see initClientInto.
    pub fn initServerInto(
        out: *Tls13Handshake,
        config: TlsConfig,
        local_tp: transport_params.TransportParams,
    ) void {
        const self = out;
        self.state = .server_wait_client_hello;
        self.is_server = true;
        self.transcript = TranscriptHash.init();
        self.key_schedule = KeySchedule.init();
        self.config = config;
        self.server_cert = if (config.certs.len > 0) config.certs[0].cert else .{
            .cert_chain_der = config.cert_chain_der,
            .private_key_bytes = config.private_key_bytes,
            .private_key_algorithm = config.private_key_algorithm,
        };
        self.local_transport_params = local_tp;
        self.peer_transport_params = null;
        self.out_len = 0;
        self.in_len = 0;
        self.in_offset = 0;
        self.in_overflow = false;
        self.pending_install_handshake = false;
        self.pending_install_app = false;
        self.pending_install_early = null;
        self.handshake_keys_installed = false;
        self.app_keys_installed = false;
        self.leaf_pub_key_len = 0;
        self.negotiated_cipher_suite = .aes_128_gcm_sha256;
        self.using_psk = false;
        self.session_began_s = null;
        self.psk_dhe_ke = false;
        self.certificate_requested = false;
        self.client_sig_scheme = null;
        self.client_auth = null;
        self.peer_cert = null;
        self.allocator = null;
        self.fp = null;
        self.client_sni_len = null;
        self.early_data_offered = false;
        self.selected_alpn_len = 0;
        self.zero_rtt_accepted = false;
        self.received_ticket = null;
        self.ticket_nonce_counter = 0;
        self.peer_session_id_len = 0;
        self.peer_session_id = @splat(0);
        self.hrr_seen = false;
        self.hrr_group = null;
        self.hrr_cipher_suite = .aes_128_gcm_sha256;
        self.hrr_cookie_len = 0;

        self.tp_external = false;
        self.peer_tp_sink = null;
        self.peer_tp_raw_len = 0;

        // Pre-encode transport params to avoid dangling slices after struct move
        var tp_fbs = io.fixedBufferStream(&self.tp_encoded);
        local_tp.encode(&tp_fbs) catch {};
        self.tp_encoded_len = tp_fbs.seek;

        // Generate X25519 key pair
        sys.randomBytes(&self.x25519_secret);
        self.x25519_public = X25519.recoverPublicKey(self.x25519_secret);
        self.negotiated_group = .x25519;
    }

    /// Send `encoded` as our quic_transport_parameters, verbatim, in place
    /// of the ones given at init: for a transport that builds its own, such
    /// as the Linux kernel's. Call before the first `step`.
    pub fn setRawTransportParams(self: *Tls13Handshake, encoded: []const u8) error{TransportParameterError}!void {
        if (encoded.len > self.tp_encoded.len) return error.TransportParameterError;
        @memcpy(self.tp_encoded[0..encoded.len], encoded);
        self.tp_encoded_len = encoded.len;
        self.tp_external = true;
    }

    fn recordPeerTransportParams(self: *Tls13Handshake, tp_data: []const u8) error{TransportParameterError}!void {
        self.peer_transport_params = transport_params.TransportParams.decode(tp_data) catch {
            return error.TransportParameterError;
        };
        const sink = self.peer_tp_sink orelse return;
        if (tp_data.len > sink.len) return error.TransportParameterError;
        @memcpy(sink[0..tp_data.len], tp_data);
        self.peer_tp_raw_len = tp_data.len;
    }

    /// The peer's quic_transport_parameters as sent, once parsed; needs
    /// `peer_tp_sink`.
    pub fn peerRawTransportParams(self: *const Tls13Handshake) ?[]const u8 {
        const sink = self.peer_tp_sink orelse return null;
        if (self.peer_tp_raw_len == 0) return null;
        return sink[0..self.peer_tp_raw_len];
    }

    /// The CRYPTO stream (0 Initial, 2 Handshake, 3 application) whose data
    /// the current state reads: RFC 9001 §4.1.3 ties each message to one.
    pub fn readLevel(self: *const Tls13Handshake) u8 {
        return switch (self.state) {
            .client_start, .client_wait_server_hello, .server_wait_client_hello => 0,
            .connected, .server_send_ticket => 3,
            else => 2,
        };
    }

    /// Handshake bytes provided but not yet consumed as messages.
    pub fn hasUnreadInput(self: *const Tls13Handshake) bool {
        return self.in_len > self.in_offset;
    }

    /// How much `provideData` has room for until `step` has read some of what
    /// it has.
    pub fn inputRoom(self: *const Tls13Handshake) usize {
        return self.in_buf.len - (self.in_len - self.in_offset);
    }

    /// Takes in what comes next on the CRYPTO stream of `readLevel`. With more
    /// than `inputRoom`, or a message that could never fit, the next `step`
    /// fails with `CryptoBufferExceeded`.
    pub fn provideData(self: *Tls13Handshake, data: []const u8) void {
        // Compact buffer if we've consumed some data and need space
        if (self.in_offset > 0 and self.in_len - self.in_offset + data.len > self.in_buf.len - self.in_offset) {
            const remaining = self.in_len - self.in_offset;
            if (remaining > 0) {
                @memmove(self.in_buf[0..remaining], self.in_buf[self.in_offset..self.in_len]);
            }
            self.in_len = remaining;
            self.in_offset = 0;
        }
        if (data.len > self.inputRoom()) {
            self.in_overflow = true;
            return;
        }
        @memcpy(self.in_buf[self.in_len..][0..data.len], data);
        self.in_len += data.len;
        if (self.nextMsgLen()) |len| if (len > self.in_buf.len) {
            self.in_overflow = true;
        };
    }

    /// The length of the next message, header included, once that is in.
    fn nextMsgLen(self: *const Tls13Handshake) ?usize {
        const unread = self.in_buf[self.in_offset..self.in_len];
        if (unread.len < 4) return null;
        return 4 + @as(usize, std.mem.readInt(u24, unread[1..4], .big));
    }

    // Step the handshake state machine. Returns an action for the caller.
    // Call repeatedly until you get wait_for_data or complete.
    pub fn step(self: *Tls13Handshake) !Action {
        if (self.in_overflow) return error.CryptoBufferExceeded;

        // If we need to install early (0-RTT) keys, do that first
        if (self.pending_install_early) |qv| {
            self.pending_install_early = null;
            // The session's suite: a client has none negotiated yet, a server that one.
            const cs = if (self.is_server) self.negotiated_cipher_suite else self.config.session_ticket.?.cipher_suite;
            return Action{ .install_keys = .{
                .level = .early_data,
                .open = KeySchedule.makeOpenFull(self.key_schedule.client_early_traffic_secret, cs, qv),
                .seal = KeySchedule.makeSealFull(self.key_schedule.client_early_traffic_secret, cs, qv),
            } };
        }

        // If we need to install handshake keys, do that first
        // Handshake keys use the negotiated cipher suite (only Initial keys use AES-128-GCM)
        if (self.pending_install_handshake) {
            self.pending_install_handshake = false;
            self.handshake_keys_installed = true;
            const cs = self.negotiated_cipher_suite;
            const qv = self.config.quic_version;
            if (self.is_server) {
                return Action{ .install_keys = .{
                    .level = .handshake,
                    .open = KeySchedule.makeOpenFull(self.key_schedule.client_handshake_traffic_secret, cs, qv),
                    .seal = KeySchedule.makeSealFull(self.key_schedule.server_handshake_traffic_secret, cs, qv),
                } };
            } else {
                return Action{ .install_keys = .{
                    .level = .handshake,
                    .open = KeySchedule.makeOpenFull(self.key_schedule.server_handshake_traffic_secret, cs, qv),
                    .seal = KeySchedule.makeSealFull(self.key_schedule.client_handshake_traffic_secret, cs, qv),
                } };
            }
        }

        // If we need to install app keys, use the negotiated cipher suite
        if (self.pending_install_app) {
            self.pending_install_app = false;
            self.app_keys_installed = true;
            const cs = self.negotiated_cipher_suite;
            const qv = self.config.quic_version;
            if (self.is_server) {
                return Action{ .install_keys = .{
                    .level = .application,
                    .open = KeySchedule.makeOpenFull(self.key_schedule.client_app_traffic_secret, cs, qv),
                    .seal = KeySchedule.makeSealFull(self.key_schedule.server_app_traffic_secret, cs, qv),
                } };
            } else {
                return Action{ .install_keys = .{
                    .level = .application,
                    .open = KeySchedule.makeOpenFull(self.key_schedule.server_app_traffic_secret, cs, qv),
                    .seal = KeySchedule.makeSealFull(self.key_schedule.client_app_traffic_secret, cs, qv),
                } };
            }
        }

        switch (self.state) {
            .client_start => return self.clientBuildHello(),
            .client_wait_server_hello => return self.clientProcessServerHello(),
            .client_wait_encrypted_extensions => return self.clientProcessEncryptedExtensions(),
            .client_wait_certificate => {
                // If PSK was accepted, skip certificate and certificate_verify
                if (self.using_psk) {
                    self.state = .client_wait_finished;
                    return ._continue;
                }
                return self.clientProcessCertificate();
            },
            .client_wait_certificate_verify => return self.clientProcessCertificateVerify(),
            .client_wait_finished => return self.clientProcessFinished(),
            .client_send_finished => return self.clientSendFinished(),

            .server_wait_client_hello => return self.serverProcessClientHello(),
            .server_send_server_hello => return self.serverBuildServerHello(),
            .server_send_encrypted_extensions => return self.serverBuildEncryptedExtensions(),
            .server_send_certificate_request => return self.serverBuildCertificateRequest(),
            .server_send_certificate => return self.serverBuildCertificate(),
            .server_send_certificate_verify => return self.serverBuildCertificateVerify(),
            .server_send_finished => return self.serverBuildFinished(),
            .server_wait_client_certificate => return self.serverProcessClientCertificate(),
            .server_wait_client_certificate_verify => return self.serverProcessClientCertificateVerify(),
            .server_wait_client_finished => return self.serverProcessClientFinished(),
            .server_send_ticket => return self.serverSendTicket(),

            .connected => {
                const msg = self.readHandshakeMsg() orelse return .complete;
                // Nothing else comes this late over QUIC: no KeyUpdate and no
                // request for a certificate (RFC 9001 §4.4, §6).
                if (self.is_server or msg[0] != @backingInt(tls.HandshakeType.new_session_ticket)) return error.UnexpectedMessage;
                try self.parseNewSessionTicket(msg);
                return ._continue;
            },
        }
    }

    pub fn isComplete(self: *const Tls13Handshake) bool {
        return self.state == .connected;
    }

    /// Frees what the handshake allocated and wipes its secrets. The struct
    /// itself is the caller's.
    pub fn deinit(self: *Tls13Handshake) void {
        if (self.peer_cert) |c| if (self.allocator) |a| a.free(c);
        self.peer_cert = null;
        crypto.secureZero(u8, &self.x25519_secret);
        crypto.secureZero(u8, &self.p256_secret);
        crypto.secureZero(u8, std.mem.asBytes(&self.key_schedule));
        if (self.received_ticket) |*t| crypto.secureZero(u8, &t.psk);
        self.received_ticket = null;
    }

    /// Server: the host name the client sent in SNI, whether or not a
    /// certificate matched it.
    pub fn serverName(self: *const Tls13Handshake) ?[]const u8 {
        return self.client_sni[0 .. self.client_sni_len orelse return null];
    }

    /// Server: the client's certificate (DER, leaf only), verified against
    /// the `ClientAuth` in force, once the handshake completes. Null when
    /// none was asked for, or `.optional` and none was sent.
    pub fn peerCertificate(self: *const Tls13Handshake) ?[]const u8 {
        if (self.state != .connected) return null;
        return self.peer_cert;
    }

    // ─── Client states ───────────────────────────────────────────────

    fn clientBuildHello(self: *Tls13Handshake) !Action {
        checkOffer(self.config.server_name, self.config.alpn) catch return error.InternalError;
        sys.randomBytes(&self.client_random);

        var buf: [client_hello_len]u8 = undefined;
        const msg = buildClientHello(&buf, self.clientHelloParams(self.config.key_share_groups, null)) catch
            return error.InternalError;

        self.transcript.update(msg);

        if (self.early_data_offered) {
            const transcript_hash = self.transcript.current();
            self.key_schedule.deriveEarlyDataSecret(transcript_hash);
            self.pending_install_early = self.config.quic_version;

            // SSLKEYLOGFILE: write early traffic secret
            if (self.config.keylog_file) |f| {
                writeKeylogLine(f, "CLIENT_EARLY_TRAFFIC_SECRET", &self.client_random, &self.key_schedule.client_early_traffic_secret);
            }
        }

        @memcpy(self.out_buf[0..msg.len], msg);
        self.out_len = msg.len;

        self.state = .client_wait_server_hello;
        return Action{ .send_data = .{
            .level = .initial,
            .data = self.out_buf[0..self.out_len],
        } };
    }

    fn clientProcessServerHello(self: *Tls13Handshake) !Action {
        const msg = self.readHandshakeMsg() orelse return .wait_for_data;

        if (msg[0] != @backingInt(tls.HandshakeType.server_hello)) return error.UnexpectedMessage;

        // Parse ServerHello
        const body = msg[4..]; // skip type + 3-byte length
        if (body.len < 2 + 32 + 1) return error.DecodeError;

        // legacy_version(2) + random(32) + session_id_len(1) + session_id + cipher_suite(2) + compression(1) + extensions
        var pos: usize = 0;
        pos += 2; // legacy_version = 0x0303
        @memcpy(&self.server_random, body[pos..][0..32]);
        pos += 32;
        if (std.mem.eql(u8, &self.server_random, &tls.hello_retry_request_sequence)) {
            return self.clientProcessHelloRetryRequest(msg);
        }

        const session_id_len = body[pos];
        pos += 1 + @as(usize, session_id_len);

        if (pos + 3 > body.len) return error.DecodeError;
        const cipher_suite = body[pos..][0..2];
        const compression = body[pos + 2];
        pos += 3;

        var version: ?u16 = null;
        var found_key_share = false;
        var exts: Extensions = try .init(body[pos..]);
        while (try exts.next()) |e| switch (e.kind) {
            @backingInt(tls.ExtensionType.key_share) => {
                // key_share: named_group(2) + key_exchange_length(2) + key_exchange(...)
                if (e.data.len < 2) return error.DecodeError;
                const key = try lengthPrefixed(e.data[2..]);
                const group = readU16(e.data);
                if (group == @backingInt(tls.NamedGroup.x25519) and key.len == 32) {
                    self.peer_x25519_public = key[0..32].*;
                    self.negotiated_group = .x25519;
                } else if (group == @backingInt(tls.NamedGroup.secp256r1) and key.len == 65) {
                    self.peer_p256_public = key[0..65].*;
                    self.negotiated_group = .secp256r1;
                } else return error.NoKeyShare;
                // RFC 8446 4.2.8: a group we sent a share for.
                if (!self.sentShareFor(self.negotiated_group)) return error.IllegalParameter;
                found_key_share = true;
            },
            @backingInt(tls.ExtensionType.pre_shared_key) => {
                // RFC 8446 §4.2.11: only the one identity we offered. Resumption
                // skips the certificate, so an unoffered PSK (all zeros) would
                // let anyone finish the handshake.
                if (self.config.session_ticket == null or e.data.len != 2 or readU16(e.data) != 0)
                    return error.IllegalParameter;
                self.using_psk = true;
            },
            @backingInt(tls.ExtensionType.supported_versions) => version = try chosenVersion(e.data),
            else => return strayExtension(e.kind),
        };

        try requireTls13(version);
        // RFC 8446 §4.1.3: our session ID back, and QUIC has none (RFC 9001 §8.4).
        if (session_id_len != 0 or compression != 0) return error.IllegalParameter;
        // RFC 8446 4.1.3: one we offered, or illegal_parameter.
        self.negotiated_cipher_suite = selectCipherSuite(cipher_suite, self.config.cipher_suite_only) orelse
            return error.IllegalParameter;
        if (self.hrr_seen and self.negotiated_cipher_suite != self.hrr_cipher_suite) return error.IllegalParameter;
        if (!found_key_share) return error.NoKeyShare;

        // Update transcript with ServerHello
        self.transcript.update(msg);

        var shared_secret = try self.sharedSecret();
        defer crypto.secureZero(u8, &shared_secret);

        // The server took no ticket: it starts from no PSK, and so do we.
        if (!self.using_psk) self.key_schedule = KeySchedule.init();

        // Derive handshake secrets
        const transcript_hash = self.transcript.current();
        self.key_schedule.deriveHandshakeSecrets(&shared_secret, transcript_hash);

        // SSLKEYLOGFILE: write handshake traffic secrets
        if (self.config.keylog_file) |f| {
            writeKeylogLine(f, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", &self.client_random, &self.key_schedule.client_handshake_traffic_secret);
            writeKeylogLine(f, "SERVER_HANDSHAKE_TRAFFIC_SECRET", &self.client_random, &self.key_schedule.server_handshake_traffic_secret);
        }

        // Signal to install handshake keys
        self.pending_install_handshake = true;
        self.state = .client_wait_encrypted_extensions;
        return ._continue;
    }

    fn clientHelloParams(self: *const Tls13Handshake, shares: []const tls.NamedGroup, retry_transcript: ?*const TranscriptHash) ClientHelloParams {
        return .{
            .client_random = &self.client_random,
            .x25519_pub = &self.x25519_public,
            .p256_pub = &self.p256_public,
            .shares = shares,
            .alpn_list = self.config.alpn,
            .server_name = sniName(self.config.server_name),
            .tp_encoded_data = self.tp_encoded[0..self.tp_encoded_len],
            .session_ticket = self.config.session_ticket,
            .early_data = self.early_data_offered,
            .key_schedule = &self.key_schedule,
            .cipher_suite_only = self.config.cipher_suite_only,
            .cookie = if (self.hrr_cookie_len > 0) self.hrr_cookie[0..self.hrr_cookie_len] else null,
            .retry_transcript = retry_transcript,
        };
    }

    /// Whether the ClientHello in force carried a share for `group`.
    fn sentShareFor(self: *const Tls13Handshake, group: tls.NamedGroup) bool {
        if (self.hrr_group) |g| return g == group;
        for (self.config.key_share_groups) |g| {
            if (g == group) return true;
        }
        return false;
    }

    /// RFC 8446 4.1.4: the server asks for a share in another group (or for
    /// its cookie back). The second ClientHello carries that one share, and
    /// the transcript restarts from a message_hash of the first (4.4.1).
    fn clientProcessHelloRetryRequest(self: *Tls13Handshake, msg: []const u8) !Action {
        if (self.hrr_seen) return error.UnexpectedMessage;
        const body = msg[4..];
        var pos: usize = 2 + 32;
        const session_id_len = body[pos];
        pos += 1 + @as(usize, session_id_len);
        if (pos + 3 > body.len) return error.DecodeError;
        const cipher_suite = body[pos..][0..2];
        const compression = body[pos + 2];
        pos += 3;

        var version: ?u16 = null;
        var group: ?tls.NamedGroup = null;
        var cookie: ?[]const u8 = null;
        var exts: Extensions = try .init(body[pos..]);
        while (try exts.next()) |e| switch (e.kind) {
            @backingInt(tls.ExtensionType.key_share) => {
                if (e.data.len != 2) return error.DecodeError;
                group = @fromBackingInt(@intCast(readU16(e.data)));
            },
            @backingInt(tls.ExtensionType.cookie) => {
                const c = try lengthPrefixed(e.data);
                if (c.len == 0) return error.DecodeError;
                cookie = c;
            },
            @backingInt(tls.ExtensionType.supported_versions) => version = try chosenVersion(e.data),
            else => return strayExtension(e.kind),
        };
        try requireTls13(version);
        if (session_id_len != 0 or compression != 0) return error.IllegalParameter; // as in a ServerHello
        self.hrr_cipher_suite = selectCipherSuite(cipher_suite, self.config.cipher_suite_only) orelse
            return error.IllegalParameter;
        // One of ours that we sent no share for; a retry changing nothing is illegal.
        if (group) |g| {
            if (g != .x25519 and g != .secp256r1) return error.IllegalParameter;
            if (self.sentShareFor(g)) return error.IllegalParameter;
        } else if (cookie == null) return error.IllegalParameter;
        if (cookie) |c| {
            if (c.len > self.hrr_cookie.len) return error.InternalError;
            @memcpy(self.hrr_cookie[0..c.len], c);
            self.hrr_cookie_len = @intCast(c.len);
        }

        const ch1_hash = self.transcript.current();
        self.transcript = TranscriptHash.init();
        self.transcript.update(&.{ @backingInt(tls.HandshakeType.message_hash), 0, 0, 32 });
        self.transcript.update(&ch1_hash);
        self.transcript.update(msg);

        self.hrr_seen = true;
        self.hrr_group = group;
        self.early_data_offered = false; // never after a retry (RFC 8446 §4.2.10)
        if (group == .secp256r1) self.newP256KeyPair();
        const shares: []const tls.NamedGroup = if (self.hrr_group) |*g| g[0..1] else self.config.key_share_groups;
        var buf: [client_hello_len]u8 = undefined;
        const ch2 = buildClientHello(&buf, self.clientHelloParams(shares, &self.transcript)) catch
            return error.InternalError;
        self.transcript.update(ch2);
        @memcpy(self.out_buf[0..ch2.len], ch2);
        self.out_len = ch2.len;
        return Action{ .send_data = .{
            .level = .initial,
            .data = self.out_buf[0..self.out_len],
        } };
    }

    fn clientProcessEncryptedExtensions(self: *Tls13Handshake) !Action {
        const msg = self.readHandshakeMsg() orelse return .wait_for_data;

        if (msg[0] != @backingInt(tls.HandshakeType.encrypted_extensions)) return error.UnexpectedMessage;

        // Parse EncryptedExtensions to extract transport params + ALPN + early_data
        try self.parseEncryptedExtensions(msg[4..]);

        // RFC 9001 §8.2: quic_transport_parameters extension MUST be present
        if (self.peer_transport_params == null) {
            return error.MissingExtension;
        }
        // RFC 9001 §8.1: a server that names no protocol may be there for another.
        if (self.config.alpn.len > 0 and self.selected_alpn_len == 0) return error.NoApplicationProtocol;
        // RFC 8446 §4.2.10: a server that goes on with another can't have read it.
        if (self.zero_rtt_accepted) {
            const ticket = self.config.session_ticket.?;
            if (self.negotiated_cipher_suite != ticket.cipher_suite or
                !std.mem.eql(u8, self.negotiatedAlpn(), ticket.getAlpn())) return error.IllegalParameter;
        }

        self.transcript.update(msg);
        self.state = .client_wait_certificate;
        return ._continue;
    }

    fn clientProcessCertificate(self: *Tls13Handshake) !Action {
        const msg = self.readHandshakeMsg() orelse return .wait_for_data;

        // RFC 8446 4.3.2: a server that wants a client certificate asks here,
        // between EncryptedExtensions and its own Certificate. Cloudflare's
        // edge does — `cdn.moq.dev` failed at this message — and refusing it
        // ends the handshake over a request we are allowed to decline.
        if (msg[0] == @backingInt(tls.HandshakeType.certificate_request)) {
            if (self.certificate_requested) return error.UnexpectedMessage;
            const offered = parseCertificateRequest(msg[4..]) catch |err| return switch (err) {
                error.MissingExtension => error.MissingExtension,
                error.IllegalParameter => error.IllegalParameter,
                error.DecodeError => error.DecodeError,
            };
            self.certificate_requested = true;
            if (self.config.client_certificate) |c| self.client_sig_scheme = signatureSchemeFor(c.private_key_algorithm, offered);
            self.transcript.update(msg);
            return ._continue;
        }

        if (msg[0] != @backingInt(tls.HandshakeType.certificate)) return error.UnexpectedMessage;

        var chain_buf: [max_client_chain][]const u8 = undefined;
        // RFC 8446 §4.4.2.4: with no leaf there is nothing to verify against.
        const chain = (try parseCertificateList(msg[4..], &chain_buf)) orelse return error.DecodeError;
        const now_s = sys.realtimeSeconds();
        self.server_proof = .{ .until = now_s + ticket_lifetime_s };
        var digest: [32]u8 = undefined;
        Sha256.hash(chain[0], &digest, .{});

        if (self.config.cert_hashes) |hashes| {
            // Pinned by leaf fingerprint: only the leaf is examined, and
            // only to lift the public key CertificateVerify needs.
            if (!certificateWellFormed(chain[0])) return error.BadCertificate;
            const cert: Certificate = .{ .buffer = chain[0], .index = 0 };
            try self.keepLeafKey(cert.parse() catch return error.BadCertificate);

            for (hashes) |h| {
                if (std.mem.eql(u8, &h, &digest)) break;
            } else return error.BadCertificate;
            self.server_proof.cert_sha256 = digest;
        } else if (!self.config.skip_cert_verify) {
            // Without an anchor, a chain proves only that someone made a
            // certificate with this name; without a name, that someone has one.
            const bundle = self.config.ca_bundle orelse return error.BadCertificate;
            const name = self.config.server_name orelse return error.BadCertificate;
            const leaf = try verifyPeerChainFor(.server_auth, chain, bundle, now_s);
            verifyServerName(leaf, name) catch return error.BadCertificate;
            try self.keepLeafKey(leaf);
            self.server_proof.cert_sha256 = digest;
            self.server_proof.chain_verified = true;
            self.server_proof.until = @min(self.server_proof.until, std.math.lossyCast(i64, leaf.validity.not_after));
        }

        self.transcript.update(msg);
        self.state = .client_wait_certificate_verify;
        return ._continue;
    }

    /// Keeps the key that the server's CertificateVerify has to be made with.
    fn keepLeafKey(self: *Tls13Handshake, leaf: Certificate.Parsed) error{BadCertificate}!void {
        const key = leaf.pubKey();
        if (key.len > self.leaf_pub_key_buf.len) return error.BadCertificate;
        @memcpy(self.leaf_pub_key_buf[0..key.len], key);
        self.leaf_pub_key_len = @intCast(key.len);
        self.leaf_pub_key_algo = std.meta.activeTag(leaf.pub_key_algo);
    }

    fn clientProcessCertificateVerify(self: *Tls13Handshake) !Action {
        const msg = self.readHandshakeMsg() orelse return .wait_for_data;

        if (msg[0] != @backingInt(tls.HandshakeType.certificate_verify)) return error.UnexpectedMessage;

        if (!self.config.skip_cert_verify or self.config.cert_hashes != null) {
            if (self.leaf_pub_key_len == 0) return error.BadCertificateVerify;
            // Get transcript hash BEFORE updating with CertificateVerify
            const transcript_hash = self.transcript.current();

            const body = msg[4..];
            if (body.len < 4) return error.DecodeError;

            const sig_algo = (@as(u16, body[0]) << 8) | @as(u16, body[1]);
            // RFC 8446 §4.4.3: one of the schemes we offered.
            for (client_signature_schemes) |offered| {
                if (sig_algo == @backingInt(offered)) break;
            } else return error.IllegalParameter;
            const sig_len = (@as(usize, body[2]) << 8) | @as(usize, body[3]);
            if (body.len != 4 + sig_len) return error.DecodeError;
            const sig_bytes = body[4..];

            // Build signed content: 64 spaces + label + 0x00 + transcript_hash
            const label = "TLS 1.3, server CertificateVerify";
            var signed_content: [64 + label.len + 1 + 32]u8 = undefined;
            @memset(signed_content[0..64], 0x20);
            @memcpy(signed_content[64..][0..label.len], label);
            signed_content[64 + label.len] = 0x00;
            @memcpy(signed_content[64 + label.len + 1 ..][0..32], &transcript_hash);

            verifyCertificateVerifySignature(
                self.leaf_pub_key_buf[0..self.leaf_pub_key_len],
                self.leaf_pub_key_algo,
                sig_algo,
                sig_bytes,
                &signed_content,
            ) catch return error.BadCertificateVerify;
        }

        self.transcript.update(msg);
        self.state = .client_wait_finished;
        return ._continue;
    }

    fn clientProcessFinished(self: *Tls13Handshake) !Action {
        const msg = self.readHandshakeMsg() orelse return .wait_for_data;

        if (msg[0] != @backingInt(tls.HandshakeType.finished)) return error.UnexpectedMessage;

        const body = msg[4..];
        if (body.len != 32) return error.BadFinished;

        // Verify server Finished
        const transcript_hash = self.transcript.current();
        const expected = KeySchedule.computeFinishedVerifyData(
            self.key_schedule.server_handshake_traffic_secret,
            transcript_hash,
        );

        // Constant-time MAC compare (RFC 8446 §4.4.4). Length is public
        // (fixed by the cipher suite hash), the verify_data is secret.
        if (body.len != expected.len or
            !crypto.timing_safe.eql([expected.len]u8, body[0..expected.len].*, expected)) return error.BadFinished;

        // Update transcript with server Finished
        self.transcript.update(msg);

        // Save transcript hash for app key derivation
        self.transcript_at_server_finished = self.transcript.current();

        // Derive application secrets
        self.key_schedule.deriveAppSecrets(self.transcript_at_server_finished);
        self.pending_install_app = true;

        // SSLKEYLOGFILE: write application traffic secrets
        if (self.config.keylog_file) |f| {
            writeKeylogLine(f, "CLIENT_TRAFFIC_SECRET_0", &self.client_random, &self.key_schedule.client_app_traffic_secret);
            writeKeylogLine(f, "SERVER_TRAFFIC_SECRET_0", &self.client_random, &self.key_schedule.server_app_traffic_secret);
        }

        self.state = .client_send_finished;
        return ._continue;
    }

    fn clientSendFinished(self: *Tls13Handshake) !Action {
        var pos: usize = 0;

        // RFC 8446 4.4.2: having been asked, the client answers with its
        // certificate, or even with nothing to offer — an empty
        // certificate_list, and no CertificateVerify to go with it. The
        // context is zero length: 4.3.2 only allows a non-empty one for
        // post-handshake auth, which RFC 9001 4.4 forbids over QUIC anyway.
        if (!self.certificate_requested) {} else if (self.client_sig_scheme) |scheme| {
            const cert = self.config.client_certificate.?;
            const cert_msg = buildCertificate(self.out_buf[pos..], cert.cert_chain_der) catch return error.InternalError;
            self.transcript.update(cert_msg);
            pos += cert_msg.len;
            if (self.out_buf.len - pos < 8 + rsa.max_signature_len + 36) return error.InternalError;
            const cv = buildCertificateVerify(self.out_buf[pos..], self.transcript.current(), cert.private_key_bytes, scheme, false) catch return error.InternalError;
            self.transcript.update(cv);
            pos += cv.len;
        } else {
            const empty_cert = [_]u8{
                @backingInt(tls.HandshakeType.certificate),
                0, 0, 4, // length
                0, // certificate_request_context length
                0, 0, 0, // certificate_list length
            };
            self.transcript.update(&empty_cert);
            @memcpy(self.out_buf[pos..][0..empty_cert.len], &empty_cert);
            pos += empty_cert.len;
        }

        // Compute client Finished
        const transcript_hash = self.transcript.current();
        const verify_data = KeySchedule.computeFinishedVerifyData(
            self.key_schedule.client_handshake_traffic_secret,
            transcript_hash,
        );

        // Build Finished message: type(1) + length(3) + verify_data(32)
        var msg: [36]u8 = undefined;
        msg[0] = @backingInt(tls.HandshakeType.finished);
        msg[1] = 0;
        msg[2] = 0;
        msg[3] = 32;
        @memcpy(msg[4..][0..32], &verify_data);

        self.transcript.update(&msg);

        @memcpy(self.out_buf[pos..][0..36], &msg);
        self.out_len = pos + 36;

        self.state = .connected;
        return Action{ .send_data = .{
            .level = .handshake,
            .data = self.out_buf[0..self.out_len],
        } };
    }

    // ─── Server states ───────────────────────────────────────────────

    fn serverProcessClientHello(self: *Tls13Handshake) !Action {
        const msg = self.readHandshakeMsg() orelse return .wait_for_data;

        if (msg[0] != @backingInt(tls.HandshakeType.client_hello)) return error.UnexpectedMessage;

        const body = msg[4..];
        if (body.len < 2 + 32 + 1) return error.DecodeError;
        // The second, after a HelloRetryRequest, is the one we asked for.
        if (!self.hrr_seen) if (self.config.fingerprint_filter) |f| if (!f.admits(body, .quic, &self.fp)) return error.HandshakeFailure;

        var pos: usize = 0;
        pos += 2; // legacy_version
        @memcpy(&self.client_random, body[pos..][0..32]);
        pos += 32;

        const session_id_len = body[pos];
        pos += 1;
        if (session_id_len > 32 or pos + session_id_len > body.len) return error.DecodeError;
        // Save peer's legacy_session_id for ServerHello echo (RFC 8446 §4.1.3)
        if (session_id_len > 0) {
            self.peer_session_id_len = session_id_len;
            @memcpy(self.peer_session_id[0..session_id_len], body[pos..][0..session_id_len]);
            std.log.debug("ClientHello: legacy_session_id len={d}", .{session_id_len});
        }
        pos += session_id_len; // skip session_id

        // Cipher suites; after a HelloRetryRequest, the one it fixed (RFC 8446 4.1.4)
        if (pos + 2 > body.len) return error.DecodeError;
        const cs_len = readU16(body[pos..]);
        pos += 2;
        if (cs_len > body.len - pos or cs_len == 0 or cs_len % 2 != 0) return error.DecodeError;
        const required: ?quic_crypto.CipherSuite = if (self.hrr_seen) self.hrr_cipher_suite else self.config.cipher_suite_only;
        self.negotiated_cipher_suite = selectCipherSuite(body[pos..][0..cs_len], required) orelse
            return if (self.hrr_seen) error.IllegalParameter else error.HandshakeFailure;
        pos += cs_len;

        // Compression methods
        if (pos >= body.len) return error.DecodeError;
        const cm_len = body[pos];
        pos += 1;
        if (cm_len == 0 or cm_len > body.len - pos) return error.DecodeError;
        const compression_methods = body[pos..][0..cm_len];
        pos += cm_len;

        var offers_tls13 = false;
        var listed_groups: ?[]const u8 = null;
        var key_share_count: ?usize = null;
        var shares_x25519 = false;
        var shares_p256 = false;
        var sni: ?[]const u8 = null;
        var sig_algs: ?[]const u8 = null;
        var has_psk_modes = false;
        var psk_offer: ?PskOffer = null;
        self.psk_dhe_ke = false;
        var exts: Extensions = try .init(body[pos..]);
        while (try exts.next()) |e| switch (e.kind) {
            @backingInt(tls.ExtensionType.supported_versions) => {
                if (e.data.len < 3 or e.data.len % 2 == 0 or e.data[0] != e.data.len - 1) return error.DecodeError;
                offers_tls13 = containsU16(e.data[1..], tls13_version);
            },
            @backingInt(tls.ExtensionType.key_share) => {
                // client_shares_len(2) + [named_group(2) + key_len(2) + key(...)]
                var shares = try lengthPrefixed(e.data);
                var count: usize = 0;
                while (shares.len > 0) : (count += 1) {
                    if (shares.len < 4 or readLen(shares[2..]) > shares.len - 4) return error.DecodeError;
                    const group = readU16(shares);
                    const key = shares[4..][0..readLen(shares[2..])];
                    shares = shares[4 + key.len ..];
                    if (key.len == 0) return error.DecodeError;
                    if (group == @backingInt(tls.NamedGroup.x25519) and key.len == 32) {
                        self.peer_x25519_public = key[0..32].*;
                        shares_x25519 = true;
                    } else if (group == @backingInt(tls.NamedGroup.secp256r1) and key.len == 65) {
                        self.peer_p256_public = key[0..65].*;
                        shares_p256 = true;
                    }
                }
                key_share_count = count;
            },
            @backingInt(tls.ExtensionType.supported_groups) => listed_groups = try u16List(e.data),
            @backingInt(tls.ExtensionType.quic_transport_parameters) => try self.recordPeerTransportParams(e.data),
            @backingInt(tls.ExtensionType.application_layer_protocol_negotiation) => {
                // The client's first that is one of ours.
                var list = try lengthPrefixed(e.data);
                if (list.len == 0) return error.DecodeError;
                while (list.len > 0) {
                    if (list[0] == 0 or list[0] > list.len - 1) return error.DecodeError;
                    const proto = list[1..][0..list[0]];
                    list = list[1 + proto.len ..];
                    if (self.selected_alpn_len > 0) continue;
                    for (self.config.alpn) |our_proto| {
                        if (std.mem.eql(u8, proto, our_proto)) {
                            @memcpy(self.selected_alpn[0..proto.len], proto);
                            self.selected_alpn_len = proto.len;
                            break;
                        }
                    }
                }
            },
            @backingInt(tls.ExtensionType.psk_key_exchange_modes) => {
                if (e.data.len < 2 or e.data[0] != e.data.len - 1) return error.DecodeError;
                has_psk_modes = true;
                self.psk_dhe_ke = std.mem.indexOfScalar(u8, e.data[1..], psk_dhe_ke) != null;
            },
            @backingInt(tls.ExtensionType.pre_shared_key) => {
                // RFC 8446 §4.2.11: the last one, as its binders cover the rest.
                if (exts.rest.len != 0) return error.IllegalParameter;
                psk_offer = try .parse(e.data);
            },
            @backingInt(tls.ExtensionType.early_data) => {
                if (e.data.len != 0) return error.DecodeError;
                self.early_data_offered = true;
            },
            @backingInt(tls.ExtensionType.server_name) => sni = try parseServerNameExtension(e.data),
            @backingInt(tls.ExtensionType.signature_algorithms) => sig_algs = try u16List(e.data),
            else => {},
        };

        // RFC 8446 §4.2.1; there is no older TLS over QUIC (RFC 9001 §4.2).
        if (!offers_tls13) return error.UnsupportedVersion;
        if (!std.mem.eql(u8, compression_methods, &.{0})) return error.IllegalParameter; // RFC 8446 §4.1.2
        if (psk_offer != null and !has_psk_modes) return error.MissingExtension; // RFC 8446 §4.2.9
        // RFC 9001 §8.1, also for a client that names none.
        if (self.config.alpn.len > 0 and self.selected_alpn_len == 0) return error.NoApplicationProtocol;

        self.client_sni_len = if (sni) |name| @intCast(name.len) else null;
        if (sni) |name| @memcpy(self.client_sni[0..name.len], name);
        self.client_auth = self.config.client_auth;
        if (self.config.certs.len > 0) {
            const entry = selectCertificateFor(self.config.certs, sni, sig_algs).?.entry;
            self.server_cert = entry.cert;
            self.client_auth = entry.client_auth;
        }
        if (self.client_auth != null and self.allocator == null) return error.InternalError;

        // RFC 9001 §8.2: quic_transport_parameters extension MUST be present
        if (self.peer_transport_params == null) {
            return error.MissingExtension;
        }

        // RFC 8446 §9.2.
        const groups = listed_groups orelse return error.MissingExtension;
        if (key_share_count == null) return error.MissingExtension;
        const lists_x25519 = containsU16(groups, @backingInt(tls.NamedGroup.x25519));
        const lists_p256 = containsU16(groups, @backingInt(tls.NamedGroup.secp256r1));
        const shared: ?tls.NamedGroup = if (lists_x25519 and shares_x25519) .x25519 else if (lists_p256 and shares_p256) .secp256r1 else null;

        if (self.hrr_seen) {
            if (!std.mem.eql(u8, &self.first_hello, &try keptOnRetry(body))) return error.IllegalParameter;
            // RFC 8446 4.1.2: one share, in the group asked for, and no
            // early_data (4.2.10).
            if (key_share_count != 1 or shared != self.hrr_group.?) return error.IllegalParameter;
            if (self.early_data_offered) return error.IllegalParameter;
        }
        self.negotiated_group = shared orelse {
            // OpenSSL's `-groups A:B` sends a share for A alone.
            const group: tls.NamedGroup = if (lists_x25519) .x25519 else if (lists_p256) .secp256r1 else return error.NoKeyShare;
            return self.serverSendHelloRetryRequest(msg, group);
        };

        // Try to process PSK extension if present and we have a ticket key.
        // A ticket carries no client identity: with client auth, always a full handshake.
        if (psk_offer) |offer| if (self.config.ticket_key != null and self.client_auth == null and self.psk_dhe_ke) {
            std.log.debug("PSK extension found, attempting PSK processing", .{});
            try self.tryProcessPsk(msg, offer);
            if (self.using_psk) {
                std.log.debug("PSK accepted, using resumption", .{});
            } else {
                std.log.debug("PSK rejected, full handshake", .{});
            }
        };

        if (!self.using_psk) {
            // RFC 8446 §4.2.3: certificate authentication needs a scheme the client offered.
            const offered = sig_algs orelse return error.MissingExtension;
            self.server_sig_scheme = signatureSchemeFor(self.server_cert.private_key_algorithm, offered) orelse
                return error.HandshakeFailure;
        }

        // Update transcript with ClientHello
        self.transcript.update(msg);
        std.log.debug("transcript after CH: {f}", .{&self.transcript});

        if (self.zero_rtt_accepted) {
            const transcript_hash = self.transcript.current();
            self.key_schedule.deriveEarlyDataSecret(transcript_hash);
            self.pending_install_early = self.config.quic_version;

            // SSLKEYLOGFILE: write early traffic secret
            if (self.config.keylog_file) |f| {
                writeKeylogLine(f, "CLIENT_EARLY_TRAFFIC_SECRET", &self.client_random, &self.key_schedule.client_early_traffic_secret);
            }
        }

        // RFC 9368: Compatible Version Negotiation
        // If client sent version_information advertising v2 and we support v2, switch.
        // Not with external parameters: their owner negotiates the version.
        const cvn_peer = if (self.tp_external) null else self.peer_transport_params;
        if (cvn_peer) |peer_tp| {
            if (peer_tp.version_info_chosen != null and self.local_transport_params.version_info_chosen != null) {
                // Check if client supports v2 and we do too
                if (peer_tp.hasAvailableVersion(protocol.QUIC_V2) and
                    self.local_transport_params.hasAvailableVersion(protocol.QUIC_V2))
                {
                    std.log.info("compatible version negotiation: switching to QUIC v2", .{});
                    self.config.quic_version = protocol.QUIC_V2;
                    // Update our version_information to reflect the chosen version
                    self.local_transport_params.version_info_chosen = protocol.QUIC_V2;
                    // Re-encode transport params so EncryptedExtensions carries the updated chosen_version
                    var tp_fbs = io.fixedBufferStream(&self.tp_encoded);
                    self.local_transport_params.encode(&tp_fbs) catch {};
                    self.tp_encoded_len = tp_fbs.seek;
                }
            }
        }

        self.state = .server_send_server_hello;
        return ._continue;
    }

    /// RFC 8446 4.1.4: no share in a group we do, but the client lists one;
    /// ask for it. The transcript goes on from a message_hash standing in for
    /// this ClientHello (4.4.1), and the next arrives in another Initial.
    fn serverSendHelloRetryRequest(self: *Tls13Handshake, client_hello: []const u8, group: tls.NamedGroup) !Action {
        self.first_hello = try keptOnRetry(client_hello[4..]);
        var ch1_hash: [32]u8 = undefined;
        Sha256.hash(client_hello, &ch1_hash, .{});
        self.transcript = TranscriptHash.init();
        self.transcript.update(&.{ @backingInt(tls.HandshakeType.message_hash), 0, 0, 32 });
        self.transcript.update(&ch1_hash);

        var buf: [128]u8 = undefined;
        const hrr = buildServerHello(
            &buf,
            &tls.hello_retry_request_sequence,
            group,
            &.{},
            self.peer_session_id[0..self.peer_session_id_len],
            false,
            self.negotiated_cipher_suite,
        ) catch return error.InternalError;
        self.transcript.update(hrr);
        @memcpy(self.out_buf[0..hrr.len], hrr);
        self.out_len = hrr.len;

        self.hrr_seen = true;
        self.hrr_group = group;
        self.hrr_cipher_suite = self.negotiated_cipher_suite;
        // What the second ClientHello says, it has to say again.
        self.early_data_offered = false;
        self.peer_transport_params = null;
        self.selected_alpn_len = 0;
        return Action{ .send_data = .{
            .level = .initial,
            .data = self.out_buf[0..self.out_len],
        } };
    }

    fn serverBuildServerHello(self: *Tls13Handshake) !Action {
        sys.randomBytes(&self.server_random);

        // Prepare key share based on negotiated group
        var ks_data_buf: [65]u8 = undefined;
        const ks_data: []const u8 = if (self.negotiated_group == .secp256r1) blk: {
            self.newP256KeyPair();
            @memcpy(&ks_data_buf, &self.p256_public);
            break :blk ks_data_buf[0..65];
        } else blk: {
            @memcpy(ks_data_buf[0..32], &self.x25519_public);
            break :blk ks_data_buf[0..32];
        };

        var buf: [512]u8 = undefined;
        const msg = buildServerHello(
            &buf,
            &self.server_random,
            self.negotiated_group,
            ks_data,
            self.peer_session_id[0..self.peer_session_id_len],
            self.using_psk,
            self.negotiated_cipher_suite,
        ) catch return error.InternalError;

        self.transcript.update(msg);
        std.log.debug("server transcript after SH ({d} bytes): {f}", .{ msg.len, &self.transcript });

        var shared_secret = try self.sharedSecret();
        defer crypto.secureZero(u8, &shared_secret);

        // Derive handshake secrets
        const transcript_hash = self.transcript.current();
        self.key_schedule.deriveHandshakeSecrets(&shared_secret, transcript_hash);

        // SSLKEYLOGFILE: write handshake traffic secrets
        if (self.config.keylog_file) |f| {
            writeKeylogLine(f, "CLIENT_HANDSHAKE_TRAFFIC_SECRET", &self.client_random, &self.key_schedule.client_handshake_traffic_secret);
            writeKeylogLine(f, "SERVER_HANDSHAKE_TRAFFIC_SECRET", &self.client_random, &self.key_schedule.server_handshake_traffic_secret);
        }

        @memcpy(self.out_buf[0..msg.len], msg);
        self.out_len = msg.len;

        // Signal to install handshake keys, then send EE at handshake level
        self.pending_install_handshake = true;
        self.state = .server_send_encrypted_extensions;
        return Action{ .send_data = .{
            .level = .initial,
            .data = self.out_buf[0..self.out_len],
        } };
    }

    fn serverBuildEncryptedExtensions(self: *Tls13Handshake) !Action {
        var buf: [1024]u8 = undefined;
        // RFC 7301 §3.1: exactly the one protocol selected, never our list.
        const selected = [_][]const u8{self.selected_alpn[0..self.selected_alpn_len]};
        const msg = buildEncryptedExtensionsFromEncoded(
            &buf,
            if (self.selected_alpn_len > 0) &selected else &.{},
            self.tp_encoded[0..self.tp_encoded_len],
            self.zero_rtt_accepted, // early_data only answers a client that asked
        ) catch return error.InternalError;

        self.transcript.update(msg);
        std.log.debug("transcript after EE ({d} bytes): {f}", .{ msg.len, &self.transcript });

        @memcpy(self.out_buf[0..msg.len], msg);
        self.out_len = msg.len;

        // If PSK was accepted, skip certificate and certificate_verify
        if (self.using_psk) {
            self.state = .server_send_finished;
        } else if (self.client_auth != null) {
            self.state = .server_send_certificate_request;
        } else {
            self.state = .server_send_certificate;
        }
        return Action{ .send_data = .{
            .level = .handshake,
            .data = self.out_buf[0..self.out_len],
        } };
    }

    fn serverBuildCertificateRequest(self: *Tls13Handshake) !Action {
        const msg = buildCertificateRequest(&self.out_buf, self.client_auth.?) catch return error.InternalError;
        self.out_len = msg.len;
        self.transcript.update(msg);
        self.state = .server_send_certificate;
        return Action{ .send_data = .{
            .level = .handshake,
            .data = self.out_buf[0..self.out_len],
        } };
    }

    fn serverBuildCertificate(self: *Tls13Handshake) !Action {
        // Built straight into out_buf: a local of the same size would be a
        // 32 KB stack duplicate of a field we already own.
        const msg = buildCertificate(&self.out_buf, self.server_cert.cert_chain_der) catch return error.InternalError;
        self.out_len = msg.len;

        self.transcript.update(msg);
        std.log.debug("transcript after Cert ({d} bytes): {f}", .{ msg.len, &self.transcript });

        self.state = .server_send_certificate_verify;
        return Action{ .send_data = .{
            .level = .handshake,
            .data = self.out_buf[0..self.out_len],
        } };
    }

    fn serverBuildCertificateVerify(self: *Tls13Handshake) !Action {
        const transcript_hash = self.transcript.current();

        var buf: [8 + rsa.max_signature_len]u8 = undefined;
        const msg = buildCertificateVerify(
            &buf,
            transcript_hash,
            self.server_cert.private_key_bytes,
            self.server_sig_scheme,
            true, // is_server
        ) catch return error.InternalError;

        self.transcript.update(msg);

        @memcpy(self.out_buf[0..msg.len], msg);
        self.out_len = msg.len;

        self.state = .server_send_finished;
        return Action{ .send_data = .{
            .level = .handshake,
            .data = self.out_buf[0..self.out_len],
        } };
    }

    fn serverBuildFinished(self: *Tls13Handshake) !Action {
        const transcript_hash = self.transcript.current();
        const verify_data = KeySchedule.computeFinishedVerifyData(
            self.key_schedule.server_handshake_traffic_secret,
            transcript_hash,
        );

        var msg: [36]u8 = undefined;
        msg[0] = @backingInt(tls.HandshakeType.finished);
        msg[1] = 0;
        msg[2] = 0;
        msg[3] = 32;
        @memcpy(msg[4..][0..32], &verify_data);

        self.transcript.update(&msg);

        // Save transcript for app keys
        self.transcript_at_server_finished = self.transcript.current();
        self.key_schedule.deriveAppSecrets(self.transcript_at_server_finished);
        self.pending_install_app = true;

        // SSLKEYLOGFILE: write application traffic secrets
        if (self.config.keylog_file) |f| {
            writeKeylogLine(f, "CLIENT_TRAFFIC_SECRET_0", &self.client_random, &self.key_schedule.client_app_traffic_secret);
            writeKeylogLine(f, "SERVER_TRAFFIC_SECRET_0", &self.client_random, &self.key_schedule.server_app_traffic_secret);
        }

        @memcpy(self.out_buf[0..36], &msg);
        self.out_len = 36;

        self.state = if (self.client_auth != null) .server_wait_client_certificate else .server_wait_client_finished;
        return Action{ .send_data = .{
            .level = .handshake,
            .data = self.out_buf[0..self.out_len],
        } };
    }

    fn serverProcessClientFinished(self: *Tls13Handshake) !Action {
        const msg = self.readHandshakeMsg() orelse return .wait_for_data;

        if (msg[0] != @backingInt(tls.HandshakeType.finished)) return error.UnexpectedMessage;

        const body = msg[4..];
        if (body.len != 32) return error.BadFinished;

        // Verify client Finished
        const transcript_hash = self.transcript.current();
        const expected = KeySchedule.computeFinishedVerifyData(
            self.key_schedule.client_handshake_traffic_secret,
            transcript_hash,
        );

        // Constant-time MAC compare (RFC 8446 §4.4.4). Length is public
        // (fixed by the cipher suite hash), the verify_data is secret.
        if (body.len != expected.len or
            !crypto.timing_safe.eql([expected.len]u8, body[0..expected.len].*, expected)) return error.BadFinished;

        self.transcript.update(msg);

        // If we have a ticket key, send a NewSessionTicket before completing,
        // to a client that can use it.
        if (self.config.ticket_key != null and self.client_auth == null and self.psk_dhe_ke) {
            self.state = .server_send_ticket;
            return ._continue;
        }

        self.state = .connected;
        return .complete;
    }

    fn serverProcessClientCertificate(self: *Tls13Handshake) !Action {
        const msg = self.readHandshakeMsg() orelse return .wait_for_data;
        if (msg[0] != @backingInt(tls.HandshakeType.certificate)) return error.UnexpectedMessage;
        const auth = self.client_auth.?;
        var chain_buf: [max_client_chain][]const u8 = undefined;
        const chain = (try parseCertificateList(msg[4..], &chain_buf)) orelse {
            if (auth.mode == .required) return error.CertificateRequired;
            self.transcript.update(msg);
            self.state = .server_wait_client_finished;
            return ._continue;
        };
        _ = try verifyPeerChainFor(.client_auth, chain, auth.ca_bundle, sys.realtimeSeconds());
        const gpa = self.allocator orelse return error.InternalError;
        self.peer_cert = gpa.dupe(u8, chain[0]) catch return error.InternalError;
        self.transcript.update(msg);
        self.state = .server_wait_client_certificate_verify;
        return ._continue;
    }

    fn serverProcessClientCertificateVerify(self: *Tls13Handshake) !Action {
        const msg = self.readHandshakeMsg() orelse return .wait_for_data;
        if (msg[0] != @backingInt(tls.HandshakeType.certificate_verify)) return error.UnexpectedMessage;
        const body = msg[4..];
        if (body.len < 4) return error.DecodeError;
        const scheme = readU16(body);
        const sig_len = readU16(body[2..]);
        if (body.len != 4 + @as(usize, sig_len)) return error.DecodeError;
        var offered = false;
        var i: usize = 0;
        while (i < client_auth_signature_schemes.len) : (i += 2) {
            if (readU16(client_auth_signature_schemes[i..]) == scheme) offered = true;
        }
        if (!offered) return error.IllegalParameter;

        const cert: Certificate = .{ .buffer = self.peer_cert.?, .index = 0 };
        const leaf = cert.parse() catch return error.BadCertificate;
        const label = "TLS 1.3, client CertificateVerify";
        var content: [64 + label.len + 1 + 32]u8 = undefined;
        @memset(content[0..64], 0x20);
        @memcpy(content[64..][0..label.len], label);
        content[64 + label.len] = 0x00;
        content[64 + label.len + 1 ..][0..32].* = self.transcript.current();
        verifyCertificateVerifySignature(
            leaf.pubKey(),
            std.meta.activeTag(leaf.pub_key_algo),
            scheme,
            body[4..],
            &content,
        ) catch return error.BadCertificateVerify;
        self.transcript.update(msg);
        self.state = .server_wait_client_finished;
        return ._continue;
    }

    // ─── Server: Send NewSessionTicket ──────────────────────────────

    fn serverSendTicket(self: *Tls13Handshake) !Action {
        const ticket_key = self.config.ticket_key orelse return error.InternalError;

        // Derive resumption master secret
        const transcript_hash = self.transcript.current();
        self.key_schedule.deriveResumptionMasterSecret(transcript_hash);

        // Generate ticket nonce
        var nonce_buf: [4]u8 = undefined;
        std.mem.writeInt(u32, &nonce_buf, self.ticket_nonce_counter, .big);
        self.ticket_nonce_counter += 1;

        // PSK = HKDF-Expand-Label(resumption_master_secret, "resumption", ticket_nonce, 32)
        var psk = quic_crypto.hkdfExpandLabel(self.key_schedule.resumption_master_secret, "resumption", &nonce_buf, 32);
        defer crypto.secureZero(u8, &psk);

        // Generate random ticket_age_add
        var ticket_age_add_bytes: [4]u8 = undefined;
        sys.randomBytes(&ticket_age_add_bytes);
        const ticket_age_add = std.mem.readInt(u32, &ticket_age_add_bytes, .big);

        const now_s = sys.realtimeSeconds();
        const began_s = self.session_began_s orelse now_s;
        var session: SealedSession = .{
            .quic_version = self.config.quic_version,
            .began_s = began_s,
            .issued_s = now_s,
            .limits = earlyDataLimits(&self.local_transport_params),
            .age_add = ticket_age_add,
            .cipher_suite = @backingInt(self.negotiated_cipher_suite),
            .alpn = hashAlpn(self.negotiatedAlpn()),
            .server_name = hashServerName(self.serverName() orelse ""),
            .psk = psk,
        };
        defer crypto.secureZero(u8, &session.psk);
        const ticket = session.seal(ticket_key);

        // Build NewSessionTicket message (RFC 8446 §4.6.1):
        // type(1) + length(3) + lifetime(4) + ticket_age_add(4) + nonce_len(1) + nonce(4) +
        // ticket_len(2) + ticket(N) + extensions_len(2) + early_data_ext(type=42, len=2+4)
        var nst: [4 + 4 + 4 + 1 + 4 + 2 + ticket.len + 2 + 8]u8 = undefined;
        var nst_pos: usize = 4; // type and length come last

        // lifetime: what is left of the session's
        std.mem.writeInt(u32, nst[nst_pos..][0..4], @intCast(std.math.clamp(began_s + ticket_lifetime_s - now_s, 0, ticket_lifetime_s)), .big);
        nst_pos += 4;

        // ticket_age_add
        std.mem.writeInt(u32, nst[nst_pos..][0..4], ticket_age_add, .big);
        nst_pos += 4;

        // nonce
        nst[nst_pos] = 4; // nonce length
        nst_pos += 1;
        @memcpy(nst[nst_pos..][0..4], &nonce_buf);
        nst_pos += 4;

        // ticket
        writeU16(nst[nst_pos..], ticket.len);
        nst_pos += 2;
        @memcpy(nst[nst_pos..][0..ticket.len], &ticket);
        nst_pos += ticket.len;

        // extensions: early_data
        const exts_at = nst_pos;
        nst_pos += 2;
        if (self.config.enable_early_data) {
            nst_pos = writeExtHeader(&nst, nst_pos, @backingInt(tls.ExtensionType.early_data), 4);
            std.mem.writeInt(u32, nst[nst_pos..][0..4], max_early_data, .big);
            nst_pos += 4;
        }
        writeU16(nst[exts_at..], @intCast(nst_pos - exts_at - 2));

        nst[0] = @backingInt(tls.HandshakeType.new_session_ticket);
        std.mem.writeInt(u24, nst[1..4], @intCast(nst_pos - 4), .big);

        @memcpy(self.out_buf[0..nst_pos], nst[0..nst_pos]);
        self.out_len = nst_pos;

        self.state = .connected;
        return Action{ .send_data = .{
            .level = .application,
            .data = self.out_buf[0..self.out_len],
        } };
    }

    // ─── Server: Try to process PSK from ClientHello ────────────────

    /// Resumes the session of a ticket we take. Any other is no error, and
    /// gets a full handshake.
    fn tryProcessPsk(self: *Tls13Handshake, msg: []const u8, offer: PskOffer) error{BadPskBinder}!void {
        const ticket_key = self.config.ticket_key orelse return;

        // One of ours, for this name and QUIC version, and neither past the
        // session's time (RFC 8446 §4.6.1) nor from before our clock was set back?
        var session = SealedSession.open(offer.identity, ticket_key) orelse for (self.config.accepted_ticket_keys) |k| {
            break SealedSession.open(offer.identity, k) orelse continue;
        } else return;
        defer crypto.secureZero(u8, &session.psk);
        const now_s = sys.realtimeSeconds();
        if (now_s < session.issued_s or now_s - session.began_s > ticket_lifetime_s) return;
        if (session.quic_version != self.config.quic_version) return; // RFC 9369 §5
        if (!std.mem.eql(u8, &session.server_name, &hashServerName(self.serverName() orelse ""))) return;

        // Compute binder key from PSK WITHOUT modifying self.key_schedule yet
        // (if binder fails, we must leave key_schedule untouched)
        var temp_ks = KeySchedule.initWithPsk(session.psk);
        defer crypto.secureZero(u8, &temp_ks.early_secret);

        // Verify binder
        // binder_key = Derive-Secret(early_secret, "res binder", Hash(""))
        const empty_hash = tls.emptyHash(Sha256);
        var binder_key = quic_crypto.hkdfExpandLabel(temp_ks.early_secret, "res binder", &empty_hash, 32);
        defer crypto.secureZero(u8, &binder_key);

        // Partial ClientHello = up to and including identities field (RFC 8446 §4.2.11.2)
        const partial_len = msg.len - offer.binders_len;

        // After a HelloRetryRequest the binder covers the transcript so far
        // (message_hash, the retry request) as well (RFC 8446 4.2.11.2).
        var partial_hash: Sha256 = self.transcript.state;
        partial_hash.update(msg[0..partial_len]);
        var partial_transcript = partial_hash.finalResult();

        const expected_binder = KeySchedule.computeFinishedVerifyData(binder_key, partial_transcript);
        _ = &partial_transcript;

        // Constant-time compare of the PSK binder HMAC (RFC 8446 §4.2.11.2).
        if (offer.binder.len != expected_binder.len or
            !crypto.timing_safe.eql([expected_binder.len]u8, offer.binder[0..expected_binder.len].*, expected_binder)) return error.BadPskBinder;

        // Binder verified — now safe to install PSK key schedule
        self.key_schedule = temp_ks;
        self.using_psk = true;
        self.session_began_s = session.began_s;
        self.zero_rtt_accepted = self.early_data_offered and self.takesEarlyData(&session, offer.obfuscated_age);
        std.log.debug("PSK resumption accepted (0-RTT {s})", .{
            if (self.zero_rtt_accepted) @as([]const u8, "accepted") else if (self.early_data_offered) "refused" else "not offered",
        });
    }

    /// Whether what a client resuming `session` sends in 0-RTT means the same
    /// here: in the session's cipher suite, for its protocol (RFC 8446
    /// §4.2.10), and with no limit lowered since (RFC 9000 §7.4.1). And only
    /// as it is sent: a ClientHello that was held back, or is a copy, tells an
    /// age for its ticket that is behind ours (RFC 8446 §8.3).
    fn takesEarlyData(self: *const Tls13Handshake, session: *const SealedSession, obfuscated_age: u32) bool {
        if (!self.config.enable_early_data) return false;
        if (self.tp_external) return false; // limits we don't know
        if (session.cipher_suite != @backingInt(self.negotiated_cipher_suite)) return false;
        if (!std.mem.eql(u8, &session.alpn, &hashAlpn(self.negotiatedAlpn()))) return false;
        for (session.limits, earlyDataLimits(&self.local_transport_params)) |then, now| {
            if (now < then) return false;
        }
        const told_ms: i64 = obfuscated_age -% session.age_add;
        const age_ms = (sys.realtimeSeconds() - session.issued_s) * std.time.ms_per_s;
        return @abs(age_ms - told_ms) <= early_data_window_ms;
    }

    // ─── Client: Parse NewSessionTicket ──────────────────────────────

    /// Keeps the ticket as `received_ticket`, unless it is of no use to us.
    fn parseNewSessionTicket(self: *Tls13Handshake, msg: []const u8) error{ DecodeError, IllegalParameter }!void {
        // lifetime(4), age_add(4), then nonce, ticket and extensions, each
        // behind its length.
        const body = msg[4..];
        if (body.len < 4 + 4 + 1) return error.DecodeError;
        const lifetime = std.mem.readInt(u32, body[0..4], .big);
        const ticket_age_add = std.mem.readInt(u32, body[4..8], .big);
        const nonce_len = body[8];
        var rest = body[9..];
        if (nonce_len > rest.len) return error.DecodeError;
        const nonce_data = rest[0..nonce_len];
        rest = rest[nonce_len..];
        if (rest.len < 2 or readLen(rest) == 0 or readLen(rest) > rest.len - 2) return error.DecodeError;
        const ticket_data = rest[2..][0..readLen(rest)];

        var early_data_size: u32 = 0;
        var exts: Extensions = try .init(rest[2 + ticket_data.len ..]);
        while (try exts.next()) |e| if (e.kind == @backingInt(tls.ExtensionType.early_data)) {
            if (e.data.len != 4) return error.DecodeError;
            early_data_size = std.mem.readInt(u32, e.data[0..4], .big);
        };

        if (lifetime == 0) return; // to be discarded at once (RFC 8446 §4.6.1)
        if (ticket_data.len > SessionTicket.max_len) return; // of no use in part

        // Derive PSK from resumption_master_secret + nonce
        // First compute resumption_master_secret if not yet done
        if (!self.key_schedule.computed_app) return;
        const full_transcript = self.transcript.current();
        self.key_schedule.deriveResumptionMasterSecret(full_transcript);

        var ticket: SessionTicket = .{ .psk = quic_crypto.hkdfExpandLabel(self.key_schedule.resumption_master_secret, "resumption", nonce_data, 32) };
        defer crypto.secureZero(u8, &ticket.psk);
        ticket.lifetime = @min(lifetime, ticket_lifetime_s);
        ticket.ticket_age_add = ticket_age_add;
        ticket.creation_time = sys.realtimeSeconds();
        ticket.max_early_data_size = early_data_size;
        ticket.quic_version = self.config.quic_version;
        ticket.cipher_suite = self.negotiated_cipher_suite;
        ticket.server_name = hashServerName(self.config.server_name orelse "");
        ticket.proof = self.server_proof;

        @memcpy(ticket.ticket[0..ticket_data.len], ticket_data);
        ticket.ticket_len = @intCast(ticket_data.len);

        const agreed = self.negotiatedAlpn();
        if (agreed.len <= ticket.alpn.len) {
            ticket.alpn_len = @intCast(agreed.len);
            @memcpy(ticket.alpn[0..agreed.len], agreed);
        } else ticket.max_early_data_size = 0; // 0-RTT has to know its protocol

        // RFC 9000 §7.4.1: remember server's transport params for 0-RTT resumption
        if (self.peer_transport_params) |peer_tp| {
            ticket.initial_max_data = peer_tp.initial_max_data;
            ticket.initial_max_stream_data_bidi_local = peer_tp.initial_max_stream_data_bidi_local;
            ticket.initial_max_stream_data_bidi_remote = peer_tp.initial_max_stream_data_bidi_remote;
            ticket.initial_max_stream_data_uni = peer_tp.initial_max_stream_data_uni;
            ticket.initial_max_streams_bidi = peer_tp.initial_max_streams_bidi;
            ticket.initial_max_streams_uni = peer_tp.initial_max_streams_uni;
            ticket.active_connection_id_limit = peer_tp.active_connection_id_limit;
        }

        self.received_ticket = ticket;
    }

    // ─── Helpers ─────────────────────────────────────────────────────

    // Try to read a complete handshake message from the input buffer.
    // Returns the full message (type + 3-byte length + body) or null.
    fn readHandshakeMsg(self: *Tls13Handshake) ?[]const u8 {
        const total_len = self.nextMsgLen() orelse return null;
        if (self.in_len - self.in_offset < total_len) return null;

        const msg = self.in_buf[self.in_offset..][0..total_len];
        self.in_offset += total_len;

        // Compact the buffer if we've consumed everything
        if (self.in_offset == self.in_len) {
            self.in_offset = 0;
            self.in_len = 0;
        }

        return msg;
    }

    fn parseEncryptedExtensions(self: *Tls13Handshake, body: []const u8) !void {
        var exts: Extensions = try .init(body);
        while (try exts.next()) |e| switch (e.kind) {
            @backingInt(tls.ExtensionType.quic_transport_parameters) => try self.recordPeerTransportParams(e.data),
            @backingInt(tls.ExtensionType.early_data) => {
                if (e.data.len != 0) return error.DecodeError;
                // Only a server that took our PSK can have taken our 0-RTT.
                if (!self.early_data_offered or !self.using_psk) return error.UnsupportedExtension;
                self.zero_rtt_accepted = true;
            },
            @backingInt(tls.ExtensionType.application_layer_protocol_negotiation) => {
                // RFC 7301 §3.1: exactly one protocol, and one we offered.
                const d = e.data;
                if (d.len < 3 or readU16(d) != d.len - 2 or @as(usize, d[2]) + 3 != d.len) return error.DecodeError;
                const proto = d[3..];
                for (self.config.alpn) |ours| {
                    if (std.mem.eql(u8, ours, proto)) break;
                } else return error.IllegalParameter;
                @memcpy(self.selected_alpn[0..proto.len], proto);
                self.selected_alpn_len = proto.len;
            },
            else => try checkAnswer(e, self.config.server_name),
        };
    }
};

// ─── Message parts ───────────────────────────────────────────────────

/// The extension block a handshake message ends in, its length first. RFC
/// 8446 §6: one that runs past the message, stops short of its end, or ends
/// inside an extension can't be parsed, which ends the handshake. So does an
/// extension that comes twice (§4.2): the ends could each go by another one.
pub const Extensions = struct {
    rest: []const u8,
    /// The types so far, by bit. All that we read are below 64; two unknown
    /// ones alike mean nothing to anyone.
    seen: u64 = 0,

    const Extension = struct { kind: u16, data: []const u8 };

    pub fn init(block: []const u8) error{DecodeError}!Extensions {
        return .{ .rest = try lengthPrefixed(block) };
    }

    pub fn next(self: *Extensions) error{ DecodeError, IllegalParameter }!?Extension {
        if (self.rest.len == 0) return null;
        if (self.rest.len < 4 or readLen(self.rest[2..]) > self.rest.len - 4) return error.DecodeError;
        const e: Extension = .{ .kind = readU16(self.rest), .data = self.rest[4..][0..readLen(self.rest[2..])] };
        self.rest = self.rest[4 + e.data.len ..];
        if (e.kind < 64) {
            const bit = @as(u64, 1) << @intCast(e.kind);
            if (self.seen & bit != 0) return error.IllegalParameter;
            self.seen |= bit;
        }
        return e;
    }
};

/// An extension in EncryptedExtensions that tells a client nothing it needs,
/// `server_name` being who it asked for.
pub fn checkAnswer(e: Extensions.Extension, server_name: ?[]const u8) error{ DecodeError, IllegalParameter, UnsupportedExtension }!void {
    switch (e.kind) {
        // RFC 6066 §3: an empty one says that the server went by the name.
        @backingInt(tls.ExtensionType.server_name) => {
            if (sniName(server_name) == null) return error.UnsupportedExtension;
            if (e.data.len != 0) return error.DecodeError;
        },
        // Which it prefers, for the next connection (RFC 8446 §4.2.7).
        @backingInt(tls.ExtensionType.supported_groups) => {},
        else => return strayExtension(e.kind),
    }
}

/// What ends the handshake over an extension with no place in a peer's
/// message (RFC 8446 §4.2): one that we send too belongs in another message,
/// and any other answers nothing we asked.
pub fn strayExtension(kind: u16) error{ IllegalParameter, UnsupportedExtension } {
    return switch (kind) {
        @backingInt(tls.ExtensionType.server_name),
        @backingInt(tls.ExtensionType.supported_groups),
        @backingInt(tls.ExtensionType.signature_algorithms),
        @backingInt(tls.ExtensionType.application_layer_protocol_negotiation),
        @backingInt(tls.ExtensionType.pre_shared_key),
        @backingInt(tls.ExtensionType.early_data),
        @backingInt(tls.ExtensionType.supported_versions),
        @backingInt(tls.ExtensionType.cookie),
        @backingInt(tls.ExtensionType.psk_key_exchange_modes),
        @backingInt(tls.ExtensionType.key_share),
        => error.IllegalParameter,
        else => error.UnsupportedExtension,
    };
}

/// PskKeyExchangeMode (RFC 8446 §4.2.9): a PSK along with a key exchange.
const psk_dhe_ke: u8 = 1;

/// A ClientHello's pre_shared_key: the first of its tickets, which is the
/// only one we look at. 0-RTT data goes by it too.
const PskOffer = struct {
    identity: []const u8,
    obfuscated_age: u32,
    binder: []const u8,
    /// How much of the ClientHello's end no binder covers.
    binders_len: usize,

    fn parse(data: []const u8) error{ DecodeError, IllegalParameter }!PskOffer {
        if (data.len < 2 or readLen(data) > data.len - 2) return error.DecodeError;
        var ids = data[2..][0..readLen(data)];
        const list = data[2 + ids.len ..];
        var binders = try lengthPrefixed(list);
        var first: ?PskOffer = null;
        while (ids.len > 0) {
            if (ids.len < 2 or readLen(ids) == 0 or readLen(ids) + 4 > ids.len - 2) return error.DecodeError;
            const identity = ids[2..][0..readLen(ids)];
            const age = std.mem.readInt(u32, ids[2 + identity.len ..][0..4], .big);
            ids = ids[2 + identity.len + 4 ..];
            // One for each, in the same order.
            if (binders.len == 0) return error.IllegalParameter;
            if (binders[0] < 32 or binders[0] > binders.len - 1) return error.DecodeError;
            const binder = binders[1..][0..binders[0]];
            binders = binders[1 + binder.len ..];
            if (first == null) first = .{ .identity = identity, .obfuscated_age = age, .binder = binder, .binders_len = list.len };
        }
        if (binders.len != 0) return error.IllegalParameter;
        return first orelse error.DecodeError;
    }
};

/// A hash of what a ClientHello has to say again when a HelloRetryRequest asks
/// for another (RFC 8446 §4.1.2), as far as a server goes by it: a filter may
/// have judged the first one. An extension unknown to us could have its own
/// reason to differ. `body` has been parsed before.
pub fn keptOnRetry(body: []const u8) error{ DecodeError, IllegalParameter }![32]u8 {
    var pos: usize = 2 + 32;
    pos += 1 + @as(usize, body[pos]); // legacy_session_id
    pos += 2 + readLen(body[pos..]); // cipher_suites
    pos += 1 + @as(usize, body[pos]); // legacy_compression_methods
    var h: Sha256 = .init(.{});
    h.update(body[0..pos]);
    for ([_]tls.ExtensionType{
        .server_name,        .supported_groups,       .signature_algorithms,      .application_layer_protocol_negotiation,
        .supported_versions, .psk_key_exchange_modes, .quic_transport_parameters,
    }) |kept| {
        var exts: Extensions = try .init(body[pos..]);
        while (try exts.next()) |e| if (e.kind == @backingInt(kept)) {
            var header: [4]u8 = undefined;
            _ = writeExtHeader(&header, 0, e.kind, e.data.len);
            h.update(&header);
            h.update(e.data);
        };
    }
    return h.finalResult();
}

/// `data` after the 2-byte length it starts with, which has to be all of it.
fn lengthPrefixed(data: []const u8) error{DecodeError}![]const u8 {
    if (data.len < 2 or readLen(data) != data.len - 2) return error.DecodeError;
    return data[2..];
}

/// A list of 2-byte values behind its length, none of which may be empty
/// (RFC 8446 §4.2.3, §4.2.7).
fn u16List(data: []const u8) error{DecodeError}![]const u8 {
    const list = try lengthPrefixed(data);
    if (list.len == 0 or list.len % 2 != 0) return error.DecodeError;
    return list;
}

fn containsU16(list: []const u8, value: u16) bool {
    var i: usize = 0;
    while (i + 2 <= list.len) : (i += 2) {
        if (readU16(list[i..]) == value) return true;
    }
    return false;
}

const tls13_version: u16 = @backingInt(tls.ProtocolVersion.tls_1_3);

/// The version a server's supported_versions chose.
fn chosenVersion(data: []const u8) error{DecodeError}!u16 {
    if (data.len != 2) return error.DecodeError;
    return readU16(data);
}

/// RFC 8446 §4.2.1: a server that names no version there speaks TLS 1.2 or
/// older, and one that names another chose what we didn't offer.
fn requireTls13(chosen: ?u16) error{ UnsupportedVersion, IllegalParameter }!void {
    const version = chosen orelse return error.UnsupportedVersion;
    if (version != tls13_version) return error.IllegalParameter;
}

// ─── Message builders ────────────────────────────────────────────────

/// All of a client's protocols together, each with its length.
const max_alpn_list = 2048;
/// DNS has names of up to 253 bytes.
const max_server_name = 255;
/// Room for a ClientHello with the most of all that varies in one, and for the
/// rest of it.
const client_hello_len = max_alpn_list + max_server_name + Tls13Handshake.max_encoded_transport_params +
    max_retry_cookie + SessionTicket.max_len + 512;

/// Refuses what a client can't ask for in a ClientHello: a server name longer
/// than any there is, a protocol that isn't 1 to 255 bytes long (RFC 7301
/// §3.1), or more than 2 KB of protocols.
pub fn checkOffer(server_name: ?[]const u8, alpn: []const []const u8) error{ InvalidServerName, InvalidAlpn }!void {
    if (server_name) |name| if (name.len > max_server_name) return error.InvalidServerName;
    var total: usize = 0;
    for (alpn) |proto| {
        if (proto.len == 0 or proto.len > 255) return error.InvalidAlpn;
        total += 1 + proto.len;
    }
    if (total > max_alpn_list) return error.InvalidAlpn;
}

/// The name a client asks for in its ClientHello, if any: an address isn't one
/// (RFC 6066 §3).
pub fn sniName(server_name: ?[]const u8) ?[]const u8 {
    const name = server_name orelse return null;
    if (name.len == 0) return null;
    return if (std.Io.net.IpAddress.parse(name, 0)) |_| null else |_| name;
}

const ClientHelloParams = struct {
    client_random: *const [32]u8,
    x25519_pub: *const [32]u8,
    p256_pub: *const [65]u8,
    /// Groups to send a key share for; X25519 and P-256 only.
    shares: []const tls.NamedGroup,
    alpn_list: []const []const u8,
    server_name: ?[]const u8,
    tp_encoded_data: []const u8,
    session_ticket: ?*const SessionTicket,
    early_data: bool = false,
    key_schedule: *const KeySchedule,
    cipher_suite_only: ?quic_crypto.CipherSuite,
    /// Second ClientHello: the HelloRetryRequest's cookie, if it had one.
    cookie: ?[]const u8 = null,
    /// Second ClientHello: the transcript before it (message_hash and the
    /// HelloRetryRequest), which its PSK binder covers too (RFC 8446
    /// 4.2.11.2).
    retry_transcript: ?*const TranscriptHash = null,
};

/// `buf` has `client_hello_len` bytes, enough for what `checkOffer` allows.
fn buildClientHello(buf: []u8, params: ClientHelloParams) ![]const u8 {
    const client_random = params.client_random;
    const alpn_list = params.alpn_list;
    const server_name = params.server_name;
    const tp_encoded_data = params.tp_encoded_data;
    const session_ticket = params.session_ticket;
    const key_schedule = params.key_schedule;
    const cipher_suite_only = params.cipher_suite_only;

    // Build the body first, then wrap with type + length
    var pos: usize = 4; // reserve space for type + 3-byte length

    // legacy_version = 0x0303
    buf[pos] = 0x03;
    buf[pos + 1] = 0x03;
    pos += 2;

    // random
    @memcpy(buf[pos..][0..32], client_random);
    pos += 32;

    // session_id (empty, but TLS 1.3 middlebox compat says 32 bytes)
    // For QUIC, we use empty session_id per RFC 9001 Section 4.1.2
    buf[pos] = 0; // session_id_len = 0
    pos += 1;

    // cipher_suites
    if (cipher_suite_only) |cs| {
        // Offer only the specified cipher suite (e.g., for chacha20 interop test)
        writeU16(buf[pos..], 2);
        pos += 2;
        writeU16(buf[pos..], @backingInt(cs));
        pos += 2;
    } else {
        // Offer both AES-128-GCM and ChaCha20-Poly1305
        writeU16(buf[pos..], 4);
        pos += 2;
        writeU16(buf[pos..], @backingInt(tls.CipherSuite.AES_128_GCM_SHA256));
        pos += 2;
        writeU16(buf[pos..], @backingInt(tls.CipherSuite.CHACHA20_POLY1305_SHA256));
        pos += 2;
    }

    // compression_methods: 1 byte length + null compression
    buf[pos] = 1;
    pos += 1;
    buf[pos] = 0;
    pos += 1;

    // Extensions
    const ext_start = pos;
    pos += 2; // extensions length placeholder

    // supported_versions extension
    pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.supported_versions), 3);
    buf[pos] = 2; // list length
    pos += 1;
    writeU16(buf[pos..], @backingInt(tls.ProtocolVersion.tls_1_3));
    pos += 2;

    // key_share extension: X25519 and/or P-256, or none to let the server pick
    const ks_at = pos;
    pos += 6; // extension header and client_shares length, filled in below
    for (params.shares) |group| {
        const key: []const u8 = switch (group) {
            .x25519 => params.x25519_pub,
            .secp256r1 => params.p256_pub,
            else => continue,
        };
        writeU16(buf[pos..], @backingInt(group));
        writeU16(buf[pos + 2 ..], @intCast(key.len));
        @memcpy(buf[pos + 4 ..][0..key.len], key);
        pos += 4 + key.len;
    }
    const shares_total: u16 = @intCast(pos - ks_at - 6);
    _ = writeExtHeader(buf, ks_at, @backingInt(tls.ExtensionType.key_share), 2 + shares_total);
    writeU16(buf[ks_at + 4 ..], shares_total);

    // signature_algorithms extension
    const sig_list_len: u16 = 2 * client_signature_schemes.len;
    pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.signature_algorithms), 2 + sig_list_len);
    writeU16(buf[pos..], sig_list_len);
    pos += 2;
    for (client_signature_schemes) |scheme| {
        writeU16(buf[pos..], @backingInt(scheme));
        pos += 2;
    }

    // supported_groups extension
    pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.supported_groups), 2 + 4);
    writeU16(buf[pos..], 4); // list length (2 groups x 2 bytes)
    pos += 2;
    writeU16(buf[pos..], @backingInt(tls.NamedGroup.x25519));
    pos += 2;
    writeU16(buf[pos..], @backingInt(tls.NamedGroup.secp256r1));
    pos += 2;

    // SNI extension
    if (server_name) |sni| {
        const sni_ext_len = 2 + 1 + 2 + sni.len; // server_name_list_len + type + host_name_len + host_name
        pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.server_name), sni_ext_len);
        const list_len: u16 = @intCast(1 + 2 + sni.len);
        writeU16(buf[pos..], list_len);
        pos += 2;
        buf[pos] = 0; // host_name type
        pos += 1;
        writeU16(buf[pos..], @intCast(sni.len));
        pos += 2;
        @memcpy(buf[pos..][0..sni.len], sni);
        pos += sni.len;
    }

    // ALPN extension
    if (alpn_list.len > 0) {
        var alpn_total: usize = 0;
        for (alpn_list) |proto| {
            alpn_total += 1 + proto.len;
        }
        pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.application_layer_protocol_negotiation), 2 + alpn_total);
        writeU16(buf[pos..], @intCast(alpn_total));
        pos += 2;
        for (alpn_list) |proto| {
            buf[pos] = @intCast(proto.len);
            pos += 1;
            @memcpy(buf[pos..][0..proto.len], proto);
            pos += proto.len;
        }
    }

    // QUIC transport parameters extension (pre-encoded)
    pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.quic_transport_parameters), tp_encoded_data.len);
    @memcpy(buf[pos..][0..tp_encoded_data.len], tp_encoded_data);
    pos += tp_encoded_data.len;

    // psk_key_exchange_modes extension (type=45) — always included so
    // servers know we support session tickets and can send NewSessionTicket.
    // modes_list_len(1) + mode(1)=0x01 (psk_dhe_ke)
    pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.psk_key_exchange_modes), 2);
    buf[pos] = 1; // modes list length
    pos += 1;
    buf[pos] = 0x01; // psk_dhe_ke
    pos += 1;

    if (params.cookie) |cookie| {
        pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.cookie), 2 + cookie.len);
        writeU16(buf[pos..], @intCast(cookie.len));
        @memcpy(buf[pos + 2 ..][0..cookie.len], cookie);
        pos += 2 + cookie.len;
    }

    // PSK extensions (must be last, per RFC 8446 §4.2.11)
    if (session_ticket) |ticket| {
        // early_data extension (RFC 8446 §4.2.10) — empty payload in ClientHello
        // Tells the server we intend to send 0-RTT data.
        if (params.early_data) {
            pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.early_data), 0);
        }

        // pre_shared_key extension (type=41) - MUST be last
        const ticket_bytes = ticket.getTicket();
        const obfuscated_age: u32 = blk: {
            const now_sec = sys.realtimeSeconds();
            // RFC 8446 4.2.11: the obfuscated age is mod 2^32, so a ticket
            // older than ~49 days wraps rather than aborting.
            const age_ms: u32 = @truncate(@as(u64, @intCast(@max(0, now_sec - ticket.creation_time))) *% 1000);
            break :blk age_ms +% ticket.ticket_age_add;
        };

        // identities: identities_len(2) + [identity_len(2) + identity + obfuscated_age(4)]
        const identities_len: u16 = @intCast(2 + ticket_bytes.len + 4);
        // binders: binders_len(2) + [binder_len(1) + binder(32)]
        const binders_len: u16 = 1 + 32;
        const psk_ext_total: u16 = 2 + identities_len + 2 + binders_len;

        pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.pre_shared_key), psk_ext_total);

        // Identities
        writeU16(buf[pos..], identities_len);
        pos += 2;
        writeU16(buf[pos..], @intCast(ticket_bytes.len));
        pos += 2;
        @memcpy(buf[pos..][0..ticket_bytes.len], ticket_bytes);
        pos += ticket_bytes.len;
        std.mem.writeInt(u32, buf[pos..][0..4], obfuscated_age, .big);
        pos += 4;

        // Binders placeholder (32 zero bytes, will be replaced)
        writeU16(buf[pos..], binders_len);
        pos += 2;
        buf[pos] = 32; // binder length
        pos += 1;
        const binder_value_offset = pos;
        @memset(buf[pos..][0..32], 0);
        pos += 32;

        // Fill in extensions length and message header BEFORE computing binder
        const ext_len: u16 = @intCast(pos - ext_start - 2);
        writeU16(buf[ext_start..], ext_len);

        const body_len: u24 = @intCast(pos - 4);
        buf[0] = @backingInt(tls.HandshakeType.client_hello);
        buf[1] = @intCast(body_len >> 16);
        buf[2] = @intCast((body_len >> 8) & 0xff);
        buf[3] = @intCast(body_len & 0xff);

        // Now compute the real binder
        // binder_key = Derive-Secret(early_secret, "res binder", Hash(""))
        const empty_hash = tls.emptyHash(Sha256);
        var binder_key = quic_crypto.hkdfExpandLabel(key_schedule.early_secret, "res binder", &empty_hash, 32);
        defer crypto.secureZero(u8, &binder_key);

        // partial_ch = everything up to and including identities (RFC 8446 §4.2.11.2)
        // Exclude: binders_len_field(2) + binder_len(1) + binder_value(32) = 35 bytes
        const partial_len = pos - 2 - binders_len;
        var partial_hasher = if (params.retry_transcript) |t| t.state else Sha256.init(.{});
        partial_hasher.update(buf[0..partial_len]);
        const partial_hash = partial_hasher.finalResult();

        const binder = KeySchedule.computeFinishedVerifyData(binder_key, partial_hash);
        @memcpy(buf[binder_value_offset..][0..32], &binder);

        return buf[0..pos];
    }

    // Fill in extensions length
    const ext_len: u16 = @intCast(pos - ext_start - 2);
    writeU16(buf[ext_start..], ext_len);

    // Fill in message header
    const body_len: u24 = @intCast(pos - 4);
    buf[0] = @backingInt(tls.HandshakeType.client_hello);
    buf[1] = @intCast(body_len >> 16);
    buf[2] = @intCast((body_len >> 8) & 0xff);
    buf[3] = @intCast(body_len & 0xff);

    return buf[0..pos];
}

fn buildServerHello(
    buf: []u8,
    server_random: *const [32]u8,
    key_share_group: tls.NamedGroup,
    key_share_data: []const u8,
    session_id_echo: []const u8,
    using_psk: bool,
    cipher_suite: quic_crypto.CipherSuite,
) ![]const u8 {
    var pos: usize = 4; // reserve for header

    // legacy_version = 0x0303
    buf[pos] = 0x03;
    buf[pos + 1] = 0x03;
    pos += 2;

    // random
    @memcpy(buf[pos..][0..32], server_random);
    pos += 32;

    // legacy_session_id_echo (RFC 8446 §4.1.3: echo the client's value)
    buf[pos] = @intCast(session_id_echo.len);
    pos += 1;
    if (session_id_echo.len > 0) {
        @memcpy(buf[pos..][0..session_id_echo.len], session_id_echo);
        pos += session_id_echo.len;
    }

    // cipher_suite (use negotiated from ClientHello)
    writeU16(buf[pos..], @backingInt(cipher_suite));
    pos += 2;

    // compression_method
    buf[pos] = 0;
    pos += 1;

    // Extensions
    const ext_start = pos;
    pos += 2; // extensions length placeholder

    // supported_versions
    pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.supported_versions), 2);
    writeU16(buf[pos..], @backingInt(tls.ProtocolVersion.tls_1_3));
    pos += 2;

    // key_share: the server's share, or in a HelloRetryRequest (no share)
    // just the group it selects
    if (key_share_data.len == 0) {
        pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.key_share), 2);
        writeU16(buf[pos..], @backingInt(key_share_group));
        pos += 2;
    } else {
        const ks_len: u16 = @intCast(2 + 2 + key_share_data.len);
        pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.key_share), ks_len);
        writeU16(buf[pos..], @backingInt(key_share_group));
        pos += 2;
        writeU16(buf[pos..], @intCast(key_share_data.len));
        pos += 2;
        @memcpy(buf[pos..][0..key_share_data.len], key_share_data);
        pos += key_share_data.len;
    }

    // pre_shared_key extension (selected_identity = 0)
    if (using_psk) {
        pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.pre_shared_key), 2);
        writeU16(buf[pos..], 0); // selected_identity = 0
        pos += 2;
    }

    // Fill in extensions length
    const ext_len: u16 = @intCast(pos - ext_start - 2);
    writeU16(buf[ext_start..], ext_len);

    // Fill in message header
    const body_len: u24 = @intCast(pos - 4);
    buf[0] = @backingInt(tls.HandshakeType.server_hello);
    buf[1] = @intCast(body_len >> 16);
    buf[2] = @intCast((body_len >> 8) & 0xff);
    buf[3] = @intCast(body_len & 0xff);

    return buf[0..pos];
}

fn buildEncryptedExtensionsFromEncoded(
    buf: []u8,
    alpn_list: []const []const u8,
    tp_encoded_data: []const u8,
    include_early_data: bool,
) ![]const u8 {
    var pos: usize = 4; // reserve for header

    // Extensions list
    const ext_list_start = pos;
    pos += 2; // extensions length placeholder

    // ALPN
    if (alpn_list.len > 0) {
        var alpn_total: usize = 0;
        for (alpn_list) |proto| {
            alpn_total += 1 + proto.len;
        }
        pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.application_layer_protocol_negotiation), 2 + alpn_total);
        writeU16(buf[pos..], @intCast(alpn_total));
        pos += 2;
        for (alpn_list) |proto| {
            buf[pos] = @intCast(proto.len);
            pos += 1;
            @memcpy(buf[pos..][0..proto.len], proto);
            pos += proto.len;
        }
    }

    // QUIC transport parameters (pre-encoded)
    pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.quic_transport_parameters), tp_encoded_data.len);
    @memcpy(buf[pos..][0..tp_encoded_data.len], tp_encoded_data);
    pos += tp_encoded_data.len;

    // early_data extension (empty payload in EE, per RFC 8446 §4.2.10)
    if (include_early_data) {
        pos = writeExtHeader(buf, pos, @backingInt(tls.ExtensionType.early_data), 0);
    }

    // Fill in extensions length
    const ext_len: u16 = @intCast(pos - ext_list_start - 2);
    writeU16(buf[ext_list_start..], ext_len);

    // Fill in message header
    const body_len: u24 = @intCast(pos - 4);
    buf[0] = @backingInt(tls.HandshakeType.encrypted_extensions);
    buf[1] = @intCast(body_len >> 16);
    buf[2] = @intCast((body_len >> 8) & 0xff);
    buf[3] = @intCast(body_len & 0xff);

    return buf[0..pos];
}

fn buildCertificate(buf: []u8, cert_chain: []const []const u8) ![]const u8 {
    var pos: usize = 4; // reserve for header

    // certificate_request_context (empty for server)
    buf[pos] = 0;
    pos += 1;

    // certificate_list length placeholder
    const cert_list_start = pos;
    pos += 3; // 3-byte length

    for (cert_chain) |cert_der| {
        // 5 = 3-byte length + 2-byte empty extensions
        if (cert_der.len + 5 > buf.len - pos) return error.CertChainTooLarge;

        // cert_data length (3 bytes)
        const cert_len: u24 = @intCast(cert_der.len);
        buf[pos] = @intCast(cert_len >> 16);
        buf[pos + 1] = @intCast((cert_len >> 8) & 0xff);
        buf[pos + 2] = @intCast(cert_len & 0xff);
        pos += 3;

        // cert_data
        @memcpy(buf[pos..][0..cert_der.len], cert_der);
        pos += cert_der.len;

        // extensions (empty)
        writeU16(buf[pos..], 0);
        pos += 2;
    }

    // Fill in certificate_list length
    const cert_list_len: u24 = @intCast(pos - cert_list_start - 3);
    buf[cert_list_start] = @intCast(cert_list_len >> 16);
    buf[cert_list_start + 1] = @intCast((cert_list_len >> 8) & 0xff);
    buf[cert_list_start + 2] = @intCast(cert_list_len & 0xff);

    // Fill in message header
    const body_len: u24 = @intCast(pos - 4);
    buf[0] = @backingInt(tls.HandshakeType.certificate);
    buf[1] = @intCast(body_len >> 16);
    buf[2] = @intCast((body_len >> 8) & 0xff);
    buf[3] = @intCast(body_len & 0xff);

    return buf[0..pos];
}

/// Signs CertificateVerify content with `scheme`, which `signatureSchemeFor`
/// picked for the key. Returns a slice of `out`.
pub fn signCertificateVerify(
    scheme: tls.SignatureScheme,
    private_key_bytes: []const u8,
    content: []const u8,
    out: *[rsa.max_signature_len]u8,
) error{InternalError}![]const u8 {
    var noise: [32]u8 = undefined;
    sys.randomBytes(&noise);
    switch (scheme) {
        .ecdsa_secp256r1_sha256 => {
            if (private_key_bytes.len != 32) return error.InternalError;
            // Ours, not std's: the same signature, with k·G off a table.
            const sig = ecdsa_p256.sign(private_key_bytes[0..32].*, content, noise) catch return error.InternalError;
            return sig.toDer(out[0..EcdsaP256Sha256.Signature.der_encoded_length_max]);
        },
        .ed25519 => {
            if (private_key_bytes.len != 32) return error.InternalError;
            const kp = Ed25519.KeyPair.generateDeterministic(private_key_bytes[0..32].*) catch return error.InternalError;
            const sig = kp.sign(content, noise) catch return error.InternalError;
            out[0..Ed25519.Signature.encoded_length].* = sig.toBytes();
            return out[0..Ed25519.Signature.encoded_length];
        },
        inline .rsa_pss_rsae_sha256, .rsa_pss_rsae_sha384, .rsa_pss_rsae_sha512 => |s| {
            const Hash = switch (s) {
                .rsa_pss_rsae_sha256 => Sha256,
                .rsa_pss_rsae_sha384 => Sha384,
                else => Sha512,
            };
            const key = rsa.PrivateKey.parsePkcs1(private_key_bytes) catch return error.InternalError;
            return key.signPss(Hash, content, out) catch return error.InternalError;
        },
        else => return error.InternalError,
    }
}

fn buildCertificateVerify(
    buf: []u8,
    transcript_hash: [32]u8,
    private_key_bytes: []const u8,
    scheme: tls.SignatureScheme,
    is_server: bool,
) ![]const u8 {
    // Build the content to sign:
    // 0x20 repeated 64 times + context_string + 0x00 + transcript_hash
    var sign_content: [64 + 33 + 1 + 32]u8 = undefined;
    @memset(sign_content[0..64], 0x20);
    const context_str = if (is_server) "TLS 1.3, server CertificateVerify" else "TLS 1.3, client CertificateVerify";
    @memcpy(sign_content[64..][0..33], context_str);
    sign_content[64 + 33] = 0x00;
    @memcpy(sign_content[64 + 34 ..][0..32], &transcript_hash);

    var sig_storage: [rsa.max_signature_len]u8 = undefined;
    const sig = try signCertificateVerify(scheme, private_key_bytes, &sign_content, &sig_storage);
    const sig_algo: u16 = @backingInt(scheme);
    const sig_len = sig.len;

    // Build message
    var pos: usize = 4; // reserve for header

    // signature_algorithm
    writeU16(buf[pos..], sig_algo);
    pos += 2;

    // signature length + signature
    writeU16(buf[pos..], @intCast(sig_len));
    pos += 2;
    @memcpy(buf[pos..][0..sig_len], sig_storage[0..sig_len]);
    pos += sig_len;

    // Fill in message header
    const body_len: u24 = @intCast(pos - 4);
    buf[0] = @backingInt(tls.HandshakeType.certificate_verify);
    buf[1] = @intCast(body_len >> 16);
    buf[2] = @intCast((body_len >> 8) & 0xff);
    buf[3] = @intCast(body_len & 0xff);

    return buf[0..pos];
}

// ─── Utility functions ───────────────────────────────────────────────

fn writeExtHeader(buf: []u8, pos: usize, ext_type: u16, ext_len: usize) usize {
    writeU16(buf[pos..], ext_type);
    writeU16(buf[pos + 2 ..], @intCast(ext_len));
    return pos + 4;
}

/// A 16-bit length, widened: adding to it as a u16 can overflow.
fn readLen(data: []const u8) usize {
    return readU16(data);
}

fn readU16(data: []const u8) u16 {
    return std.mem.readInt(u16, data[0..2], .big);
}

fn writeU16(buf: []u8, val: u16) void {
    std.mem.writeInt(u16, buf[0..2], val, .big);
}

// ─── Minimal PEM parser ──────────────────────────────────────────────

pub fn parsePemCert(pem_data: []const u8, out: []u8) ![]const u8 {
    return parsePemSection(pem_data, "CERTIFICATE", out);
}

/// Parse all PEM certificates from a PEM file containing a certificate chain.
/// Returns a slice of DER-encoded certificates using the provided allocator.
pub fn parsePemCertChain(alloc: std.mem.Allocator, pem_data: []const u8) ![][]const u8 {
    const begin_marker = "-----BEGIN CERTIFICATE-----";
    const end_marker = "-----END CERTIFICATE-----";

    // Count certificates
    var count: usize = 0;
    {
        var search: usize = 0;
        while (std.mem.indexOf(u8, pem_data[search..], begin_marker)) |idx| {
            count += 1;
            search += idx + begin_marker.len;
            search += std.mem.indexOf(u8, pem_data[search..], end_marker) orelse break;
            search += end_marker.len;
        }
    }

    if (count == 0) return error.DecodeError;

    const chain = try alloc.alloc([]const u8, count);
    var read: usize = 0;
    errdefer {
        for (chain[0..read]) |der| alloc.free(der);
        alloc.free(chain);
    }
    var search: usize = 0;
    while (read < count) : (read += 1) {
        const begin_idx = std.mem.indexOf(u8, pem_data[search..], begin_marker) orelse return error.DecodeError;
        const abs_begin = search + begin_idx + begin_marker.len;
        const end_idx = std.mem.indexOf(u8, pem_data[abs_begin..], end_marker) orelse return error.DecodeError;
        const base64_data = pem_data[abs_begin..][0..end_idx];

        // Strip whitespace and decode base64
        var clean: [8192]u8 = undefined;
        var clean_len: usize = 0;
        for (base64_data) |c| {
            if (c != '\n' and c != '\r' and c != ' ' and c != '\t') {
                if (clean_len >= clean.len) return error.DecodeError;
                clean[clean_len] = c;
                clean_len += 1;
            }
        }

        const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(clean[0..clean_len]) catch return error.DecodeError;
        const cert_buf = try alloc.alloc(u8, decoded_len);
        errdefer alloc.free(cert_buf);
        std.base64.standard.Decoder.decode(cert_buf, clean[0..clean_len]) catch return error.DecodeError;
        chain[read] = cert_buf;

        search = abs_begin + end_idx + end_marker.len;
    }

    return chain;
}

pub fn parsePemPrivateKey(pem_data: []const u8, out: []u8) ![]const u8 {
    return parsePemSection(pem_data, "EC PRIVATE KEY", out) catch
        parsePemSection(pem_data, "RSA PRIVATE KEY", out) catch
        parsePemSection(pem_data, "PRIVATE KEY", out); // PKCS#8
}

fn parsePemSection(pem_data: []const u8, comptime label: []const u8, out: []u8) ![]const u8 {
    const begin_marker = "-----BEGIN " ++ label ++ "-----";
    const end_marker = "-----END " ++ label ++ "-----";

    const begin_idx = std.mem.indexOf(u8, pem_data, begin_marker) orelse return error.DecodeError;
    const after_begin = begin_idx + begin_marker.len;
    const end_idx = std.mem.indexOf(u8, pem_data[after_begin..], end_marker) orelse return error.DecodeError;
    const base64_data = pem_data[after_begin..][0..end_idx];

    // Strip whitespace and decode base64
    var clean: [8192]u8 = undefined;
    var clean_len: usize = 0;
    for (base64_data) |c| {
        if (c != '\n' and c != '\r' and c != ' ' and c != '\t') {
            if (clean_len >= clean.len) return error.DecodeError;
            clean[clean_len] = c;
            clean_len += 1;
        }
    }

    const decoded_len = std.base64.standard.Decoder.calcSizeForSlice(clean[0..clean_len]) catch return error.DecodeError;
    if (decoded_len > out.len) return error.DecodeError;
    std.base64.standard.Decoder.decode(out[0..decoded_len], clean[0..clean_len]) catch return error.DecodeError;
    return out[0..decoded_len];
}

// Extract the 32-byte raw private key from a DER-encoded EC private key.
// RFC 5915: ECPrivateKey ::= SEQUENCE { version, privateKey, ... }
pub fn extractEcPrivateKey(der: []const u8) ![]const u8 {
    var outer_pos: usize = 0;
    const outer = try readDerValue(der, &outer_pos, 0x30);
    var pos: usize = 0;
    _ = try readDerValue(outer, &pos, 0x02); // version
    const private_key = try readDerValue(outer, &pos, 0x04);
    if (private_key.len != 32) return error.DecodeError;
    return private_key;
}

// Extract the 32-byte raw private key from a PKCS#8 DER-encoded private key.
// PKCS#8: SEQUENCE { version, AlgorithmIdentifier, OCTET STRING { ECPrivateKey } }
pub fn extractPkcs8EcPrivateKey(der: []const u8) ![]const u8 {
    var outer_pos: usize = 0;
    const outer = try readDerValue(der, &outer_pos, 0x30);
    var pos: usize = 0;
    _ = try readDerValue(outer, &pos, 0x02); // version
    _ = try readDerValue(outer, &pos, 0x30); // AlgorithmIdentifier
    return extractEcPrivateKey(try readDerValue(outer, &pos, 0x04));
}

fn readDerValue(der: []const u8, pos: *usize, expected_tag: u8) ![]const u8 {
    if (pos.* >= der.len or der[pos.*] != expected_tag) return error.DecodeError;
    pos.* += 1;
    if (pos.* >= der.len) return error.DecodeError;

    var len: usize = der[pos.*];
    pos.* += 1;
    if (len & 0x80 != 0) {
        const num = len & 0x7f;
        if (num == 0 or num > @sizeOf(usize) or pos.* + num > der.len) return error.DecodeError;
        len = 0;
        for (0..num) |i| {
            len = (len << 8) | der[pos.* + i];
        }
        pos.* += num;
    }

    if (len > der.len - pos.*) return error.DecodeError;
    const value = der[pos.*..][0..len];
    pos.* += len;
    return value;
}

// Extract the 32-byte Ed25519 seed from a PKCS#8 DER-encoded private key.
// RFC 8410: AlgorithmIdentifier OID 1.3.101.112, PrivateKey OCTET STRING.
pub fn extractEd25519PrivateKey(der: []const u8) ![]const u8 {
    var outer_pos: usize = 0;
    const outer = try readDerValue(der, &outer_pos, 0x30);

    var pos: usize = 0;
    _ = try readDerValue(outer, &pos, 0x02); // version

    const algorithm = try readDerValue(outer, &pos, 0x30);
    var algorithm_pos: usize = 0;
    const oid = try readDerValue(algorithm, &algorithm_pos, 0x06);
    if (!std.mem.eql(u8, oid, &.{ 0x2b, 0x65, 0x70 })) return error.DecodeError;
    if (algorithm_pos != algorithm.len) return error.DecodeError;

    const private_key = try readDerValue(outer, &pos, 0x04);
    if (private_key.len == 32) return private_key;

    var nested_pos: usize = 0;
    const nested = try readDerValue(private_key, &nested_pos, 0x04);
    if (nested_pos != private_key.len or nested.len != 32) return error.DecodeError;
    return nested;
}

/// An RSA private key, PKCS#1 or PKCS#8 DER, as the PKCS#1 RSAPrivateKey
/// that `ServerCertificate.private_key_bytes` takes (a slice of `der`).
/// Two-prime keys of 2048 to 4096 bits; the key signs once here to prove its
/// numbers fit together.
pub fn extractRsaPrivateKey(der: []const u8) rsa.Error![]const u8 {
    const pkcs1 = rsa.PrivateKey.pkcs1FromPkcs8(der) catch |err| switch (err) {
        error.DecodeError => der, // not PKCS#8
        else => return err,
    };
    const key = try rsa.PrivateKey.parsePkcs1(pkcs1);
    try key.check();
    return pkcs1;
}

pub const PrivateKey = struct {
    /// A slice of the DER it was extracted from.
    bytes: []const u8,
    algorithm: PrivateKeyAlgorithm,
};

/// Recognizes an EC P-256 (SEC1 or PKCS#8), Ed25519 (PKCS#8) or RSA (PKCS#1
/// or PKCS#8) private key, as `parsePemPrivateKey` decodes it.
pub fn extractPrivateKey(der: []const u8) error{ UnsupportedKey, InvalidKey }!PrivateKey {
    if (extractEcPrivateKey(der)) |k| return .{ .bytes = k, .algorithm = .ecdsa_p256_sha256 } else |_| {}
    if (extractPkcs8EcPrivateKey(der)) |k| return .{ .bytes = k, .algorithm = .ecdsa_p256_sha256 } else |_| {}
    if (extractEd25519PrivateKey(der)) |k| return .{ .bytes = k, .algorithm = .ed25519 } else |_| {}
    const k = extractRsaPrivateKey(der) catch |err| return switch (err) {
        error.InvalidKey => error.InvalidKey,
        else => error.UnsupportedKey,
    };
    return .{ .bytes = k, .algorithm = .rsa };
}

/// Whether `key` is the private half of the public key in `cert_der`, a
/// leaf certificate. A certificate whose key is of another type does not
/// match. Catches a key and certificate paired by mistake, which would
/// otherwise fail every handshake.
pub fn keyMatchesCertificate(key: PrivateKey, cert_der: []const u8) error{BadCertificate}!bool {
    if (!certificateWellFormed(cert_der)) return error.BadCertificate; // std's parser doesn't check
    const parsed = (Certificate{ .buffer = cert_der, .index = 0 }).parse() catch return error.BadCertificate;
    const pub_key = parsed.pubKey();
    switch (key.algorithm) {
        .ecdsa_p256_sha256 => {
            if (parsed.pub_key_algo != .X9_62_id_ecPublicKey or parsed.pub_key_algo.X9_62_id_ecPublicKey != .X9_62_prime256v1) return false;
            if (key.bytes.len != 32) return false;
            const cert_point = P256.fromSec1(pub_key) catch return error.BadCertificate;
            const derived = P256.basePoint.mul(key.bytes[0..32].*, .big) catch return false;
            return derived.equivalent(cert_point);
        },
        .ed25519 => {
            if (parsed.pub_key_algo != .curveEd25519 or key.bytes.len != 32) return false;
            const kp = std.crypto.sign.Ed25519.KeyPair.generateDeterministic(key.bytes[0..32].*) catch return false;
            return std.mem.eql(u8, &kp.public_key.toBytes(), pub_key);
        },
        .rsa => {
            if (parsed.pub_key_algo != .rsaEncryption) return false;
            const priv = rsa.PrivateKey.parsePkcs1(key.bytes) catch return false;
            const public = Certificate.rsa.PublicKey.parseDer(pub_key) catch return error.BadCertificate;
            return std.mem.eql(u8, trimLeadingZeros(priv.n), trimLeadingZeros(public.modulus)) and
                std.mem.eql(u8, trimLeadingZeros(priv.e), trimLeadingZeros(public.exponent));
        },
    }
}

fn trimLeadingZeros(v: []const u8) []const u8 {
    return std.mem.trimStart(u8, v, &.{0});
}

// ─── Tests ───────────────────────────────────────────────────────────

test "parsePemCert: rejects a section larger than the scratch buffer" {
    const begin = "-----BEGIN CERTIFICATE-----\n";
    const end = "\n-----END CERTIFICATE-----\n";
    var pem: [begin.len + 9000 + end.len]u8 = undefined;
    @memcpy(pem[0..begin.len], begin);
    @memset(pem[begin.len..][0..9000], 'A');
    @memcpy(pem[begin.len + 9000 ..], end);
    var out: [16384]u8 = undefined;
    try std.testing.expectError(error.DecodeError, parsePemCert(&pem, &out));
}

test "parsePemCertChain: a broken certificate frees the ones before it" {
    const one = "-----BEGIN CERTIFICATE-----\nAAAA\n-----END CERTIFICATE-----\n";
    for ([_][]const u8{
        one ++ "-----BEGIN CERTIFICATE-----\nAA*A\n-----END CERTIFICATE-----\n",
        one ++ "-----BEGIN CERTIFICATE-----\nAAA\n-----END CERTIFICATE-----\n",
        one ++ "-----BEGIN CERTIFICATE-----\nAAAA\n",
    }) |pem| try std.testing.expectError(error.DecodeError, parsePemCertChain(std.testing.allocator, pem));

    const T = struct {
        fn readAndFree(gpa: std.mem.Allocator) !void {
            const chain = try parsePemCertChain(gpa, one ++ one);
            for (chain) |der| gpa.free(der);
            gpa.free(chain);
        }
    };
    try std.testing.checkAllAllocationFailures(std.testing.allocator, T.readAndFree, .{});
}

test "a private key with a length changed or its end missing is an error, not a crash" {
    const secret: [32]u8 = @splat(0xff);
    const sec1 = [_]u8{ 0x30, 0x25, 0x02, 0x01, 0x01, 0x04, 0x20 } ++ secret;
    const pkcs8 = [_]u8{ 0x30, 0x41, 0x02, 0x01, 0x00, 0x30, 0x13 } ++
        [_]u8{ 0x06, 0x07, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x02, 0x01, 0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07 } ++
        [_]u8{ 0x04, 0x27 } ++ sec1;
    const ed25519 = [_]u8{ 0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20 } ++ secret;
    for ([_][]const u8{ &sec1, &pkcs8, &ed25519 }, 0..) |der, i| {
        errdefer std.debug.print("key {d}\n", .{i});
        try std.testing.expectEqualSlices(u8, &secret, (try extractPrivateKey(der)).bytes);
        // In memory of its own, where reading on is a crash.
        for (0..der.len) |len| {
            const copy = try std.testing.allocator.dupe(u8, der[0..len]);
            defer std.testing.allocator.free(copy);
            try std.testing.expectError(error.UnsupportedKey, extractPrivateKey(copy));
        }
        for (0..der.len - secret.len) |at| for ([_]u8{ 0x7f, 0x80, 0x81, 0x84, 0x88, 0x89, 0xff }) |b| {
            const copy = try std.testing.allocator.dupe(u8, der);
            defer std.testing.allocator.free(copy);
            copy[at] = b;
            _ = extractPrivateKey(copy) catch {};
        };
    }
}

test "TranscriptHash: basic usage" {
    var th = TranscriptHash.init();

    const msg1 = [_]u8{ 0x01, 0x00, 0x00, 0x03, 0xaa, 0xbb, 0xcc };
    th.update(&msg1);

    const h1 = th.current();
    const h2 = th.current();
    // Same snapshot should give same hash
    try std.testing.expectEqualSlices(u8, &h1, &h2);

    // After more data, hash should change
    th.update(&msg1);
    const h3 = th.current();
    try std.testing.expect(!std.mem.eql(u8, &h1, &h3));
}

test "KeySchedule: derive-secret produces known output for zeros" {
    // Verify early_secret matches the known value
    var ks = KeySchedule.init();
    const zero_key: [32]u8 = @splat(0);

    // early_secret should be HKDF-Extract(salt=0x00, IKM=0x00*32)
    const expected_early = HkdfSha256.extract(&@as([1]u8, @splat(0)), &zero_key);
    try std.testing.expectEqualSlices(u8, &expected_early, &ks.early_secret);

    // Derive handshake with a fake shared secret and transcript
    var fake_shared: [32]u8 = undefined;
    @memset(&fake_shared, 0x42);
    var fake_transcript: [32]u8 = undefined;
    @memset(&fake_transcript, 0x01);
    ks.deriveHandshakeSecrets(&fake_shared, fake_transcript);

    // Verify secrets are not all-zero (sanity check)
    try std.testing.expect(!std.mem.eql(u8, &ks.client_handshake_traffic_secret, &@as([32]u8, @splat(0))));
    try std.testing.expect(!std.mem.eql(u8, &ks.server_handshake_traffic_secret, &@as([32]u8, @splat(0))));

    // Derive app secrets
    ks.deriveAppSecrets(fake_transcript);
    try std.testing.expect(!std.mem.eql(u8, &ks.client_app_traffic_secret, &@as([32]u8, @splat(0))));
}

test "KeySchedule: finished verify_data" {
    const secret: [32]u8 = @splat(0x42);
    const transcript: [32]u8 = @splat(0x01);
    const vd = KeySchedule.computeFinishedVerifyData(secret, transcript);

    // Verify it's deterministic
    const vd2 = KeySchedule.computeFinishedVerifyData(secret, transcript);
    try std.testing.expectEqualSlices(u8, &vd, &vd2);

    // Different inputs produce different output
    const vd3 = KeySchedule.computeFinishedVerifyData(secret, @splat(0x02));
    try std.testing.expect(!std.mem.eql(u8, &vd, &vd3));
}

test "buildClientHello: produces valid message" {
    var random: [32]u8 = undefined;
    @memset(&random, 0xAA);
    var pub_key: [32]u8 = undefined;
    @memset(&pub_key, 0xBB);

    const tp = transport_params.TransportParams{
        .initial_max_data = 1048576,
        .initial_max_streams_bidi = 100,
    };

    // Pre-encode transport params
    var tp_enc_buf: [256]u8 = undefined;
    var tp_fbs = io.fixedBufferStream(&tp_enc_buf);
    try tp.encode(&tp_fbs);
    const tp_encoded = tp_fbs.buffered();

    var ks = KeySchedule.init();
    var buf: [4096]u8 = undefined;
    var p256_pub: [65]u8 = undefined;
    @memset(&p256_pub, 0xCC);
    const msg = try buildClientHello(&buf, .{
        .client_random = &random,
        .x25519_pub = &pub_key,
        .p256_pub = &p256_pub,
        .shares = &.{ .x25519, .secp256r1 },
        .alpn_list = &[_][]const u8{"h3"},
        .server_name = "example.com",
        .tp_encoded_data = tp_encoded,
        .session_ticket = null,
        .key_schedule = &ks,
        .cipher_suite_only = null,
    });

    // Check message type
    try std.testing.expectEqual(@as(u8, @backingInt(tls.HandshakeType.client_hello)), msg[0]);

    // Check length consistency
    const body_len = (@as(usize, msg[1]) << 16) | (@as(usize, msg[2]) << 8) | @as(usize, msg[3]);
    try std.testing.expectEqual(msg.len - 4, body_len);

    // Check legacy_version
    try std.testing.expectEqual(@as(u8, 0x03), msg[4]);
    try std.testing.expectEqual(@as(u8, 0x03), msg[5]);
}

test "buildServerHello: produces valid message" {
    var random: [32]u8 = undefined;
    @memset(&random, 0xCC);
    var pub_key: [32]u8 = undefined;
    @memset(&pub_key, 0xDD);
    var client_random: [32]u8 = undefined;
    @memset(&client_random, 0xAA);

    var buf: [512]u8 = undefined;
    const msg = try buildServerHello(&buf, &random, .x25519, &pub_key, &client_random, false, .aes_128_gcm_sha256);

    try std.testing.expectEqual(@as(u8, @backingInt(tls.HandshakeType.server_hello)), msg[0]);
    const body_len = (@as(usize, msg[1]) << 16) | (@as(usize, msg[2]) << 8) | @as(usize, msg[3]);
    try std.testing.expectEqual(msg.len - 4, body_len);
}

test "loopback handshake: client and server complete" {
    // Generate an ECDSA P-256 key pair for the server
    const server_key_pair = EcdsaP256Sha256.KeyPair.generate(std.testing.io);
    const secret_key_bytes = server_key_pair.secret_key.toBytes();

    // Create a dummy self-signed certificate (just the public key info, not a real X.509)
    // For our handshake test we just need any DER bytes in the certificate chain
    const pub_key_bytes = server_key_pair.public_key.toUncompressedSec1();
    const fake_cert = pub_key_bytes;

    const server_config = TlsConfig{
        .cert_chain_der = &[_][]const u8{&fake_cert},
        .private_key_bytes = &secret_key_bytes,
        .alpn = &[_][]const u8{"h3"},
    };

    const client_config = TlsConfig{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .skip_cert_verify = true, // against a self-signed test server
        .server_name = "localhost",
    };

    const server_tp = transport_params.TransportParams{
        .initial_max_data = 1048576,
        .initial_max_streams_bidi = 100,
    };
    const client_tp = transport_params.TransportParams{
        .initial_max_data = 1048576,
        .initial_max_streams_bidi = 100,
    };

    var server = Tls13Handshake.initServer(server_config, server_tp);
    var client = Tls13Handshake.initClient(client_config, client_tp);
    try driveLoopback(&client, &server);

    // Verify both sides derived the same application secrets
    try std.testing.expectEqualSlices(
        u8,
        &client.key_schedule.client_app_traffic_secret,
        &server.key_schedule.client_app_traffic_secret,
    );
    try std.testing.expectEqualSlices(
        u8,
        &client.key_schedule.server_app_traffic_secret,
        &server.key_schedule.server_app_traffic_secret,
    );
}

test "loopback handshake: the server answers with the one ALPN it chose" {
    const server_key_pair = EcdsaP256Sha256.KeyPair.generate(std.testing.io);
    const secret_key_bytes = server_key_pair.secret_key.toBytes();
    const fake_cert = server_key_pair.public_key.toUncompressedSec1();
    const tp = transport_params.TransportParams{ .initial_max_data = 1048576 };

    // Echoing the whole list made quic-go fail the handshake with decode_error.
    var server = Tls13Handshake.initServer(.{
        .cert_chain_der = &[_][]const u8{&fake_cert},
        .private_key_bytes = &secret_key_bytes,
        .alpn = &[_][]const u8{ "h3", "moqt-18", "moqt-17" },
    }, tp);
    var client = Tls13Handshake.initClient(.{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{ "moqt-17", "moqt-18" },
        .skip_cert_verify = true, // against a self-signed test server
        .server_name = "localhost",
    }, tp);
    try driveLoopback(&client, &server);
    // The client's order wins; both sides must agree on it.
    try std.testing.expectEqualStrings("moqt-17", server.negotiatedAlpn());
    try std.testing.expectEqualStrings("moqt-17", client.negotiatedAlpn());
}

fn driveLoopback(client: *Tls13Handshake, server: *Tls13Handshake) !void {
    var client_done = false;
    var server_done = false;
    var iterations: usize = 0;

    while ((!client_done or !server_done) and iterations < 100) {
        iterations += 1;

        // Step client
        if (!client_done) {
            const action = try client.step();
            switch (action) {
                .send_data => |sd| {
                    if (sd.level == .initial) {
                        server.provideData(sd.data);
                    } else {
                        server.provideData(sd.data);
                    }
                },
                .install_keys => {},
                .wait_for_data => {},
                .complete => client_done = true,
                ._continue => {},
            }
        }

        // Step server
        if (!server_done) {
            const action = try server.step();
            switch (action) {
                .send_data => |sd| {
                    _ = sd;
                    // Server sends at initial level (ServerHello) and handshake level
                    // Route to client input
                    client.provideData(server.out_buf[0..server.out_len]);
                },
                .install_keys => {},
                .wait_for_data => {},
                .complete => server_done = true,
                ._continue => {},
            }
        }
    }

    try std.testing.expect(client_done);
    try std.testing.expect(server_done);
    try std.testing.expect(client.isComplete());
    try std.testing.expect(server.isComplete());
}

// PSK binder computation test
test "PSK binder computation: deterministic and correct" {
    const psk: [32]u8 = @splat(0x42);
    var ks = KeySchedule.initWithPsk(psk);

    // early_secret should differ from zero-PSK init
    var ks_zero = KeySchedule.init();
    try std.testing.expect(!std.mem.eql(u8, &ks.early_secret, &ks_zero.early_secret));
    _ = &ks_zero;

    // binder_key = Derive-Secret(early_secret, "res binder", Hash(""))
    const empty_hash = tls.emptyHash(Sha256);
    const binder_key = quic_crypto.hkdfExpandLabel(ks.early_secret, "res binder", &empty_hash, 32);

    // Compute binder for a fake partial transcript
    const fake_transcript: [32]u8 = @splat(0x01);
    const binder = KeySchedule.computeFinishedVerifyData(binder_key, fake_transcript);

    // Deterministic
    const binder2 = KeySchedule.computeFinishedVerifyData(binder_key, fake_transcript);
    try std.testing.expectEqualSlices(u8, &binder, &binder2);

    // Different transcript produces different binder
    const binder3 = KeySchedule.computeFinishedVerifyData(binder_key, @splat(0x02));
    try std.testing.expect(!std.mem.eql(u8, &binder, &binder3));
}

// Early key derivation test
test "early key derivation: client_early_traffic_secret from PSK" {
    const psk: [32]u8 = @splat(0xAA);
    var ks = KeySchedule.initWithPsk(psk);

    const transcript: [32]u8 = @splat(0xBB);
    ks.deriveEarlyDataSecret(transcript);

    // Should produce a non-zero secret
    try std.testing.expect(!std.mem.eql(u8, &ks.client_early_traffic_secret, &@as([32]u8, @splat(0))));

    // Derive QUIC keys from early traffic secret
    const keys = KeySchedule.deriveQuicKeys(ks.client_early_traffic_secret);
    try std.testing.expect(!std.mem.eql(u8, &keys.key, &@as([16]u8, @splat(0))));
    try std.testing.expect(!std.mem.eql(u8, &keys.iv, &@as([12]u8, @splat(0))));
}

// Loopback PSK resumption test: full handshake → ticket → PSK handshake
test "loopback PSK resumption: two handshakes with session ticket" {

    // Generate server key pair
    const server_key_pair = EcdsaP256Sha256.KeyPair.generate(std.testing.io);
    const secret_key_bytes = server_key_pair.secret_key.toBytes();
    const pub_key_bytes = server_key_pair.public_key.toUncompressedSec1();
    const fake_cert = pub_key_bytes;

    // Generate ticket key for server
    var ticket_key: [16]u8 = undefined;
    sys.randomBytes(&ticket_key);

    const server_config = TlsConfig{
        .cert_chain_der = &[_][]const u8{&fake_cert},
        .private_key_bytes = &secret_key_bytes,
        .alpn = &[_][]const u8{"h3"},
        .ticket_key = ticket_key,
        .enable_early_data = true,
    };

    const client_config = TlsConfig{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .skip_cert_verify = true, // against a self-signed test server
        .server_name = "localhost",
    };

    const tp = transport_params.TransportParams{
        .initial_max_data = 1048576,
        .initial_max_streams_bidi = 100,
    };

    // ─── First handshake: full (no PSK) ─────────────
    var server1 = Tls13Handshake.initServer(server_config, tp);
    var client1 = Tls13Handshake.initClient(client_config, tp);

    var client_done = false;
    var server_done = false;
    var iterations: usize = 0;

    while ((!client_done or !server_done) and iterations < 100) {
        iterations += 1;

        if (!client_done) {
            const action = try client1.step();
            switch (action) {
                .send_data => |sd| {
                    _ = sd;
                    server1.provideData(client1.out_buf[0..client1.out_len]);
                },
                .install_keys => {},
                .wait_for_data => {},
                .complete => client_done = true,
                ._continue => {},
            }
        }

        if (!server_done) {
            const action = try server1.step();
            switch (action) {
                .send_data => |sd| {
                    _ = sd;
                    // Feed server output to client (including post-handshake NST)
                    client1.provideData(server1.out_buf[0..server1.out_len]);
                },
                .install_keys => {},
                .wait_for_data => {},
                .complete => server_done = true,
                ._continue => {},
            }
        }
    }

    try std.testing.expect(client_done);
    try std.testing.expect(server_done);

    // Step client a few more times to process post-handshake messages (NST)
    var post_hs: usize = 0;
    while (post_hs < 10) : (post_hs += 1) {
        const action = try client1.step();
        switch (action) {
            .complete => break,
            ._continue => continue,
            else => break,
        }
    }

    // Client should have received a session ticket
    try std.testing.expect(client1.received_ticket != null);
    const ticket = client1.received_ticket.?;
    try std.testing.expect(ticket.ticket_len > 0);
    try std.testing.expect(ticket.lifetime > 0);

    // ─── Second handshake: PSK resumption ─────────────
    var psk_client_config = client_config;
    psk_client_config.session_ticket = &ticket;
    psk_client_config.enable_early_data = true;

    var server2 = Tls13Handshake.initServer(server_config, tp);
    var client2 = Tls13Handshake.initClient(psk_client_config, tp);

    client_done = false;
    server_done = false;
    iterations = 0;
    var client_got_early_keys = false;
    var server_got_early_keys = false;
    var server_used_psk = false;

    while ((!client_done or !server_done) and iterations < 100) {
        iterations += 1;

        if (!client_done) {
            const action = try client2.step();
            switch (action) {
                .send_data => |sd| {
                    _ = sd;
                    server2.provideData(client2.out_buf[0..client2.out_len]);
                },
                .install_keys => |ik| {
                    if (ik.level == .early_data) client_got_early_keys = true;
                },
                .wait_for_data => {},
                .complete => client_done = true,
                ._continue => {},
            }
        }

        if (!server_done) {
            const action = try server2.step();
            switch (action) {
                .send_data => |sd| {
                    _ = sd;
                    client2.provideData(server2.out_buf[0..server2.out_len]);
                },
                .install_keys => |ik| {
                    if (ik.level == .early_data) server_got_early_keys = true;
                },
                .wait_for_data => {},
                .complete => server_done = true,
                ._continue => {},
            }
        }
    }

    try std.testing.expect(client_done);
    try std.testing.expect(server_done);

    // Verify PSK was used (server skipped cert)
    server_used_psk = server2.using_psk;
    try std.testing.expect(server_used_psk);
    try std.testing.expect(client2.using_psk);

    // Early keys should have been installed on both sides
    try std.testing.expect(client_got_early_keys);
    try std.testing.expect(server_got_early_keys);

    // Both sides should have matching app secrets
    try std.testing.expectEqualSlices(
        u8,
        &client2.key_schedule.client_app_traffic_secret,
        &server2.key_schedule.client_app_traffic_secret,
    );
    try std.testing.expectEqualSlices(
        u8,
        &client2.key_schedule.server_app_traffic_secret,
        &server2.key_schedule.server_app_traffic_secret,
    );
}

/// A ticket that no server gave, good for any client of "localhost".
fn madeUpTicket(len: u16) SessionTicket {
    const now = sys.realtimeSeconds();
    return .{
        .psk = @splat(1),
        .ticket = @splat(0xAA),
        .ticket_len = len,
        .creation_time = now,
        .lifetime = 3600,
        .server_name = hashServerName("localhost"),
        .proof = .{ .chain_verified = true, .until = now + 3600 },
    };
}

test "server: a PSK identity longer than any ticket we issue falls back to a full handshake" {
    const server_key_pair = EcdsaP256Sha256.KeyPair.generate(std.testing.io);
    const secret_key_bytes = server_key_pair.secret_key.toBytes();
    const fake_cert = server_key_pair.public_key.toUncompressedSec1();
    const tp = transport_params.TransportParams{};

    const ticket = madeUpTicket(SessionTicket.max_len);
    var client = Tls13Handshake.initClient(.{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .server_name = "localhost",
        .session_ticket = &ticket,
    }, tp);
    var server = Tls13Handshake.initServer(.{
        .cert_chain_der = &[_][]const u8{&fake_cert},
        .private_key_bytes = &secret_key_bytes,
        .alpn = &[_][]const u8{"h3"},
        .ticket_key = @splat(7),
    }, tp);

    _ = try client.step();
    const hello = client.out_buf[0..client.out_len];
    try std.testing.expect(helloExtension(hello, .pre_shared_key, false) != null);
    server.provideData(hello);
    _ = try server.step();
    try std.testing.expect(!server.using_psk);
}

test "handshake data there is no room for ends the handshake" {
    const room = limits.tls_handshake_in;
    const config: TlsConfig = .{ .cert_chain_der = &.{}, .private_key_bytes = &.{}, .alpn = &.{"h3"} };
    const chunk: [1200]u8 = @splat(0);

    // A message as long as the buffer is read; what it says is another matter.
    var server = Tls13Handshake.initServer(config, .{});
    server.provideData(&.{ 1, 0, (room - 4) >> 8, (room - 4) & 0xff });
    var sent: usize = 4;
    while (sent < room) {
        try std.testing.expectEqual(.wait_for_data, try server.step());
        const n = @min(chunk.len, room - sent);
        server.provideData(chunk[0..n]);
        sent += n;
    }
    try std.testing.expectError(error.DecodeError, server.step());

    // One byte longer, it never can be.
    var longer = Tls13Handshake.initServer(config, .{});
    longer.provideData(&.{ 1, 0, (room - 3) >> 8, (room - 3) & 0xff });
    try std.testing.expectError(error.CryptoBufferExceeded, longer.step());

    // Many messages at once: the ones that didn't fit were lost.
    var many = try connectedClient();
    var buf: [256]u8 = undefined;
    const nst = testNewSessionTicket(&buf, 60, 200);
    for (0..room / nst.len + 1) |_| many.provideData(nst);
    try std.testing.expectError(error.CryptoBufferExceeded, many.step());
}

test "server: a ClientHello that ends inside its session ID is a DecodeError" {
    var ch: [4 + 35]u8 = @splat(0);
    ch[0..6].* = .{ 1, 0, 0, 35, 3, 3 };
    ch[38] = 32; // the session ID's length, and the last byte there is
    var server = Tls13Handshake.initServer(.{ .cert_chain_der = &.{}, .private_key_bytes = &.{}, .alpn = &.{"h3"} }, .{});
    server.provideData(&ch);
    try std.testing.expectError(error.DecodeError, server.step());
}

test "server: a ClientHello whose lengths don't add up is a DecodeError" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    var buf: [2048]u8 = undefined;
    const ch = try testClientHello(&buf, test_client_config);
    var server: Tls13Handshake = undefined;
    _ = try testServerAnswer(&server, &certs, ch); // as it is, it is taken

    var out: [2048]u8 = undefined;
    var way: usize = 0;
    while (misfitExtensions(&out, ch, helloExtensionBlock(ch, false), way)) |bad| : (way += 1) {
        errdefer std.debug.print("way {d}\n", .{way});
        try std.testing.expectError(error.DecodeError, testServerAnswer(&server, &certs, bad));
    }

    // The lists in its extensions, and the key in its key share.
    const share = helloExtension(ch, .key_share, false).?;
    for ([_]usize{
        share,
        share + 2 + 2,
        helloExtension(ch, .supported_groups, false).?,
        helloExtension(ch, .signature_algorithms, false).?,
    }) |at| {
        const len = readU16(ch[at..]);
        for ([_]u16{ 0, len - 1, len + 1, 0xffff }) |wrong| {
            errdefer std.debug.print("{d} instead of {d} at {d}\n", .{ wrong, len, at });
            writeU16(ch[at..], wrong);
            try std.testing.expectError(error.DecodeError, testServerAnswer(&server, &certs, ch));
        }
        writeU16(ch[at..], len);
    }

    // Two and a half cipher suites.
    const suites = 4 + 2 + 32 + 1;
    @memcpy(out[0..ch.len], ch);
    @memmove(out[suites + 7 ..][0 .. ch.len - suites - 6], ch[suites + 6 ..]);
    writeU16(out[suites..], 5);
    std.mem.writeInt(u24, out[1..4], @intCast(ch.len + 1 - 4), .big);
    try std.testing.expectError(error.DecodeError, testServerAnswer(&server, &certs, out[0 .. ch.len + 1]));
}

test "client: a ServerHello, HelloRetryRequest or EncryptedExtensions whose lengths don't add up is a DecodeError" {
    var sh_buf: [256]u8 = undefined;
    var hrr_buf: [256]u8 = undefined;
    var ee_buf: [256]u8 = undefined;
    const sh = testServerHello(&sh_buf, &.{}, null);
    const hrr = try buildServerHello(&hrr_buf, &tls.hello_retry_request_sequence, .x25519, &.{}, "", false, .aes_128_gcm_sha256);
    const ee = try buildEncryptedExtensionsFromEncoded(&ee_buf, &.{"h3"}, &.{ 0x04, 0x01, 0x00 }, false);
    const T = struct {
        msg: []const u8,
        block: usize,
        shares: []const tls.NamedGroup = &.{.x25519},
        state: HandshakeState = .client_wait_server_hello,

        fn answer(t: @This(), msg: []const u8) !Action {
            var config = test_client_config;
            config.key_share_groups = t.shares;
            var client = Tls13Handshake.initClient(config, .{});
            _ = try client.step();
            client.state = t.state;
            client.provideData(msg);
            return client.step();
        }
    };
    for ([_]T{
        .{ .msg = sh, .block = helloExtensionBlock(sh, true) },
        .{ .msg = hrr, .block = helloExtensionBlock(hrr, true), .shares = &.{} },
        .{ .msg = ee, .block = 4, .state = .client_wait_encrypted_extensions },
    }, 0..) |t, i| {
        _ = try t.answer(t.msg);
        var out: [256]u8 = undefined;
        var way: usize = 0;
        while (misfitExtensions(&out, t.msg, t.block, way)) |bad| : (way += 1) {
            errdefer std.debug.print("message {d}, way {d}\n", .{ i, way });
            try std.testing.expectError(error.DecodeError, t.answer(bad));
        }
    }

    // The key in the ServerHello's key share.
    var out: [256]u8 = undefined;
    @memcpy(out[0..sh.len], sh);
    const key_len = helloExtension(sh, .key_share, true).? + 2;
    for ([_]u16{ 31, 33, 0xffff }) |wrong| {
        writeU16(out[key_len..], wrong);
        const t: T = .{ .msg = sh, .block = 0 };
        try std.testing.expectError(error.DecodeError, t.answer(out[0..sh.len]));
    }
}

test "an extension that comes twice in a hello or EncryptedExtensions is an IllegalParameter" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    var ch_buf: [2048]u8 = undefined;
    var sh_buf: [256]u8 = undefined;
    var hrr_buf: [256]u8 = undefined;
    var ee_buf: [256]u8 = undefined;
    const ch = try testClientHello(&ch_buf, test_client_config);
    const sh = testServerHello(&sh_buf, &.{}, null);
    const hrr = try buildServerHello(&hrr_buf, &tls.hello_retry_request_sequence, .x25519, &.{}, "", false, .aes_128_gcm_sha256);
    const ee = try buildEncryptedExtensionsFromEncoded(&ee_buf, &.{"h3"}, &.{ 0x04, 0x01, 0x00 }, false);
    for ([_]struct { []const u8, usize }{
        .{ ch, helloExtensionBlock(ch, false) },
        .{ sh, helloExtensionBlock(sh, true) },
        .{ hrr, helloExtensionBlock(hrr, true) },
        .{ ee, 4 },
    }, 0..) |m, i| {
        const msg, const block = m;
        // Each of its extensions again, after the last.
        var at = block + 2;
        while (at < msg.len) {
            const again = msg[at..][0 .. 4 + readLen(msg[at + 2 ..])];
            at += again.len;
            errdefer std.debug.print("message {d}, extension {d}\n", .{ i, readU16(again) });
            var out: [2048]u8 = undefined;
            @memcpy(out[0..msg.len], msg);
            @memcpy(out[msg.len..][0..again.len], again);
            const len = msg.len + again.len;
            writeU16(out[block..], @intCast(len - block - 2));
            std.mem.writeInt(u24, out[1..4], @intCast(len - 4), .big);

            if (i == 0) {
                var server: Tls13Handshake = undefined;
                try std.testing.expectError(error.IllegalParameter, testServerAnswer(&server, &certs, out[0..len]));
                continue;
            }
            var config = test_client_config;
            if (i == 2) config.key_share_groups = &.{};
            var client = Tls13Handshake.initClient(config, .{});
            _ = try client.step();
            if (i == 3) client.state = .client_wait_encrypted_extensions;
            client.provideData(out[0..len]);
            try std.testing.expectError(error.IllegalParameter, client.step());
        }
    }
}

test "server: a ClientHello that doesn't offer TLS 1.3 is refused" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    var buf: [2048]u8 = undefined;
    const ch = try testClientHello(&buf, test_client_config);
    var out: [2048]u8 = undefined;
    var server: Tls13Handshake = undefined;
    const T = struct { versions: ?[]const u8, err: ?anyerror = null };
    for ([_]T{
        .{ .versions = "\x02\x03\x04" },
        .{ .versions = "\x06\x7a\x7a\x03\x04\x03\x03" }, // after GREASE, and before TLS 1.2
        .{ .versions = null, .err = error.UnsupportedVersion }, // TLS 1.2 or older
        .{ .versions = "\x04\x7a\x7a\x03\x03", .err = error.UnsupportedVersion },
        .{ .versions = "", .err = error.DecodeError },
        .{ .versions = "\x00", .err = error.DecodeError },
        .{ .versions = "\x03\x03\x04\x03", .err = error.DecodeError },
        .{ .versions = "\x03\x03\x04", .err = error.DecodeError },
        .{ .versions = "\x02\x03\x04\x03", .err = error.DecodeError },
    }, 0..) |t, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        const r = testServerAnswer(&server, &certs, withExtension(&out, ch, .supported_versions, false, t.versions));
        if (t.err) |err| try std.testing.expectError(err, r) else _ = try r;
    }
}

test "client: a ServerHello or HelloRetryRequest that doesn't choose TLS 1.3 is refused" {
    var sh_buf: [256]u8 = undefined;
    var hrr_buf: [256]u8 = undefined;
    const T = struct { version: ?[]const u8, err: ?anyerror = null };
    for ([_][]const u8{
        testServerHello(&sh_buf, &.{}, null),
        try buildServerHello(&hrr_buf, &tls.hello_retry_request_sequence, .x25519, &.{}, "", false, .aes_128_gcm_sha256),
    }, 0..) |msg, i| for ([_]T{
        .{ .version = "\x03\x04" },
        .{ .version = null, .err = error.UnsupportedVersion }, // TLS 1.2 or older
        .{ .version = "\x03\x03", .err = error.IllegalParameter },
        .{ .version = "\x7f\x1d", .err = error.IllegalParameter },
        .{ .version = "\x03", .err = error.DecodeError },
        .{ .version = "\x03\x04\x03", .err = error.DecodeError },
    }, 0..) |t, k| {
        errdefer std.debug.print("message {d}, case {d}\n", .{ i, k });
        var config = test_client_config;
        if (i == 1) config.key_share_groups = &.{};
        var client = Tls13Handshake.initClient(config, .{});
        _ = try client.step();
        var out: [256]u8 = undefined;
        client.provideData(withExtension(&out, msg, .supported_versions, true, t.version));
        if (t.err) |err| try std.testing.expectError(err, client.step()) else _ = try client.step();
    };
}

test "server: a ClientHello with any compression but null is refused" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    var buf: [2048]u8 = undefined;
    const ch = try testClientHello(&buf, test_client_config);
    const at = helloExtensionBlock(ch, false) - 2;
    try std.testing.expectEqualSlices(u8, &.{ 1, 0 }, ch[at..][0..2]);
    const T = struct { methods: []const u8, err: ?anyerror = null };
    for ([_]T{
        .{ .methods = "\x01\x00" },
        .{ .methods = "\x01\x01", .err = error.IllegalParameter }, // DEFLATE
        .{ .methods = "\x02\x00\x01", .err = error.IllegalParameter },
        .{ .methods = "\x02\x01\x00", .err = error.IllegalParameter },
        .{ .methods = "\x00", .err = error.DecodeError },
    }, 0..) |t, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var out: [2048]u8 = undefined;
        const len = ch.len - 2 + t.methods.len;
        @memcpy(out[0..at], ch[0..at]);
        @memcpy(out[at..][0..t.methods.len], t.methods);
        @memcpy(out[at + t.methods.len .. len], ch[at + 2 ..]);
        std.mem.writeInt(u24, out[1..4], @intCast(len - 4), .big);
        var server: Tls13Handshake = undefined;
        const r = testServerAnswer(&server, &certs, out[0..len]);
        if (t.err) |err| try std.testing.expectError(err, r) else _ = try r;
    }
}

test "client: a session ID it never sent, or compression, in a ServerHello or HelloRetryRequest is refused" {
    var sh_buf: [256]u8 = undefined;
    var hrr_buf: [256]u8 = undefined;
    for ([_][]const u8{
        testServerHello(&sh_buf, &.{}, null),
        try buildServerHello(&hrr_buf, &tls.hello_retry_request_sequence, .x25519, &.{}, "", false, .aes_128_gcm_sha256),
    }, 0..) |msg, i| {
        errdefer std.debug.print("message {d}\n", .{i});
        const session_id = 4 + 2 + 32;
        var echoed: [256]u8 = undefined; // one byte of a session ID
        @memcpy(echoed[0 .. session_id + 1], msg[0 .. session_id + 1]);
        echoed[session_id] = 1;
        echoed[session_id + 1] = 0xaa;
        @memcpy(echoed[session_id + 2 .. msg.len + 1], msg[session_id + 1 ..]);
        std.mem.writeInt(u24, echoed[1..4], @intCast(msg.len + 1 - 4), .big);
        var compressed: [256]u8 = undefined;
        @memcpy(compressed[0..msg.len], msg);
        compressed[helloExtensionBlock(msg, true) - 1] = 1;
        for ([_][]const u8{ echoed[0 .. msg.len + 1], compressed[0..msg.len] }) |bad| {
            var config = test_client_config;
            if (i == 1) config.key_share_groups = &.{};
            var client = Tls13Handshake.initClient(config, .{});
            _ = try client.step();
            client.provideData(bad);
            try std.testing.expectError(error.IllegalParameter, client.step());
        }
    }
}

test "client: a CertificateVerify longer than its signature is a DecodeError" {
    var client = Tls13Handshake.initClient(test_client_config, .{});
    client.config.skip_cert_verify = false;
    client.state = .client_wait_certificate_verify;
    client.leaf_pub_key_len = 65;
    client.leaf_pub_key_algo = .X9_62_id_ecPublicKey;
    client.provideData(&.{ 0x0f, 0x00, 0x00, 0x07, 0x04, 0x03, 0x00, 0x02, 0x30, 0x00, 0x00 });
    try std.testing.expectError(error.DecodeError, client.step());
}

test "server: an ALPN list that is not as long as its extension is a DecodeError" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    var buf: [4096]u8 = undefined;
    const ch = try testClientHello(&buf, test_client_config);
    const at = helloExtension(ch, .application_layer_protocol_negotiation, false).?;
    var server: Tls13Handshake = undefined;
    for ([_]u16{ 0, 2, 4, 0xfffe, 0xffff }) |list_len| { // "h3" takes 3
        writeU16(ch[at..], list_len);
        try std.testing.expectError(error.DecodeError, testServerAnswer(&server, &certs, ch));
    }
}

test "server: a PSK offer that isn't as it has to be ends the handshake, whether or not we take tickets" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    var server_config: TlsConfig = .{
        .cert_chain_der = ec.cert_chain_der,
        .private_key_bytes = ec.private_key_bytes,
        .private_key_algorithm = ec.private_key_algorithm,
        .alpn = &.{"h3"},
        .ticket_key = @splat(7),
    };
    const ticket = try issueTicket(server_config);
    var client_config = test_client_config;
    client_config.session_ticket = &ticket;
    var buf: [2048]u8 = undefined;
    const ch = try testClientHello(&buf, client_config);
    const at = helloExtension(ch, .pre_shared_key, false).?;
    const offer = ch[at..]; // identities, then binders
    const ids = try lengthPrefixed(offer[0 .. 2 + readLen(offer)]);
    const binders = offer[2 + ids.len ..];

    const Way = enum { whole, bad_binder, long_binder, not_last, no_modes, empty_modes, psk_ke, ids_overrun, id_overrun, short_binders, no_binders, short_binder, one_binder_for_two };
    for (std.enums.values(Way)) |way| for ([_]?[16]u8{ @splat(7), null }) |ticket_key| {
        errdefer std.debug.print("{t}, tickets {}\n", .{ way, ticket_key != null });
        var out: [2048]u8 = undefined;
        var other: [512]u8 = undefined;
        var w: std.Io.Writer = .fixed(&other);
        @memcpy(out[0..ch.len], ch);
        var msg: []const u8 = out[0..ch.len];
        var err: ?anyerror = error.DecodeError;
        switch (way) {
            .whole => err = null,
            .bad_binder, .long_binder => {
                if (way == .bad_binder) {
                    out[ch.len - 1] ^= 1;
                } else {
                    try w.writeAll(offer[0 .. 2 + ids.len]);
                    try w.writeAll(&(.{ 0, 34, 33 } ++ @as([33]u8, @splat(1))));
                    msg = withExtension(&out, ch, .pre_shared_key, false, w.buffered());
                }
                // Whose ticket it is, only the one who opens it can tell.
                err = if (ticket_key != null) error.BadPskBinder else null;
            },
            .not_last => {
                out[ch.len..][0..4].* = .{ 0x7a, 0x7a, 0, 0 };
                const block = helloExtensionBlock(ch, false);
                writeU16(out[block..], readU16(ch[block..]) + 4);
                std.mem.writeInt(u24, out[1..4], @intCast(ch.len + 4 - 4), .big);
                msg = out[0 .. ch.len + 4];
                err = error.IllegalParameter;
            },
            .no_modes => {
                msg = withExtension(&out, ch, .psk_key_exchange_modes, false, null);
                err = error.MissingExtension;
            },
            .empty_modes => msg = withExtension(&out, ch, .psk_key_exchange_modes, false, "\x00"),
            .psk_ke => { // resumption without a key exchange, which we don't do
                msg = withExtension(&out, ch, .psk_key_exchange_modes, false, "\x01\x00");
                err = null;
            },
            .ids_overrun => writeU16(out[at..], 0xffff),
            .id_overrun => writeU16(out[at + 2 ..], readU16(ids) + 1),
            .short_binders => writeU16(out[at + 2 + ids.len ..], readU16(binders) - 1),
            .no_binders => msg = withExtension(&out, ch, .pre_shared_key, false, offer[0 .. 2 + ids.len]),
            .short_binder => {
                try w.writeAll(offer[0 .. 2 + ids.len]);
                try w.writeAll(&(.{ 0, 32, 31 } ++ @as([31]u8, @splat(1))));
                msg = withExtension(&out, ch, .pre_shared_key, false, w.buffered());
            },
            .one_binder_for_two => {
                try w.writeInt(u16, @intCast(2 * ids.len), .big);
                try w.writeAll(ids);
                try w.writeAll(ids);
                try w.writeAll(binders);
                msg = withExtension(&out, ch, .pre_shared_key, false, w.buffered());
                err = error.IllegalParameter;
            },
        }
        server_config.ticket_key = ticket_key;
        var server = Tls13Handshake.initServer(server_config, .{});
        server.provideData(msg);
        if (err) |e| {
            try std.testing.expectError(e, server.step());
        } else {
            _ = try server.step();
            try std.testing.expectEqual(way == .whole and ticket_key != null, server.using_psk);
        }
    };
}

test "server: a client that can't resume with one gets no ticket" {
    // RFC 8446 §4.2.9: one that lists psk_ke alone.
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    var server = Tls13Handshake.initServer(.{
        .cert_chain_der = ec.cert_chain_der,
        .private_key_bytes = ec.private_key_bytes,
        .private_key_algorithm = ec.private_key_algorithm,
        .alpn = &.{"h3"},
        .ticket_key = @splat(7),
    }, .{});
    var client = Tls13Handshake.initClient(test_client_config, .{});
    const hello = client.out_buf[0..(try client.step()).send_data.data.len];
    hello[helloExtension(hello, .psk_key_exchange_modes, false).? + 1] = 0;
    client.transcript = TranscriptHash.init();
    client.transcript.update(hello);
    server.provideData(hello);
    _ = try runLoopback(&client, &server);
    try std.testing.expect(client.received_ticket == null);
}

/// A ServerHello choosing x25519 and TLS_AES_128_GCM_SHA256, followed by
/// `extra` extensions, with `ext_len` written as the extensions' length.
fn testServerHello(buf: []u8, extra: []const u8, ext_len: ?u16) []const u8 {
    const pub_key = X25519.recoverPublicKey(@splat(5));
    var w = io.fixedBufferStream(buf);
    const exts_len: u16 = @intCast(6 + 4 + 4 + 32 + extra.len);
    const body_len: u24 = @intCast(2 + 32 + 1 + 2 + 1 + 2 + exts_len);
    w.writeByte(@backingInt(tls.HandshakeType.server_hello)) catch unreachable;
    w.writeInt(u24, body_len, .big) catch unreachable;
    w.writeAll(&([_]u8{ 0x03, 0x03 } ++ @as([32]u8, @splat(0x11)) ++ [_]u8{ 0, 0x13, 0x01, 0 })) catch unreachable;
    w.writeInt(u16, ext_len orelse exts_len, .big) catch unreachable;
    w.writeAll(&.{ 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04 }) catch unreachable; // supported_versions: TLS 1.3
    w.writeAll(&.{ 0x00, 0x33, 0x00, 0x24, 0x00, 0x1d, 0x00, 0x20 }) catch unreachable; // key_share: x25519
    w.writeAll(&pub_key) catch unreachable;
    w.writeAll(extra) catch unreachable;
    return buf[0..w.seek];
}

fn clientAwaitingServerHello(ticket: ?*const SessionTicket) Tls13Handshake {
    var client = Tls13Handshake.initClient(.{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .server_name = "localhost",
        .session_ticket = ticket,
    }, .{});
    // ClientHello, then any 0-RTT keys.
    while (true) switch (client.step() catch unreachable) {
        .wait_for_data => return client,
        else => {},
    };
}

test "client: a ServerHello whose extensions overrun the message is a DecodeError" {
    var buf: [256]u8 = undefined;
    var client = clientAwaitingServerHello(null);
    client.provideData(testServerHello(&buf, &.{}, 0xffff));
    try std.testing.expectError(error.DecodeError, client.step());
}

test "client: a pre_shared_key it never offered is refused, not taken as resumption" {
    // With no ticket the PSK would be all zeros: anyone could finish the
    // handshake without a certificate.
    var buf: [256]u8 = undefined;
    const psk_ext = [_]u8{ 0x00, 0x29, 0x00, 0x02, 0x00, 0x00 };
    var client = clientAwaitingServerHello(null);
    client.provideData(testServerHello(&buf, &psk_ext, null));
    try std.testing.expectError(error.IllegalParameter, client.step());

    // One identity offered: selecting a second one is out of range.
    const ticket = madeUpTicket(60);
    var resuming = clientAwaitingServerHello(&ticket);
    resuming.provideData(testServerHello(&buf, &.{ 0x00, 0x29, 0x00, 0x02, 0x00, 0x01 }, null));
    try std.testing.expectError(error.IllegalParameter, resuming.step());

    // The identity it did offer is resumption.
    var resumed = clientAwaitingServerHello(&ticket);
    resumed.provideData(testServerHello(&buf, &psk_ext, null));
    _ = try resumed.step();
    try std.testing.expect(resumed.using_psk);
}

const test_ticket_params: transport_params.TransportParams = .{
    .initial_max_data = 1 << 20,
    .initial_max_streams_bidi = 10,
    .max_datagram_frame_size = 1200,
};

/// Runs a full handshake with a server under `test_ticket_params`, and
/// returns the ticket the client took from it.
fn issueTicket(server_config: TlsConfig) !SessionTicket {
    return issueTicketTo(test_client_config, server_config);
}

fn issueTicketTo(client_config: TlsConfig, server_config: TlsConfig) !SessionTicket {
    const tp = test_ticket_params;
    var server = Tls13Handshake.initServer(server_config, tp);
    var client = Tls13Handshake.initClient(client_config, tp);
    var client_done = false;
    var server_done = false;
    var i: usize = 0;
    while ((!client_done or !server_done) and i < 100) : (i += 1) {
        if (!client_done) switch (try client.step()) {
            .send_data => |sd| server.provideData(sd.data),
            .complete => client_done = true,
            else => {},
        };
        if (!server_done) switch (try server.step()) {
            .send_data => client.provideData(server.out_buf[0..server.out_len]),
            .complete => server_done = true,
            else => {},
        };
    }
    for (0..10) |_| {
        if (client.received_ticket) |t| return t;
        _ = try client.step();
    }
    return error.TestUnexpectedResult;
}

test "server: a ticket past its time, or of another name or QUIC version, gets a full handshake" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    const server_config: TlsConfig = .{
        .cert_chain_der = ec.cert_chain_der,
        .private_key_bytes = ec.private_key_bytes,
        .private_key_algorithm = ec.private_key_algorithm,
        .alpn = &.{"h3"},
        .ticket_key = @splat(7),
    };
    const issued = sys.realtimeSeconds();
    sys.test_date = issued;
    defer sys.test_date = null;
    const ticket = try issueTicket(server_config); // for "localhost", over v1
    const week = std.time.s_per_week;
    const T = struct { age: i64 = 0, name: []const u8 = "localhost", version: u32 = protocol.QUIC_V1, resumed: bool };
    for ([_]T{
        .{ .age = week, .resumed = true },
        .{ .age = week + 1, .resumed = false },
        .{ .age = -1, .resumed = false }, // the clock was set back
        .{ .name = "LocalHost", .resumed = true },
        .{ .name = "other.test", .resumed = false },
        .{ .version = protocol.QUIC_V2, .resumed = false }, // RFC 9369 §5
    }) |t| {
        sys.test_date = issued + t.age;
        // Offered by a client that doesn't ask whether it may.
        var passed_off = ticket;
        passed_off.lifetime = std.math.maxInt(u32);
        passed_off.proof.until = std.math.maxInt(i64);
        passed_off.server_name = hashServerName(t.name);
        passed_off.quic_version = t.version;
        var client_config = test_client_config;
        client_config.session_ticket = &passed_off;
        client_config.server_name = t.name;
        client_config.quic_version = t.version;
        var client = Tls13Handshake.initClient(client_config, .{});
        try std.testing.expect(client.config.session_ticket != null);
        var on_version = server_config;
        on_version.quic_version = t.version;
        var server = Tls13Handshake.initServer(on_version, .{});
        _ = try runLoopback(&client, &server);
        try std.testing.expectEqual(t.resumed, server.using_psk);
    }
}

test "server: a ticket resumes after its key was replaced, while that is still accepted" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    var server_config: TlsConfig = .{
        .cert_chain_der = ec.cert_chain_der,
        .private_key_bytes = ec.private_key_bytes,
        .private_key_algorithm = ec.private_key_algorithm,
        .alpn = &.{"h3"},
        .ticket_key = @splat(7),
    };
    const ticket = try issueTicket(server_config);
    var client_config = test_client_config;
    client_config.session_ticket = &ticket;
    server_config.ticket_key = @splat(8);
    for ([_][]const [16]u8{ &.{ @splat(6), @splat(7) }, &.{@splat(6)} }, [_]bool{ true, false }) |accepted, resumed| {
        server_config.accepted_ticket_keys = accepted;
        var client = Tls13Handshake.initClient(client_config, .{});
        var server = Tls13Handshake.initServer(server_config, .{});
        _ = try runLoopback(&client, &server);
        try std.testing.expectEqual(resumed, server.using_psk);

        // The next one is sealed with the new key.
        const next = client.received_ticket.?;
        try std.testing.expect(SealedSession.open(next.ticket[0..next.ticket_len], @splat(8)) != null);
    }
}

test "server: a week after its full handshake a session ends, however often it was resumed" {
    // RFC 8446 §4.6.1.
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    const server_config: TlsConfig = .{
        .cert_chain_der = ec.cert_chain_der,
        .private_key_bytes = ec.private_key_bytes,
        .private_key_algorithm = ec.private_key_algorithm,
        .alpn = &.{"h3"},
        .ticket_key = @splat(7),
    };
    const began = sys.realtimeSeconds();
    sys.test_date = began;
    defer sys.test_date = null;
    var ticket = try issueTicket(server_config);
    for (1..10) |i| {
        errdefer std.debug.print("{d} times\n", .{i});
        const age: i64 = @intCast(i * 20 * std.time.s_per_hour);
        sys.test_date = began + age;
        ticket.proof.until = std.math.maxInt(i64); // the client doesn't ask whether it may
        var client_config = test_client_config;
        client_config.session_ticket = &ticket;
        var client = Tls13Handshake.initClient(client_config, .{});
        var server = Tls13Handshake.initServer(server_config, .{});
        _ = try runLoopback(&client, &server);
        try std.testing.expectEqual(age <= std.time.s_per_week, server.using_psk);
        ticket = client.received_ticket.?;
        if (server.using_psk) try std.testing.expectEqual(std.time.s_per_week - age, ticket.lifetime);
    }
}

test "server: 0-RTT is taken only as it is sent, in the ticket's suite and protocol, with no limit lowered" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    var server_config: TlsConfig = .{
        .cert_chain_der = ec.cert_chain_der,
        .private_key_bytes = ec.private_key_bytes,
        .private_key_algorithm = ec.private_key_algorithm,
        .alpn = &.{"h3"},
        .ticket_key = @splat(7),
        .cipher_suite_only = .aes_128_gcm_sha256,
        .enable_early_data = true,
    };
    const issued = sys.realtimeSeconds();
    sys.test_date = issued;
    defer sys.test_date = null;
    const ticket = try issueTicket(server_config); // under test_ticket_params
    var client_config = test_client_config;
    client_config.session_ticket = &ticket;
    client_config.enable_early_data = true;
    client_config.alpn = &.{ "h3", "moqt-22" };
    const T = struct {
        late: i64 = 0, // seconds the ClientHello was under way
        alpn: []const u8 = "h3",
        suite: quic_crypto.CipherSuite = .aes_128_gcm_sha256,
        max_data: u64 = test_ticket_params.initial_max_data,
        max_datagram: ?u64 = null,
        external: bool = false, // its limits are the transport's to know
        taken: bool,
    };
    for ([_]T{
        .{ .taken = true },
        .{ .late = 10, .taken = true },
        .{ .late = 12, .taken = false }, // held back, or sent again
        .{ .late = -12, .taken = false },
        .{ .alpn = "moqt-22", .taken = false },
        .{ .suite = .chacha20_poly1305_sha256, .taken = false },
        .{ .max_data = test_ticket_params.initial_max_data + 1, .taken = true },
        .{ .max_data = test_ticket_params.initial_max_data - 1, .taken = false },
        .{ .max_datagram = test_ticket_params.max_datagram_frame_size.? - 1, .taken = false },
        .{ .external = true, .taken = false },
    }) |t| {
        sys.test_date = issued + 3600;
        var client = Tls13Handshake.initClient(client_config, .{});
        const hello = (try client.step()).send_data.data;
        sys.test_date.? += t.late;
        server_config.alpn = &.{t.alpn};
        server_config.cipher_suite_only = t.suite;
        var params = test_ticket_params;
        params.initial_max_data = t.max_data;
        if (t.max_datagram) |n| params.max_datagram_frame_size = n;
        var server = Tls13Handshake.initServer(server_config, params);
        if (t.external) try server.setRawTransportParams("");
        server.provideData(hello);
        var keys = false;
        while (server.state != .server_wait_client_finished) switch (try server.step()) {
            .install_keys => |ik| keys = keys or ik.level == .early_data,
            else => {},
        };
        try std.testing.expect(server.using_psk and server.early_data_offered);
        try std.testing.expectEqual(t.taken, server.zero_rtt_accepted);
        try std.testing.expectEqual(t.taken, keys);
    }
}

/// A server for "localhost" whose certificate a CA vouches for until
/// `not_after`, and what its clients can check it by. Dated 2030-01-01.
const TestSite = struct {
    server: TlsConfig,
    /// Takes any certificate.
    trusting: TlsConfig,
    by_ca: TlsConfig,
    by_pin: TlsConfig,

    const day_one = 1893456000;

    fn init(b: test_certs.CertBuilder, not_after: *const [13]u8) !TestSite {
        const root = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = &.{b.isCa()} });
        const leaf = b.certificate(.{ .subject = "leaf", .issuer = "root", .key = 2, .signer = 1, .extensions = &.{b.dnsName("localhost")}, .not_after = not_after });
        const bundle = try b.arena.create(Certificate.Bundle);
        bundle.* = try b.bundle(&.{root});
        const pin = try b.arena.alloc([32]u8, 1);
        Sha256.hash(leaf, &pin[0], .{});
        var by_ca = test_client_config;
        by_ca.skip_cert_verify = false;
        by_ca.ca_bundle = bundle;
        var by_pin = test_client_config;
        by_pin.skip_cert_verify = false;
        by_pin.cert_hashes = pin;
        return .{
            .server = .{
                .cert_chain_der = try b.arena.dupe([]const u8, &.{leaf}),
                .private_key_bytes = try b.arena.dupe(u8, &test_certs.CertBuilder.keyPair(2).secret_key.toBytes()),
                .alpn = &.{"h3"},
                .ticket_key = @splat(7),
            },
            .trusting = test_client_config,
            .by_ca = by_ca,
            .by_pin = by_pin,
        };
    }
};

test "client: a ticket goes only to the server it is from, while what was checked of it will do" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    sys.test_date = TestSite.day_one;
    defer sys.test_date = null;
    const site: TestSite = try .init(.{ .arena = arena.allocator() }, "300104000000Z");
    var elsewhere = site.trusting;
    elsewhere.server_name = "other.test";
    var over_v2 = site.trusting;
    over_v2.quic_version = protocol.QUIC_V2;
    var other_pin = site.by_pin;
    other_pin.cert_hashes = &.{@splat(1)};
    const day = std.time.s_per_day;
    const T = struct { from: *const TlsConfig, to: *const TlsConfig, age: i64 = 0, offered: bool };
    for ([_]T{
        .{ .from = &site.trusting, .to = &site.trusting, .offered = true },
        .{ .from = &site.trusting, .to = &site.by_ca, .offered = false },
        .{ .from = &site.trusting, .to = &site.by_pin, .offered = false }, // may be a copy of the certificate
        .{ .from = &site.by_ca, .to = &site.trusting, .offered = true },
        .{ .from = &site.by_ca, .to = &site.by_ca, .offered = true },
        .{ .from = &site.by_ca, .to = &site.by_pin, .offered = true },
        .{ .from = &site.by_pin, .to = &site.by_ca, .offered = false },
        .{ .from = &site.by_pin, .to = &site.by_pin, .offered = true },
        .{ .from = &site.by_pin, .to = &other_pin, .offered = false },
        .{ .from = &site.trusting, .to = &elsewhere, .offered = false },
        .{ .from = &site.trusting, .to = &over_v2, .offered = false },
        .{ .from = &site.trusting, .to = &site.trusting, .age = 7 * day, .offered = true },
        .{ .from = &site.trusting, .to = &site.trusting, .age = 7 * day + 1, .offered = false },
        .{ .from = &site.by_ca, .to = &site.by_ca, .age = 3 * day, .offered = true },
        .{ .from = &site.by_ca, .to = &site.by_ca, .age = 3 * day + 1, .offered = false }, // the certificate's end
    }, 0..) |t, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        sys.test_date = TestSite.day_one;
        const ticket = try issueTicketTo(t.from.*, site.server);
        sys.test_date.? += t.age;
        var config = t.to.*;
        config.session_ticket = &ticket;
        var buf: [4096]u8 = undefined;
        const hello = try testClientHello(&buf, config);
        try std.testing.expectEqual(t.offered, helloExtension(hello, .pre_shared_key, false) != null);
        if (!t.offered) try std.testing.expect(helloExtension(hello, .early_data, false) == null);
    }
}

test "0-RTT is off at either end until asked for, and a ticket resumes without it" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    for ([_][2]bool{ .{ false, false }, .{ false, true }, .{ true, false }, .{ true, true } }) |on| {
        const server_on, const client_on = on;
        const server_config: TlsConfig = .{
            .cert_chain_der = ec.cert_chain_der,
            .private_key_bytes = ec.private_key_bytes,
            .private_key_algorithm = ec.private_key_algorithm,
            .alpn = &.{"h3"},
            .ticket_key = @splat(7),
            .enable_early_data = server_on,
        };
        var ticket = try issueTicket(server_config);
        try std.testing.expectEqual(@as(u32, if (server_on) max_early_data else 0), ticket.max_early_data_size);

        ticket.max_early_data_size = max_early_data; // from when the server took it
        var client_config = test_client_config;
        client_config.session_ticket = &ticket;
        client_config.enable_early_data = client_on;
        var client = Tls13Handshake.initClient(client_config, test_ticket_params);
        var server = Tls13Handshake.initServer(server_config, test_ticket_params);
        const r = try runLoopback(&client, &server);
        try std.testing.expect(client.using_psk and server.using_psk);
        try std.testing.expectEqual(client_on, r.client_early);
        try std.testing.expectEqual(server_on and client_on, r.server_early);
        try std.testing.expectEqual(server_on and client_on, client.zero_rtt_accepted);
    }
}

test "client: 0-RTT goes only where its ticket allows it, in that session's cipher suite" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    const T = struct {
        suite: quic_crypto.CipherSuite = .aes_128_gcm_sha256,
        max_early_data: u32 = 0xffffffff,
        offers_only: ?quic_crypto.CipherSuite = null,
        alpn: []const u8 = "h3",
        sent: bool,
    };
    for ([_]T{
        .{ .sent = true },
        .{ .suite = .chacha20_poly1305_sha256, .sent = true },
        .{ .max_early_data = 0, .sent = false },
        .{ .offers_only = .chacha20_poly1305_sha256, .sent = false },
        .{ .alpn = "moqt-22", .sent = false },
    }) |t| {
        var ticket = try issueTicket(.{
            .cert_chain_der = ec.cert_chain_der,
            .private_key_bytes = ec.private_key_bytes,
            .private_key_algorithm = ec.private_key_algorithm,
            .alpn = &.{"h3"},
            .ticket_key = @splat(7),
            .cipher_suite_only = t.suite,
        });
        ticket.max_early_data_size = t.max_early_data;
        var config = test_client_config;
        config.session_ticket = &ticket;
        config.enable_early_data = true;
        config.cipher_suite_only = t.offers_only;
        config.alpn = &.{t.alpn};
        var client = Tls13Handshake.initClient(config, .{});
        const hello = (try client.step()).send_data.data;
        try std.testing.expect(helloExtension(hello, .pre_shared_key, false) != null);
        try std.testing.expectEqual(t.sent, helloExtension(hello, .early_data, false) != null);
        const keys_for: ?quic_crypto.CipherSuite = switch (try client.step()) {
            .install_keys => |ik| ik.seal.cipher_suite,
            else => null,
        };
        try std.testing.expectEqual(if (t.sent) t.suite else null, keys_for);
    }
}

test "client: early_data in EncryptedExtensions is for a server that took our PSK, and only as we sent it" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    const given = try issueTicket(.{
        .cert_chain_der = ec.cert_chain_der,
        .private_key_bytes = ec.private_key_bytes,
        .private_key_algorithm = ec.private_key_algorithm,
        .alpn = &.{"h3"},
        .ticket_key = @splat(7),
        .cipher_suite_only = .aes_128_gcm_sha256,
    });
    const T = struct {
        ticket: bool = true,
        max_early_data: u32 = 0xffffffff,
        retried: bool = false,
        psk_taken: bool = true,
        suite: quic_crypto.CipherSuite = .aes_128_gcm_sha256,
        alpn: []const u8 = "h3",
        err: ?anyerror = null,
    };
    for ([_]T{
        .{},
        .{ .ticket = false, .psk_taken = false, .err = error.UnsupportedExtension },
        .{ .max_early_data = 0, .err = error.UnsupportedExtension },
        .{ .retried = true, .err = error.UnsupportedExtension },
        .{ .psk_taken = false, .err = error.UnsupportedExtension },
        .{ .suite = .chacha20_poly1305_sha256, .err = error.IllegalParameter },
        .{ .alpn = "moqt-22", .err = error.IllegalParameter },
    }, 0..) |t, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var ticket = given;
        ticket.max_early_data_size = t.max_early_data;
        var config = test_client_config;
        config.alpn = &.{ "h3", "moqt-22" };
        config.enable_early_data = true;
        if (t.ticket) config.session_ticket = &ticket;
        if (t.retried) config.key_share_groups = &.{};
        var client = Tls13Handshake.initClient(config, .{});
        var buf: [256]u8 = undefined;
        _ = try client.step();
        _ = try client.step(); // 0-RTT keys, if any
        if (t.retried) {
            client.provideData(try buildServerHello(&buf, &tls.hello_retry_request_sequence, .x25519, &.{}, "", false, .aes_128_gcm_sha256));
            _ = (try client.step()).send_data;
        }
        client.using_psk = t.psk_taken;
        client.negotiated_cipher_suite = t.suite;
        client.state = .client_wait_encrypted_extensions;
        client.provideData(try buildEncryptedExtensionsFromEncoded(&buf, &.{t.alpn}, client.tp_encoded[0..client.tp_encoded_len], true));
        if (t.err) |err| {
            try std.testing.expectError(err, client.step());
        } else {
            _ = try client.step();
            try std.testing.expect(client.zero_rtt_accepted);
        }
    }
}

test "client: a server answers only extensions we sent, each in its message" {
    // RFC 8446 §4.2: status_request, which we don't send, and signature_algorithms, which has no answer.
    const unasked = "\x00\x05\x00\x00";
    const misplaced = "\x00\x0d\x00\x04\x00\x02\x04\x03";
    const sni = "\x00\x00\x00\x00";
    const T = struct { in: enum { server_hello, retry, encrypted_extensions }, extra: []const u8, name: ?[]const u8 = "localhost", err: ?anyerror };
    for ([_]T{
        .{ .in = .server_hello, .extra = "", .err = null },
        .{ .in = .server_hello, .extra = unasked, .err = error.UnsupportedExtension },
        .{ .in = .server_hello, .extra = misplaced, .err = error.IllegalParameter },
        .{ .in = .server_hello, .extra = sni, .err = error.IllegalParameter },
        .{ .in = .retry, .extra = "", .err = null },
        .{ .in = .retry, .extra = unasked, .err = error.UnsupportedExtension },
        .{ .in = .retry, .extra = misplaced, .err = error.IllegalParameter },
        .{ .in = .encrypted_extensions, .extra = "", .err = null },
        .{ .in = .encrypted_extensions, .extra = sni ++ "\x00\x0a\x00\x04\x00\x02\x00\x1d", .err = null }, // and its groups
        .{ .in = .encrypted_extensions, .extra = sni, .name = null, .err = error.UnsupportedExtension },
        .{ .in = .encrypted_extensions, .extra = "\x00\x00\x00\x01a", .err = error.DecodeError },
        .{ .in = .encrypted_extensions, .extra = unasked, .err = error.UnsupportedExtension },
        .{ .in = .encrypted_extensions, .extra = misplaced, .err = error.IllegalParameter },
    }, 0..) |t, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        var config = test_client_config;
        config.server_name = t.name;
        if (t.in == .retry) config.key_share_groups = &.{};
        var client = Tls13Handshake.initClient(config, .{});
        _ = try client.step();
        var buf: [256]u8 = undefined;
        var msg: []u8 = switch (t.in) {
            .server_hello => @constCast(testServerHello(&buf, "", null)),
            .retry => @constCast(try buildServerHello(&buf, &tls.hello_retry_request_sequence, .x25519, &.{}, "", false, .aes_128_gcm_sha256)),
            .encrypted_extensions => @constCast(try buildEncryptedExtensionsFromEncoded(&buf, &.{"h3"}, client.tp_encoded[0..client.tp_encoded_len], false)),
        };
        if (t.in == .encrypted_extensions) client.state = .client_wait_encrypted_extensions;
        const block = if (t.in == .encrypted_extensions) 4 else helloExtensionBlock(msg, true);
        @memcpy(buf[msg.len..][0..t.extra.len], t.extra);
        msg = buf[0 .. msg.len + t.extra.len];
        writeU16(msg[block..], @intCast(msg.len - block - 2));
        std.mem.writeInt(u24, msg[1..4], @intCast(msg.len - 4), .big);
        client.provideData(msg);
        if (t.err) |err| try std.testing.expectError(err, client.step()) else _ = try client.step();
    }

    var chain: [2][]const u8 = undefined;
    try std.testing.expectError(error.UnsupportedExtension, parseCertificateList("\x00\x00\x00\x0a\x00\x00\x01\xaa\x00\x04" ++ unasked, &chain));
    try std.testing.expectError(error.DecodeError, parseCertificateList("\x00\x00\x00\x07\x00\x00\x01\xaa\x00\x01a", &chain));
}

/// A NewSessionTicket with `ticket_len` bytes of ticket.
fn testNewSessionTicket(buf: []u8, lifetime: u32, ticket_len: u16) []const u8 {
    const len = 4 + 4 + 4 + 1 + 2 + @as(usize, ticket_len) + 2;
    @memset(buf[0..len], 0);
    buf[0] = @backingInt(tls.HandshakeType.new_session_ticket);
    std.mem.writeInt(u24, buf[1..4], @intCast(len - 4), .big);
    std.mem.writeInt(u32, buf[4..8], lifetime, .big);
    writeU16(buf[13..], ticket_len);
    return buf[0..len];
}

test "client: a ticket to be discarded at once, or too long to keep whole, is not kept" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    const week = std.time.s_per_week;
    const T = struct { lifetime: u32 = 60, len: u16 = 100, kept_for: ?u32 };
    for ([_]T{
        .{ .lifetime = 60, .kept_for = 60 },
        .{ .lifetime = 0, .kept_for = null },
        .{ .lifetime = 30 * std.time.s_per_day, .kept_for = week }, // RFC 8446 §4.6.1
        .{ .len = SessionTicket.max_len, .kept_for = 60 },
        .{ .len = SessionTicket.max_len + 1, .kept_for = null },
    }) |t| {
        var client = Tls13Handshake.initClient(test_client_config, .{});
        var server = Tls13Handshake.initServer(.{
            .cert_chain_der = ec.cert_chain_der,
            .private_key_bytes = ec.private_key_bytes,
            .private_key_algorithm = ec.private_key_algorithm,
            .alpn = &.{"h3"},
        }, .{});
        _ = try runLoopback(&client, &server);
        var buf: [1024]u8 = undefined;
        client.provideData(testNewSessionTicket(&buf, t.lifetime, t.len));
        _ = try client.step();
        try std.testing.expectEqual(t.kept_for, if (client.received_ticket) |*k| k.lifetime else null);
        if (client.received_ticket) |*k| try std.testing.expectEqual(t.len, k.ticket_len);
    }
}

test "deinit leaves none of a handshake's secrets in memory" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    var config = test_client_config;
    config.key_share_groups = &.{ .x25519, .secp256r1 };
    var client = Tls13Handshake.initClient(config, .{});
    var server = Tls13Handshake.initServer(.{
        .cert_chain_der = ec.cert_chain_der,
        .private_key_bytes = ec.private_key_bytes,
        .private_key_algorithm = ec.private_key_algorithm,
        .alpn = &.{"h3"},
        .ticket_key = @splat(7),
    }, .{});
    _ = try runLoopback(&client, &server);

    const of_client = [_][32]u8{ client.p256_secret, client.received_ticket.?.psk };
    for ([_]*Tls13Handshake{ &server, &client }) |hs| {
        const ks = hs.key_schedule;
        const secrets = [_][32]u8{
            hs.x25519_secret,                   ks.handshake_secret,                ks.master_secret,
            ks.client_handshake_traffic_secret, ks.server_handshake_traffic_secret, ks.client_app_traffic_secret,
            ks.server_app_traffic_secret,       ks.resumption_master_secret,        ks.exporter_master_secret,
        } ++ of_client;
        hs.deinit();
        for (secrets, 0..) |s, i| {
            errdefer std.debug.print("server {}, secret {d}\n", .{ hs.is_server, i });
            try std.testing.expectEqual(null, std.mem.indexOf(u8, std.mem.asBytes(hs), &s));
        }
    }
}

/// A client that has finished its handshake, with a server that has no
/// ticket for it.
fn connectedClient() !Tls13Handshake {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    var client = Tls13Handshake.initClient(test_client_config, .{});
    var server = Tls13Handshake.initServer(.{
        .cert_chain_der = ec.cert_chain_der,
        .private_key_bytes = ec.private_key_bytes,
        .private_key_algorithm = ec.private_key_algorithm,
        .alpn = &.{"h3"},
    }, .{});
    _ = try runLoopback(&client, &server);
    return client;
}

test "client: a NewSessionTicket that can't be parsed ends the connection" {
    const ready = try connectedClient();
    var buf: [256]u8 = undefined;
    const nst = testNewSessionTicket(&buf, 60, 100);
    const block = nst.len - 2; // its extensions, of which it has none
    const T = struct {
        fn take(from: Tls13Handshake, msg: []const u8) !bool {
            var client = from;
            client.provideData(msg);
            _ = try client.step();
            return client.received_ticket != null;
        }
    };
    try std.testing.expect(try T.take(ready, nst));

    var out: [256]u8 = undefined;
    // Cut short anywhere.
    for (0..nst.len - 4) |len| {
        errdefer std.debug.print("{d} bytes\n", .{len});
        @memcpy(out[0 .. 4 + len], nst[0 .. 4 + len]);
        std.mem.writeInt(u24, out[1..4], @intCast(len), .big);
        try std.testing.expectError(error.DecodeError, T.take(ready, out[0 .. 4 + len]));
    }
    var way: usize = 0;
    while (misfitExtensions(&out, nst, block, way)) |bad| : (way += 1) {
        errdefer std.debug.print("way {d}\n", .{way});
        try std.testing.expectError(error.DecodeError, T.take(ready, bad));
    }
    try std.testing.expectError(error.DecodeError, T.take(ready, testNewSessionTicket(&out, 60, 0)));

    const E = struct { exts: []const u8, err: ?anyerror = null };
    for ([_]E{
        .{ .exts = "\x3a\x3a\x00\x01\x00" }, // GREASE, to be ignored (RFC 8446 §4.6.1)
        .{ .exts = "\x00\x2a\x00\x04\xff\xff\xff\xff" }, // early_data
        .{ .exts = "\x00\x2a\x00\x00", .err = error.DecodeError },
        .{ .exts = "\x00\x2a\x00\x05\xff\xff\xff\xff\x00", .err = error.DecodeError },
        .{ .exts = "\x00\x2a\x00\x04\xff\xff\xff\xff\x00\x2a\x00\x04\x00\x00\x00\x00", .err = error.IllegalParameter },
    }, 0..) |e, i| {
        errdefer std.debug.print("extensions {d}\n", .{i});
        const len = nst.len + e.exts.len;
        @memcpy(out[0..nst.len], nst);
        @memcpy(out[nst.len..len], e.exts);
        writeU16(out[block..], @intCast(e.exts.len));
        std.mem.writeInt(u24, out[1..4], @intCast(len - 4), .big);
        const r = T.take(ready, out[0..len]);
        if (e.err) |err| try std.testing.expectError(err, r) else try std.testing.expect(try r);
    }
}

test "after the handshake, all but a NewSessionTicket for a client ends the connection" {
    // A server asking for a certificate only now (RFC 8446 §4.6.2), KeyUpdate
    // (RFC 9001 §6), and a client's ticket.
    var client = try connectedClient();
    client.provideData(&.{ @backingInt(tls.HandshakeType.certificate_request), 0, 0, 3, 0, 0, 0 });
    try std.testing.expectError(error.UnexpectedMessage, client.step());

    var buf: [256]u8 = undefined;
    for ([_][]const u8{ &.{ @backingInt(tls.HandshakeType.key_update), 0, 0, 1, 0 }, testNewSessionTicket(&buf, 60, 100) }) |msg| {
        var server = Tls13Handshake.initServer(test_client_config, .{});
        server.state = .connected;
        server.provideData(msg);
        try std.testing.expectError(error.UnexpectedMessage, server.step());
    }
}

test "client: a chain is no proof without the name it should be for" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const site: TestSite = try .init(.{ .arena = arena.allocator() }, "491231235959Z");
    const T = struct { config: *const TlsConfig, name: ?[]const u8, err: ?anyerror = null };
    for ([_]T{
        .{ .config = &site.by_ca, .name = "localhost" },
        .{ .config = &site.by_ca, .name = null, .err = error.BadCertificate },
        .{ .config = &site.by_pin, .name = null },
        .{ .config = &site.trusting, .name = null },
    }) |t| {
        var config = t.config.*;
        config.server_name = t.name;
        var client = Tls13Handshake.initClient(config, .{});
        var server = Tls13Handshake.initServer(site.server, .{});
        const r = runLoopback(&client, &server);
        if (t.err) |err| try std.testing.expectError(err, r) else _ = try r;
    }
}

test "client: a pinned certificate has to come with its key, skip_cert_verify or not" {
    // Anyone can send a copy of it.
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const site: TestSite = try .init(.{ .arena = arena.allocator() }, "491231235959Z");
    var copied = site.server;
    copied.private_key_bytes = &test_certs.CertBuilder.keyPair(3).secret_key.toBytes();
    for ([_]bool{ false, true }) |skip| {
        var config = site.by_pin;
        config.skip_cert_verify = skip;
        var client = Tls13Handshake.initClient(config, .{});
        var server = Tls13Handshake.initServer(site.server, .{});
        _ = try runLoopback(&client, &server);
        client = Tls13Handshake.initClient(config, .{});
        server = Tls13Handshake.initServer(copied, .{});
        try std.testing.expectError(error.BadCertificateVerify, runLoopback(&client, &server));
    }
}

test "client: however often it resumes, a server shows its certificate again after a week" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    sys.test_date = TestSite.day_one;
    defer sys.test_date = null;
    const site: TestSite = try .init(.{ .arena = arena.allocator() }, "491231235959Z");
    var ticket = try issueTicketTo(site.by_ca, site.server);
    for (1..17) |day| {
        sys.test_date.? += std.time.s_per_day;
        var config = site.by_ca;
        config.session_ticket = &ticket;
        var client = Tls13Handshake.initClient(config, .{});
        var server = Tls13Handshake.initServer(site.server, .{});
        _ = try runLoopback(&client, &server);
        try std.testing.expectEqual(day % 8 != 0, client.using_psk);
        ticket = client.received_ticket orelse ticket; // none on the last day
    }
}

test "server: tickets from one key never share a keystream" {
    const server_key_pair = EcdsaP256Sha256.KeyPair.generate(std.testing.io);
    const secret_key_bytes = server_key_pair.secret_key.toBytes();
    const fake_cert = server_key_pair.public_key.toUncompressedSec1();
    const config = TlsConfig{
        .cert_chain_der = &[_][]const u8{&fake_cert},
        .private_key_bytes = &secret_key_bytes,
        .alpn = &[_][]const u8{"h3"},
        .ticket_key = @splat(7),
    };
    const a = try issueTicket(config);
    const b = try issueTicket(config);
    try std.testing.expect(!std.mem.eql(u8, &a.psk, &b.psk));

    // A client knows its own PSK. Were the keystream shared, XORing the two
    // tickets would give the XOR of the PSKs wherever they sit.
    var psk_xor: [32]u8 = undefined;
    for (&psk_xor, a.psk, b.psk) |*x, p, q| x.* = p ^ q;
    const n = @min(a.ticket_len, b.ticket_len);
    var off: usize = 0;
    while (off + 32 <= n) : (off += 1) {
        var ct_xor: [32]u8 = undefined;
        for (&ct_xor, a.ticket[off..][0..32], b.ticket[off..][0..32]) |*x, p, q| x.* = p ^ q;
        try std.testing.expect(!std.mem.eql(u8, &ct_xor, &psk_xor));
    }
}

// NewSessionTicket roundtrip test
test "NewSessionTicket: build and parse roundtrip" {
    const psk: [32]u8 = @splat(0x55);
    const ticket_data: [64]u8 = @splat(0xAA);

    // Build a SessionTicket manually
    var original = SessionTicket{ .psk = psk };
    original.lifetime = 86400;
    original.ticket_age_add = 0x12345678;
    original.creation_time = sys.realtimeSeconds();
    original.proof.until = original.creation_time + 86400;
    original.max_early_data_size = 0xffffffff;
    @memcpy(original.ticket[0..64], &ticket_data);
    original.ticket_len = 64;
    @memcpy(original.alpn[0..2], "h3");
    original.alpn_len = 2;

    // Verify accessors
    try std.testing.expectEqual(@as(u16, 64), original.ticket_len);
    try std.testing.expectEqualSlices(u8, "h3", original.getAlpn());
    try std.testing.expect(!original.isExpired());

    // Verify PSK is stored correctly
    try std.testing.expectEqualSlices(u8, &psk, &original.psk);
}

// ─── X.509 extension parsing tests ─────────────────────────────────

test "parseX509Extensions: CA certificate with basicConstraints and keyUsage" {
    // v3 CA cert with basicConstraints=CA:TRUE and keyUsage=keyCertSign,cRLSign
    const ca_der = @embedFile("testdata/test_ca.der");
    const exts = parseX509Extensions(ca_der);

    // CA cert should have basicConstraints CA:TRUE
    try std.testing.expect(exts.is_ca != null);
    try std.testing.expect(exts.is_ca.?);
    // CA cert should have keyCertSign in keyUsage
    try std.testing.expect(exts.key_usage != null);
    try std.testing.expect(exts.hasKeyCertSign());
}

test "parseX509Extensions: leaf certificate is not CA" {
    // v3 leaf cert with basicConstraints=CA:FALSE and keyUsage=digitalSignature
    const leaf_der = @embedFile("testdata/test_leaf.der");
    const exts = parseX509Extensions(leaf_der);

    // Leaf cert should have basicConstraints CA:FALSE
    try std.testing.expect(exts.is_ca != null);
    try std.testing.expect(!exts.is_ca.?);
    // Leaf cert should NOT have keyCertSign
    try std.testing.expect(exts.key_usage != null);
    try std.testing.expect(!exts.hasKeyCertSign());
}

test "parseX509Extensions: v1 certificate has no extensions" {
    // v1 cert has no extensions at all
    const v1_der = @embedFile("testdata/v1_ca.der");
    const exts = parseX509Extensions(v1_der);

    // v1 cert should have no extensions parsed
    try std.testing.expect(exts.is_ca == null);
    try std.testing.expect(exts.key_usage == null);
    // hasKeyCertSign defaults to true when no extension present
    try std.testing.expect(exts.hasKeyCertSign());
}

test "X509Extensions: hasKeyCertSign defaults to true when no keyUsage" {
    const exts = X509Extensions{};
    // No keyUsage extension present — no restriction, returns true
    try std.testing.expect(exts.hasKeyCertSign());
}

test "X509Extensions: hasKeyCertSign with keyCertSign bit set" {
    // keyCertSign = bit 5 in RFC 5280 = byte[1] bit 2 = 0x04
    // In our u16 (byte[1]<<8 | byte[2]): keyCertSign = 0x0400
    var exts = X509Extensions{};

    // keyCertSign + cRLSign (typical CA): byte[1] = 0x06 → ku = 0x0600
    exts.key_usage = 0x0600;
    try std.testing.expect(exts.hasKeyCertSign());

    // digitalSignature only (leaf cert): byte[1] = 0x80 → ku = 0x8000
    exts.key_usage = 0x8000;
    try std.testing.expect(!exts.hasKeyCertSign());

    // keyCertSign alone: 0x0400
    exts.key_usage = 0x0400;
    try std.testing.expect(exts.hasKeyCertSign());
}

test "server: early_data in EncryptedExtensions only answers a client that offered it" {
    var buf: [512]u8 = undefined;
    const alpn = [_][]const u8{"h3"};

    const without = try buildEncryptedExtensionsFromEncoded(&buf, &alpn, &.{}, false);
    const len_without = without.len;

    var buf2: [512]u8 = undefined;
    const with = try buildEncryptedExtensionsFromEncoded(&buf2, &alpn, &.{}, true);

    // The extension is 4 bytes of header and no payload (RFC 8446 §4.2.10).
    try std.testing.expectEqual(len_without + 4, with.len);
}

test "client answers a CertificateRequest with an empty Certificate" {
    // Cloudflare's edge asks for a client certificate — cdn.moq.dev failed
    // here with UnexpectedMessage — and RFC 8446 4.4.2 says the answer is a
    // Certificate message even with nothing to put in it.
    var client = Tls13Handshake.initClient(.{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .server_name = "localhost",
    }, .{});

    client.state = .client_wait_certificate;
    client.provideData(&[_]u8{
        0x0d, 0x00, 0x00, 0x1d, // CertificateRequest, 29 bytes
        0x00, // certificate_request_context: empty
        0x00, 0x1a, // extensions, 26 bytes
        0x00, 0x0d, 0x00, 0x16, 0x00, 0x14, // signature_algorithms, 10 of them
        0x05, 0x03, 0x04, 0x03, 0x08, 0x07,
        0x08, 0x06, 0x08, 0x05, 0x08, 0x04,
        0x06, 0x01, 0x05, 0x01, 0x04, 0x01,
        0x02, 0x01,
    });

    try std.testing.expect(try client.step() == ._continue);
    try std.testing.expect(client.certificate_requested);

    // The empty Certificate goes out ahead of Finished and into the
    // transcript with it, or the server rejects our Finished.
    client.state = .client_send_finished;
    const action = try client.step();
    const out = action.send_data.data;

    try std.testing.expectEqual(@as(usize, 8 + 36), out.len);
    try std.testing.expectEqualSlices(u8, &[_]u8{ 0x0b, 0, 0, 4, 0, 0, 0, 0 }, out[0..8]);
    try std.testing.expectEqual(@backingInt(tls.HandshakeType.finished), out[8]);
}

test "client: an empty Certificate from the server ends the handshake" {
    // RFC 8446 4.4.2.4. With no leaf there was no key to check the
    // CertificateVerify against, and it was skipped: anyone could finish
    // the handshake, CA bundle or pins notwithstanding.
    var bundle: Certificate.Bundle = .{ .map = .empty, .bytes = .empty };
    defer bundle.deinit(std.testing.allocator);
    const pins = [_][32]u8{@splat(1)};
    for ([_]TlsConfig{
        .{ .cert_chain_der = &.{}, .private_key_bytes = &.{}, .alpn = &[_][]const u8{"h3"}, .server_name = "localhost", .skip_cert_verify = false, .ca_bundle = &bundle },
        .{ .cert_chain_der = &.{}, .private_key_bytes = &.{}, .alpn = &[_][]const u8{"h3"}, .server_name = "localhost", .skip_cert_verify = false, .cert_hashes = &pins },
    }) |config| {
        var client = Tls13Handshake.initClient(config, .{});
        client.state = .client_wait_certificate;
        client.provideData(&.{ 0x0b, 0x00, 0x00, 0x04, 0x00, 0x00, 0x00, 0x00 });
        try std.testing.expectError(error.DecodeError, client.step());
    }
}

test "client: verification is on unless turned off, and fails closed without an anchor" {
    // skip_cert_verify defaulted to true, and with it false but no CA bundle
    // or pins, a chain that nothing vouched for passed: any certificate with
    // the right name, whoever made it.
    const gpa = std.testing.allocator;
    var der: [4096]u8 = undefined;
    const leaf = try parsePemCert(test_certs.interop_server_pem, &der);
    var msg_buf: [4200]u8 = undefined;
    const list_len = 3 + leaf.len + 2;
    const body_len = 1 + 3 + list_len;
    msg_buf[0] = @backingInt(tls.HandshakeType.certificate);
    std.mem.writeInt(u24, msg_buf[1..4], @intCast(body_len), .big);
    msg_buf[4] = 0;
    std.mem.writeInt(u24, msg_buf[5..8], @intCast(list_len), .big);
    std.mem.writeInt(u24, msg_buf[8..11], @intCast(leaf.len), .big);
    @memcpy(msg_buf[11..][0..leaf.len], leaf);
    std.mem.writeInt(u16, msg_buf[11 + leaf.len ..][0..2], 0, .big);
    const msg = msg_buf[0 .. 4 + body_len];

    var bundle: Certificate.Bundle = .empty;
    defer bundle.deinit(gpa);
    var ca_der: [2048]u8 = undefined;
    try bundle.bytes.appendSlice(gpa, try parsePemCert(test_certs.interop_ca_pem, &ca_der));
    try bundle.parseCert(gpa, 0, sys.realtimeSeconds());

    const base: TlsConfig = .{ .cert_chain_der = &.{}, .private_key_bytes = &.{}, .alpn = &[_][]const u8{"h3"}, .server_name = "localhost" };
    var unrooted = base;
    unrooted.skip_cert_verify = false;
    var anchored = unrooted;
    anchored.ca_bundle = &bundle;
    for ([_]TlsConfig{ base, unrooted, anchored }, 0..) |config, i| {
        var client = Tls13Handshake.initClient(config, .{});
        client.state = .client_wait_certificate;
        client.provideData(msg);
        if (i < 2) {
            try std.testing.expectError(error.BadCertificate, client.step());
        } else {
            try std.testing.expect(try client.step() == ._continue);
        }
    }
}

test "client: a CertificateVerify in a scheme it never offered is refused" {
    // RFC 8446 4.4.3: ecdsa_secp521r1_sha512 is not offered.
    var client = Tls13Handshake.initClient(.{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .server_name = "localhost",
        .skip_cert_verify = false,
    }, .{});
    client.state = .client_wait_certificate_verify;
    client.leaf_pub_key_len = 65;
    client.leaf_pub_key_algo = .X9_62_id_ecPublicKey;
    client.provideData(&.{ 0x0f, 0x00, 0x00, 0x06, 0x06, 0x03, 0x00, 0x02, 0x30, 0x00 });
    try std.testing.expectError(error.IllegalParameter, client.step());
}

test "client without a CertificateRequest sends only Finished" {
    var client = Tls13Handshake.initClient(.{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .server_name = "localhost",
    }, .{});

    client.state = .client_send_finished;
    const action = try client.step();
    try std.testing.expectEqual(@as(usize, 36), action.send_data.data.len);
}

test "the *Into constructors leave no bool to chance" {
    // They assign field by field onto memory the caller allocated, so a field
    // added with a default is silently never written. certificate_requested
    // read as garbage that way and made the client answer a CertificateRequest
    // no server had sent — which only showed up on one platform, because the
    // byte happened to be zero on the other.
    const config = TlsConfig{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .server_name = "localhost",
    };

    const hs = try std.testing.allocator.create(Tls13Handshake);
    defer std.testing.allocator.destroy(hs);

    inline for (.{ true, false }) |server| {
        // 0x01, not a poison byte: an uninitialised bool has to read back
        // as a *valid* `true` for the assertion below to mean anything.
        @memset(std.mem.asBytes(hs), 0x01);
        if (server) {
            Tls13Handshake.initServerInto(hs, config, .{});
        } else {
            Tls13Handshake.initClientInto(hs, config, .{});
        }

        const info = @typeInfo(Tls13Handshake).@"struct";
        inline for (info.field_names, info.field_types, info.field_attrs) |f_name, f_type, f_attrs| {
            if (f_type == bool and !std.mem.eql(u8, f_name, "is_server")) {
                if (comptime f_attrs.defaultValue(f_type)) |dflt| {
                    try std.testing.expectEqual(dflt, @field(hs, f_name));
                }
            }
        }
        try std.testing.expectEqual(server, hs.is_server);
    }
}

// A three-level chain valid to 2046: root (a trust anchor), intermediate
// (sent on the wire), leaf (sent on the wire). Every other certificate in the
// tree is a lone self-signed leaf, so without these nothing exercises a chain
// walk — and a chain is the shape every real deployment has. Let's Encrypt is
// exactly this: ISRG Root in the store, E5 and the leaf in fullchain.pem.
const fixture_leaf =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBVjCB/qADAgECAgkA2A1zZvnL+u8wCgYIKoZIzj0EAwIwKDEmMCQGA1UEAwwd
    \\cXVpYy16aWcgZml4dHVyZSBpbnRlcm1lZGlhdGUwHhcNMjYwOTExMTM0MTU2WhcN
    \\NDYwOTA2MTM0MTU2WjAVMRMwEQYDVQQDDApyZWxheS50ZXN0MFkwEwYHKoZIzj0C
    \\AQYIKoZIzj0DAQcDQgAEJzmLFpJZ9az9Dg6V9u9Mke0X/8j01EuVVO8I0DVdAeHb
    \\0QPE8QCyFas9qJhVXHRjtN+5nNXvRli6iY+HOUsINaMkMCIwFQYDVR0RBA4wDIIK
    \\cmVsYXkudGVzdDAJBgNVHRMEAjAAMAoGCCqGSM49BAMCA0cAMEQCIAcEdrG8ry9P
    \\YxcHAI/ds49yad7swdrwqjCHUqyCapg1AiAQDVqSjXrWRgAeqm/J3P97HdI/h6yi
    \\/AcoDYvs2Yb/bQ==
    \\-----END CERTIFICATE-----
;
const fixture_intermediate =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBZTCCAQugAwIBAgIJAKHq7AjLsUNqMAoGCCqGSM49BAMCMCAxHjAcBgNVBAMM
    \\FXF1aWMtemlnIGZpeHR1cmUgcm9vdDAeFw0yNjA5MTExMzQxNTZaFw00NjA5MDYx
    \\MzQxNTZaMCgxJjAkBgNVBAMMHXF1aWMtemlnIGZpeHR1cmUgaW50ZXJtZWRpYXRl
    \\MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEP0EB+lxfpqCqzJl98QH7O0HLIfCJ
    \\890l8e3IFcKGzDhHzwfb9ePmv0CKyAU+g0LYlAYzS3IF419OMs9orzEizKMmMCQw
    \\EgYDVR0TAQH/BAgwBgEB/wIBADAOBgNVHQ8BAf8EBAMCAQYwCgYIKoZIzj0EAwID
    \\SAAwRQIgfG8RhWW/ZqVtQKhWR76Q6hcbTodlRK0PzOVsRLPqkXoCIQD6G7a1s0eZ
    \\Fb0qKJtYGzVWkzgzx508kEZ3gk3RKexeBA==
    \\-----END CERTIFICATE-----
;
const fixture_root =
    \\-----BEGIN CERTIFICATE-----
    \\MIIBLzCB1gIJAKVkZyJDeY6aMAoGCCqGSM49BAMCMCAxHjAcBgNVBAMMFXF1aWMt
    \\emlnIGZpeHR1cmUgcm9vdDAeFw0yNjA5MTExMzQxNTZaFw00NjA5MDYxMzQxNTZa
    \\MCAxHjAcBgNVBAMMFXF1aWMtemlnIGZpeHR1cmUgcm9vdDBZMBMGByqGSM49AgEG
    \\CCqGSM49AwEHA0IABFpmS92sjxWx4Qhg2OMKyX/mgCCGFNdxxQaezXDhbbpxOcCP
    \\AjyNLmhIt7XDDOvVwMYY4eW4d0ZVbjYXLFXuCNowCgYIKoZIzj0EAwIDSAAwRQIg
    \\C9dJETrUnxyNjcpk2EHfRM7vSeCMUfUM4crZhgVWKl4CIQDqUJLhcW2mREVSRQVv
    \\luhi6v7Gxy8HKYIcmzCZDIUHfg==
    \\-----END CERTIFICATE-----
;
const fixture_leaf_key =
    \\-----BEGIN EC PRIVATE KEY-----
    \\MHcCAQEEIPlZKSaxENtfhyr7zS8jSd0Ih9+bRiz8mxzuByRfU6kaoAoGCCqGSM49
    \\AwEHoUQDQgAEJzmLFpJZ9az9Dg6V9u9Mke0X/8j01EuVVO8I0DVdAeHb0QPE8QCy
    \\Fas9qJhVXHRjtN+5nNXvRli6iY+HOUsINQ==
    \\-----END EC PRIVATE KEY-----
;

fn fixtureBundle(gpa: std.mem.Allocator) !Certificate.Bundle {
    var bundle: Certificate.Bundle = .empty;
    errdefer bundle.deinit(gpa);
    var der_buf: [4096]u8 = undefined;
    const der = try parsePemCert(fixture_root, &der_buf);
    try bundle.bytes.appendSlice(gpa, der);
    try bundle.parseCert(gpa, 0, sys.realtimeSeconds());
    return bundle;
}

fn fixtureHandshake(gpa: std.mem.Allocator, chain: []const []const u8) !bool {
    var key_buf: [4096]u8 = undefined;
    const key_der = try parsePemPrivateKey(fixture_leaf_key, &key_buf);
    const key_scalar = extractEcPrivateKey(key_der) catch try extractPkcs8EcPrivateKey(key_der);
    return fixtureHandshakeWith(gpa, .{
        .cert_chain_der = chain,
        .private_key_bytes = key_scalar,
        .alpn = &[_][]const u8{"h3"},
    });
}

fn fixtureHandshakeWith(gpa: std.mem.Allocator, server_config: TlsConfig) !bool {
    var bundle = try fixtureBundle(gpa);
    defer bundle.deinit(gpa);
    return verifiedHandshake(gpa, server_config, &bundle, "relay.test");
}

/// Drives a verifying client against `server_config`; false when either side fails.
fn verifiedHandshake(gpa: std.mem.Allocator, server_config: TlsConfig, bundle: *Certificate.Bundle, server_name: []const u8) !bool {
    const tp = transport_params.TransportParams{ .initial_max_data = 1 << 20, .initial_max_streams_bidi = 10 };
    const server = try gpa.create(Tls13Handshake);
    defer gpa.destroy(server);
    const client = try gpa.create(Tls13Handshake);
    defer gpa.destroy(client);

    Tls13Handshake.initServerInto(server, server_config, tp);
    Tls13Handshake.initClientInto(client, .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .server_name = server_name,
        .skip_cert_verify = false,
        .ca_bundle = bundle,
    }, tp);

    var client_done = false;
    var server_done = false;
    var i: usize = 0;
    while ((!client_done or !server_done) and i < 100) : (i += 1) {
        if (!client_done) {
            const action = client.step() catch return false;
            switch (action) {
                .send_data => |sd| server.provideData(sd.data),
                .complete => client_done = true,
                else => {},
            }
        }
        if (!server_done) {
            const action = server.step() catch return false;
            switch (action) {
                .send_data => client.provideData(server.out_buf[0..server.out_len]),
                .complete => server_done = true,
                else => {},
            }
        }
    }
    return client_done and server_done;
}

test "a server serves its full chain and the client roots it in a trust anchor" {
    const gpa = std.testing.allocator;

    var pem_buf: [8192]u8 = undefined;
    const full = try std.fmt.bufPrint(&pem_buf, "{s}\n{s}\n", .{ fixture_leaf, fixture_intermediate });
    const chain = try parsePemCertChain(gpa, full);
    defer {
        for (chain) |der| gpa.free(der);
        gpa.free(chain);
    }
    try std.testing.expectEqual(@as(usize, 2), chain.len);

    try std.testing.expect(try fixtureHandshake(gpa, chain));
}

test "a server that sends only its leaf cannot be verified" {
    // The intermediate is not in the trust store and never will be, so a
    // server that omits it leaves the client with nothing to build on. This
    // is the failure mode of deploying cert.pem where fullchain.pem was meant.
    const gpa = std.testing.allocator;

    var pem_buf: [8192]u8 = undefined;
    const full = try std.fmt.bufPrint(&pem_buf, "{s}\n", .{fixture_leaf});
    const chain = try parsePemCertChain(gpa, full);
    defer {
        for (chain) |der| gpa.free(der);
        gpa.free(chain);
    }
    try std.testing.expectEqual(@as(usize, 1), chain.len);

    try std.testing.expect(!try fixtureHandshake(gpa, chain));
}

test "selectCertificate: exact, then one-label wildcard, then the first entry" {
    const cert: ServerCertificate = .{ .cert_chain_der = &.{}, .private_key_bytes = &.{} };
    const entries = [_]CertEntry{
        .{ .server_names = &.{"default.test"}, .cert = cert },
        .{ .server_names = &.{"*.example.com"}, .cert = cert },
        .{ .server_names = &.{ "api.example.com", "Other.Test" }, .cert = cert },
    };
    const T = struct {
        fn pick(e: []const CertEntry, sni: ?[]const u8) struct { usize, bool } {
            const sel = selectCertificate(e, sni).?;
            return .{ (@intFromPtr(sel.entry) - @intFromPtr(e.ptr)) / @sizeOf(CertEntry), sel.matched };
        }
    };
    try std.testing.expectEqual(.{ 2, true }, T.pick(&entries, "api.example.com"));
    try std.testing.expectEqual(.{ 2, true }, T.pick(&entries, "other.test"));
    try std.testing.expectEqual(.{ 1, true }, T.pick(&entries, "www.EXAMPLE.com"));
    try std.testing.expectEqual(.{ 1, true }, T.pick(&entries, "www.example.com."));
    try std.testing.expectEqual(.{ 0, false }, T.pick(&entries, "a.b.example.com"));
    try std.testing.expectEqual(.{ 0, false }, T.pick(&entries, "example.com"));
    try std.testing.expectEqual(.{ 0, false }, T.pick(&entries, ".example.com"));
    try std.testing.expectEqual(.{ 0, true }, T.pick(&entries, "default.test"));
    try std.testing.expectEqual(.{ 0, false }, T.pick(&entries, null));
    try std.testing.expect(selectCertificate(&.{}, "x") == null);
}

test "server_name: a list length of 0xFFFF is a decode error, not an overflow" {
    var ext: [2 + 3 + 9]u8 = undefined;
    ext[0..2].* = .{ 0xff, 0xff };
    ext[2] = 0;
    ext[3..5].* = .{ 0, 9 };
    @memcpy(ext[5..], "localhost");
    try std.testing.expectError(error.DecodeError, parseServerNameExtension(&ext));

    std.mem.writeInt(u16, ext[0..2], ext.len - 2, .big);
    try std.testing.expectEqualStrings("localhost", (try parseServerNameExtension(&ext)).?);
}

test "a QUIC server picks its certificate by SNI" {
    const gpa = std.testing.allocator;

    var pem_buf: [8192]u8 = undefined;
    const full = try std.fmt.bufPrint(&pem_buf, "{s}\n{s}\n", .{ fixture_leaf, fixture_intermediate });
    const chain = try parsePemCertChain(gpa, full);
    defer {
        for (chain) |der| gpa.free(der);
        gpa.free(chain);
    }
    var key_buf: [4096]u8 = undefined;
    const key_der = try parsePemPrivateKey(fixture_leaf_key, &key_buf);
    const key_scalar = try extractEcPrivateKey(key_der);

    // The leaf alone does not verify (see above), so only the full-chain
    // entry lets the client, which asks for relay.test, finish.
    const good: ServerCertificate = .{ .cert_chain_der = chain, .private_key_bytes = key_scalar };
    const bad: ServerCertificate = .{ .cert_chain_der = chain[0..1], .private_key_bytes = key_scalar };

    const by_name = [_]CertEntry{
        .{ .server_names = &.{"other.test"}, .cert = bad },
        .{ .server_names = &.{"*.test"}, .cert = good },
    };
    try std.testing.expect(try fixtureHandshakeWith(gpa, .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .certs = &by_name,
    }));

    const default_first = [_]CertEntry{
        .{ .server_names = &.{"unrelated.example"}, .cert = good },
        .{ .server_names = &.{"other.test"}, .cert = bad },
    };
    try std.testing.expect(try fixtureHandshakeWith(gpa, .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .certs = &default_first,
    }));

    const wrong_default = [_]CertEntry{
        .{ .server_names = &.{"unrelated.example"}, .cert = bad },
        .{ .server_names = &.{"other.test"}, .cert = good },
    };
    try std.testing.expect(!try fixtureHandshakeWith(gpa, .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .certs = &wrong_default,
    }));
}

const test_certs = @import("../tls/test_certs.zig");

test "a QUIC handshake with an RSA certificate, from a PKCS#1 or a PKCS#8 key" {
    const gpa = std.testing.allocator;
    var bundle: Certificate.Bundle = .empty;
    defer bundle.deinit(gpa);
    var der_buf: [2048]u8 = undefined;
    try bundle.bytes.appendSlice(gpa, try parsePemCert(test_certs.test_rsa_pem, &der_buf));
    try bundle.parseCert(gpa, 0, sys.realtimeSeconds());

    for ([_]bool{ true, false }) |pkcs1| {
        var rsa_cert: test_certs.RsaCert = undefined;
        try rsa_cert.load(pkcs1);
        try std.testing.expectEqual(PrivateKeyAlgorithm.rsa, rsa_cert.cert.private_key_algorithm);
        try std.testing.expect(try verifiedHandshake(gpa, .{
            .cert_chain_der = rsa_cert.cert.cert_chain_der,
            .private_key_bytes = rsa_cert.cert.private_key_bytes,
            .private_key_algorithm = .rsa,
            .alpn = &[_][]const u8{"h3"},
        }, &bundle, "rsa.test"));
    }
}

/// The server's answer to our client's ClientHello with its
/// signature_algorithms list replaced by `schemes` (null: extension renamed away).
fn serverAnswer(cert: ServerCertificate, schemes: ?[6]tls.SignatureScheme) !void {
    const tp = transport_params.TransportParams{ .initial_max_data = 1 << 20 };
    var server = Tls13Handshake.initServer(.{
        .cert_chain_der = cert.cert_chain_der,
        .private_key_bytes = cert.private_key_bytes,
        .private_key_algorithm = cert.private_key_algorithm,
        .alpn = &[_][]const u8{"h3"},
    }, tp);
    var client = Tls13Handshake.initClient(.{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .server_name = "localhost",
    }, tp);
    const ch = while (true) {
        switch (try client.step()) {
            .send_data => |sd| break sd.data,
            else => {},
        }
    };
    var buf: [2048]u8 = undefined;
    const msg = buf[0..ch.len];
    @memcpy(msg, ch);
    const at = std.mem.indexOf(u8, msg, &.{ 0x00, 0x0d, 0x00, 0x0e, 0x00, 0x0c }).?;
    if (schemes) |list| {
        for (list, 0..) |scheme, i| std.mem.writeInt(u16, msg[at + 6 + 2 * i ..][0..2], @backingInt(scheme), .big);
    } else {
        msg[at + 1] = 0xfa; // an unassigned extension type
    }
    server.provideData(msg);
    while (true) {
        switch (try server.step()) {
            .send_data => return,
            else => {},
        }
    }
}

test "keyMatchesCertificate: a certificate that ends early is a BadCertificate" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    for (&certs.entries) |*e| {
        const key: PrivateKey = .{ .bytes = e.cert.private_key_bytes, .algorithm = e.cert.private_key_algorithm };
        const der = e.cert.cert_chain_der[0];
        try std.testing.expect(try keyMatchesCertificate(key, der));
        for (0..der.len) |len| {
            // In memory of its own, where reading on is a crash.
            const copy = try std.testing.allocator.dupe(u8, der[0..len]);
            defer std.testing.allocator.free(copy);
            try std.testing.expectError(error.BadCertificate, keyMatchesCertificate(key, copy));
        }
    }
}

test "keyMatchesCertificate: each key type against its own and a foreign certificate" {
    var tc: test_certs.TestCerts = undefined;
    try tc.load();
    var rsa_cert: test_certs.RsaCert = undefined;
    try rsa_cert.load(false);
    const ec: PrivateKey = .{ .bytes = tc.entries[0].cert.private_key_bytes, .algorithm = .ecdsa_p256_sha256 };
    const ed: PrivateKey = .{ .bytes = tc.entries[2].cert.private_key_bytes, .algorithm = .ed25519 };
    const rsa_key: PrivateKey = .{ .bytes = rsa_cert.cert.private_key_bytes, .algorithm = .rsa };
    const ec_cert = tc.chains[0][0];
    const ed_cert = tc.chains[2][0];
    const rsa_leaf = rsa_cert.chain[0];

    try std.testing.expect(try keyMatchesCertificate(ec, ec_cert));
    try std.testing.expect(try keyMatchesCertificate(ed, ed_cert));
    try std.testing.expect(try keyMatchesCertificate(rsa_key, rsa_leaf));
    try std.testing.expect(!try keyMatchesCertificate(ec, rsa_leaf));
    try std.testing.expect(!try keyMatchesCertificate(ed, ec_cert));
    try std.testing.expect(!try keyMatchesCertificate(rsa_key, ed_cert));

    // Same type, another key.
    var der: [1024]u8 = undefined;
    const other_ec_cert = try parsePemCert(test_certs.interop_server_pem, &der);
    try std.testing.expect(!try keyMatchesCertificate(ec, other_ec_cert));
    var pkcs1: test_certs.RsaCert = undefined;
    try pkcs1.load(true);
    try std.testing.expect(try keyMatchesCertificate(.{ .bytes = pkcs1.cert.private_key_bytes, .algorithm = .rsa }, rsa_leaf));
}

test "a QUIC server fails a client that offers no scheme for its certificate" {
    var rsa_cert: test_certs.RsaCert = undefined;
    try rsa_cert.load(false);
    var ec_certs: test_certs.TestCerts = undefined;
    try ec_certs.load();
    const ec = ec_certs.entries[0].cert;

    const no_pss: [6]tls.SignatureScheme = .{ .ecdsa_secp256r1_sha256, .ed25519, .rsa_pkcs1_sha256, .rsa_pss_pss_sha256, .ecdsa_secp384r1_sha384, .ecdsa_secp521r1_sha512 };
    const only_pss512: [6]tls.SignatureScheme = @splat(.rsa_pss_rsae_sha512);
    try std.testing.expectError(error.HandshakeFailure, serverAnswer(rsa_cert.cert, no_pss));
    try std.testing.expectError(error.HandshakeFailure, serverAnswer(ec, only_pss512));
    try std.testing.expectError(error.MissingExtension, serverAnswer(rsa_cert.cert, null));
    try serverAnswer(rsa_cert.cert, only_pss512);
    try serverAnswer(ec, no_pss);
}

test "selectCertificateFor: a key the client can verify wins within each step" {
    const ec: ServerCertificate = .{ .cert_chain_der = &.{}, .private_key_bytes = &.{} };
    const rsa_key: ServerCertificate = .{ .cert_chain_der = &.{}, .private_key_bytes = &.{}, .private_key_algorithm = .rsa };
    const entries = [_]CertEntry{
        .{ .server_names = &.{"default.test"}, .cert = ec },
        .{ .server_names = &.{"*.example.com"}, .cert = ec },
        .{ .server_names = &.{"*.example.com"}, .cert = rsa_key },
        .{ .server_names = &.{"api.example.com"}, .cert = ec },
    };
    const pss = [_]u8{ 0x08, 0x04 };
    const ecdsa = [_]u8{ 0x04, 0x03 };
    const T = struct {
        fn pick(e: []const CertEntry, sni: ?[]const u8, offered: []const u8) struct { usize, bool } {
            const sel = selectCertificateFor(e, sni, offered).?;
            return .{ (@intFromPtr(sel.entry) - @intFromPtr(e.ptr)) / @sizeOf(CertEntry), sel.matched };
        }
    };
    try std.testing.expectEqual(.{ 1, true }, T.pick(&entries, "www.example.com", &ecdsa));
    try std.testing.expectEqual(.{ 2, true }, T.pick(&entries, "www.example.com", &pss));
    // An exact match is not given up for a usable wildcard.
    try std.testing.expectEqual(.{ 3, true }, T.pick(&entries, "api.example.com", &pss));
    try std.testing.expectEqual(.{ 2, false }, T.pick(&entries, null, &pss));
    try std.testing.expectEqual(.{ 0, false }, T.pick(&entries, "other.test", &.{ 0x08, 0x07 }));
    try std.testing.expectEqual(tls.SignatureScheme.rsa_pss_rsae_sha384, signatureSchemeFor(.rsa, &.{ 0x08, 0x06, 0x08, 0x05 }).?);
    try std.testing.expect(signatureSchemeFor(.rsa, &.{ 0x08, 0x09, 0x04, 0x01 }) == null);
}

test "selectCertificateFor: the default's client_auth isn't lost with its key type" {
    var bundle: Certificate.Bundle = .empty;
    const auth: ClientAuth = .{ .ca_bundle = &bundle };
    const same: ClientAuth = .{ .ca_bundle = &bundle };
    const ec: ServerCertificate = .{ .cert_chain_der = &.{}, .private_key_bytes = &.{} };
    const rsa_key: ServerCertificate = .{ .cert_chain_der = &.{}, .private_key_bytes = &.{}, .private_key_algorithm = .rsa };
    const entries = [_]CertEntry{
        .{ .server_names = &.{}, .cert = ec, .client_auth = &auth },
        .{ .server_names = &.{"open.test"}, .cert = rsa_key },
        .{ .server_names = &.{"closed.test"}, .cert = rsa_key, .client_auth = &same },
    };
    const pss = [_]u8{ 0x08, 0x04 };
    for ([_]?[]const u8{ null, "other.test" }) |sni| {
        try std.testing.expectEqual(&entries[2], selectCertificateFor(&entries, sni, &pss).?.entry);
        try std.testing.expectEqual(&entries[0], selectCertificateFor(entries[0..2], sni, &pss).?.entry);
    }
    try std.testing.expectEqual(&entries[1], selectCertificateFor(&entries, "open.test", &pss).?.entry);
}

test "servesHost: a name whose clients owe a certificate takes no connection that wasn't asked for it" {
    var bundle: Certificate.Bundle = .empty;
    const required: ClientAuth = .{ .ca_bundle = &bundle };
    const same: ClientAuth = .{ .ca_bundle = &bundle };
    const optional: ClientAuth = .{ .ca_bundle = &bundle, .mode = .optional };
    const cert: ServerCertificate = .{ .cert_chain_der = &.{}, .private_key_bytes = &.{} };
    const entries = [_]CertEntry{
        .{ .server_names = &.{"open.test"}, .cert = cert },
        .{ .server_names = &.{"*.closed.test"}, .cert = cert, .client_auth = &required },
        .{ .server_names = &.{"closed.test"}, .cert = cert, .client_auth = &same },
        .{ .server_names = &.{"half.test"}, .cert = cert, .client_auth = &optional },
    };
    const T = struct { sni: ?[]const u8, policy: ?*const ClientAuth, host: []const u8, serves: bool };
    for ([_]T{
        .{ .sni = "open.test", .policy = null, .host = "Open.test", .serves = true },
        .{ .sni = "open.test", .policy = null, .host = "other.test", .serves = true },
        .{ .sni = "open.test", .policy = null, .host = "a.closed.test", .serves = false },
        .{ .sni = "open.test", .policy = null, .host = "CLOSED.test.", .serves = false },
        .{ .sni = null, .policy = null, .host = "closed.test", .serves = false },
        .{ .sni = "half.test", .policy = &optional, .host = "closed.test", .serves = false },
        .{ .sni = "closed.test", .policy = &same, .host = "half.test", .serves = false },
        .{ .sni = "closed.test", .policy = &same, .host = "a.closed.test", .serves = true },
        .{ .sni = "closed.test", .policy = &same, .host = "open.test", .serves = true },
        .{ .sni = "closed.test", .policy = &same, .host = "", .serves = true },
        .{ .sni = "open.test", .policy = null, .host = "", .serves = true },
    }) |t| {
        errdefer std.debug.print("SNI {?s}, host {s}\n", .{ t.sni, t.host });
        try std.testing.expectEqual(t.serves, servesHost(&entries, t.sni, t.policy, t.host));
    }
    // A name no entry has gets what the default asks.
    try std.testing.expect(!servesHost(&.{ entries[1], entries[0] }, "open.test", null, "other.test"));
    try std.testing.expect(servesHost(&.{ entries[1], entries[0] }, "open.test", null, ""));
    try std.testing.expect(servesHost(&.{}, "open.test", &same, "closed.test"));
}

/// A QUIC handshake between a server under `server_config` (given an
/// allocator, as a Connection does) and a client presenting `client_cert`.
/// Returns the server's error if it refuses, and on success the server's
/// view of the client certificate.
fn clientAuthHandshake(gpa: std.mem.Allocator, server_config: TlsConfig, client_cert: ?ServerCertificate, peer_out: *?[]const u8, peer_buf: []u8) !void {
    const tp = transport_params.TransportParams{ .initial_max_data = 1 << 20, .initial_max_streams_bidi = 10 };
    const server = try gpa.create(Tls13Handshake);
    defer gpa.destroy(server);
    const client = try gpa.create(Tls13Handshake);
    defer gpa.destroy(client);
    Tls13Handshake.initServerInto(server, server_config, tp);
    server.allocator = gpa;
    defer server.deinit();
    Tls13Handshake.initClientInto(client, .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .server_name = "localhost",
        .skip_cert_verify = true, // against a self-signed test server
        .client_certificate = client_cert,
    }, tp);
    try std.testing.expectEqual(null, server.serverName());
    try std.testing.expectEqual(null, client.serverName());

    var client_done = false;
    var server_done = false;
    var i: usize = 0;
    while ((!client_done or !server_done) and i < 100) : (i += 1) {
        if (!client_done) switch (try client.step()) {
            .send_data => |sd| server.provideData(sd.data),
            .complete => client_done = true,
            else => {},
        };
        if (!server_done) switch (try server.step()) {
            .send_data => client.provideData(server.out_buf[0..server.out_len]),
            .complete => server_done = true,
            else => {},
        };
    }
    try std.testing.expect(client_done and server_done);
    try std.testing.expectEqual(server_config.certs[0].client_auth, server.client_auth);
    try std.testing.expectEqualStrings("localhost", server.serverName().?);
    try std.testing.expect(!server.using_psk);
    peer_out.* = null;
    if (server.peerCertificate()) |c| {
        @memcpy(peer_buf[0..c.len], c);
        peer_out.* = peer_buf[0..c.len];
    }
}

test "QUIC client certificates: required, optional, refused" {
    const gpa = std.testing.allocator;
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    var clients: test_certs.ClientCerts = undefined;
    try clients.load(gpa);
    defer clients.deinit(gpa);
    var auth: ClientAuth = .{ .ca_bundle = &clients.bundle };
    certs.entries[0].client_auth = &auth;
    const config: TlsConfig = .{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .certs = &certs.entries,
        .alpn = &[_][]const u8{"h3"},
        .ticket_key = @splat(9),
    };
    var peer: ?[]const u8 = null;
    var buf: [2048]u8 = undefined;

    for ([_]test_certs.ClientCerts.Which{ .valid, .rsa }) |which| {
        try clientAuthHandshake(gpa, config, clients.certificate(which), &peer, &buf);
        try std.testing.expectEqualSlices(u8, clients.certificate(which).cert_chain_der[0], peer.?);
    }
    try std.testing.expectError(error.CertificateRequired, clientAuthHandshake(gpa, config, null, &peer, &buf));
    try std.testing.expectError(error.UnknownCa, clientAuthHandshake(gpa, config, clients.certificate(.foreign), &peer, &buf));
    try std.testing.expectError(error.CertificateExpired, clientAuthHandshake(gpa, config, clients.certificate(.expired), &peer, &buf));
    try std.testing.expectError(error.BadCertificate, clientAuthHandshake(gpa, config, clients.certificate(.server_only), &peer, &buf));

    auth.mode = .optional;
    try clientAuthHandshake(gpa, config, null, &peer, &buf);
    try std.testing.expectEqual(null, peer);
    try std.testing.expectError(error.UnknownCa, clientAuthHandshake(gpa, config, clients.certificate(.foreign), &peer, &buf));
}

/// `verifyPeerChain` now, without the leaf it returns.
fn judge(chain: []const []const u8, bundle: *const Certificate.Bundle) ChainError!void {
    return judgeAt(chain, bundle, sys.realtimeSeconds());
}

fn judgeAt(chain: []const []const u8, bundle: *const Certificate.Bundle, now_s: i64) ChainError!void {
    _ = try verifyPeerChain(chain, bundle, now_s);
}

/// What a client that trusts `bundle` says of a server's Certificate message.
fn judgeServer(bundle: *const Certificate.Bundle, name: []const u8, msg: []const u8) !void {
    var client = Tls13Handshake.initClient(.{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &.{"h3"},
        .server_name = name,
        .ca_bundle = bundle,
    }, .{});
    client.state = .client_wait_certificate;
    client.provideData(msg);
    _ = try client.step();
}

test "client: a server's chain may go on past the CA that anchors it" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const root = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = &.{b.isCa()} });
    // The same root, signed by one that this client no longer trusts.
    const crossed = b.certificate(.{ .subject = "root", .issuer = "old root", .key = 1, .signer = 9, .extensions = &.{b.isCa()} });
    const leaf = b.certificate(.{ .subject = "leaf", .issuer = "root", .key = 2, .signer = 1, .extensions = &.{b.dnsName("a.test")} });
    const bundle = try b.bundle(&.{root});

    var buf: [4096]u8 = undefined;
    try judgeServer(&bundle, "a.test", try buildCertificate(&buf, &.{ leaf, crossed }));
    try std.testing.expectError(error.BadCertificate, judgeServer(&bundle, "b.test", try buildCertificate(&buf, &.{ leaf, crossed })));
}

test "client: a server's Certificate message ends where it says" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const root = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = &.{b.isCa()} });
    const leaf = b.certificate(.{ .subject = "leaf", .issuer = "root", .key = 2, .signer = 1, .extensions = &.{b.dnsName("a.test")} });
    const bundle = try b.bundle(&.{root});

    var buf: [4096]u8 = undefined;
    const len = (try buildCertificate(&buf, &.{leaf})).len;
    std.mem.writeInt(u24, buf[1..4], @intCast(len - 4 + 1), .big);
    buf[len] = 0;
    try std.testing.expectError(error.DecodeError, judgeServer(&bundle, "a.test", buf[0 .. len + 1]));
}

test "verifyPeerChain: signatures are checked from the anchor down" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const root = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = &.{b.isCa()} });
    const bundle = try b.bundle(&.{root});

    // No anchor for it: not worth a look at the leaf's signature, which is wrong.
    const strange_ca = b.certificate(.{ .subject = "ca", .issuer = "nobody", .key = 3, .signer = 9, .extensions = &.{b.isCa()} });
    const leaf = b.certificate(.{ .subject = "leaf", .issuer = "ca", .key = 2, .signer = 4 });
    try std.testing.expectError(error.UnknownCa, judge(&.{ leaf, strange_ca }, &bundle));

    // Certificates that only name the anchor are given up on after a few.
    const forged = b.certificate(.{ .subject = "root", .issuer = "root", .key = 5, .signer = 5, .extensions = &.{b.isCa()} });
    const issued = b.certificate(.{ .subject = "root", .issuer = "root", .key = 5, .signer = 1, .extensions = &.{b.isCa()} });
    try judge(&.{ forged, issued }, &bundle);
    try std.testing.expectError(error.BadCertificate, judge(&.{ forged, forged, forged, issued }, &bundle));
}

test "verifyPeerChain: only a certificate that says it is a CA issues others" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const root = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = &.{b.isCa()} });
    const bundle = try b.bundle(&.{root});

    // A CA made these for "member"; whoever holds the key makes the leaf.
    const leaf = b.certificate(.{ .subject = "leaf", .issuer = "member", .key = 3, .signer = 2, .extensions = &.{b.dnsName("bank.test")} });
    for ([_]?[]const []const u8{ &.{b.dnsName("member.test")}, &.{}, null }) |extensions| {
        const member = b.certificate(.{ .subject = "member", .issuer = "root", .key = 2, .signer = 1, .extensions = extensions });
        try judge(&.{member}, &bundle);
        try std.testing.expectError(error.BadCertificate, judge(&.{ leaf, member }, &bundle));
        var buf: [4096]u8 = undefined;
        try std.testing.expectError(error.BadCertificate, judgeServer(&bundle, "bank.test", try buildCertificate(&buf, &.{ leaf, member })));
    }
}

test "verifyPeerChain: a trusted certificate that is no CA vouches for itself alone" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const leaf = b.certificate(.{ .subject = "leaf", .issuer = "pinned", .key = 3, .signer = 2, .extensions = &.{b.dnsName("bank.test")} });

    const pinned = b.certificate(.{ .subject = "pinned", .issuer = "pinned", .key = 2, .signer = 2, .extensions = &.{b.dnsName("a.test")} });
    const bundle = try b.bundle(&.{pinned});
    try judge(&.{pinned}, &bundle);
    try std.testing.expectError(error.UnknownCa, judge(&.{leaf}, &bundle));

    // X.509 v1 has no extension to say it with, and old roots are v1.
    const v1 = b.certificate(.{ .subject = "pinned", .issuer = "pinned", .key = 2, .signer = 2, .extensions = null });
    const v1_bundle = try b.bundle(&.{v1});
    try judge(&.{leaf}, &v1_bundle);
}

test "verifyPeerChain: a trust anchor's own limits hold" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const ca = b.certificate(.{ .subject = "ca", .issuer = "root", .key = 2, .signer = 1, .extensions = &.{b.isCa()} });
    const below_ca = b.certificate(.{ .subject = "leaf", .issuer = "ca", .key = 3, .signer = 2 });
    const below_root = b.certificate(.{ .subject = "leaf", .issuer = "root", .key = 3, .signer = 1 });

    // pathLenConstraint 0: no CA between it and a leaf.
    const short = b.extension(&.{ 0x55, 0x1D, 0x13 }, true, &.{ 0x30, 6, 0x01, 1, 0xff, 0x02, 1, 0 });
    const last_ca = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = &.{short} });
    const last_ca_bundle = try b.bundle(&.{last_ca});
    try judge(&.{below_root}, &last_ca_bundle);
    try std.testing.expectError(error.UnknownCa, judge(&.{ below_ca, ca }, &last_ca_bundle));

    // A keyUsage without keyCertSign.
    const no_issuer = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = &.{ b.isCa(), b.keyUsage(0x80) } });
    const no_issuer_bundle = try b.bundle(&.{no_issuer});
    try std.testing.expectError(error.UnknownCa, judge(&.{below_root}, &no_issuer_bundle));
}

/// Judges root <- ca <- leaf three times over, `extensions` on each in turn.
fn judgeEach(b: test_certs.CertBuilder, extensions: []const []const u8, ok: bool) !void {
    for (0..3) |at| {
        const plain: []const []const u8 = &.{b.isCa()};
        const root = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = if (at == 0) extensions else plain });
        const ca = b.certificate(.{ .subject = "ca", .issuer = "root", .key = 2, .signer = 1, .extensions = if (at == 1) extensions else plain });
        const leaf = b.certificate(.{ .subject = "leaf", .issuer = "ca", .key = 3, .signer = 2, .extensions = if (at == 2) extensions else &.{} });
        const bundle = try b.bundle(&.{root});
        const verdict = judge(&.{ leaf, ca }, &bundle);
        if (ok) try verdict else try std.testing.expectError(if (at == 0) error.UnknownCa else error.BadCertificate, verdict);
    }
}

test "verifyPeerChain: a critical extension we don't act on refuses the certificate" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const T = struct { oid: []const u8, critical: bool, ok: bool };
    for ([_]T{
        .{ .oid = &.{ 0x55, 0x1D, 0x1E }, .critical = true, .ok = false }, // nameConstraints
        .{ .oid = &.{ 0x2A, 3, 4 }, .critical = true, .ok = false }, // nobody's
        .{ .oid = &.{ 0x2A, 3, 4 }, .critical = false, .ok = true },
        .{ .oid = &.{ 0x55, 0x1D, 0x20 }, .critical = true, .ok = true }, // certificatePolicies: we ask for none
        .{ .oid = &.{ 0x55, 0x1D, 0x11 }, .critical = true, .ok = true }, // subjectAltName: whoever wants a name reads it
    }) |t| {
        const it = b.extension(t.oid, t.critical, b.tlv(0x30, &.{b.tlv(0xa0, &.{b.tlv(0x30, &.{b.tlv(0x82, &.{"corp.test"})})})}));
        try judgeEach(b, &.{ b.isCa(), it }, t.ok);
    }
}

test "verifyPeerChain: a limit that can't be read refuses the certificate" {
    // Taken for absent, it lifts what it was there to limit.
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const T = struct { id: u8, value: []const u8, ok: bool = false };
    for ([_]T{
        // basicConstraints
        .{ .id = 0x13, .value = &.{ 0x30, 6, 0x01, 1, 0xff, 0x02, 1, 1 }, .ok = true }, // pathLen 1
        .{ .id = 0x13, .value = &.{ 0x30, 7, 0x01, 1, 0xff, 0x02, 2, 0, 0x80 }, .ok = true }, // 128
        .{ .id = 0x13, .value = &.{ 0x30, 6, 0x01, 1, 0xff, 0x02, 1, 0xff } }, // -1
        .{ .id = 0x13, .value = &.{ 0x30, 7, 0x01, 1, 0xff, 0x02, 2, 0, 0 } }, // 0 in two bytes
        .{ .id = 0x13, .value = &.{ 0x30, 5, 0x01, 1, 0xff, 0x02, 0 } },
        .{ .id = 0x13, .value = &.{ 0x30, 6, 0x01, 1, 0xff, 0x04, 1, 0 } }, // no INTEGER
        .{ .id = 0x13, .value = &.{ 0x30, 9, 0x01, 1, 0xff, 0x02, 1, 5, 0x02, 1, 0 } }, // two of them
        .{ .id = 0x13, .value = &.{ 0x30, 4, 0x01, 2, 0xff, 0xff } },
        // keyUsage
        .{ .id = 0x0F, .value = &.{ 0x03, 2, 2, 0x04 }, .ok = true }, // keyCertSign
        .{ .id = 0x0F, .value = &.{ 0x03, 3, 7, 0x04, 0x80 }, .ok = true }, // and decipherOnly
        .{ .id = 0x0F, .value = &.{ 0x03, 1, 0 } }, // no bit, where RFC 5280 §4.2.1.3 wants one
        .{ .id = 0x0F, .value = &.{ 0x03, 2, 3, 0x04 } }, // a bit said to be unused
        .{ .id = 0x0F, .value = &.{ 0x03, 2, 8, 0x04 } },
        .{ .id = 0x0F, .value = &.{ 0x04, 2, 2, 0x04 } }, // no BIT STRING
        // extendedKeyUsage: serverAuth, and an INTEGER
        .{ .id = 0x25, .value = &.{ 0x30, 13, 0x06, 8, 0x2B, 6, 1, 5, 5, 7, 3, 1, 0x02, 1, 1 } },
    }) |t| {
        errdefer std.debug.print("{x} {x}\n", .{ t.id, t.value });
        const it = b.extension(&.{ 0x55, 0x1D, t.id }, true, t.value);
        try judgeEach(b, if (t.id == 0x13) &.{it} else &.{ b.isCa(), it }, t.ok);
    }
    // Twice (RFC 5280 §4.2): which one holds is anyone's guess.
    for ([_][]const []const u8{
        &.{ b.isCa(), b.isCa() },
        &.{ b.isCa(), b.keyUsage(0x80), b.keyUsage(0x04) },
        &.{ b.isCa(), b.extendedKeyUsage(false, &.{2}), b.extendedKeyUsage(false, &.{1}) },
        &.{ b.isCa(), b.dnsName("a.test"), b.dnsName("b.test") },
    }) |extensions| try judgeEach(b, extensions, false);
}

test "verifyPeerChainFor: a CA for one purpose issues for no other" {
    // Go, OpenSSL and browsers read extendedKeyUsage so on a CA, a root's too.
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const leaf = b.certificate(.{ .subject = "leaf", .issuer = "ca", .key = 3, .signer = 2 });
    for ([_][]const u8{ &.{1}, &.{2}, &.{ 1, 2 }, &.{0} }) |listed| for (0..2) |at| {
        const plain: []const []const u8 = &.{b.isCa()};
        const limited: []const []const u8 = &.{ b.isCa(), b.extendedKeyUsage(false, listed) };
        const root = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = if (at == 0) limited else plain });
        const ca = b.certificate(.{ .subject = "ca", .issuer = "root", .key = 2, .signer = 1, .extensions = if (at == 1) limited else plain });
        const bundle = try b.bundle(&.{root});
        for ([_]Purpose{ .server_auth, .client_auth }, [_]u8{ 1, 2 }) |purpose, id| {
            const ok = listed[0] == 0 or std.mem.indexOfScalar(u8, listed, id) != null;
            const refusal: ChainError = if (at == 0) error.UnknownCa else error.BadCertificate;
            if (verifyPeerChainFor(purpose, &.{ leaf, ca }, &bundle, sys.realtimeSeconds())) |_| {
                try std.testing.expect(ok);
            } else |err| {
                try std.testing.expect(!ok);
                try std.testing.expectEqual(refusal, err);
            }
        }
        // Whoever asks for no purpose isn't told of one.
        try judge(&.{ leaf, ca }, &bundle);
    };
}

test "verifyPeerChain: SHA-1 signatures and RSA keys under 2048 bits prove nothing" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const T = struct { ca: []const u8, leaf: []const u8, ok: bool };
    const root = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = &.{b.isCa()} });
    for ([_]T{
        .{ .ca = test_certs.test_rsa_pem, .leaf = test_certs.rsa_leaf_pem, .ok = true },
        // A CA you trust needs no signature of its own.
        .{ .ca = test_certs.sha1_root_pem, .leaf = test_certs.rsa_leaf_pem, .ok = true },
        .{ .ca = test_certs.test_rsa_pem, .leaf = test_certs.sha1_leaf_pem, .ok = false },
        .{ .ca = test_certs.rsa1024_ca_pem, .leaf = test_certs.rsa1024_leaf_pem, .ok = false },
    }) |t| {
        // `ca` trusted, then sent along under a root that is.
        const ca_der = try b.fromPem(t.ca);
        const leaf = try b.fromPem(t.leaf);
        const ca = try (Certificate{ .buffer = ca_der, .index = 0 }).parse();
        const crossed = b.certificate(.{ .subject = ca.commonName(), .issuer = "root", .signer = 1, .rsa_key = ca.pubKey(), .extensions = &.{b.isCa()} });
        for ([_]ChainError!void{
            judge(&.{leaf}, &try b.bundle(&.{ca_der})),
            judge(&.{ leaf, crossed }, &try b.bundle(&.{root})),
        }) |verdict| if (t.ok) try verdict else try std.testing.expectError(error.BadCertificate, verdict);
    }
    for ([_]u16{ 2048, 2047, 1024 }) |bits| {
        const leaf = b.certificate(.{ .subject = "leaf", .issuer = "root", .signer = 1, .rsa_key = b.rsaKey(bits) });
        const verdict = judge(&.{leaf}, &try b.bundle(&.{root}));
        if (bits == 2048) try verdict else try std.testing.expectError(error.BadCertificate, verdict);
    }
}

test "verifyPeerChain: a trust anchor vouches within its own dates" {
    // A bundle drops the expired as it loads; a server then runs for years.
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const now = sys.realtimeSeconds();
    const mid_2048 = 2477174400;
    const is_ca: []const []const u8 = &.{b.isCa()};
    const leaf = b.certificate(.{ .subject = "leaf", .issuer = "root", .key = 2, .signer = 1 });
    const ending = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = is_ca, .not_after = "480101000000Z" });
    const starting = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = is_ca, .not_before = "480101000000Z" });

    try judgeAt(&.{leaf}, &try b.bundle(&.{ending}), now);
    try std.testing.expectError(error.CertificateExpired, judgeAt(&.{leaf}, &try b.bundle(&.{ending}), mid_2048));
    try std.testing.expectError(error.CertificateExpired, judgeAt(&.{leaf}, &try b.bundle(&.{starting}), now));
    try judgeAt(&.{leaf}, &try b.bundle(&.{starting}), mid_2048);

    // One that has expired doesn't hide another CA further up.
    const other = b.certificate(.{ .subject = "other", .issuer = "other", .key = 3, .signer = 3, .extensions = is_ca });
    const crossed = b.certificate(.{ .subject = "root", .issuer = "other", .key = 1, .signer = 3, .extensions = is_ca });
    try judgeAt(&.{ leaf, crossed }, &try b.bundle(&.{ ending, other }), mid_2048);
}

test "client: a server is named by its subjectAltName, an address by an iPAddress in it" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const root = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = &.{b.isCa()} });
    const bundle = try b.bundle(&.{root});
    // 2.5.29.7, subjectAltName before X.509 v3 was final; std takes it for the same.
    const old = b.extension(&.{ 0x55, 0x1D, 0x07 }, false, b.tlv(0x30, &.{b.tlv(0x82, &.{"a.test"})}));
    const T = struct { name: []const u8, subject: []const u8 = "leaf", extensions: []const []const u8, ok: bool = false };
    for ([_]T{
        .{ .name = "a.test", .extensions = &.{b.dnsName("a.test")}, .ok = true },
        .{ .name = "A.Test", .extensions = &.{b.dnsName("*.test")}, .ok = true },
        .{ .name = "b.a.test", .extensions = &.{b.dnsName("*.test")} },
        .{ .name = "192.0.2.7", .extensions = &.{b.ipAddress(&.{ 192, 0, 2, 7 })}, .ok = true },
        .{ .name = "::1", .extensions = &.{b.ipAddress(&(@as([15]u8, @splat(0)) ++ .{1}))}, .ok = true },
        .{ .name = "192.0.2.8", .extensions = &.{b.ipAddress(&.{ 192, 0, 2, 7 })} },
        .{ .name = "192.0.2.7", .extensions = &.{b.dnsName("192.0.2.7")} },
        // The Common Name counts for nothing (RFC 9525 §2).
        .{ .name = "a.test", .subject = "a.test", .extensions = &.{} },
        .{ .name = "a.test", .subject = "a.test", .extensions = &.{b.ipAddress(&.{ 192, 0, 2, 7 })} },
        // std takes an empty subjectAltName for none, and goes by the Common Name.
        .{ .name = "a.test", .subject = "a.test", .extensions = &.{b.extension(&.{ 0x55, 0x1D, 0x11 }, false, "")} },
        .{ .name = "a.test", .subject = "a.test", .extensions = &.{b.extension(&.{ 0x55, 0x1D, 0x11 }, false, b.tlv(0x30, &.{}))} },
        .{ .name = "a.test", .extensions = &.{old} },
        .{ .name = "a.test", .extensions = &.{ b.dnsName("b.test"), old } },
    }) |t| {
        errdefer std.debug.print("{s} against {s}\n", .{ t.name, t.subject });
        const leaf = b.certificate(.{ .subject = t.subject, .issuer = "root", .key = 2, .signer = 1, .extensions = t.extensions });
        var buf: [4096]u8 = undefined;
        const verdict = judgeServer(&bundle, t.name, try buildCertificate(&buf, &.{leaf}));
        if (t.ok) try verdict else try std.testing.expectError(error.BadCertificate, verdict);
    }
}

test "client: a server's certificate has to be good for a server" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const root = b.certificate(.{ .subject = "root", .issuer = "root", .key = 1, .signer = 1, .extensions = &.{b.isCa()} });
    const bundle = try b.bundle(&.{root});
    const T = struct { usage: []const u8, ok: bool };
    for ([_]T{
        .{ .usage = b.keyUsage(0x80), .ok = true },
        .{ .usage = b.keyUsage(0x20), .ok = false }, // keyEncipherment alone: it may not sign a handshake
        .{ .usage = b.extendedKeyUsage(true, &.{ 2, 1 }), .ok = true },
        .{ .usage = b.extendedKeyUsage(false, &.{0}), .ok = true },
        .{ .usage = b.extendedKeyUsage(true, &.{2}), .ok = false }, // a client's
        .{ .usage = b.extendedKeyUsage(false, &.{2}), .ok = false },
    }) |t| {
        const leaf = b.certificate(.{ .subject = "leaf", .issuer = "root", .key = 2, .signer = 1, .extensions = &.{ b.dnsName("a.test"), t.usage } });
        var buf: [4096]u8 = undefined;
        const verdict = judgeServer(&bundle, "a.test", try buildCertificate(&buf, &.{leaf}));
        if (t.ok) try verdict else try std.testing.expectError(error.BadCertificate, verdict);
    }
}

test "parseCertificateRequest and parseCertificateList reject malformed input" {
    var clients: test_certs.ClientCerts = undefined;
    try clients.load(std.testing.allocator);
    defer clients.deinit(std.testing.allocator);
    const auth: ClientAuth = .{ .ca_bundle = &clients.bundle, .authorities = &.{ 0, 3, 0, 1, 0x30 } };
    var buf: [256]u8 = undefined;
    const req = try buildCertificateRequest(&buf, &auth);
    try std.testing.expectEqualSlices(u8, &client_auth_signature_schemes, try parseCertificateRequest(req[4..]));
    // Every truncation fails cleanly.
    for (0..req.len - 4) |n| {
        if (parseCertificateRequest(req[4..][0..n])) |_| return error.TestUnexpectedResult else |_| {}
    }
    try std.testing.expectError(error.IllegalParameter, parseCertificateRequest(&.{ 1, 0, 0, 0 }));
    try std.testing.expectError(error.MissingExtension, parseCertificateRequest(&.{ 0, 0, 0 }));

    var chain: [2][]const u8 = undefined;
    try std.testing.expectEqual(null, try parseCertificateList(&.{ 0, 0, 0, 0 }, &chain));
    try std.testing.expectError(error.IllegalParameter, parseCertificateList(&.{ 1, 0, 0, 0 }, &chain));
    try std.testing.expectError(error.DecodeError, parseCertificateList(&.{ 0, 0, 0, 5, 0, 0, 1, 0xaa, 0 }, &chain));
    const one = [_]u8{ 0, 0, 0, 6, 0, 0, 1, 0xaa, 0, 0 };
    try std.testing.expectEqual(@as(usize, 1), (try parseCertificateList(&one, &chain)).?.len);
    const three = [_]u8{ 0, 0, 0, 18, 0, 0, 1, 0xaa, 0, 0, 0, 0, 1, 0xbb, 0, 0, 0, 0, 1, 0xcc, 0, 0 };
    try std.testing.expectError(error.BadCertificate, parseCertificateList(&three, &chain));
}

test "a CertificateRequest with more authorities than its extensions may hold can't be built" {
    // RFC 8446 §4.3.2: 2^16-1 bytes of extensions.
    const all = try std.testing.allocator.alloc(u8, 70_000);
    defer std.testing.allocator.free(all);
    @memset(all, 0);
    var buf: [80_000]u8 = undefined;
    const rest = (try buildCertificateRequest(&buf, &.{ .ca_bundle = undefined, .authorities = all[0..1] })).len - 7 - 1;
    _ = try buildCertificateRequest(&buf, &.{ .ca_bundle = undefined, .authorities = all[0 .. 0xffff - rest] });
    try std.testing.expectError(error.BufferTooSmall, buildCertificateRequest(&buf, &.{ .ca_bundle = undefined, .authorities = all[0 .. 0x10000 - rest] }));
    try std.testing.expectError(error.BufferTooSmall, buildCertificateRequest(&buf, &.{ .ca_bundle = undefined, .authorities = all }));
}

test "client: a CertificateRequest whose signature_algorithms claim more than there is is a DecodeError" {
    for ([_][2]u8{ .{ 0xff, 0xff }, .{ 0xff, 0xfe }, .{ 0, 2 } }) |claimed| {
        try std.testing.expectError(error.DecodeError, parseCertificateRequest(&(.{ 0, 0, 6, 0, 13, 0, 2 } ++ claimed)));
    }
}

test "client: a server's Certificate with a context is refused" {
    // Only an answer to a CertificateRequest carries one (RFC 8446 4.4.2).
    for ([_]u8{ 1, 0xff }) |context_len| {
        var client = Tls13Handshake.initClient(test_client_config, .{});
        client.state = .client_wait_certificate;
        client.provideData(&.{ 0x0b, 0, 0, 5, context_len, 0, 0, 0, 0 });
        try std.testing.expectError(error.IllegalParameter, client.step());
    }
}

/// Anything `certificateWellFormed` passes must be safe to walk with std's
/// parser and our extension readers.
fn walkAccepted(der: []const u8) void {
    if (!certificateWellFormed(der)) return;
    const c: Certificate = .{ .buffer = der, .index = 0 };
    const p = c.parse() catch return;
    for ([_][]const u8{ "localhost", "127.0.0.1" }) |name| verifyServerName(p, name) catch {};
    if (p.pub_key_algo == .rsaEncryption) _ = Certificate.rsa.PublicKey.parseDer(p.pubKey()) catch {};
    _ = clientLeafUsageOk(der);
    _ = issuerConstraintsOk(der, 1);
}

test "certificateWellFormed: random corruption never crashes the parsers behind it" {
    var prng = std.Random.DefaultPrng.init(0x5eed);
    const r = prng.random();
    var buf: [2048]u8 = undefined;
    const pems = [_][]const u8{ test_certs.client_pem, test_certs.client_rsa_pem, test_certs.test_rsa_pem };
    for (pems) |pem| {
        const der = try parsePemCert(pem, &buf);
        var copy: [2048]u8 = undefined;
        for (0..5000) |_| {
            @memcpy(copy[0..der.len], der);
            for (0..r.intRangeAtMost(usize, 1, 4)) |_| copy[r.uintLessThan(usize, der.len)] = r.int(u8);
            walkAccepted(copy[0..r.intRangeAtMost(usize, der.len / 2, der.len)]);
            walkAccepted(copy[0..der.len]);
        }
    }
}

test "certificateWellFormed: real certificates pass, every truncation and a lying length fail" {
    var buf: [2048]u8 = undefined;
    const pems = [_][]const u8{ test_certs.client_pem, test_certs.client_rsa_pem, test_certs.test_localhost_pem, test_certs.test_ed25519_pem, test_certs.test_rsa_pem, test_certs.interop_server_pem };
    for (pems) |pem| {
        const der = try parsePemCert(pem, &buf);
        try std.testing.expect(certificateWellFormed(der));
        for (0..der.len) |n| try std.testing.expect(!certificateWellFormed(der[0..n]));
        // Each length byte bumped: never a crash, whatever the verdict.
        var copy: [2048]u8 = undefined;
        for (0..der.len) |i| {
            @memcpy(copy[0..der.len], der);
            copy[i] +%= 1;
            walkAccepted(copy[0..der.len]);
        }
    }
}

test "certificateWellFormed: a certificate has one list of extensions" {
    var arena: std.heap.ArenaAllocator = .init(std.testing.allocator);
    defer arena.deinit();
    const b: test_certs.CertBuilder = .{ .arena = arena.allocator() };
    const der = b.certificate(.{ .subject = "ca", .issuer = "root", .key = 2, .signer = 1, .extensions = &.{b.isCa()} });
    const cert = readTlv(der, 0, der.len).?;
    const tbs = readTlv(der, cert.start, cert.end).?;
    const more = b.tlv(0xa3, &.{b.tlv(0x30, &.{b.keyUsage(0x80)})});
    const twice = b.tlv(0x30, &.{ b.tlv(0x30, &.{ der[tbs.start..tbs.end], more }), der[tbs.end..cert.end] });
    try std.testing.expect(certificateWellFormed(der));
    try std.testing.expect(!certificateWellFormed(twice));
}

test "certificateWellFormed: an extension that is read as a SEQUENCE has to be one" {
    var buf: [2048]u8 = undefined;
    var seen: usize = 0;
    for ([_][]const u8{ test_certs.client_pem, test_certs.test_localhost_pem }) |pem| {
        const der = @constCast(try parsePemCert(pem, &buf));
        for ([_][]const u8{ &.{ 0x55, 0x1D, 0x11 }, &.{ 0x55, 0x1D, 0x13 }, &.{ 0x55, 0x1D, 0x25 } }) |oid| {
            const at = std.mem.indexOf(u8, der, oid) orelse continue;
            // Past `critical`, if it is there: OCTET STRING, its length, the value.
            const value = std.mem.indexOfScalarPos(u8, der, at + oid.len, 0x04).? + 2;
            try std.testing.expectEqual(0x30, der[value]);
            der[value] = 0x10; // no longer marked as holding other elements
            try std.testing.expect(!certificateWellFormed(der));
            der[value] = 0x30;
            seen += 1;
        }
    }
    try std.testing.expectEqual(4, seen); // two in each
}

/// Our client's first ClientHello, copied into `buf` for a test to rewrite.
fn testClientHello(buf: []u8, config: TlsConfig) ![]u8 {
    var client = Tls13Handshake.initClient(config, .{ .initial_max_data = 1 << 20 });
    while (true) switch (try client.step()) {
        .send_data => |sd| {
            @memcpy(buf[0..sd.data.len], sd.data);
            return buf[0..sd.data.len];
        },
        else => {},
    };
}

const test_client_config: TlsConfig = .{
    .cert_chain_der = &.{},
    .private_key_bytes = &.{},
    .alpn = &[_][]const u8{"h3"},
    .server_name = "localhost",
    .skip_cert_verify = true, // against a self-signed test server
};

/// Where the extension block starts, with its length, in a ClientHello (with
/// `server_hello` false) or a ServerHello.
fn helloExtensionBlock(msg: []const u8, server_hello: bool) usize {
    var pos: usize = 4 + 2 + 32;
    pos += 1 + msg[pos]; // legacy_session_id
    if (server_hello) return pos + 2 + 1; // cipher_suite, compression_method
    pos += 2 + readU16(msg[pos..]); // cipher_suites
    return pos + 1 + msg[pos]; // compression_methods
}

/// `msg` with the extension block at `at`, the last thing in it, not adding
/// up in one way or another; null past the last of them.
fn misfitExtensions(out: []u8, msg: []const u8, at: usize, way: usize) ?[]u8 {
    const tail: []const u8, const counted: u16 = switch (way) {
        0 => .{ "", 1 }, // the block runs past the message
        1 => .{ "\x00", 0 }, // something follows it
        2 => .{ "\x1a\x1a\x00", 3 }, // it ends in an extension's header
        3 => .{ "\x1a\x1a\x00\x02\x00", 5 }, // or in its data
        else => return null,
    };
    const len = msg.len + tail.len;
    @memcpy(out[0..msg.len], msg);
    @memcpy(out[msg.len..len], tail);
    writeU16(out[at..], readU16(msg[at..]) + counted);
    std.mem.writeInt(u24, out[1..4], @intCast(len - 4), .big);
    return out[0..len];
}

/// `msg` with extension `ext`'s data replaced, or the extension left out if
/// null, written to `out`.
fn withExtension(out: []u8, msg: []const u8, ext: tls.ExtensionType, server_hello: bool, data: ?[]const u8) []u8 {
    const block = helloExtensionBlock(msg, server_hello);
    const at = helloExtension(msg, ext, server_hello).? - 4;
    const end = at + 4 + readLen(msg[at + 2 ..]);
    @memcpy(out[0..at], msg[0..at]);
    var len = at;
    if (data) |d| {
        len = writeExtHeader(out, at, @backingInt(ext), d.len) + d.len;
        @memcpy(out[len - d.len .. len], d);
    }
    @memcpy(out[len..][0 .. msg.len - end], msg[end..]);
    len += msg.len - end;
    writeU16(out[block..], @intCast(len - block - 2));
    std.mem.writeInt(u24, out[1..4], @intCast(len - 4), .big);
    return out[0..len];
}

/// Where extension `ext`'s data starts in a ClientHello (with
/// `server_hello` false) or a ServerHello.
fn helloExtension(msg: []const u8, ext: tls.ExtensionType, server_hello: bool) ?usize {
    var pos = helloExtensionBlock(msg, server_hello);
    const end = pos + 2 + readU16(msg[pos..]);
    pos += 2;
    while (pos + 4 <= end) {
        const len = readU16(msg[pos + 2 ..]);
        if (readU16(msg[pos..]) == @backingInt(ext)) return pos + 4;
        pos += 4 + len;
    }
    return null;
}

/// `ch` with its cipher_suites replaced by `suites`, written to `out`.
fn withCipherSuites(out: []u8, ch: []const u8, suites: []const u16) []u8 {
    const at = 4 + 2 + 32 + 1 + @as(usize, ch[4 + 2 + 32]);
    const rest = ch[at + 2 + readU16(ch[at..]) ..];
    @memcpy(out[0..at], ch[0..at]);
    writeU16(out[at..], @intCast(2 * suites.len));
    for (suites, 0..) |s, i| writeU16(out[at + 2 + 2 * i ..], s);
    const len = at + 2 + 2 * suites.len + rest.len;
    @memcpy(out[at + 2 + 2 * suites.len ..][0..rest.len], rest);
    std.mem.writeInt(u24, out[1..4], @intCast(len - 4), .big);
    return out[0..len];
}

/// A server with an ECDSA certificate, given `ch`; returns its first flight.
fn testServerAnswer(server: *Tls13Handshake, certs: *const test_certs.TestCerts, ch: []const u8) ![]const u8 {
    const ec = certs.entries[0].cert;
    server.* = Tls13Handshake.initServer(.{
        .cert_chain_der = ec.cert_chain_der,
        .private_key_bytes = ec.private_key_bytes,
        .private_key_algorithm = ec.private_key_algorithm,
        .alpn = &[_][]const u8{"h3"},
    }, .{ .initial_max_data = 1 << 20 });
    server.provideData(ch);
    while (true) switch (try server.step()) {
        .send_data => |sd| return sd.data,
        else => {},
    };
}

test "transport parameters that can't be read are a TransportParameterError at either end" {
    // RFC 9000 §7.4.
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    for ([_]bool{ false, true }) |from_server| {
        errdefer std.debug.print("from the server: {}\n", .{from_server});
        var client = Tls13Handshake.initClient(test_client_config, .{});
        var server = Tls13Handshake.initServer(.{
            .cert_chain_der = &certs.chains[0],
            .private_key_bytes = certs.entries[0].cert.private_key_bytes,
            .alpn = test_client_config.alpn,
        }, .{});
        const end = if (from_server) &server else &client;
        try end.setRawTransportParams(&.{ 0x04, 0x08, 0x00 }); // ends in initial_max_data
        try std.testing.expectError(error.TransportParameterError, driveLoopback(&client, &server));
    }
}

test "a key share that is no point, or makes a secret of zeros, is an IllegalParameter" {
    // RFC 8446 §4.2.8.2, §7.4.2.
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    for ([_]tls.NamedGroup{ .x25519, .secp256r1 }) |group| {
        errdefer std.debug.print("{t}\n", .{group});
        var config = test_client_config;
        config.key_share_groups = &.{group};
        var client = Tls13Handshake.initClient(config, .{});
        const hello = (try client.step()).send_data.data;
        var server: Tls13Handshake = undefined;
        const answer = try testServerAnswer(&server, &certs, hello);

        // The list of one, as a client sends it, and that one alone.
        var share: [2 + 4 + 65]u8 = @splat(0);
        const len: u16 = if (group == .x25519) 32 else 65;
        writeU16(&share, 4 + len);
        writeU16(share[2..], @backingInt(group));
        writeU16(share[4..], len);
        if (group == .secp256r1) share[6] = 4; // uncompressed, x = y = 0
        var out: [2048]u8 = undefined;
        client.provideData(withExtension(&out, answer, .key_share, true, share[2..][0 .. 4 + len]));
        try std.testing.expectError(error.IllegalParameter, client.step());
        try std.testing.expectError(error.IllegalParameter, testServerAnswer(&server, &certs, withExtension(&out, hello, .key_share, false, share[0 .. 6 + len])));
    }
}

test "server: a ClientHello with no share in a group it supports gets a HelloRetryRequest" {
    // OpenSSL's `-groups X25519MLKEM768:X25519` sends a share for the first
    // group only, and lists X25519 in supported_groups.
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    var buf: [2048]u8 = undefined;
    const ch = try testClientHello(&buf, test_client_config);
    const ks = helloExtension(ch, .key_share, false).?;
    var at = ks + 2;
    while (at < ks + 2 + readU16(ch[ks..])) : (at += 4 + readU16(ch[at + 2 ..])) writeU16(ch[at..], 0x11ec);

    var server: Tls13Handshake = undefined;
    const hrr = try testServerAnswer(&server, &certs, ch);
    try std.testing.expectEqual(@as(u8, @backingInt(tls.HandshakeType.server_hello)), hrr[0]);
    try std.testing.expectEqualSlices(u8, &tls.hello_retry_request_sequence, hrr[6..38]);
    const sel = helloExtension(hrr, .key_share, true).?;
    try std.testing.expectEqual(@as(u16, 2), readU16(hrr[sel - 2 ..]));
    try std.testing.expectEqual(@as(u16, @backingInt(tls.NamedGroup.x25519)), readU16(hrr[sel..]));
}

test "server: a ClientHello with no group in common still fails" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    var buf: [2048]u8 = undefined;
    const ch = try testClientHello(&buf, test_client_config);
    const ks = helloExtension(ch, .key_share, false).?;
    var at = ks + 2;
    while (at < ks + 2 + readU16(ch[ks..])) : (at += 4 + readU16(ch[at + 2 ..])) writeU16(ch[at..], 0x11ec);
    const sg = helloExtension(ch, .supported_groups, false).?;
    at = sg + 2;
    while (at < sg + 2 + readU16(ch[sg..])) : (at += 2) writeU16(ch[at..], 0x11ec);

    var server: Tls13Handshake = undefined;
    try std.testing.expectError(error.NoKeyShare, testServerAnswer(&server, &certs, ch));
}

test "server: only a group the client lists is used, whatever it sends a share for" {
    // RFC 8446 §4.1.1: supported_groups says what the client supports.
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    var buf: [2048]u8 = undefined;
    var out: [2048]u8 = undefined;
    const ch = try testClientHello(&buf, test_client_config); // an X25519 share

    var server: Tls13Handshake = undefined;
    const hrr = try testServerAnswer(&server, &certs, withExtension(&out, ch, .supported_groups, false, "\x00\x02\x00\x17"));
    try std.testing.expectEqualSlices(u8, &tls.hello_retry_request_sequence, hrr[6..38]);
    try std.testing.expectEqual(@as(u16, @backingInt(tls.NamedGroup.secp256r1)), readU16(hrr[helloExtension(hrr, .key_share, true).?..]));

    try std.testing.expectError(error.NoKeyShare, testServerAnswer(&server, &certs, withExtension(&out, ch, .supported_groups, false, "\x00\x02\x00\x18")));
}

test "server: supported_groups without key_share, or the other way round, is missing_extension" {
    // RFC 8446 §9.2.
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    var buf: [2048]u8 = undefined;
    var out: [2048]u8 = undefined;
    const ch = try testClientHello(&buf, test_client_config);
    for ([_]tls.ExtensionType{ .supported_groups, .key_share }) |missing| {
        errdefer std.debug.print("without {t}\n", .{missing});
        var server: Tls13Handshake = undefined;
        try std.testing.expectError(error.MissingExtension, testServerAnswer(&server, &certs, withExtension(&out, ch, missing, false, null)));
    }
}

test "server: no cipher suite in common is a handshake_failure, not protocol_version" {
    // RFC 8446 4.1.1: no suite in common is handshake_failure; protocol_version
    // is for a version mismatch.
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    var buf: [2048]u8 = undefined;
    var out: [2048]u8 = undefined;
    const ch = withCipherSuites(&out, try testClientHello(&buf, test_client_config), &.{0x1302});
    var server: Tls13Handshake = undefined;
    try std.testing.expectError(error.HandshakeFailure, testServerAnswer(&server, &certs, ch));
}

test "server: AES-128-GCM over ChaCha20, unless the client lists ChaCha20 first" {
    // OpenSSL lists TLS_AES_256_GCM_SHA384 first and ChaCha20 before
    // AES-128-GCM, so taking the client's first one we support gave every
    // OpenSSL client ChaCha20.
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const aes: quic_crypto.CipherSuite = if (std.crypto.core.aes.has_hardware_support) .aes_128_gcm_sha256 else .chacha20_poly1305_sha256;
    const cases = [_]struct { suites: []const u16, want: quic_crypto.CipherSuite }{
        .{ .suites = &.{ 0x1302, 0x1303, 0x1301 }, .want = aes },
        .{ .suites = &.{ 0x1301, 0x1303 }, .want = aes },
        .{ .suites = &.{ 0x1303, 0x1301 }, .want = .chacha20_poly1305_sha256 },
        .{ .suites = &.{0x1303}, .want = .chacha20_poly1305_sha256 },
    };
    var buf: [2048]u8 = undefined;
    const base = try testClientHello(&buf, test_client_config);
    for (cases) |c| {
        var out: [2048]u8 = undefined;
        var server: Tls13Handshake = undefined;
        _ = try testServerAnswer(&server, &certs, withCipherSuites(&out, base, c.suites));
        try std.testing.expectEqual(c.want, server.negotiated_cipher_suite);
    }
}

test "client: offers ecdsa_secp384r1_sha384, and takes a P-384 CertificateVerify" {
    // A server whose only certificate is P-384, as OpenSSL's can be, fails the
    // handshake unless the client offers the scheme.
    var buf: [2048]u8 = undefined;
    const ch = try testClientHello(&buf, test_client_config);
    const sa = helloExtension(ch, .signature_algorithms, false).?;
    const offered = ch[sa + 2 ..][0..readU16(ch[sa..])];
    try std.testing.expect(std.mem.indexOf(u8, offered, &.{ 0x05, 0x03 }) != null);

    const P384 = std.crypto.sign.ecdsa.EcdsaP384Sha384;
    const kp = P384.KeyPair.generate(std.testing.io);
    var client = Tls13Handshake.initClient(.{
        .cert_chain_der = &.{},
        .private_key_bytes = &.{},
        .alpn = &[_][]const u8{"h3"},
        .server_name = "localhost",
        .skip_cert_verify = false,
    }, .{});
    client.state = .client_wait_certificate_verify;
    const pub_key = kp.public_key.toUncompressedSec1();
    @memcpy(client.leaf_pub_key_buf[0..pub_key.len], &pub_key);
    client.leaf_pub_key_len = pub_key.len;
    client.leaf_pub_key_algo = .X9_62_id_ecPublicKey;

    const label = "TLS 1.3, server CertificateVerify";
    var content: [64 + label.len + 1 + 32]u8 = undefined;
    @memset(content[0..64], 0x20);
    @memcpy(content[64..][0..label.len], label);
    content[64 + label.len] = 0;
    content[64 + label.len + 1 ..].* = client.transcript.current();
    var der_buf: [P384.Signature.der_encoded_length_max]u8 = undefined;
    const der = (try kp.sign(&content, null)).toDer(&der_buf);

    var cv: [8 + P384.Signature.der_encoded_length_max]u8 = undefined;
    cv[0] = @backingInt(tls.HandshakeType.certificate_verify);
    std.mem.writeInt(u24, cv[1..4], @intCast(4 + der.len), .big);
    writeU16(cv[4..], @backingInt(tls.SignatureScheme.ecdsa_secp384r1_sha384));
    writeU16(cv[6..], @intCast(der.len));
    @memcpy(cv[8..][0..der.len], der);
    client.provideData(cv[0 .. 8 + der.len]);
    _ = try client.step();
    try std.testing.expectEqual(HandshakeState.client_wait_finished, client.state);
}

/// Runs a client and a server to completion, the client then reading the
/// server's NewSessionTicket; says which installed 0-RTT keys.
fn runLoopback(client: *Tls13Handshake, server: *Tls13Handshake) !struct { client_early: bool, server_early: bool } {
    var client_done = false;
    var server_done = false;
    var client_early = false;
    var server_early = false;
    var i: usize = 0;
    while ((!client_done or !server_done) and i < 100) : (i += 1) {
        if (!client_done) switch (try client.step()) {
            .send_data => server.provideData(client.out_buf[0..client.out_len]),
            .install_keys => |ik| if (ik.level == .early_data) {
                client_early = true;
            },
            .complete => client_done = true,
            else => {},
        };
        if (!server_done) switch (try server.step()) {
            .send_data => client.provideData(server.out_buf[0..server.out_len]),
            .install_keys => |ik| if (ik.level == .early_data) {
                server_early = true;
            },
            .complete => server_done = true,
            else => {},
        };
    }
    try std.testing.expect(client_done and server_done);
    i = 0;
    while (i < 10) : (i += 1) switch (try client.step()) {
        ._continue => continue,
        else => break,
    };
    try std.testing.expectEqualSlices(u8, &client.key_schedule.client_app_traffic_secret, &server.key_schedule.client_app_traffic_secret);
    try std.testing.expectEqualSlices(u8, &client.key_schedule.server_app_traffic_secret, &server.key_schedule.server_app_traffic_secret);

    try std.testing.expectEqualSlices(u8, &client.key_schedule.exporter_master_secret, &server.key_schedule.exporter_master_secret);
    return .{ .client_early = client_early, .server_early = server_early };
}

test "loopback handshake: a protocol is agreed on, or there is no connection" {
    // RFC 9001 §8.1. Going on, each side would take its own first for agreed.
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    const T = struct { client: []const []const u8, server: []const []const u8, agreed: ?[]const u8 };
    for ([_]T{
        .{ .client = &.{}, .server = &.{"h3"}, .agreed = null },
        .{ .client = &.{"h3"}, .server = &.{}, .agreed = null },
        .{ .client = &.{"h3"}, .server = &.{"moqt-18"}, .agreed = null },
        .{ .client = &.{ "h3", "moqt-18" }, .server = &.{ "moqt-17", "moqt-18" }, .agreed = "moqt-18" },
        .{ .client = &.{}, .server = &.{}, .agreed = "" }, // nobody asks for one
    }) |t| {
        var client_config = test_client_config;
        client_config.alpn = t.client;
        const tp: transport_params.TransportParams = .{ .initial_max_data = 1 << 20 };
        var client = Tls13Handshake.initClient(client_config, tp);
        var server = Tls13Handshake.initServer(.{
            .cert_chain_der = ec.cert_chain_der,
            .private_key_bytes = ec.private_key_bytes,
            .private_key_algorithm = ec.private_key_algorithm,
            .alpn = t.server,
            .ticket_key = @splat(7),
        }, tp);
        const agreed = t.agreed orelse {
            try std.testing.expectError(error.NoApplicationProtocol, runLoopback(&client, &server));
            continue;
        };
        _ = try runLoopback(&client, &server);
        try std.testing.expectEqualStrings(agreed, server.negotiatedAlpn());
        try std.testing.expectEqualStrings(agreed, client.negotiatedAlpn());
        try std.testing.expectEqualStrings(agreed, client.received_ticket.?.getAlpn());
    }
}

test "loopback handshake: a protocol's name is agreed on whole, up to the 255 bytes it may have" {
    // RFC 7301 §3.1.
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    const long: [255]u8 = @splat('p');
    for ([_]usize{ 32, 33, 255 }) |len| {
        errdefer std.debug.print("{d} bytes\n", .{len});
        const name = long[0..len];
        var client_config = test_client_config;
        client_config.alpn = &.{name};
        client_config.enable_early_data = true;
        const server_config: TlsConfig = .{
            .cert_chain_der = ec.cert_chain_der,
            .private_key_bytes = ec.private_key_bytes,
            .private_key_algorithm = ec.private_key_algorithm,
            .alpn = &.{ long[0 .. len - 1], name },
            .ticket_key = @splat(7),
            .enable_early_data = true,
        };
        var ticket: ?SessionTicket = null;
        for ([_]bool{ false, true }) |resumed| {
            client_config.session_ticket = if (ticket) |*k| k else null;
            var client = Tls13Handshake.initClient(client_config, .{});
            var server = Tls13Handshake.initServer(server_config, .{});
            const r = try runLoopback(&client, &server);
            try std.testing.expectEqualStrings(name, client.negotiatedAlpn());
            try std.testing.expectEqualStrings(name, server.negotiatedAlpn());
            try std.testing.expectEqual(resumed, server.using_psk);
            // A client's ticket has room for 32 bytes, and 0-RTT goes by them.
            try std.testing.expectEqual(resumed and len <= 32, r.server_early);
            ticket = client.received_ticket.?;
        }
    }
}

test "loopback handshake through a HelloRetryRequest, fresh and resumed" {
    // A client sending no key share leaves the group to the server, which
    // asks for one. Resumed, the PSK binder covers the retry too, and 0-RTT
    // is off (RFC 8446 4.2.10).
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    var ticket_key: [16]u8 = undefined;
    sys.randomBytes(&ticket_key);
    const server_config: TlsConfig = .{
        .cert_chain_der = ec.cert_chain_der,
        .private_key_bytes = ec.private_key_bytes,
        .private_key_algorithm = ec.private_key_algorithm,
        .alpn = &[_][]const u8{"h3"},
        .ticket_key = ticket_key,
    };
    var client_config = test_client_config;
    client_config.key_share_groups = &.{};
    const tp: transport_params.TransportParams = .{ .initial_max_data = 1 << 20, .initial_max_streams_bidi = 100 };

    var server1 = Tls13Handshake.initServer(server_config, tp);
    var client1 = Tls13Handshake.initClient(client_config, tp);
    _ = try runLoopback(&client1, &server1);
    try std.testing.expect(client1.hrr_seen and server1.hrr_seen);
    try std.testing.expectEqual(tls.NamedGroup.x25519, client1.negotiated_group);
    const ticket = client1.received_ticket orelse return error.TestUnexpectedResult;

    client_config.session_ticket = &ticket;
    var server2 = Tls13Handshake.initServer(server_config, tp);
    var client2 = Tls13Handshake.initClient(client_config, tp);
    const r = try runLoopback(&client2, &server2);
    try std.testing.expect(client2.hrr_seen and server2.hrr_seen);
    try std.testing.expect(client2.using_psk and server2.using_psk);
    try std.testing.expect(!r.server_early);
    try std.testing.expect(!client2.zero_rtt_accepted);
}

test "loopback handshake: a client whose ticket is declined gets a full one, through a HelloRetryRequest too" {
    // A server restarted with another ticket key, and one that takes none.
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    var server_config: TlsConfig = .{
        .cert_chain_der = ec.cert_chain_der,
        .private_key_bytes = ec.private_key_bytes,
        .private_key_algorithm = ec.private_key_algorithm,
        .alpn = &.{"h3"},
        .ticket_key = @splat(1),
    };
    const ticket = try issueTicket(server_config);
    var client_config = test_client_config;
    client_config.session_ticket = &ticket;
    for ([_]?[16]u8{ @splat(2), null }) |ticket_key| {
        server_config.ticket_key = ticket_key;
        for ([_][]const tls.NamedGroup{ &.{.x25519}, &.{} }) |shares| {
            client_config.key_share_groups = shares;
            var server = Tls13Handshake.initServer(server_config, .{});
            var client = Tls13Handshake.initClient(client_config, .{});
            try std.testing.expect(client.config.session_ticket != null); // it is offered
            const r = try runLoopback(&client, &server);
            try std.testing.expect(!client.using_psk and !server.using_psk);
            try std.testing.expect(!client.zero_rtt_accepted and !r.server_early);
        }
    }
}

test "client: the longest name and protocols it may ask for fit its ClientHello, longer ones are refused" {
    // RFC 7301 §3.1: a protocol has 1 to 255 bytes. DNS has names up to 253.
    const long: [256]u8 = @splat('a');
    const most: [8][]const u8 = @splat(long[0..255]);
    const T = struct { name: []const u8 = "localhost", alpn: []const []const u8 = &.{"h3"}, err: ?anyerror = null };
    for ([_]T{
        .{ .name = long[0..255], .alpn = &most },
        .{ .name = &long, .err = error.InvalidServerName },
        .{ .alpn = &.{ "h3", &long }, .err = error.InvalidAlpn },
        .{ .alpn = &.{ "h3", "" }, .err = error.InvalidAlpn },
        .{ .alpn = &(most ++ .{"h3"}), .err = error.InvalidAlpn },
    }, 0..) |t, i| {
        errdefer std.debug.print("case {d}\n", .{i});
        if (t.err) |err| {
            try std.testing.expectError(err, checkOffer(t.name, t.alpn));
        } else try checkOffer(t.name, t.alpn);

        // With the most of everything else: a ticket, 0-RTT, and what a retry adds.
        var ticket = madeUpTicket(SessionTicket.max_len);
        ticket.server_name = hashServerName(t.name);
        var config = test_client_config;
        config.server_name = t.name;
        config.alpn = t.alpn;
        config.key_share_groups = &.{ .x25519, .secp256r1 };
        config.session_ticket = &ticket;
        var client = Tls13Handshake.initClient(config, .{});
        if (t.err != null) {
            try std.testing.expectError(error.InternalError, client.step());
            continue;
        }
        client.tp_encoded_len = client.tp_encoded.len;
        client.hrr_cookie_len = client.hrr_cookie.len;
        client.early_data_offered = true;
        const hello = (try client.step()).send_data.data;
        try std.testing.expect(helloExtension(hello, .cookie, false) != null and helloExtension(hello, .early_data, false) != null);
        try std.testing.expect(hello.len <= client_hello_len);
    }
}

test "client: a server's address isn't sent as its name, and its ticket still resumes" {
    // RFC 6066 §3.
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const ec = certs.entries[0].cert;
    for ([_]struct { name: []const u8, sent: bool }{
        .{ .name = "192.0.2.1", .sent = false },
        .{ .name = "2001:db8::1", .sent = false },
        .{ .name = "", .sent = false },
        .{ .name = "192.0.2.1.example", .sent = true },
        .{ .name = "localhost", .sent = true },
    }) |t| {
        errdefer std.debug.print("{s}\n", .{t.name});
        var config = test_client_config;
        config.server_name = t.name;
        var ticket: ?SessionTicket = null;
        for ([_]bool{ false, true }) |resumed| {
            config.session_ticket = if (ticket) |*k| k else null;
            var client = Tls13Handshake.initClient(config, .{});
            var server = Tls13Handshake.initServer(.{
                .cert_chain_der = ec.cert_chain_der,
                .private_key_bytes = ec.private_key_bytes,
                .private_key_algorithm = ec.private_key_algorithm,
                .alpn = &.{"h3"},
                .ticket_key = @splat(7),
            }, .{});
            const hello = (try client.step()).send_data.data;
            try std.testing.expectEqual(t.sent, helloExtension(hello, .server_name, false) != null);
            server.provideData(hello);
            _ = try runLoopback(&client, &server);
            try std.testing.expectEqual(resumed, server.using_psk);
            ticket = client.received_ticket.?;
        }
    }
}

test "client: a HelloRetryRequest for P-256 gets a share made for it" {
    // The default first ClientHello carries X25519 alone, and no P-256 pair
    // exists until a server asks.
    var buf: [256]u8 = undefined;
    const for_p256 = try buildServerHello(&buf, &tls.hello_retry_request_sequence, .secp256r1, &.{}, "", false, .aes_128_gcm_sha256);
    var client = Tls13Handshake.initClient(test_client_config, .{});
    _ = try client.step();
    client.provideData(for_p256);
    const ch2 = switch (try client.step()) {
        .send_data => |d| d.data,
        else => return error.TestUnexpectedResult,
    };
    const share = std.mem.indexOf(u8, ch2, &client.p256_public) orelse return error.TestUnexpectedResult;
    _ = try P256.fromSec1(ch2[share..][0..65]);
    const derived = try P256.basePoint.mul(client.p256_secret, .big);
    try std.testing.expectEqualSlices(u8, &derived.toUncompressedSec1(), &client.p256_public);
}

test "client: a HelloRetryRequest it cannot act on is refused" {
    var buf: [256]u8 = undefined;
    const for_x25519 = try buildServerHello(&buf, &tls.hello_retry_request_sequence, .x25519, &.{}, "", false, .aes_128_gcm_sha256);

    // For a group whose share it already sent.
    var client = Tls13Handshake.initClient(test_client_config, .{});
    _ = try client.step();
    client.provideData(for_x25519);
    try std.testing.expectError(error.IllegalParameter, client.step());

    // A second one.
    var none = test_client_config;
    none.key_share_groups = &.{};
    var twice = Tls13Handshake.initClient(none, .{});
    _ = try twice.step();
    twice.provideData(for_x25519);
    switch (try twice.step()) {
        .send_data => {},
        else => return error.TestUnexpectedResult,
    }
    twice.provideData(for_x25519);
    try std.testing.expectError(error.UnexpectedMessage, twice.step());

    // For a group it does not do.
    var buf2: [256]u8 = undefined;
    const for_p384 = try buildServerHello(&buf2, &tls.hello_retry_request_sequence, .secp384r1, &.{}, "", false, .aes_128_gcm_sha256);
    var other = Tls13Handshake.initClient(none, .{});
    _ = try other.step();
    other.provideData(for_p384);
    try std.testing.expectError(error.IllegalParameter, other.step());
}

test "server: fingerprint_filter sees the first ClientHello's JA4, and can refuse it" {
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    const Deny = struct {
        var calls: u32 = 0;
        var refuse = false;
        fn admit(_: ?*anyopaque, fp: *const ja4.Ja4) bool {
            calls += 1;
            return !refuse and fp.a[0] == 'q';
        }
    };
    const ec = certs.entries[0].cert;
    const config: TlsConfig = .{
        .cert_chain_der = ec.cert_chain_der,
        .private_key_bytes = ec.private_key_bytes,
        .private_key_algorithm = ec.private_key_algorithm,
        .alpn = &[_][]const u8{"h3"},
        .fingerprint_filter = .{ .func = Deny.admit },
    };
    // No share at first: a HelloRetryRequest, and a second ClientHello
    // the filter isn't asked about.
    var none = test_client_config;
    none.key_share_groups = &.{};
    var buf: [2048]u8 = undefined;
    var client = Tls13Handshake.initClient(none, .{ .initial_max_data = 1 << 20 });
    var server = Tls13Handshake.initServer(config, .{ .initial_max_data = 1 << 20 });
    server.provideData((try client.step()).send_data.data);
    client.provideData((try server.step()).send_data.data);
    try std.testing.expect(server.hrr_seen);
    const first = server.fp.?;
    try std.testing.expectEqualStrings("q13d", first.a[0..4]);
    server.provideData((try client.step()).send_data.data);
    while (true) if (try server.step() == .send_data) break;
    try std.testing.expectEqual(@as(u32, 1), Deny.calls);
    try std.testing.expectEqual(first, server.fp.?);

    Deny.refuse = true;
    var refused = Tls13Handshake.initServer(config, .{ .initial_max_data = 1 << 20 });
    refused.provideData(try testClientHello(&buf, test_client_config));
    try std.testing.expectError(error.HandshakeFailure, refused.step());
}

test "server: a second ClientHello is the first with the share it asked for, or is refused" {
    // RFC 8446 §4.1.2. A fingerprint filter has seen the first one only.
    var certs: test_certs.TestCerts = undefined;
    try certs.load();
    var config = test_client_config;
    config.key_share_groups = &.{};
    config.alpn = &.{ "h3", "h4" };
    var client = Tls13Handshake.initClient(config, .{ .initial_max_data = 1 << 20 });
    var asked: Tls13Handshake = undefined;
    client.provideData(try testServerAnswer(&asked, &certs, (try client.step()).send_data.data));
    try std.testing.expect(asked.hrr_seen);
    const second = (try client.step()).send_data.data;

    const Way = enum { whole, padded, unknown, p256_share, two_shares, random, suites, name, no_name, alpn, groups, sig_algs, versions, modes, params };
    for (std.enums.values(Way)) |way| {
        errdefer std.debug.print("{t}\n", .{way});
        var buf: [2048]u8 = undefined;
        var other: [256]u8 = undefined;
        var w: std.Io.Writer = .fixed(&other);
        @memcpy(buf[0..second.len], second);
        var msg: []const u8 = buf[0..second.len];
        const share = second[helloExtension(second, .key_share, false).?..][0 .. 2 + 4 + 32];
        switch (way) {
            .whole => {},
            .padded, .unknown => { // 21 is padding, which may come and go (RFC 7685)
                buf[second.len..][0..6].* = .{ if (way == .padded) 0 else 0x7a, 21, 0, 2, 0, 0 };
                const block = helloExtensionBlock(second, false);
                writeU16(buf[block..], readU16(second[block..]) + 6);
                std.mem.writeInt(u24, buf[1..4], @intCast(second.len + 6 - 4), .big);
                msg = buf[0 .. second.len + 6];
            },
            .p256_share => {
                try w.writeAll(&.{ 0, 69, 0, 0x17, 0, 65 });
                try w.writeAll(&P256.basePoint.toUncompressedSec1());
                msg = withExtension(&buf, second, .key_share, false, w.buffered());
            },
            .two_shares => {
                try w.writeAll(&.{ 0, 36 + 5 });
                try w.writeAll(share[2..]);
                try w.writeAll(&.{ 0x7a, 0x7a, 0, 1, 0 });
                msg = withExtension(&buf, second, .key_share, false, w.buffered());
            },
            .random => buf[4 + 2] ^= 1,
            .suites => std.mem.swap(u8, &buf[4 + 2 + 32 + 1 + 2 + 1], &buf[4 + 2 + 32 + 1 + 2 + 3]),
            .name => buf[helloExtension(second, .server_name, false).? + 5] = 'L',
            .no_name => msg = withExtension(&buf, second, .server_name, false, null),
            .alpn => msg = withExtension(&buf, second, .application_layer_protocol_negotiation, false, "\x00\x03\x02h3"),
            .groups => msg = withExtension(&buf, second, .supported_groups, false, "\x00\x02\x00\x1d"),
            .sig_algs => msg = withExtension(&buf, second, .signature_algorithms, false, "\x00\x02\x04\x03"),
            .versions => msg = withExtension(&buf, second, .supported_versions, false, "\x04\x7a\x7a\x03\x04"),
            .modes => msg = withExtension(&buf, second, .psk_key_exchange_modes, false, "\x02\x01\x00"),
            .params => msg = withExtension(&buf, second, .quic_transport_parameters, false, "\x04\x01\x07"),
        }
        var server = asked;
        server.provideData(msg);
        switch (way) {
            .whole, .padded, .unknown => _ = try server.step(),
            else => try std.testing.expectError(error.IllegalParameter, server.step()),
        }
    }
}
