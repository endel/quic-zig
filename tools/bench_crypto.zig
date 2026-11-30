// Isolated benchmark of the cryptographic primitives used in QUIC TLS 1.3.
// Compare with tools/bench_crypto.go for apples-to-apples Zig vs Go comparison.
//
// Usage:
//   zig build bench-crypto
//
// Operations benchmarked (in order of handshake hot-path impact):
//   1. ECDSA P-256 Sign        (CertificateVerify, server per-handshake)
//   2. ECDSA P-256 Verify      (CertificateVerify, client per-handshake)
//   3. X25519 scalarmult        (Key exchange, both sides per-handshake)
//   4. AES-128-GCM encrypt      (Every outgoing packet)
//   5. AES-128-GCM decrypt      (Every incoming packet), both through std
//      and through src/quic/aes_gcm.zig, which is what packets now use
//   6. HKDF-SHA256 extract      (Key derivation, per-handshake)
//   7. HKDF-SHA256 expand       (Key derivation, multiple per-handshake)
//   8. AES-128-ECB (HP mask)    (Header protection, every packet)
//   9. 1024-bit modexp          (One of RSA's two CRT halves, per signature),
//                               both through std.crypto.ff and through
//                               src/quic/mont.zig, which is what RSA now uses
//  10. ECDSA P-256 Sign, with and without deriving the public key first

const std = @import("std");
const crypto = std.crypto;
const quic = @import("quic");
const sys = quic.sys;
const mont = quic.mont;
const ff = std.crypto.ff;

const EcdsaP256Sha256 = crypto.sign.ecdsa.EcdsaP256Sha256;
const X25519 = crypto.dh.X25519;
const Aes128Gcm = crypto.aead.aes_gcm.Aes128Gcm;
const HkdfSha256 = crypto.kdf.hkdf.HkdfSha256;
const Aes128 = crypto.core.aes.Aes128;

fn benchNs(comptime f: anytype, args: anytype, iterations: u32) f64 {
    // Warmup
    var warmup: u32 = 0;
    while (warmup < 10) : (warmup += 1) {
        _ = @call(.auto, f, args);
    }

    const start = sys.nanoTimestamp();
    var i: u32 = 0;
    while (i < iterations) : (i += 1) {
        _ = @call(.auto, f, args);
    }
    const elapsed = sys.nanoTimestamp() - start;
    return @as(f64, @floatFromInt(elapsed)) / @as(f64, @floatFromInt(iterations));
}

// The inputs are valid by construction (mainSetup, mainBenchRsaAndSign), so the
// `catch unreachable`s in the timed functions below never fire.

// ── ECDSA P-256 Sign ──

fn ecdsaSign(key_pair: EcdsaP256Sha256.KeyPair, msg: *const [130]u8) EcdsaP256Sha256.Signature {
    return key_pair.sign(msg, null) catch unreachable;
}

// ── ECDSA P-256 Verify ──

fn ecdsaVerify(sig: EcdsaP256Sha256.Signature, msg: *const [130]u8, pub_key: EcdsaP256Sha256.PublicKey) bool {
    sig.verify(msg, pub_key) catch return false;
    return true;
}

// ── RSA's CRT half, both ways ──

fn ffModexp(m: *const [128]u8, base: *const [128]u8, exp: *const [128]u8, out: *[128]u8) void {
    const M = ff.Modulus(1024);
    const fm = M.fromBytes(m, .big) catch unreachable;
    const fe = M.Fe.fromBytes(fm, base, .big) catch unreachable;
    const r = fm.powWithEncodedExponent(fe, exp, .big) catch unreachable;
    r.toBytes(out, .big) catch unreachable;
}

fn montModexp(m: *const [128]u8, base: *const [128]u8, exp: *const [128]u8, out: *[128]u8) void {
    const mm = mont.Modulus.fromBytes(m) catch unreachable;
    mm.pow(base, exp, out) catch unreachable;
}

// ── ECDSA P-256 Sign, with and without the redundant public-key derivation ──

fn ecdsaSignTable(sk: *const EcdsaP256Sha256.SecretKey, msg: []const u8) u8 {
    const sig = quic.ecdsa_p256.sign(sk.toBytes(), msg, null) catch unreachable;
    return sig.r[0];
}

fn ecdsaSignNoPublicKey(sk: *const EcdsaP256Sha256.SecretKey, msg: *const [130]u8) EcdsaP256Sha256.Signature {
    // The signer reads only the secret key, so the public half need not exist.
    const kp = EcdsaP256Sha256.KeyPair{ .secret_key = sk.*, .public_key = undefined };
    return kp.sign(msg, null) catch unreachable;
}

fn ecdsaSignDerivingPublicKey(sk: *const EcdsaP256Sha256.SecretKey, msg: *const [130]u8) EcdsaP256Sha256.Signature {
    const kp = EcdsaP256Sha256.KeyPair.fromSecretKey(sk.*) catch unreachable;
    return kp.sign(msg, null) catch unreachable;
}

// ── X25519 ──

fn x25519Scalarmult(secret: *const [32]u8, public: *const [32]u8) [32]u8 {
    return X25519.scalarmult(secret.*, public.*) catch unreachable;
}

// ── AES-128-GCM Encrypt ──
// The AES-GCM calls are noinline: inlined into the timing loop, the round
// keys stay in registers across iterations, which a packet never gets.

noinline fn aesGcmEncrypt(
    key: *const [16]u8,
    nonce: *const [12]u8,
    plaintext: *const [1200]u8,
    ad: *const [20]u8,
    out: *[1200]u8,
    tag: *[16]u8,
) void {
    Aes128Gcm.encrypt(out, tag, plaintext, ad, nonce.*, key.*);
}

// ── AES-128-GCM Decrypt ──

noinline fn aesGcmDecrypt(
    key: *const [16]u8,
    nonce: *const [12]u8,
    ciphertext: *const [1200]u8,
    ad: *const [20]u8,
    tag: *const [16]u8,
    out: *[1200]u8,
) bool {
    Aes128Gcm.decrypt(out, ciphertext, tag.*, ad, nonce.*, key.*) catch return false;
    return true;
}

// ── AES-128-GCM with the per-key work cached (what packet protection uses) ──

noinline fn aesGcmCtxEncrypt(
    ctx: *const quic.aes_gcm.Ctx,
    nonce: *const [12]u8,
    plaintext: *const [1200]u8,
    ad: *const [20]u8,
    out: *[1200]u8,
    tag: *[16]u8,
) void {
    ctx.encrypt(out, tag, plaintext, ad, nonce.*);
}

noinline fn aesGcmCtxDecrypt(
    ctx: *const quic.aes_gcm.Ctx,
    nonce: *const [12]u8,
    ciphertext: *const [1200]u8,
    ad: *const [20]u8,
    tag: *const [16]u8,
    out: *[1200]u8,
) bool {
    ctx.decrypt(out, ciphertext, tag.*, ad, nonce.*) catch return false;
    return true;
}

// ── HKDF Extract ──

fn hkdfExtract(salt: *const [32]u8, ikm: *const [32]u8) [32]u8 {
    return HkdfSha256.extract(salt, ikm);
}

// ── HKDF Expand ──

fn hkdfExpand(prk: *const [32]u8, info: *const [50]u8) [32]u8 {
    var out: [32]u8 = undefined;
    HkdfSha256.expand(&out, info, prk.*);
    return out;
}

// ── AES-128-ECB (Header Protection) ──

fn aesEcbEncrypt(ctx: @TypeOf(Aes128.initEnc(undefined)), sample: *const [16]u8) [16]u8 {
    var out: [16]u8 = undefined;
    ctx.encrypt(&out, sample);
    return out;
}

const N_SIGN: u32 = 1000;
const N_VERIFY: u32 = 1000;
const N_X25519: u32 = 5000;
const N_AES: u32 = 100_000;
const N_HKDF: u32 = 100_000;
const N_HP: u32 = 500_000;

/// Keys and buffers the benchmarks run over.
const Inputs = struct {
    ecdsa_kp: EcdsaP256Sha256.KeyPair,
    sign_content: [130]u8,
    sig: EcdsaP256Sha256.Signature,
    x25519_secret: [32]u8,
    x25519_public: [32]u8,
    aes_key: [16]u8,
    aes_nonce: [12]u8,
    plaintext: [1200]u8,
    ciphertext: [1200]u8,
    aes_tag: [16]u8,
    ad: [20]u8,
    hkdf_salt: [32]u8,
    hkdf_ikm: [32]u8,
    hkdf_info: [50]u8,
    prk: [32]u8,
    aes_ctx: @TypeOf(Aes128.initEnc(undefined)),
    hp_sample: [16]u8,
};

/// ns/op of each benchmark, in the order they run.
const Results = struct {
    sign_ns: f64,
    verify_ns: f64,
    x25519_ns: f64,
    enc_ns: f64,
    dec_ns: f64,
    ctx_enc_ns: f64,
    ctx_dec_ns: f64,
    extract_ns: f64,
    expand_ns: f64,
    hp_ns: f64,
    ff_ns: f64,
    mont_ns: f64,
    sign_only_ns: f64,
    sign_derive_ns: f64,
    sign_table_ns: f64,
};

fn mainSetup(in: *Inputs) void {
    // ECDSA P-256
    var ecdsa_seed: [EcdsaP256Sha256.KeyPair.seed_length]u8 = undefined;
    sys.randomBytes(&ecdsa_seed);
    // Fails only for a seed that reduces to zero.
    in.ecdsa_kp = EcdsaP256Sha256.KeyPair.generateDeterministic(ecdsa_seed) catch unreachable;
    @memset(in.sign_content[0..64], 0x20);
    @memcpy(in.sign_content[64..97], "TLS 1.3, server CertificateVerify");
    in.sign_content[97] = 0x00;
    @memset(in.sign_content[98..130], 0xAA); // fake transcript hash (32 bytes)

    in.sig = ecdsaSign(in.ecdsa_kp, &in.sign_content);

    // X25519
    sys.randomBytes(&in.x25519_secret);
    in.x25519_public = X25519.recoverPublicKey(in.x25519_secret);

    // AES-128-GCM
    sys.randomBytes(&in.aes_key);
    sys.randomBytes(&in.aes_nonce);
    sys.randomBytes(&in.plaintext);
    sys.randomBytes(&in.ad);
    Aes128Gcm.encrypt(&in.ciphertext, &in.aes_tag, &in.plaintext, &in.ad, in.aes_nonce, in.aes_key);

    // HKDF
    sys.randomBytes(&in.hkdf_salt);
    sys.randomBytes(&in.hkdf_ikm);
    sys.randomBytes(&in.hkdf_info);
    in.prk = HkdfSha256.extract(&in.hkdf_salt, &in.hkdf_ikm);

    // AES-128-ECB
    in.aes_ctx = Aes128.initEnc(in.aes_key);
    sys.randomBytes(&in.hp_sample);
}

fn mainBenchPrimitives(in: *Inputs, r: *Results) void {
    var dec_out: [1200]u8 = undefined;

    r.sign_ns = benchNs(ecdsaSign, .{ in.ecdsa_kp, &in.sign_content }, N_SIGN);
    r.verify_ns = benchNs(ecdsaVerify, .{ in.sig, &in.sign_content, in.ecdsa_kp.public_key }, N_VERIFY);
    r.x25519_ns = benchNs(x25519Scalarmult, .{ &in.x25519_secret, &in.x25519_public }, N_X25519);
    r.enc_ns = benchNs(aesGcmEncrypt, .{ &in.aes_key, &in.aes_nonce, &in.plaintext, &in.ad, &in.ciphertext, &in.aes_tag }, N_AES);
    r.dec_ns = benchNs(aesGcmDecrypt, .{ &in.aes_key, &in.aes_nonce, &in.ciphertext, &in.ad, &in.aes_tag, &dec_out }, N_AES);
    const gcm_ctx = quic.aes_gcm.Ctx.init(in.aes_key);
    r.ctx_enc_ns = benchNs(aesGcmCtxEncrypt, .{ &gcm_ctx, &in.aes_nonce, &in.plaintext, &in.ad, &in.ciphertext, &in.aes_tag }, N_AES);
    r.ctx_dec_ns = benchNs(aesGcmCtxDecrypt, .{ &gcm_ctx, &in.aes_nonce, &in.ciphertext, &in.ad, &in.aes_tag, &dec_out }, N_AES);
    r.extract_ns = benchNs(hkdfExtract, .{ &in.hkdf_salt, &in.hkdf_ikm }, N_HKDF);
    r.expand_ns = benchNs(hkdfExpand, .{ &in.prk, &in.hkdf_info }, N_HKDF);
    r.hp_ns = benchNs(aesEcbEncrypt, .{ in.aes_ctx, &in.hp_sample }, N_HP);
}

fn mainBenchRsaAndSign(in: *Inputs, r: *Results) void {
    // ── RSA's CRT half: the old modexp against the new one ──
    // A random odd 1024-bit modulus stands in for a prime: the work depends on
    // the width, not on primality.
    var rsa_m: [128]u8 = undefined;
    sys.randomBytes(&rsa_m);
    rsa_m[0] |= 0x80;
    rsa_m[127] |= 1;
    var rsa_base: [128]u8 = undefined;
    sys.randomBytes(&rsa_base);
    rsa_base[0] &= 0x7f;
    var rsa_exp: [128]u8 = undefined;
    sys.randomBytes(&rsa_exp);
    var rsa_out: [128]u8 = undefined;
    r.ff_ns = benchNs(ffModexp, .{ &rsa_m, &rsa_base, &rsa_exp, &rsa_out }, 50);
    r.mont_ns = benchNs(montModexp, .{ &rsa_m, &rsa_base, &rsa_exp, &rsa_out }, 50);

    r.sign_only_ns = benchNs(ecdsaSignNoPublicKey, .{ &in.ecdsa_kp.secret_key, &in.sign_content }, N_SIGN);
    r.sign_derive_ns = benchNs(ecdsaSignDerivingPublicKey, .{ &in.ecdsa_kp.secret_key, &in.sign_content }, N_SIGN);
    r.sign_table_ns = benchNs(ecdsaSignTable, .{ &in.ecdsa_kp.secret_key, &in.sign_content }, N_SIGN);
}

fn mainPrintResults(r: *const Results) void {
    std.debug.print("  {s:<28} {s:>10}  {s:>10}\n", .{ "Operation", "ns/op", "ops/sec" });
    std.debug.print("  ────────────────────────── ──────────  ──────────\n", .{});

    const ops = [_]struct { name: []const u8, ns: f64 }{
        .{ .name = "ECDSA P-256 Sign", .ns = r.sign_ns },
        .{ .name = "ECDSA P-256 Verify", .ns = r.verify_ns },
        .{ .name = "X25519 scalarmult", .ns = r.x25519_ns },
        .{ .name = "AES-128-GCM encrypt (1200B)", .ns = r.enc_ns },
        .{ .name = "AES-128-GCM decrypt (1200B)", .ns = r.dec_ns },
        .{ .name = "  cached ctx, encrypt", .ns = r.ctx_enc_ns },
        .{ .name = "  cached ctx, decrypt", .ns = r.ctx_dec_ns },
        .{ .name = "HKDF-SHA256 extract", .ns = r.extract_ns },
        .{ .name = "HKDF-SHA256 expand", .ns = r.expand_ns },
        .{ .name = "AES-128-ECB (HP mask)", .ns = r.hp_ns },
        .{ .name = "1024-bit modexp (std.ff)", .ns = r.ff_ns },
        .{ .name = "1024-bit modexp (mont)", .ns = r.mont_ns },
        .{ .name = "ECDSA sign, key prepared", .ns = r.sign_only_ns },
        .{ .name = "ECDSA sign, deriving pubkey", .ns = r.sign_derive_ns },
        .{ .name = "ECDSA sign, k·G off a table", .ns = r.sign_table_ns },
    };
    comptime std.debug.assert(ops.len == @typeInfo(Results).@"struct".field_names.len);

    for (ops) |op| {
        const ops_sec = 1_000_000_000.0 / op.ns;
        std.debug.print("  {s:<28} {d:>10.0}  {d:>10.0}\n", .{ op.name, op.ns, ops_sec });
    }

    std.debug.print("\n  Handshake estimate (sign + verify + x25519 + 4×HKDF):\n", .{});
    const hs_ns = r.sign_ns + r.verify_ns + r.x25519_ns + 4 * (r.extract_ns + r.expand_ns);
    std.debug.print("  {d:.0}µs per handshake ({d:.0} handshakes/s)\n", .{ hs_ns / 1000.0, 1_000_000_000.0 / hs_ns });
}

pub fn main() !void {
    std.debug.print("═══════════════════════════════════════════════════════\n", .{});
    std.debug.print("  Crypto Primitive Benchmark (Zig std.crypto)\n", .{});
    std.debug.print("  Compare with: go run tools/bench_crypto.go\n", .{});
    std.debug.print("═══════════════════════════════════════════════════════\n\n", .{});

    // Setup keys
    var rng_buf: [128]u8 = undefined;
    sys.randomBytes(&rng_buf);

    var in: Inputs = undefined;
    mainSetup(&in);

    // ── Run benchmarks ──
    var results: Results = undefined;
    mainBenchPrimitives(&in, &results);
    mainBenchRsaAndSign(&in, &results);

    mainPrintResults(&results);

    std.debug.print("\n═══════════════════════════════════════════════════════\n", .{});
}
