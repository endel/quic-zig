# Where we diverge from Zig's std

This page lists every place quic-zig copies, replaces or works around Zig
standard-library code. For each one it gives:

- what std does;
- what we do instead, and why;
- how to reproduce the numbers;
- whether Zig master still behaves the same way.

It exists for two uses. First, check it on every Zig upgrade, so we can delete
what upstream has fixed. Second, it is the material for raising these points
with the Zig project, which a person does, not an AI agent. See "Upstream
contributions" in `CLAUDE.md`.

- **Baseline:** Zig 0.17.1, the version this repo builds against. Every
  section was re-checked against 0.17.0 on 3 Oct 2026. 0.17.1 (5 Nov 2026)
  changed none of the std files these sections copy or work around except
  `std.crypto.ff`, and there only `pow`, `powPublic`, `eql`, `compare` and
  `isOdd`; item 4's bench calls `powWithEncodedExponent`, which is
  unchanged. Item 11's reproduction compiles to the same code.
- **Master:** each section says what Codeberg `ziglang/zig` master showed on
  24 Sep 2026, or the date it gives.
- **Benchmark hardware:** arm64 figures are native runs on an Apple M-series
  core. x86_64 figures in items 10 and 15 are native, on a Xeon E-2286G
  (Coffee Lake) held at 4.0 GHz with turbo off. Other x86_64 figures ran under
  Rosetta in Docker Desktop. Those are good for comparing one variant with
  another, not as absolute numbers. Confirm them on native x86 before raising
  anything upstream.

| # | Area | Our code | Kind | Upstream-worthy? |
|---|------|----------|------|------------------|
| 1 | GHASH aggregation threshold | `src/quic/ghash.zig` | vendored copy, one constant changed | yes: tuning |
| 2 | AES-GCM per-key setup | `src/quic/aes_gcm.zig` | API gap: no keyed AEAD context | yes: API |
| 3 | AES-CTR with hardware AES | `src/quic/aes_gcm.zig` (`ctrFast`) | own CTR loop and arm64 rounds | yes: perf |
| 4 | RSA modular exponentiation | `src/quic/mont.zig` | narrow replacement for `std.crypto.ff` | maybe: design question |
| 5 | ECDSA signing without deriving the public key | `src/quic/tls13.zig` `signCertificateVerify` | relies on an internal detail | yes: API |
| 6 | DER element parsing bounds | `src/quic/tls13.zig` `certificateWellFormed` | guard in front of std | yes: robustness bug |
| 7 | `std.net.Address` | `src/sockaddr.zig` | adapted copy of 0.15.2 code | no: migration choice |
| 8 | Fixed-buffer reader/writer | `src/io_compat.zig` | kept our own stream | maybe: codegen observation |
| 9 | `std.http.Server.WebSocket` | `src/http1/websocket.zig` | replacement: sans-IO codec | maybe: API scope |
| 10 | GHASH in general-purpose registers | `src/quic/aes_gcm.zig` (`ghashBlocks`) | GHASH in vector registers, arm64 and x86_64 | yes: codegen |
| 11 | 0.17 loads `[16]u8` as `u128` byte by byte | `src/quic/aes_gcm.zig` (`xorBlock`), `src/quic/ghash.zig` | `align(1)` pointer loads | yes: codegen regression |
| 12 | ECDSA P-256 signing's k·G | `src/quic/ecdsa_p256.zig` | own signer: std's steps, fixed-base table | yes: perf |
| 13 | Large allocations go straight to the kernel | `src/quic/stream.zig` (`SendLedger`) | send buffers kept for reuse | maybe: design question |
| 14 | `std.os.linux.getauxval` under libc | `src/sys.zig` (`hwcap`) | `std.c.getauxval` instead | no: fixed on master |
| 15 | AES-GCM in two passes | `src/quic/aes_gcm.zig` (`ctrGhash`) | CTR and GHASH in one loop; open writes before it verifies | yes: perf |
| 16 | A UDP send's EINVAL is a "programmer bug" | `src/sys.zig` (`sendto`) | an error like any other | yes: robustness bug |
| 17 | macOS's EINVAL for a socket option is unreachable | `src/sys.zig` (`setsockopt`) | an error like any other | yes: robustness bug |
| 18 | A certificate's name: the Common Name, and IP addresses as DNS names | `src/quic/tls13.zig` (`verifyServerName`) | our own check, std's matching | yes: RFC 9525 |

Not a std divergence, but related: std picks the AES and GHASH
implementation at **compile time** from the target's CPU features.
`-Dtarget=x86_64-linux-gnu` with no `-Dcpu` gets baseline x86_64, so AES-GCM
runs in software, about 35× slower (35 µs against 1.0 µs per 1200 B packet).
LLVM's `x86_64_v3` level does *not* include `aes` or `pclmul`. Our release
builds therefore pass `-Dcpu=x86_64_v3+aes+pclmul`; see
`.github/workflows/docker.yml`.

---

## 1. GHASH switches to 8-way aggregation too late for packets

**std** (`lib/std/crypto/ghash_polyval.zig`): `blocks()` chooses how many
blocks to fold per reduction from the message length. The thresholds are
`agg_4_threshold = 22`, `agg_8_threshold = 84` and `agg_16_threshold = 328`,
counted in 16-byte blocks. A QUIC packet is at most about 1500 bytes, 94
blocks. A typical full packet is 1200–1452 bytes, 75–91 blocks. So most
packets take the 4-way path.

**Ours:** `src/quic/ghash.zig` is std's file (0.17.0) with the `std`
import, `agg_8_threshold = 16`, and block loads and stores through `align(1)`
pointers instead of `mem.readInt`/`writeInt` (item 11).

**Why:** GHASH is about two-thirds of AES-GCM's cost on a 1200-byte packet
(CTR 167 ns, GHASH 366 ns on arm64). Folding 8 blocks per reduction from 16
blocks up:

| 1200 B GHASH | threshold 84 (std) | threshold 16 | 16-way from 32 blocks too |
|---|---|---|---|
| arm64 (native) | 366 ns | 222 ns (−39%) | 214 ns |
| x86_64 (Rosetta) | 447 ns | 287 ns (−36%) | 301 ns |

Lowering the 16-way threshold as well bought nothing. Output is
byte-identical: the thresholds only change the order of the arithmetic, and
the differential test (below) checks every aggregation width.

**Open question for upstream:** 84 may be tuned for CPUs where carryless
multiply is slow (the file already uses Karatsuba on 32-bit x86 for that
reason). Native x86 data across a few microarchitectures would settle it.

**0.17.0 (3 Oct 2026):** still `agg_8_threshold = 84`. The only changes
since 0.16 are `.ReleaseSmall` becoming `.small` and a new `finalResult`;
our copy has both. The same source compiles slower on 0.17, though: see
item 11.

On arm64, packets no longer go through this file: see item 10. It still
serves x86_64, and arm64 builds in ReleaseSmall.

## 2. std's AEAD API has no keyed context

**std** (`lib/std/crypto/aes_gcm.zig`): `encrypt` and `decrypt` take the raw
key on every call. Each call does `Aes.initEnc(key)` (key expansion), one
AES block to derive H, and `Ghash.initForBlockCount`, which computes powers
of H with carryless multiplies. For a transport protocol, one key protects
millions of messages, so this work repeats for nothing.

**Ours:** `src/quic/aes_gcm.zig` `Ctx` does that work once, in `init(key)`,
when the key is installed (`Open`/`Seal.prepareCtx()` in `crypto.zig`). The
per-message code follows std's `encrypt`/`decrypt`, over its own CTR (item
3). With PMULL (arm64) or PCLMUL (x86_64) it has its own GHASH (item 10),
which reads the prepared powers of H in place, in the same pass as the CTR
(item 15). Elsewhere each message starts from a copy of the prepared GHASH
state, about 300 bytes. We hold all 16 powers because that is what
`Ghash.init` computes.

**Numbers** (`zig build bench-crypto -Doptimize=ReleaseFast`, 1200 B
packets, native arm64, called out of line as packets do). These include
items 3 and 10:

| | std `Aes128Gcm` | `aes_gcm.Ctx` |
|---|---|---|
| encrypt | 624–664 ns | 237 ns |
| decrypt | 694–749 ns | 239–249 ns |

Caching alone was worth 2–10%. Most of the gain is items 3 and 10. The
figures this section first gave (455 and 487 ns) came from calls inlined into
the timing loop, which kept the round keys in registers across iterations.
Out of line, that version measured 486–528 ns natively, and in routez's
Linux build it was slower than std.

**Cost:** `Open`/`Seal` grew from about 288 to 784 bytes. We now pass them by
pointer through the packer and the receive path, which used to copy them per
packet.

**Upstream-shaped suggestion:** a keyed-context API along the lines of
`Aes128Gcm.init(key) -> Context` with `context.encrypt(...)` /
`context.decrypt(...)`. Other std primitives already split key setup from
use (`Aes128.initEnc`, `Ghash.init`); the AEAD wrappers are where that stops.

## 3. AES-CTR: our own loop, and arm64 rounds with the key in `aese`

**std 0.16** (`lib/std/crypto/modes.zig` `ctrSlice`, over
`lib/std/crypto/aes/armcrypto.zig`):
- Full batches of `optimal_parallel_blocks` (6 on arm64) go through
  `xorWide`, whole leftover blocks through `xor` one at a time, and a partial
  final block is padded.
- Each arm64 round is one asm block: `mov`, `aese` with a **zero** key,
  `aesmc`, then an `eor` of the round key outside the asm. That is four
  instructions where two do: `aese` XORs its key operand in first, and
  `aese` + `aesmc` on one register is a pair the core fuses.
- The asm operands use the `x` constraint, which on arm64 means v0-v15. Six
  blocks plus 11 round keys don't fit, so keys are moved or reloaded
  between rounds.
- Whether `xorWide` is inlined decides whether the keys stay in registers
  across the loop. With 0.16's loop copied into `aes_gcm.zig`, routez's Linux
  build compiled it out of line (two callers), and h3-static lost 27% (see
  routez's `TODO/h3-per-request-latency.md`, 25 Sep 2026).

**0.17.0** (3 Oct 2026): the same round form as 0.16. `ctrSlice` no longer
keeps a counter block between batches, and its counter wraps (`+%=`). It
runs at half 0.16's speed on arm64 (item 11). An earlier version of this
note described a master commit (`e339566922`) that batched the tail;
0.17.0 does not do that.

**Ours** (`aes_gcm.zig` `ctrFast`, when `crypto.core.aes.has_hardware_support`):
- 8 blocks per step with the round keys copied to a local, so they stay in
  registers and stores to the output can't alias them.
- The tail as one batch of exactly the blocks left, with the tag mask
  E(K, J0) as one more lane, so a short packet costs one AES latency.
- On arm64, each round is `aese v, rk` + `aesmc v, v` in one asm block with
  `w` operands (all 32 registers). On x86_64, the rounds are std's `aesenc`
  blocks, which already take the key.
- The GCM counter is a 32-bit big-endian increment of the last word, as the
  spec has it.

**Numbers** (`zig build bench-crypto -Doptimize=ReleaseFast`, 1200 B,
native arm64, AES-GCM called out of line as packets do; GHASH unchanged):

| | seal | open |
|---|---|---|
| std `Aes128Gcm` | 593–664 ns | 659–749 ns |
| `Ctx` with 0.16's CTR loop | 486–513 ns | 510–528 ns |
| `Ctx` with `ctrFast` | 403–433 ns | 409–472 ns |

**Upstream-shaped report:** armcrypto's `Block.encrypt` could put the round
key in `aese` and use the `w` constraint. Every AES user on arm64 would
gain, not only CTR. The master tail regression is separate: keep the
wrapping and restore block-sized tail handling.

## 4. RSA modular exponentiation

**std** (`std.crypto.ff`): general-purpose modular arithmetic, with two costs
on this path:
- It uses 63-bit limbs, so a 1024-bit CRT half needs 17 limbs instead of 16.
- Unless `side_channels_mitigations` is `.none`, it builds every 64×64
  product from four 32×32 multiplies, to defend against cores whose
  multiplier timing depends on the data. aarch64 and x86-64 multiply in
  constant time, so that halves the inner loop and buys nothing.

Setting the mitigation to `.none` globally is not an alternative. It also
turns `ff`'s window-table lookup into a secret-indexed load, which leaks the
exponent through the cache.

**Ours:** `src/quic/mont.zig` handles only the two CRT exponentiations in RSA
signing:
- 64-bit limbs and one `u128` product per limb pair;
- a 4-bit window read with a conditional-move scan;
- inner loops specialised for 16, 24 and 32 limbs.

Everything else stays on `ff` (`src/quic/rsa.zig`), and every signature is
checked against the public key before it is returned.

**Numbers:** a 1024-bit modexp took 1.55 ms through `ff` and 0.45 ms
through `mont` (3.5×) on 0.16. On 0.17.0, `ff` got 2.7× faster and the gap
shrank to 1.24× (median of 4, arm64, 3 Oct 2026):

| 1024-bit modexp | 0.16.0 | 0.17.0 |
|---|---|---|
| `ff` | 1.72 ms | 0.64 ms |
| `mont` | 0.50 ms | 0.51 ms |

Run `zig build bench-crypto` and compare the two modexp rows. A test checks
`mont` against `ff` on random inputs. Whether 24% on RSA signing still
earns a second modexp is worth asking.

**Upstream-shaped question:** could the multiply mitigation and the
table-lookup mitigation be controlled separately? Could `ff` use full 64-bit
limbs where the CPU multiplies in constant time? This is a design
conversation more than a bug.

**0.17.0:** see the table above; `ff`'s design is unchanged. Check what
made it faster before raising anything.

## 5. ECDSA signing makes you derive the public key

**std** (`lib/std/crypto/ecdsa.zig`): signing goes through
`KeyPair.sign`/`KeyPair.signer`. `Signer.init(secret_key, noise)` is
private. From a secret key alone, the documented route is
`KeyPair.fromSecretKey`, which multiplies the base point to recover a public
key that signing never reads. That costs as much as the signature itself:
359 µs against 198 µs for signing alone (P-256, when measured on 20 Sep
2026).

**Ours:** `signCertificateVerify` in `src/quic/tls13.zig` builds
`KeyPair{ .secret_key = sk, .public_key = undefined }` and calls `sign`.
This depends on an **internal detail**: `KeyPair.signer` passing only
`secret_key` to `Signer.init`. If std ever reads `public_key` while signing,
we would produce bad signatures. The loopback handshake tests would catch
that: the client always verifies CertificateVerify.

**0.17.0 (3 Oct 2026):** unchanged. `signer` still calls
`Signer.init(key_pair.secret_key, noise)`, and `Signer.init` is still
private.

**Upstream-shaped suggestion:** a public way to sign from a `SecretKey`,
either by making `Signer.init` public or through a `SecretKey.sign`.

**Superseded for P-256** by section 12, which signs from the secret key
bytes directly. The `KeyPair` workaround remains for nothing in the signing
path; drop this section if section 12 goes.

## 6. DER element parsing trusts its lengths

**std** (`lib/std/crypto/Certificate.zig`, `der.Element.parse`): it reads
the tag and length bytes without checking them against `bytes.len`. It
returns a slice whose `end` can lie past the buffer, and callers index with
it. A truncated certificate, or one whose lengths lie, indexes out of bounds:
a panic in safe builds, and undefined behaviour in ReleaseFast.

**Ours:** `certificateWellFormed` (`src/quic/tls13.zig`) walks the whole
certificate with bounds-checked TLV reads. It runs on every certificate a
peer sends, before `Certificate.parse`. `src/fuzz.zig` exercises the pair.

**0.17.0 (3 Oct 2026):** `der.Element.parse` is unchanged from 0.16.

**Upstream-shaped report:** bounds-check `der.Element.parse` and return a
parse error. Raise it as a robustness issue with a minimal input. Don't put
exploit details in a public report.

## 7. `std.net.Address` was removed in 0.16

**std 0.16** moved networking under `std.Io.net`. Its address type is a plain
struct, and its layout does not match the `sockaddr` the `sendmsg`,
`recvmsg` and `bind` syscalls take.

**Ours:** `src/sockaddr.zig` adapts 0.15.2's `std/net.zig` `Address`: an
`extern union` over `sockaddr` / `.in` / `.in6`, with ports in network byte
order, so it can be `@ptrCast` straight into syscalls.

This was a migration choice, not a bug in std. Revisit it if the event
loop ever moves onto `std.Io` networking.

## 8. Fixed-buffer streams stay ours

**std 0.16** replaced `std.io.fixedBufferStream` with `std.Io.Reader.fixed`
and `std.Io.Writer.fixed`, which are separate types.

**Ours:** `src/io_compat.zig` keeps one stream that both reads and writes the
same buffer, with 0.16's method names. On codec microbenchmarks
(`zig build run-bench-codec`):

- `readVarInt` alone was faster on `std.Io.Reader.fixed`.
- `Frame.parse`, the same loop inlined into a larger function, was 54% slower
  on it.

Details are in `bench/bench-summary.md`, which is local and untracked.

A related observation from 24 Sep 2026: a hand-rolled varint decode (one
bounds check and a big-endian load) halved `readVarInt` in isolation, but
made `Frame.parse` 45% slower, so it was reverted. When judging a codec
change, measure `Frame.parse`, not the primitive.

This is an optimizer observation, not a std bug. It would need a minimal
reproduction before it is worth mentioning upstream.

## 9. `std.http.Server.WebSocket` isn't used

**std 0.16** has a server-side WebSocket in `std/http/Server.zig`:
`Request.respondWebSocket` writes the 101, and `WebSocket` reads and writes
frames over a blocking `std.Io.Reader` / `Writer`. Its
`readSmallMessage`:

- rejects any fragmented message (`!fin` returns `MessageOversize`), and
  rejects a continuation frame outright;
- returns a Close frame as `error.ConnectionClose`, and skips pongs;
- needs the whole frame to fit in the reader's buffer;
- doesn't check RSV bits, UTF-8 in text frames, or close codes.

**Ours:** `src/http1/websocket.zig` is a sans-IO codec that the HTTP/1.1
listener drives from its libxev read callbacks. It adds fragmentation
with control frames in between, a bound on message size, fail-fast UTF-8
checking across fragments, close-code validation, and a vector unmask. The
Autobahn testsuite passes it with no failures (`SPEC/RFC6455_WEBSOCKET.md`).
The handshake uses std's `Sha1` and `base64`, like std's own.

std's version is sized for the blocking `std.http.Server`, so this is a
question of scope, not a bug. The Autobahn gaps above are specific enough
to raise if std ever wants its WebSocket to be conformant.

**Master** (Codeberg `5b9147ed59`, 25 Sep 2026): the same design. Only the
unmask loop changed (`[4]u8` chunks instead of an `align(1) u32` slice).

## 10. GHASH runs in general-purpose registers

**std** (`lib/std/crypto/ghash_polyval.zig`, and our copy in
`src/quic/ghash.zig`): the state and every intermediate are `u128`. On arm64
LLVM keeps `u128` in pairs of general-purpose registers. Each carryless
multiply is an asm block on vectors, so every one of them moves its operands
into vector registers and its result back out. Byte reversal runs as `rev`
on general registers. In `update` in a ReleaseFast arm64 build, 205 of 826
instructions move data between the two register files, against 122
`pmull`s, and some values spill to the stack.

**Ours** (`aes_gcm.zig` `ghashBlocks`, arm64 with the `aes` feature or
x86_64 with `pclmul` and `avx`, not ReleaseSmall): the same schoolbook
product and the same reduction as std, on `@Vector(2, u64)`. On x86_64 the
cross terms are `vpclmulqdq $0x01` and `$0x10`, which pick a lane of each
operand, so the block's halves aren't swapped first as `pmull` needs. Blocks are byte-reversed with a vector shuffle.
Batches of 8 blocks, the tail as one batch, and the length block rides in
the message's last batch, so each of AD and message costs one reduction. It
reads the powers of H that `Ghash.init` already computed, so `Ctx` layout
doesn't change.

**Numbers** (`bench-crypto`, as in item 2, with item 3 in both columns):

| | seal | open |
|---|---|---|
| `ghash.zig` | 403–433 ns | 409–472 ns |
| `ghashBlocks` | 237 ns | 239–249 ns |

x86_64 has the same shape: `u128` in general registers around each
`vpclmulqdq`. There, vector GHASH alone took a 16 KB record from 4.81 to
4.32 µs to seal; with item 15 the gain is much larger.

**Upstream-shaped report:** a codegen observation more than a bug.
`ghash_polyval.zig` would do better with its state and accumulators as
vectors, on arm64 and x86_64.

---

## 11. Zig 0.17 loads a `[16]u8` as a `u128` byte by byte

0.17.0 (LLVM 22.1.8) lowers `@bitCast` from `[16]u8` to `u128`, and so
`mem.readInt(u128, ...)` and `mem.writeInt(u128, ...)`, to single-byte loads,
shifts and ORs. `u64` is unaffected. `mem.readInt` itself did not change.

```zig
export fn load_be(p: *const [16]u8) u128 {
    return std.mem.readInt(u128, p, .big);
}
```

| ReleaseFast | 0.16.0 | 0.17.0 |
|---|---|---|
| arm64, `readInt` | `ldp`, 2 `rev`: 7 instructions | 11 `ldrb`, `ldur`, shifts and `orr`s: 39 |
| x86_64 (v3), `readInt` | 2 `movbe`: 6 | 51 |
| x86_64 (v3), `writeInt` | 2 `movbe`: 6 | 62 |

A load through `*align(1) const u128`, or a `@Vector(16, u8)`, is still one
or two instructions on both compilers.

**What it costs std** (`Aes128Gcm`, arm64, median of 4, 3 Oct 2026):

| `Aes128Gcm.encrypt` | 0.16.0 | 0.17.0 |
|---|---|---|
| 1200 B | 573–622 ns | 782–827 ns |
| 16 KB, a TLS record | 4.3–4.8 µs | 8.6–8.8 µs |

Both halves pay. GHASH reads every block with `readInt(u128)`: twice as long
at 16 KB, and its hot loop went from 7 `ldrb` to 291. AES-GCM's CTR is
`modes.ctr`, which writes a 128-bit big-endian counter per block with
`writeInt(u128)`: twice as long at both sizes. The same CTR with GCM's
32-bit counter (`ctrSlice(..., 12, 4)`) runs at 0.16's speed, and so does
0.16's `ctrSlice` source compiled by 0.17.

**What it cost us:** on 0.17.0-dev in September, `aes_gcm.zig`'s
`@as(V, @bitCast(src.*))` on a `*const [16]u8` doubled CTR; since `a34c55a` it
loads through an `align(1)` vector pointer (`xorBlock`). `ghash.zig`, which
packets used on x86_64 before item 10 covered it, read every block with
`readInt(u128)`; since the 0.17 port it loads through an `align(1)` `u128`
pointer. `aes_gcm.Ctx` runs at the same speed on both compilers. TLS over
TCP (`src/tls`) sealed records with std's `Aes128Gcm` until 6faa388 and paid
std's cost: routez's HTTP/1.1-over-TLS 10 KB row lost 14% of its rate on 0.17
in a paired A/B. It uses `aes_gcm.Ctx` for AES-128-GCM now.

**Upstream-shaped report:** a codegen regression in 0.17.0 on aarch64 and
x86_64: `@bitCast` between `[16]u8` and `u128` is lowered byte by byte,
which makes `mem.readInt`/`writeInt(u128)` 6–10× longer. The function above
is the whole reproduction. std's GHASH and `modes.ctr` are the visible
casualties.

## 12. ECDSA P-256 signing multiplies the base point like any other point

**std** (`lib/std/crypto/ecdsa.zig`, `pcurves/p256.zig`): `Signer` computes
k·G with `basePoint.mul`, which is `pcMul16`: a 16-entry table of G's
multiples, 64 additions and 252 doublings, as for any point. With std's field
arithmetic (54 ns a multiply on the x86_64 server core measured) that is
440 µs of a 480 µs signature, and a signature is most of the server's CPU in
a full TLS or QUIC handshake.

**Ours:** `src/quic/ecdsa_p256.zig` keeps j·16^i·G for every nibble
position i and digit j as affine coordinates (64 × 15 points, 60 KiB, built
on first use in ~2 ms with one field inversion for all of them; a signature
needed while another thread builds it uses std's multiplication). k·G is then 64 mixed additions and no
doublings; each position's point is chosen by a conditional-move scan of all
15, so the memory touched does not depend on k. Everything else is std's
`Signer.finalizePrehashed`, step for step, with its private
`deterministicScalar` copied verbatim, so a signature is byte-identical to
std's for the same key, message and noise. `signCertificateVerify` in
`src/quic/tls13.zig` uses it for `ecdsa_secp256r1_sha256`.

**Numbers:** 481 µs to 172 µs per signature (2.8×), `zig build bench-crypto
-Doptimize=ReleaseFast`, rows "ECDSA sign, key prepared" and "k·G off a
table", x86_64 (Intel Xeon, native, 27 Sep 2026). routez, one worker, full
TLS 1.3 handshakes: 1,428/s to 2,254/s. Tests check k·G against std's for
300 scalars (1, 2, n − 1 and random) and signatures against std's, byte for
byte, on 40 keys and messages, with and without noise.

**0.17.0 (3 Oct 2026):** `basePoint.mul` is still `pcMul16`. std's field
arithmetic got faster, and both signers with it (arm64, median of 4):

| | 0.16.0 | 0.17.0 |
|---|---|---|
| std `Signer`, key prepared | 218 µs | 140 µs |
| k·G off our table | 75 µs | 48 µs |

Check `pcurves/p256.zig` for a fixed-base comb before raising it.

**Upstream-shaped suggestion:** a precomputed fixed-base table for P-256's
base point, used by `mul` when `is_base` is set, as `mulPublic` could too.
The field multiply itself may be worth a look: 54 ns is several times what
64-bit Montgomery multiplication takes elsewhere.

## 13. smp_allocator maps every large allocation afresh

**std 0.16:** `std.heap.smp_allocator` serves sizes below its 64 KiB slab
from per-thread size classes. Anything larger goes to `PageAllocator`: an
mmap on allocation, a munmap on free, and a page fault per page on first
touch. Nothing is cached in between.

**Ours:** a stream's send buffer grows past 64 KiB for any large response,
and routez lets it drain between refills. The buffer was shrunk once drained
and freed when the stream ended, so every burst mapped, faulted in and
unmapped one. A connection's `SendLedger` now keeps up to two drained or
finished buffers for its next stream. In routez's HTTP/3 bench
(`bench/run.sh h3`, paired A/B, 10 rounds) the 1 MB row went from 2.2k to
2.8k requests/s and 1.27 to 1.04 ms of CPU per request; buffers under
64 KiB, as on the 10 KB row, don't change.

With three workers in one process, the cost is not only per thread: munmap
takes the address space's lock for writing, and the other workers' page
faults wait on it (`rwsem_down_write_slowpath` in a profile).

**0.17.0 (3 Oct 2026):** `SmpAllocator` unchanged.

**Upstream-shaped question:** whether `SmpAllocator` should keep a few freed
large blocks per thread, as glibc's malloc does below its trim threshold.
It is a memory-for-speed trade, so it is a design question, not a bug.

## 14. `std.os.linux.getauxval` answers 0 under libc

**std 0.17.0:** with libc linked, `std.os.linux.getauxval` reads a pointer to
the auxiliary vector that only Zig's own `_start` records. libc's `_start`
calls Zig's C `main` instead, so the pointer stays null and every key reads
0. The vDSO is found through the same call, so `std.os.linux.clock_gettime`
is a syscall every time under libc too.

**Ours:** `sys.cpuHasAes` reads `AT_HWCAP` through `std.c.getauxval` when
libc is linked. Before, it always said no on arm64 Linux, and the warning
`Server.start` gives for a build without the AES instructions never fired: a
relay built without `-Dcpu` ran ChaCha20 in software, 31% of the server's
samples, in silence. Our clock reads already go through `std.c`; libxev's
epoll backend didn't, and its fix is the fork's `libc-clock` branch.

**Master (22 Oct 2026):** reported as ziglang/zig#36203 and fixed by
292edd2440 (7 Oct 2026, after 0.17.0), which moves the vector into
compiler_rt. `std.os.linux.getauxval` is now a compile error under libc, so
the `std.c` branch stays after the upgrade. Nothing to raise.

## 15. AES-GCM in two passes

**std** (`lib/std/crypto/aes_gcm.zig`): `encrypt` runs CTR over the whole
message, then GHASH over the ciphertext. `decrypt` runs GHASH first, checks
the tag, then runs CTR, so no plaintext is written for a forgery. Each is
two passes over the data. AES rounds and carryless multiplies use different
execution units (on x86, AES-NI on port 0 and PCLMUL on port 5), and each
pass leaves the other's units idle.

**Ours** (`aes_gcm.zig` `ctrGhash`, whenever item 10's GHASH is on): one
loop, 8 blocks per step.
- Sealing hashes each batch's ciphertext during the next batch's AES.
- Opening hashes each batch during its own AES, before storing its
  plaintext, so in-place decryption works.
- On x86_64, `RoundHash` places one block's multiplies after each AES round
  and the reduction after the last middle round, the order OpenSSL's
  `aesni_gcm` uses. Hashing the batch after its AES, as arm64 does, leaves
  port 0 dispatching about 2,200 of GHASH's XORs per 16 KB record that the AES
  rounds needed (12,448 µops on port 0 against 10,240 rounds; 10,823 with
  `RoundHash`, and OpenSSL's 10,389). On arm64, `RoundHash` measured 5%
  slower: its four SIMD pipes all do both, and the extra live values spill.
- Counter blocks step by a vector add on their low byte while it doesn't
  carry, once every 32 batches. Building each from a general register needed
  a `vpinsrq`, which competes with PCLMUL for port 5.
- Built for an x86_64 with VAES and VPCLMULQDQ, messages of 256 B on take
  `Wide` first: the same loop on 16 blocks a step, 4 to a register with
  AVX-512 and 2 with AVX2. It is on only under LLVM: Zig's own x86_64 backend,
  which debug builds use on Linux, can't give asm a 512-bit operand
  (0.17.1), so there only an optimized build tests it.

`decrypt` writes plaintext before it checks the tag, as OpenSSL and
BoringSSL do, and zeroes `m` when the check fails. Every caller already
treats `m` as garbage after a failure. QUIC opens packets in place: the
stateless-reset check that follows a failure reads the datagram's last 16
bytes, which are the tag or a later packet, never the payload. A key update
tries one key generation, not two. A TLS record that fails ends the
connection.

**Numbers** (seal plus open of one message, 20 B AD, ReleaseFast
`-mcpu=native`, best of 5; before is items 2, 3 and 10 with std's two
passes):

| ns | 32 B | 256 B | 1200 B | 1452 B | 16 KB |
|---|---|---|---|---|---|
| x86_64 before (`ghash.zig`) | 165 | 286 | 895 | 1077 | 9,631 |
| x86_64 now | 56 | 149 | 472 | 577 | 5,718 |
| arm64 before | 34 | 109 | 414 | 506 | 5,800 |
| arm64 now | 30 | 109 | 346 | 403 | 4,100 |

A 16 KB seal on x86_64 runs at 5.9 GB/s, against `openssl speed -evp
aes-128-gcm -bytes 16384` at 6.0 GB/s (OpenSSL 3.0.13) on the same core.

`Wide`, on an i7-11800H under Windows (seal plus open, best of 40):

| ns | 240 B | 256 B | 512 B | 1200 B | 16 KB |
|---|---|---|---|---|---|
| without VAES | 107 | 110 | 175 | 330 | 3,874 |
| VAES, AVX2 | 115 | 108 | 149 | 290 | 2,934 |
| VAES, AVX-512 | 112 | 103 | 139 | 282 | 2,508 |

**Upstream-shaped report:** std's AES-GCM could hash and encrypt in one
loop. Writing plaintext before the tag is checked is a design choice std
made the other way, so that half is a question, not a bug.

## 16. A UDP send's EINVAL is called a programmer bug

**std 0.17.1** (`lib/std/Io/Threaded.zig`, `netSendOnePosix` and
`netSendManyPosix`): EINVAL goes to `errnoBug`, which panics in Debug builds
and returns `error.Unexpected` in the others. On Linux it is also what a send
to port 0 gets (`udp_sendmsg`), and a peer can put 0 in its datagram's source
port: answering that ends the process. macOS says EADDRNOTAVAIL there, which
is an ordinary error. 0.15's `posix.sendto` returned
`error.UnreachableAddress` for EINVAL; the move to `Io` lost it.

**Ours:** `sys.sendto` returns `error.Unexpected`, also for the errors that
only a caller's mistake can cause (EDESTADDRREQ, EISCONN, EOPNOTSUPP). So does
`sys.accept` for EOPNOTSUPP, which accept(2) counts among the new connection's
own errors that Linux may report there; std has `errnoBug` for it.

**Reproduce:** on Linux, send a datagram to port 0; the test is "an answer to
port 0 is an error, not the end of the process" in `src/sys.zig`.

**Master (26 Dec 2026, 793dd66fef):** unchanged, in all three functions.

**Upstream-shaped report:** return an error for EINVAL from a send. Raise it
as a robustness issue, without exploit details.

## 17. macOS answers EINVAL to an option on a connection that has ended

**std 0.17.1** (`lib/std/posix.zig`, `setsockopt`): `.INVAL => unreachable`,
which ends a Debug or ReleaseSafe process and is undefined behaviour in the
others. macOS sets nothing on a socket that is shut in both directions, and
says EINVAL. `accept` still returns a connection whose peer has reset it, or
just closed it on a Unix socket, so TCP_NODELAY on a socket fresh from
`accept` is enough, at the choice of whoever connects. A size of 0 for
SO_RCVBUF or SO_SNDBUF gets EINVAL there too. Linux sets the option in all
three cases. `std.Io.Threaded` has `errnoBug` for the same error, but sets
options only on sockets it has just opened.

std's `E` for Darwin also has no name for 102, which is EOPNOTSUPP there: its
`OPNOTSUPP` is 45, ENOTSUP. Setting TCP_NODELAY on a Unix socket gives 102, so
no `.OPNOTSUPP` prong matches it, and printing it with `{t}` panics.

**Ours:** `sys.setsockopt` returns `error.Unexpected` for EINVAL, nothing here
calls std's, and `sys.unexpected` prints an errno by number. SO_NOSIGPIPE
can't be set on such a connection either, so the HTTP/1.1 listener has it:
what it accepts inherits it.

**Reproduce:** on macOS, connect, close with a zero SO_LINGER, accept, then
set TCP_NODELAY. The test is "an option macOS won't set is an error, not the
end of the process" in `src/sys.zig`.

**Master (26 Dec 2026, f914f9f602):** unchanged, the missing name included.

**Upstream-shaped report:** return an error for EINVAL from `setsockopt`, and
add the errno. Raise it as a robustness issue, without exploit details.

## 18. A certificate's name: the Common Name, and IP addresses as DNS names

**std 0.17.1** (`lib/std/crypto/Certificate.zig`): without a subjectAltName,
`Parsed.verifyHostName` compares the name with the subject's Common Name,
which RFC 9525 §2 no longer allows. With one, it compares an IP literal with
the dNSName entries too, though addresses have an entry of their own
(RFC 5280 §4.2.1.6). `parse` also reads 2.5.29.7, the identifier
subjectAltName had before X.509 v3 was final, and keeps whichever of the two
comes last.

**Ours:** `tls13.verifyServerName` asks for a subjectAltName (2.5.29.17) and
compares an IP literal with its iPAddress entries only. For a DNS name it
hands std that extension alone, so the wildcard rules are still std's.

Not a bug, but as good to know: `Parsed.verify` checks one signature and the
subject's dates, and accepts SHA-1 and 1024-bit RSA. What makes the issuer a
CA, critical extensions, key usages and the trust anchor's dates are left to
the caller, here `tls13.walkChain` and `verifyLink`.

**Reproduce:** the test "client: a server is named by its subjectAltName, an
address by an iPAddress in it" in `src/quic/tls13.zig`.

**Master (26 Dec 2026, f914f9f602):** unchanged.

**Upstream-shaped report:** drop the Common Name fallback, and compare an IP
literal with iPAddress entries only. Raise it as a robustness issue, without
exploit details.

## Verifying the copies still match std

- `aes_gcm.zig` is checked three ways, all run by `zig build test`:
  - Wycheproof's 67 AES-128-GCM vectors with 96-bit IVs (40 valid, 27
    modified tags), from `aes_gcm_vectors.zig`.
  - Against std's `Aes128Gcm` on 600 random keys, nonces and lengths
    (messages to 2 KB, AD to 600 B), on every message length from 0 to
    320 B against AD lengths either side of each batch boundary, and on
    lengths either side of the first batch whose counters carry out of
    their low byte (about 250 blocks, up to a 16 KB TLS record). Each case
    is sealed in place and not, opened, and refused with one flipped bit
    in the tag, the message or the AD. A refused message must leave zeros
    in `m`.
  - A `zig build fuzz` target doing the same on arbitrary input.

  They pass in Debug, ReleaseSafe, ReleaseFast and ReleaseSmall on arm64, on
  arm64 with `-mcpu baseline` (software AES) and as generic arm64 Linux, and
  on x86_64 with and without AES-NI (built with `-target x86_64-linux-musl
  --test-no-exec`, run under Docker's amd64 emulation). Items 10 and 15 on
  x86_64 were also checked natively (Xeon E-2286G). A one-off
  differential run of 250 million random cases against std (arm64 native
  and Linux, x86_64 AES-NI and software; 26 Sep 2026) found no difference
  and no accepted forgery.
- To see how `ghash.zig` has drifted from std:

  ```sh
  diff <(sed -n '/^const std/,$p' src/quic/ghash.zig) \
       <(sed '/^const htest/,$d' "$(zig env | sed -n 's/.*\.std_dir = "\(.*\)".*/\1/p')/crypto/ghash_polyval.zig")
  ```

  It should show only the `std` import, `agg_8_threshold`, and the
  `load`/`store` helpers that replace `mem.readInt`/`writeInt(u128)`.

## On a Zig upgrade

1. Re-diff `ghash_polyval.zig` and `aes_gcm.zig` against `src/quic/ghash.zig`
   and `aes_gcm.zig`, and check whether armcrypto's rounds take the key in
   `aese`. Delete our code once upstream has the same behaviour and
   `bench-crypto` shows no regression.
2. Check whether `Signer.init` became public, or `der.Element.parse` gained
   bounds checks. If so, drop the workaround. Diff std's
   `Signer.finalizePrehashed` and `deterministicScalar` against
   `src/quic/ecdsa_p256.zig`, and drop it if `basePoint.mul` has a
   fixed-base table. If `verifyHostName` stopped reading the Common Name,
   call it from `verifyServerName` as it is.
3. Rerun `zig build bench-crypto -Doptimize=ReleaseFast` and
   `zig build run-bench-codec -Doptimize=ReleaseFast`, and update the numbers
   here.
