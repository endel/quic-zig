# Media-over-QUIC Transport — draft-ietf-moq-transport

Both **draft-17** and **draft-18** are implemented. The version is chosen
by ALPN (`moqt-17` / `moqt-18`) on native QUIC, and by
`WT-Available-Protocols` / `WT-Protocol` over WebTransport; a server
advertises both and serves each peer at the one it picked. Everything
below is draft-17 unless it says otherwise; where the two differ,
`src/moq/version.zig`'s `Rules` table is the single place that says so.

Status: **working end-to-end**. Wire layer complete. One relay serves native QUIC and WebTransport on the same port. Live browser video demo verified with multiple simultaneous subscribers.

Reference: `draft-ietf-moq-transport-17` (expires 2026-09). Cross-checked against `moq-rs` (kixelated/moq-rs) `main`, which implements draft-14/15/16/17 concurrently.

## Apps shipped

| Binary | Purpose |
| --- | --- |
| `moq-server` | Raw-QUIC MoQ publisher (synthetic clock track) |
| `moq-client` | Raw-QUIC MoQ subscriber + `--mode publish` |
| `moq-relay` | MoQ relay over WebTransport (`h3`) and native QUIC (`moqt-18`/`moqt-17`) on one port, chosen per connection by ALPN; also serves the browser demos over HTTP/1.1. `--auth FILE` or `--open` says who may publish |
| `moq-test-client` | moq-interop-runner test client; TAP 14 output. See [moq-interop.md](moq-interop.md) |

Browser pages (served by `moq-relay`):
- `interop/browser/moq.html` — clock-tick subscribe demo
- `interop/browser/moq_video.html` — live webcam capture → VP8 encode → MoQ publish → relay fanout → MoQ subscribe → VP8 decode → canvas render

## Wire facts pinned for implementation

## Wire facts pinned for implementation

### Identifiers

| Item | Value | Source |
| --- | --- | --- |
| ALPN (raw QUIC) | `"moqt-17"` (7 ASCII bytes) | §3.1 |
| ALPN (final RFC) | `"moqt"` — NOT used during draft | §3.1 |
| Version code (internal) | `0xff00_0011` | moq-rs `ietf/version.rs:71` |
| Wire version negotiation | ALPN-only — **no `SUPPORTED_VERSIONS` param** in SETUP | §9.4, changelog |
| WT path | configurable (implementation default `/moq`) | §3.2 |

### MoQ varint (§1.4.1) — NOT the QUIC varint

MoQ uses a distinct "leading-ones" varint encoding. **Cannot reuse `quic/packet.zig` varint helpers.** The first byte's number of leading 1-bits determines total length: 1, 2, 3, 4, 5, 6, 8, or 9 bytes. A dedicated `src/moq/wire.zig` implements this.

### Control streams (§3.3)

- **Pair of unidirectional streams**, one opened by each peer. (Breaking change from pre-v17 bidi.)
- First message on each uni control stream is `SETUP` (type `0x2F00`), whose type varint doubles as the stream identifier.
- Both peers call `open_uni()` unconditionally after connect/accept.

### Request streams (§3.3)

Peer-initiated **bidirectional** streams carry a single request + response. First frame's message type identifies the request:
`TRACK_STATUS | SUBSCRIBE | PUBLISH | FETCH | PUBLISH_NAMESPACE | SUBSCRIBE_NAMESPACE`.
The `REQUEST_OK` / `REQUEST_ERROR` response travels back on the same bidi stream — **they carry no `request_id` field** on the wire; the stream itself is the identifier.

### Control-message framing (§9)

```
Type (moq-varint) | Length (u16, big-endian) | Payload (Length bytes)
```

Length is a **fixed 16-bit unsigned**, not a varint. Same framing applies to SETUP.

### Control message type codes (draft-17 §9 Table 4)

| Name | Code | Section |
| --- | --- | --- |
| SETUP | `0x2F00` | 9.4 |
| GOAWAY | `0x10` | 9.5 |
| REQUEST_OK | `0x07` | 9.6 |
| REQUEST_ERROR | `0x05` | 9.7 |
| SUBSCRIBE | `0x03` | 9.8 |
| SUBSCRIBE_OK | `0x04` | 9.9 |
| REQUEST_UPDATE | `0x02` | 9.10 |
| PUBLISH | `0x1D` | 9.11 |
| PUBLISH_OK | `0x1E` | 9.12 |
| PUBLISH_DONE | `0x0B` | 9.13 |
| FETCH | `0x16` | 9.14 |
| FETCH_OK | `0x18` | 9.15 |
| TRACK_STATUS | `0x0D` | 9.16 |
| PUBLISH_NAMESPACE | `0x06` | 9.17 |
| NAMESPACE | `0x08` | 9.18 |
| NAMESPACE_DONE | `0x0E` | 9.19 |
| SUBSCRIBE_NAMESPACE | `0x11` | 9.20 |
| PUBLISH_BLOCKED | `0x0F` | 9.21 |

**Reserved / legacy codes (MUST NOT emit; receipt → terminate):** `0x01`, `0x20`, `0x21`, `0x40`, `0x41` (legacy SETUP variants for draft ≤16 / ≤10).

**Removed messages (folded into REQUEST_OK/ERROR or signaled via stream close):** SUBSCRIBE_ERROR, SUBSCRIBE_DONE, FETCH_ERROR, FETCH_CANCEL, PUBLISH_ERROR, UNSUBSCRIBE, MAX_REQUEST_ID, REQUESTS_BLOCKED, TRACK_STATUS_REQUEST, and all the PUBLISH_NAMESPACE_*/SUBSCRIBE_NAMESPACE_* variants.

### SETUP Options (§9.4.1)

No count prefix; options fill the `u16 Length`. Delta-encoded key-value pairs (§1.4.3): even key → value is a single varint; odd key → value is varint-length-prefixed bytes. Keys MUST appear in ascending order.

| Option | Code | Shape |
| --- | --- | --- |
| PATH | `0x01` | length-prefixed bytes |
| AUTHORIZATION_TOKEN | `0x03` | length-prefixed token struct |
| MAX_AUTH_TOKEN_CACHE_SIZE | `0x04` | varint |
| AUTHORITY | `0x05` | length-prefixed bytes (URI authority) |
| MOQT_IMPLEMENTATION | `0x07` | length-prefixed UTF-8 |

`MAX_REQUEST_ID` (was `0x02` in v14–16) **removed** in v17.

### Data streams

#### Subgroup streams (§10.4.2)

Valid stream-type varints: `0x10..0x15`, `0x18..0x1D`, `0x30..0x35`, `0x38..0x3D`. Bit-4 always 1 (selector). Bits:

| Mask | Bit | Name | Meaning |
| --- | --- | --- | --- |
| `0x01` | 0 | PROPERTIES | Per-object Properties field present |
| `0x06` | 1-2 | SUBGROUP_ID_MODE | `00`=id is 0 (absent); `01`=absent, equals first object id; `10`=explicit in header; `11`=reserved (PROTOCOL_VIOLATION) |
| `0x08` | 3 | END_OF_GROUP | FIN signals largest object id in group |
| `0x10` | 4 | (selector) | Always 1 |
| `0x20` | 5 | DEFAULT_PRIORITY | Publisher Priority absent; inherit from control |

Header layout:

```
Type (moq-varint)
Track Alias (moq-varint)
Group ID (moq-varint)
[Subgroup ID (moq-varint)]      // only if SUBGROUP_ID_MODE == 0b10
[Publisher Priority (u8)]       // only if DEFAULT_PRIORITY == 0
```

No `final_object_id` field — end of group inferred from `END_OF_GROUP` bit + FIN.

Invalid subgroup stream-type codes (PROTOCOL_VIOLATION): `0x16, 0x17, 0x1E, 0x1F, 0x36, 0x37, 0x3E, 0x3F`.

#### Fetch stream (§10.4.4)

```
Type (moq-varint) = 0x05
Request ID (moq-varint)
```

Followed by per-object records with their own `Serialization Flags (varint)` + optional fields.

#### Datagram objects (§10.3.1)

Valid type range: `0x00..0x0F`, `0x20..0x2F`. Bit 4 is always 0 (datagram selector).

| Mask | Name |
| --- | --- |
| `0x01` | PROPERTIES |
| `0x02` | END_OF_GROUP |
| `0x04` | ZERO_OBJECT_ID (Object ID field absent) |
| `0x08` | DEFAULT_PRIORITY |
| `0x20` | STATUS (object-status present, no payload) |

Layout:

```
Type (moq-varint)
Track Alias (moq-varint)
Group ID (moq-varint)
[Object ID (moq-varint)]       // absent if ZERO_OBJECT_ID
[Publisher Priority (u8)]      // absent if DEFAULT_PRIORITY
[Properties (..)]              // if PROPERTIES
[Object Status (moq-varint)]   // if STATUS (no payload)
[Object Payload (..)]          // if !STATUS (remainder of datagram)
```

Invalid datagram types: `0x22, 0x23, 0x26, 0x27, 0x2A, 0x2B, 0x2E, 0x2F` (STATUS + END_OF_GROUP together).

### Required QUIC features

- RFC 9221 DATAGRAM extension MUST be negotiated. Already supported by this stack.

### moq-rs interop reality

- `main` implements draft-14/15/16/17 simultaneously, keyed by ALPN.
- Supports both raw QUIC and WebTransport.
- Shares struct names across drafts; IDs `0x05`/`0x07`/`0x08` are overloaded per draft — for draft-17 we treat them as REQUEST_ERROR / REQUEST_OK / NAMESPACE respectively.

## Implementation state

| Component | State |
| --- | --- |
| Wire primitives (`src/moq/wire.zig`, `message_codes.zig`) | done; leading-ones varint, KV list, tuples |
| Control messages (`src/moq/message.zig`) | all 18 types encode **and** decode, matched to the §9 figures |
| Message parameters (§9.3) | one codec with the type→shape table; unknown types are a protocol violation, as the draft requires |
| Object framing (`src/moq/object.zig`) | subgroup headers (all id-modes and priority variants), subgroup object records (ID delta, properties, status), datagram objects, fetch streams (headers, objects in draft-17's absolute and later drafts' delta encoding, End of Range) |
| Session (`src/moq/session.zig`) | SETUP + request-stream state machine, generic over the transport; reassembles split messages and drains coalesced ones. Tracks 32 streams: a peer stream past that is cancelled with EXCESSIVE_LOAD (§15.5), not the session; a request that can't be written leaves neither its stream nor its slot behind; `refuseRequest` answers a peer's request with REQUEST_ERROR and frees its slot |
| Publisher / Subscriber | `moq-client` subscribes or `--mode publish`; `moq-server` publishes |
| Relay (`moq-relay`) | both transports on one port; pub/sub fanout with alias remapping, publishing only with a token under `--auth`, SUBSCRIBE routed to the namespace's publisher and answered once it answers, namespace discovery (SUBSCRIBE_NAMESPACE) and track discovery (SUBSCRIBE_TRACKS, answered with PUBLISH), PREFIX_OVERLAP, rendezvous timeouts, datagrams, FORWARD and REQUEST_UPDATE, a publisher's PUBLISH_DONE passed on once the data streams its Stream Count names have closed (§9.9: it can overtake them, and the event loop reads request streams first) or 2 s on, PUBLISH_DONE on publisher loss, a per-track group cache, FETCH (standalone, joining, draft-22 fills) from that cache or the publisher, TRACK_STATUS, LARGEST_OBJECT in SUBSCRIBE_OK, REQUEST_ERROR NOT_SUPPORTED for anything else, a data stream or datagram that beats its alias held for 2 s, withdrawal by reset, STOP_SENDING, or (drafts 17, 18) FIN, a cancelled subscription's open streams reset with it and an ended one's left to finish (§3.1.2) |
| Browser | `interop/browser/moq.html` and `moq_video.html`, driven end to end by `tools/moq_browser_test.mjs` |
| Interop test client | `moq-test-client`, 18 cases (the runner's seven, both namespace-discovery cases, `data-subgroup-basic`, and eight MoQT Test tuples of our own: subgroups, datagrams, End of Group, extensions, increments, FORWARD=0), TAP 14, containerised. Answers every request a relay opens toward it exactly once, or the request holds a stream slot for the session's life: an unasked PUBLISH_NAMESPACE or PUBLISH gets UNINTERESTED, SUBSCRIBE_NAMESPACE, SUBSCRIBE_TRACKS, FETCH and TRACK_STATUS get NOT_SUPPORTED, and a SUBSCRIBE when it isn't publishing gets DOES_NOT_EXIST. moq-net relays send a SUBSCRIBE_NAMESPACE to every client and a PUBLISH_NAMESPACE for every live broadcast under the path, about 30 on `cdn.moq.dev/anon` |
| Datagram objects | done — `moq-client --mode publish --datagrams`, relayed with alias remapping |
| FETCH | relay answers from its cache when that holds the start of the range, and passes the FETCH to the track's publisher when it doesn't; in each draft's shape (see below) |
| AUTHORIZATION_TOKEN | written and read in SETUP, PUBLISH and PUBLISH_NAMESPACE (`src/moq/auth.zig`), skipped in other requests. None is kept for a later message: our SETUP has no MAX_AUTH_TOKEN_CACHE_SIZE, so a request that registers one ends the session with AUTH_TOKEN_CACHE_OVERFLOW (§8.9) |
| draft-18 | done — see below for what it changes, and what of it is skipped |

## Verified interop

`tools/moq_interop.sh` regenerates [moq-interop-results.md](moq-interop-results.md).

The two cases moq-relay does not pass are its side: `rendezvous-timeout`
answers `REQUEST_ERROR` with code `404`, which is in neither draft's error
table, and `announce-subscribe` passes against a freshly started relay but
not once the earlier cases have run. See
[moq-interop.md](moq-interop.md).

| Scenario | Result |
| --- | --- |
| `moq-test-client` → our relay, raw QUIC and WebTransport, both drafts | 7/7 each |
| `moq-test-client` → moq-relay v0.14.16, raw QUIC, both drafts | 5/7 each |
| `moq-test-client` → moq-relay v0.14.16, WebTransport, both drafts | 5/7 each |
| `moq-test-client` → `cdn.moq.dev` | reachable; it speaks moq-lite, not this dialect |
| Zig pub → Zig relay → Zig sub (raw QUIC) | ✅ |
| Datagram objects, pub → relay → sub (raw QUIC) | ✅ both drafts |
| Browser → Zig WT relay → browser (live video) | ✅ 81 frames published, 51 decoded |
| aiomoqt 0.15.0rc8 → our relay with `--auth`, drafts 18 and 22 | ✅ token in SETUP, PUBLISH or PUBLISH_NAMESPACE: taken with the right one, UNAUTHORIZED with none, a wrong one or outside its namespace. Its `pub_example --auth-token` sends the token only with PUBLISH_NAMESPACE, which the example doesn't use |
| moq-dev's `moq` CLI v0.22.11 → our relay with `--auth`, draft-22 | ✅ `--connect-token`, in SETUP; refused without one, with a wrong one, and with one that is only in the URL |

## Where draft-18 differs

`version.Rules` is the table; this is what it encodes, from the draft's
Appendix A.1 and its §10/§11 tables.

- **`Required Request ID Delta` is removed from every request message**
  (#1615): SUBSCRIBE, REQUEST_UPDATE, PUBLISH, FETCH, PUBLISH_NAMESPACE,
  SUBSCRIBE_NAMESPACE. A draft-17 reader on a draft-18 message therefore
  reads every following field one varint late, which is why the two must
  never be guessed at.
- `SUBSCRIBE_NAMESPACE` moves **0x11 → 0x50** and loses `Subscribe
  Options`; the new **`SUBSCRIBE_TRACKS` (0x51)** takes over yielding
  PUBLISH while 0x50 yields only NAMESPACE/NAMESPACE_DONE.
- **`PUBLISH_OK` (0x1E) is no longer sent** — respond to PUBLISH with
  `REQUEST_OK` (0x07). Table 5 still lists a 0x1E row pointing at §10.5;
  that is a spec bug, PR #1611 is explicit that the code point changed.
- `SUBGROUP_HEADER` gains a **FIRST_OBJECT bit (0x40)**, widening the type
  pattern to `0b0XX1XXXX`. Datagram headers are unchanged. §2.2 makes the
  bit mandatory for an original publisher opening a subgroup and for a
  relay forwarding one from its first object, so `writeSubgroupHeader`
  takes the draft: on draft-17 the bit does not exist and is never set.
- Sections renumber: control messages §9 → §10, data streams §10 → §11.

One rule both drafts share and later ones reverse: with PUBLISH_NAMESPACE_DONE
gone, a requester's **FIN on a PUBLISH_NAMESPACE, SUBSCRIBE_NAMESPACE or
SUBSCRIBE_TRACKS stream withdraws it** (`fin_withdraws_request`). §3.3.2 says
SHOULD reset, §6.1 allows either for namespace subscriptions, and moq-net,
moq-rs, libquicr and quiche all treat the FIN as a withdrawal. draft-19 (#1698)
makes a FIN mean only "nothing more to send".

Another is **one subscription to a track at a time**
(`one_subscription_per_track`, §5.1): the relay refuses a client's second with
DUPLICATE_SUBSCRIPTION, and its second PUBLISH of a track while the first is
open. draft-19 (#1775) allows several; of a draft-22 client's PUBLISHes the
relay keeps the last, and cancels the one before (§7.3).

And a third is that **a subscription ends with its range**
(`range_ends_subscription`): PUBLISH_DONE with SUBSCRIPTION_ENDED, and
INVALID_RANGE for a range already over (§5.1.2). draft-20 (#1833) keeps the
subscription, whatever its range.

Values the draft makes session-fatal are decoded as
`message.Error.ProtocolViolation` rather than `MalformedMessage`, and both
relays answer them by closing the session with `PROTOCOL_VIOLATION`
instead of a REQUEST_ERROR: an undefined Subscription Filter type
(§5.1.2), an unknown Message Parameter type (§10.2), and a `GROUP_ORDER`
or `FORWARD` outside its range (§10.2.8, §10.2.12). The distinction is not
cosmetic — a peer that sends a filter type nobody defined is told which of
the two it did, and `subscribe-error` no longer passes on a message we
never parsed.

`moq-relay` closes the session the same way over a bidi stream that begins
with a REQUEST_UPDATE, REQUEST_OK, REQUEST_ERROR or PUBLISH_DONE (§3.3), or
that carries a second request, which must be the first message on a stream of
its own (§10, Table 5). A request it refuses is over: the REQUEST_ERROR comes
with a FIN (§3.3.2).

It closes it too over a second control stream (§3.3), a stream type the
peer's draft doesn't define (§3.4), a retired SETUP message type (§10), and an
object on a FETCH stream that it has to re-encode for a requester on another
draft and can't read, or that a FIN cuts short (§11.4). Any other unknown
message type, which should end the session as well, gets REQUEST_ERROR
NOT_SUPPORTED where a request belongs and is skipped elsewhere. Padding
streams (§11.5.1) are read and thrown away.

Known and deliberately not implemented:

- The varint stays leading-ones, but draft-18 makes the **7-byte form
  valid** and allows non-minimal encodings. We still reject the 7-byte
  form on both drafts. It saves one byte over eight for values in
  2^42..2^49 and nothing observed emits it; accepting it needs the draft
  threaded into the varint reader, which every length and tuple read goes
  through.
- `REQUEST_ERROR`'s optional `Redirect`, `REQUEST_OK`'s Track Properties,
  delta-encoded FETCH object ids, the renamed and new timeout parameters,
  GOAWAY on request streams, and mandatory-to-understand track
  properties. None are exercised by the interop runner's cases.

## Where draft-22 differs

draft-22 is the third row in `version.Rules`, offered first (`moqt-22`) on
both transports; 19 to 21 are skipped, since no peer registered with the
interop runner speaks them. Diffing the two drafts' message figures and
code-point tables, rather than trusting the changelog, gives a short list:

- **SUBSCRIPTION_FILTER becomes LOCATION_FILTER**, same parameter type 0x21
  but no longer length-prefixed: a Location Filter Type, then 0–4 varints it
  selects (`message.LocationFilter`). draft-18's Largest Object is draft-22's
  Next Object (0x05); Next Group Start is Relative Start with StartGroup 0.
  `Filter` carries what only draft-22 can say (a Relative Start further
  back, an Absolute Range's end object); toward a draft-18 peer it widens,
  to no filter or to the whole end group.
- **New Message Parameters** a receiver must know, since an unknown one is a
  PROTOCOL_VIOLATION: FILL_PARAMETERS (0x23) and the five range filters
  (0x25–0x29), length-prefixed, and INCLUDE_PROPERTIES (0x35), a uint8.
  `paramShape` takes the draft. Three draft-18 parameters were missing and
  are now known on both: SUBGROUP_DELIVERY_TIMEOUT (0x06), FILL_TIMEOUT
  (0x0A), TRACK_NAMESPACE_PREFIX (0x34).
- **A FIN is not a withdrawal** (draft-19, #1698): `fin_withdraws_request`
  is false, so only a reset cancels a request.
- **Several subscriptions to one track** (draft-19, #1775), each fed by
  itself; the relay counts what waits for all of them against one limit.
- GOAWAY loses the Request ID we never wrote; PUBLISH_BLOCKED (0xF) is
  renamed PUBLISH_SKIPPED with the same shape; SUBSCRIPTION_ENDED and
  VERSION_NEGOTIATION_FAILED are gone, TOO_MANY_REQUEST_UPDATES is new.

Unchanged on the wire: SETUP, the request and response messages the runner
exercises, the subgroup header (now described as type flags, same bits),
object fields, datagram types, and the error codes the tests check.

FETCH in each draft: draft-17 writes a fetch object's Group and Object IDs
whole, 18 and 22 as deltas from the prior object's. Drafts 17 and 18 end a
range at "the last Object plus 1, or 0 for the whole Group", in FETCH and
FETCH_OK alike; draft-22 drops the Fetch Type and its joining forms, carries
the range in LOCATION_FILTER with an inclusive end, and asks for a joining
range with FILL_PARAMETERS on the SUBSCRIBE instead. `Fetch.Standalone.range`
holds draft-22's typed filter for every draft, since it can say everything
the older Start and End could; `LocationFilter.resolve` turns it into
Locations against a Largest Object. FILL_PARAMETERS is a length, then a
counted parameter block, as aiomoqt writes it; the draft says only "encoded
as if they were Parameters for a separate message".

Not implemented for draft-22: PUBLISH_STATE_NOTIFY (0x22), MAX_REQUEST_UPDATES,
and Range Filters. Our SETUP has no MAX_FILTER_RANGES, so a request with one is
refused with INVALID_FILTER (§9.1.6).

draft-23 (2 Nov 2026) makes the control-message length a varint and
REQUEST_OK replaces FETCH_OK; no runner peer speaks it yet.

## Video demo architecture

The browser-to-browser live video demo (`moq_video.html` + `moq-relay`) uses:

- **Capture**: `getUserMedia({ video: 640x360@30fps })` + `MediaStreamTrackProcessor`
- **Encode**: WebCodecs `VideoEncoder` with VP8 @ 1 Mbps, `latencyMode: 'realtime'`, keyframe every 30 frames (≈1 s)
- **MoQ framing**: one subgroup stream per group (keyframe cycle). Publisher writes subgroup header once per stream, then appends `object_id (varint) + payload_len (varint) + [keyframe_flag (1b) + timestamp (varint μs) + VP8 bytes]` per frame. Each new keyframe → close prior stream, open new one. Result: ~1 stream/sec per subscriber instead of 30/sec.
- **Relay fanout**: parses the subgroup header once on the publisher's stream, opens a matching output stream on each subscriber's WT session with `track_alias` remapped, then forwards raw publisher bytes chunk-by-chunk (incremental, no buffering for FIN)
- **Decode**: subscriber parses objects incrementally as bytes arrive (no wait-for-FIN), feeds `EncodedVideoChunk` into `VideoDecoder`, draws `VideoFrame` on canvas

The one-stream-per-group design is what allowed scaling past ~1000 frames per subscriber without hitting the QUIC peer's uni stream limit (`MAX_STREAMS_UNI`).

## Caveats and deferred work

- With `--auth FILE` the relay takes a PUBLISH or PUBLISH_NAMESPACE only from a
  session that has shown a token FILE grants that namespace to, in SETUP or in
  the request, and answers REQUEST_ERROR UNAUTHORIZED otherwise (§7.6). The
  token's Type isn't looked at, nor is a `?jwt=` in the URL, and a token nobody
  was given grants nothing. With
  `--open` whoever can reach the relay may publish under any name, and tokens
  are ignored.
- Nothing else takes a token: anyone may subscribe, fetch, and ask what there
  is.
- The relay has no session-level tracks of its own, so it answers any request
  whose namespace, or prefix of one, begins with the field `.session` with
  DOES_NOT_EXIST (§6.5), and passes none on. Draft-17 doesn't reserve the
  name, but its clients are refused as well: they share the relay with later
  drafts' sessions.
- Of several publishers of a track the newest has it, and the one before waits
  until it leaves. Whoever holds a token for a namespace that is live can
  therefore have its tracks for as long as it publishes them too.
- With `--auth` a request that comes ahead of its session's SETUP waits for it
  (§6.3), one message's length of it at most: the token may be in there.
- FILE is read once, at the start, and a grant lasts as long as the session.
- VP8 video is in the demo app only; MoQ core treats object payloads as opaque bytes (as the spec intends: the media codec is not part of MoQ).
- moq-lite is implemented separately — see [DRAFT_LCURLEY_MOQ_LITE_05.md](DRAFT_LCURLEY_MOQ_LITE_05.md). It is a different wire format, not a profile of this one.
- A connection carries one MoQ session: a second WebTransport session is refused with 429 while the first is open.
- The relay's limits: 256 clients (the event loop's connection cap), 1024
  tracks, namespaces and subscribers per track, 512 streams per client
  (above the 100 + 100 a peer may hold open), 1 MiB waiting on one stream,
  8 MiB waiting for one client, 1 MiB per cached group. Past any of them a
  request gets EXCESSIVE_LOAD or a stream STOP_SENDING; nothing is dropped
  where the peer can't see it. A group too large to cache is still
  forwarded. Four publications may stand by for a track, and the first of
  them has a cache too. There is no relay-wide cache budget yet.
- What all clients share (tracks, namespaces, a track's subscribers, and 256
  held SUBSCRIBEs, 256 namespace subscriptions, 32 FETCHes and 32
  TRACK_STATUSes passed on at a time) is shared by one rule: a client may
  hold as many as are still free. One alone gets half and leaves room for the
  next. A track counts for the client that pushes it, or for the first
  subscribed to it where the relay asked for it; a request passed on counts
  for its publisher too. A FETCH with no room to be passed on is answered
  from the cache, the rest marked unknown.
- The streams a publisher allows the relay are shared by the same rule among
  the requests it hasn't accepted yet and the cancelled ones still closing. A
  SUBSCRIBE past its client's share waits for its turn, a TRACK_STATUS gets
  EXCESSIVE_LOAD. So does a SUBSCRIBE when there is no stream left for it at
  all. Every EXCESSIVE_LOAD carries a Retry Interval of one second (§9.4.2).
- The relay waits for a publisher 60 s at most: for one to appear, whatever
  RENDEZVOUS_TIMEOUT a SUBSCRIBE carries (§9.20.6 allows less), and for a
  sign of one that a FETCH or TRACK_STATUS was passed on to. The requester
  gets TIMEOUT, or its FETCH stream is reset, and the publisher's is
  cancelled. An upstream SUBSCRIBE has no such limit.
- What waits for a client is every byte its connection can't send yet, and
  1 KiB for each stream's own state. With 4 MiB waiting, its FETCHes and
  SUBSCRIBE_NAMESPACEs are refused, a fill's stream is reset, and a new
  subscription starts without the groups the relay holds. At 8 MiB the
  subscription whose data comes next is dropped (TOO_FAR_BEHIND, its streams
  reset), as one 1 MiB behind on a single group is; a FETCH passed on from
  the publisher is reset, since nothing slows the publisher down to its
  requester's pace; and a namespace subscription is reset (§4.2.2). A client
  that goes on asking without reading the answers loses its session.
- A WebTransport session with its own data limit (WT_MAX_DATA) refuses what it
  has no credit for, where QUIC would queue it. The relay resets the stream
  that was for, a group's or a FETCH's, and the subscription goes on with the
  next group; it holds nothing back for when there is credit again.
- The relay's FETCH is served from a cache of two finished groups and the
  one arriving. Within a range it holds the start of, a gap it can't vouch
  for is sent as End of Unknown Range, never left for a FIN to call absent;
  descending FETCHes skip that. A range starting before the cache goes to
  the publisher whole, not split between cache and upstream. So does a fill
  (§7.6): its answer goes down the fill stream under the Request ID of the
  SUBSCRIBE or REQUEST_UPDATE, the publisher's FETCH_OK stays upstream, and a
  refusal resets the fill stream after its header (§3.4.1). PUBLISH_DONE's
  Stream Count includes it (§9.9).
- A FETCH stream that can't go on is reset, never finished short. That is with
  UNKNOWN_OBJECT_STATUS where a draft-17 publisher says that part of a group is
  unknown: later drafts have no End of Range inside the group of the object
  before it (§11.4.1.1).
- TRACK_STATUS for a track the relay has no state for is passed to its
  namespace's publisher; LARGEST_OBJECT is the larger of what the publisher
  reported and what the relay has received, as §9.20.17 asks.
- The relay reads moxygen's private SUBSCRIBE filter type 250 (LargestGroup) as Largest Object rather than closing the session; the codec's default is still the PROTOCOL_VIOLATION §5.1.2 asks for.
- A track has one publisher at a time, the last to PUBLISH it. The drafts would have a relay forward the objects of all of them and drop duplicates (draft-17 §8.3, draft-18 §9.3, draft-22 §7.3).
- The publication it takes the track from stands by, the relay's own SUBSCRIBE for it included, and has the track back once the newer one ends. Its subscribers are then sent what the relay kept of it meanwhile, the last two groups and the one in flight, so a group that both published comes twice. Past four standing by, the second to have come is cancelled. One that sent nothing for 2 s or more after it was taken over isn't gone back to: it is the old session of a publisher that reconnected.
- A publication that stands by isn't paused, though nobody gets its objects: in December 2026 moq-rs (Cloudflare) ends a publication over that REQUEST_UPDATE, and imquic doesn't resume one.
- A SUBSCRIBE of the relay's own that nobody has answered, or whose publisher now sends a PUBLISH for the track, is cancelled before the PUBLISH_OK (draft-18 §5.1), and the subscribers waiting on it are answered from the PUBLISH.
- When a publisher's session ends, its subscribers get PUBLISH_DONE in its name, and a group it was in the middle of ends with a reset (CANCELLED) once what the relay had of it, the header at least, is acknowledged: RESET_STREAM_AT with that Reliable Size to a peer that takes one (§11.3.2).
- A publisher's reason, in REQUEST_ERROR or PUBLISH_DONE, is passed on as far as it is UTF-8 and 200 bytes at most. One longer than the 1024 bytes §8.5 allows doesn't end the publisher's session.
- The relay's own upstream subscription is not told FORWARD=0 when no subscriber wants objects; they are dropped at the relay instead.
- The upstream SUBSCRIBE carries NEW_GROUP_REQUEST, but not the subscriber's filter: whoever subscribes later is served from it too. It asks for Largest Object while everyone waiting for it wants only what is new, and otherwise has no filter, which can make the publisher send all it holds of the track.
- Each subscriber gets only what its own filter passes: whole groups on live streams, and object by object when the relay replays its cache. A live stream that opens inside a subscriber's start group is forwarded whole, and a draft-22 Absolute Range's end object is not cut on live streams.
- A REQUEST_UPDATE is done and answered with LARGEST_OBJECT, or refused, which ends the subscription with UPDATE_FAILED. One that overtakes the SUBSCRIBE's own answer waits for it. A resumed or widened subscription joins the group in flight past that Largest Object: what it had missed up to there is its to FETCH, or on draft-22 to fill, and nothing cached is replayed. Streams of groups it no longer wants, all of them once it is paused, are reset with CANCELLED. A new priority or timeout is for the streams opened from then on. A new TRACK_NAMESPACE_PREFIX is refused with NOT_SUPPORTED, and the namespace subscription ends with it. NEW_GROUP_REQUEST goes no further than the relay, which reads no Track Properties and so can't tell whether the track has DYNAMIC_GROUPS (§9.20.19).
- On drafts 17 and 18 a subscription gets PUBLISH_DONE (SUBSCRIPTION_ENDED) 2 s after a group past its range has come, or after it was made or updated if one had come before, since groups of the range may have been overtaken by it, and once the streams it still has open have closed (§10.11). A range that is over before it is asked for is refused with INVALID_RANGE, unless the relay holds some of it, which it sends.
- Output streams are ranked by subscriber priority, then publisher priority, then group in the subscription's group order, as negative send orders: below every stream without one, so control and request streams are never queued behind objects. FETCH and fill streams have none, so they go ahead of live data.
- SUBGROUP_DELIVERY_TIMEOUT resets an output stream not all acknowledged in time after its publisher's FIN; OBJECT_DELIVERY_TIMEOUT is checked when a held stream or datagram is released, the one point the relay waits before handing data to QUIC. Only the subscriber's values are used: the publisher's Track and Object Properties are not read. Neither timeout is forwarded upstream (§9.20.4).
- SIGTERM or SIGINT drains: GOAWAY on every client's control stream, then the relay stops once they have gone or after 5 s; a second signal stops it at once. A GOAWAY from a peer is ignored.
- SUBSCRIBE_TRACKS is offered only tracks the relay has a publisher for, never PUBLISH_BLOCKED; FORWARD on the request is copied into each PUBLISH.
- The group cache follows one stream at a time: when a newer group's stream opens while an older one is still arriving, the older group is not cached.
- A subscriber answered while a group is arriving is fed the rest of it, the objects its filter passes, as each completes in the cache: the stream's raw bytes name objects by their distance from ones it never saw. Its stream is reset if the cache stops covering the group, when a newer group's stream takes the cache over or the group outgrows it. Other subgroups already in flight are not joined.
- The earlier note that moq-rs interop was blocked by their auth config is stale: `demo/relay/localhost.toml` sets `auth.public = ""`, and with it the interop client reaches 5/7 against them.
