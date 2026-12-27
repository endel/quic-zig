# RFC 9114 — HTTP/3

## Status: ✅ Complete

See also the section-level status matrix in [STATUS.md](STATUS.md#rfc-9114--http3).

## Implementation

| Area | File |
|------|------|
| Frame codec | `src/h3/frame.zig` |
| Connection state machine | `src/h3/connection.zig` |
| QPACK (see [RFC9204_QPACK.md](RFC9204_QPACK.md)) | `src/h3/qpack.zig`, `src/h3/huffman.zig` |
| RFC 9218 priority (see below) | `src/h3/priority.zig` |
| Capsule protocol (see [RFC9297_S4.md](RFC9297_S4.md)) | `src/h3/capsule.zig` |

## Test coverage

127 unit + integration tests across the H3 layer:

| File | Tests |
|------|------:|
| `frame.zig` | 15 |
| `connection.zig` | 57 |
| `qpack.zig` | 19 |
| `priority.zig` | 15 |
| `huffman.zig` | 11 |
| `capsule.zig` | 10 |

Bidirectional interop validated against quic-go (h3server/h3client) and the
in-tree Zig H3 client/server. See STATUS.md notes and CLAUDE.md H3 interop
section.

## §2 Protocol Overview

Each HTTP request/response exchange uses one client-initiated bidi QUIC
stream. Unidirectional streams carry control (0x00), push (0x01, unused),
and QPACK encoder (0x02) / decoder (0x03) data.

## §3.1 Discovering an HTTP/3 Endpoint — ❌ N/A

Alt-Svc is an application-level concern outside the transport/framing layer.

## §3.2 Connection Establishment — ✅ Done

- ALPN: `"h3"` (plus legacy draft labels `"h3-32".."h3-29"` for compatibility)
  listed in `connection.zig:13` as `pub const ALPN`.
- Handshake is handled by the QUIC layer (RFC 9001); H3 `initConnection()`
  runs after the handshake completes.

## §3.3 Connection Reuse — ❌ Not implemented

Each H3Connection wraps exactly one QUIC connection. We do not maintain a
client-side pool of connections for origin reuse across requests. This is an
HTTP-client concern rather than an H3 protocol concern and is deferred.

## §4.1 HTTP Message Framing — ✅ Done

- Requests: `sendRequest(headers, body)` opens a bidi stream, encodes
  HEADERS via QPACK, optionally writes a DATA frame, then FINs.
- Responses: `sendResponse(stream_id, headers, body)` writes HEADERS +
  optional DATA + FIN on the request stream. Streamed form:
  `sendResponseHeaders` (repeatable, for 1xx), `sendResponseData` (one DATA
  frame per call; empty is a no-op), `finishResponse(stream_id, trailers)`.
  Header blocks of any size are encoded (heap buffer past 4 KiB).
- `notifyWritable(stream_id, n)` yields one `writable` event once `n` more
  bytes fit the peer's credit and fewer than `n` sit unsent.
- Incoming: `poll()` returns `headers` / `data` / `finished` /
  `request_cancelled` events. Body bytes are read via `recvBody(buf)`;
  `poll()` does not advance past a stream with a pending body.
- Incoming frames are never buffered whole. `poll()` pulls a request
  stream's QUIC data one chunk at a time, only when its buffer can make no
  further progress; a DATA frame is surfaced as `data` events piece by piece
  as it arrives (`len` is what is buffered now), and unknown or unsupported
  frames are discarded as they arrive. A HEADERS frame longer than
  `MAX_HEADERS_FRAME` (64 KiB) is `H3_EXCESSIVE_LOAD`; a stream that ends
  mid-frame is `H3_FRAME_ERROR`. Bytes H3 holds are marked
  `ReceiveStream.retained`, so MAX_STREAM_DATA and MAX_DATA credit only what
  the application has taken.

### §4.1.1 Request Cancellation — ✅ Done

- `cancelRequest(stream_id, error_code)`: emits `RESET_STREAM` +
  `STOP_SENDING` with the given H3 error code.
- `rejectRequest(stream_id)`: shortcut that uses `H3_REQUEST_REJECTED`.
- `stopRequestBody(stream_id)`: STOP_SENDING with `H3_NO_ERROR` for a request
  answered before all of it is in (§4.1). An `onHttpHead` handler's answers do
  it by themselves.
- Peer-initiated cancellation is surfaced as a `request_cancelled` event
  (stream_id + peer error code) after any complete buffered frames are
  delivered (a partial one is dropped) —
  RESET_STREAM on the request, or (server) STOP_SENDING on the response,
  including after the request is complete. Reported once per stream.
- A request stream that ends, is reset or gets STOP_SENDING before its header
  section was no request: the server resets it with `H3_REQUEST_INCOMPLETE`
  and reports nothing, so `finished` and `request_cancelled` always follow
  `headers`.

## §4.2 HTTP Fields — ✅ Done (via QPACK)

See [RFC9204_QPACK.md](RFC9204_QPACK.md).

Field characters (§4.1.2) are checked by `fieldsValid` on every header
and trailer section, using RFC 9113 §8.2.1's ranges. A name must be visible
lowercase ASCII (no 0x00–0x20, `A`–`Z` or 0x7f–0xff). A value must not
contain NUL, CR or LF, and that includes pseudo-header values. A violation
makes the message malformed (§4.3 below), and so do the connection-specific
fields of §4.2. What we send is held to the same: `writeHeadersFrame` fails with
`error.InvalidHeader`, as a peer that doesn't check could pass it on.

Caveat: leading or trailing whitespace in values is accepted.

### §4.2.2 Header Size Constraints — ✅ Done

`SETTINGS_MAX_FIELD_SECTION_SIZE` is always advertised: `qpack.SCRATCH_SIZE`
(16 KiB), or a smaller value set in `local_settings` before
`initConnection()`. The decoder holds every section to the advertised figure
by §4.2.2's measure (name + value + 32 bytes per field), counted as each
field decodes, so an oversized section stops at the field that crosses the
limit. `MAX_HEADERS` (128) caps the field count, and `MAX_HEADERS_FRAME`
(64 KiB) the encoded frame.

Crossing any of the three fails the stream, not the connection:

- A request the server has not surfaced yet is answered `431` with FIN,
  and the rest of it stopped with `STOP_SENDING(H3_NO_ERROR)` (§4.1).
- Anything else (a response, trailers) is cancelled with
  `H3_EXCESSIVE_LOAD` both ways and surfaced as `request_cancelled`.
- If the peer has inserted into our dynamic table, a Stream Cancellation
  goes out on the decoder stream (RFC 9204 §4.4.2).

This is the "header accordion" amplification (FoxIO, Oct 2026): one-byte
static or dynamic references that decode to far more than they cost on the
wire. Decoded fields were already confined to the 16 KiB scratch and 128
slots, so memory never grew, but the limit went unadvertised, left out the
per-field overhead, and an oversized section closed the whole connection
with `QPACK_DECOMPRESSION_FAILED`. quic-go (CVE-2025-64702) and quiche
(0.29.3) were fixed with the same measure; quic-go answers 431 as we do,
quiche closes the connection with `H3_EXCESSIVE_LOAD`.

Not done: our own sends are not checked against the peer's
`SETTINGS_MAX_FIELD_SECTION_SIZE` (§4.2.2 SHOULD NOT).

## §4.3 HTTP Control Data — ✅ Done

Pseudo-header validation lives in `validateRequestHeaders` and
`validateResponseHeaders` (`src/h3/connection.zig`). A malformed message
(§4.1.2) is `H3_MESSAGE_ERROR`: a server closes the connection, which §8
allows, and a client cancels that one request, reported as
`request_cancelled`, since the connection's other requests may be anyone's.
Rules enforced:

- Pseudo-headers must appear before regular fields.
- Requests: exactly one `:method`, a token. Non-CONNECT requests require a
  `:scheme` of RFC 3986 §3.1's form and a `:path`; for http and https,
  `:path` starts with `/`, or is `*` in an OPTIONS, and an `:authority` or
  `Host` must name the host, without a user name.
- No pseudo-header holds a space or a control character, in any scheme. Put in
  an HTTP/1.1 request line, by a handler or a proxy, one would end what it is
  part of and start something else (§10.3).
- Only http and https forbid an empty `:path`. Another scheme's URI can
  have no path, as `moqt://relay:4443` does, so such a request is
  well-formed (§4.3.1). @moq/net 0.4 sends exactly that CONNECT for a
  `moqt://` URL.
- Plain CONNECT: `:method` and an `:authority` that names a host, and neither
  `:scheme` nor `:path` (§4.4).
- Extended CONNECT (RFC 9220, `:protocol` present): requires
  `:method=CONNECT`, `:protocol`, `:scheme`, `:path`, and for http and
  https an `:authority`.
- `:status` is rejected in requests.
- Responses: exactly one `:status`, three digits from 100, no other
  pseudo-headers. A response stream has to carry a final header section
  before it ends.
- Header names must be lowercase (rejects any ASCII `A`-`Z`).
- `te` header: only value `"trailers"` is permitted.
- Unknown pseudo-headers are rejected.

A well-formed request for a scheme other than http or https never reaches
an `onHttpHead` handler: the event loop answers 421 (Misdirected Request),
since it serves no other scheme (RFC 9110 §7.4, §15.5.20). `onRequest`
handlers get the headers as they came. No handler gets one for a name whose
clients owe a certificate the connection wasn't asked for: a 421 too
([RFC5280_CHAIN_VALIDATION.md](RFC5280_CHAIN_VALIDATION.md)).

## §4.4 The CONNECT Method — ✅ Done

Plain CONNECT is accepted (authority-only request). Extended CONNECT
(RFC 9220) is used by the WebTransport layer — `connect_request` events
carry `protocol`, `authority`, `path`, and the full header list.
`sendConnectResponse()` / `sendConnectResponseWithHeaders()` write the
response headers but leave the stream open.

A `content-length` on either kind is held to as on any other message
(§4.1.2): digits only, every copy the same, and DATA that adds up to it. The
responses that have no content whatever it says are exempt: to HEAD and
CONNECT, and 204 and 304 (RFC 9110 §8.6). A session's CONNECT is the exception, as its DATA carries capsules, which the
WebTransport layer reads. A proxy still has to refuse a CONNECT it doesn't
mean to serve: passed on to HTTP/1.1, what its content is depends on the
server that reads it.

## §4.5 HTTP Upgrade — ❌ N/A

Not applicable to HTTP/3.

## §4.6 Server Push — ❌ N/A (deprecated)

Server Push is intentionally not implemented. Chrome removed client
support; most deployed stacks consider this feature dead. RFC 9218
extensible priorities replace its remaining use cases.

`CANCEL_PUSH` (0x03), `PUSH_PROMISE` (0x05), `MAX_PUSH_ID` (0x0d), and
push uni streams (type 0x01) are parseable but no send/dispatch logic
exists. Push uni streams are identified and silently ignored.

## §5.1 Idle Connections — ✅ Done

Driven by the QUIC idle timeout (see RFC 9000 §10.1).

## §5.2 Connection Shutdown — ✅ Done

Two-phase GOAWAY per the spec:

- `initiateShutdown()`: sends GOAWAY with the max client-bidi ID
  (servers) or max push ID (clients) — phase 1.
- `completeShutdown()`: sends GOAWAY with `highest_processed_stream_id + 4`
  (next client-initiated bidi after the last we processed) — phase 2.
- `sendGoaway(id)`: single-step alternative with validation (rejects
  increasing IDs or non-client-bidi IDs on the server).
- `isDrainComplete()`: returns true once all tracked request streams
  below the local GOAWAY ID have completed; `poll()` emits
  `shutdown_complete` when that happens.
- Incoming GOAWAY: rejected if its ID *increases* (`H3_ID_ERROR`) or if
  it arrives before SETTINGS (`H3_MISSING_SETTINGS`). Otherwise recorded
  as `peer_goaway_id`; `sendRequest()` returns `H3RequestRejected` when
  the next bidi ID would reach or exceed the peer's GOAWAY ID.
- Once the final GOAWAY is out (`going_away_final` or `drain_complete`),
  bidi streams ≥ our GOAWAY ID are reset with `H3_REQUEST_REJECTED` inside
  the bidi poll loop. A client learns of that reset through a
  `request_cancelled` event even when no response byte arrived; the
  client event loop hands it to an optional `onRequestCancelled`.

### Server-wide drain (`event_loop.Server.drain(options)`)

What a server does on SIGTERM, the first of two steps, closing nothing in use.
`drain()`:

1. Sets `ConnectionManager.refuse_new`, so every new connection is answered
   with CONNECTION_REFUSED in an Initial (RFC 9000 §5.2.2), and closes the
   HTTP/1.1 listener's socket, so new TCP connections are refused by the
   kernel or go to a `reuse_port` sibling.
2. Sends DRAIN_WEBTRANSPORT_SESSION on every active WebTransport session at
   once, and phase-1 GOAWAY on every H3 connection once the peer has acked
   what its CONNECT streams carry, or 3 PTO on
   (`ConnEntry.drain_goaway_due`): a GOAWAY right behind the 200 that accepts
   a session crashed Firefox 158 in 5 runs of 6 (155–158; fixed in 159). A connection still
   handshaking gets GOAWAY(0) as soon as H3 is set up. Raw-QUIC and HTTP/0.9
   connections have no graceful signal and are left to the handler.
   `DrainOptions.signal_peers = false` skips this step; see
   [DRAFT_IETF_WEBTRANS_HTTP3_13.md](DRAFT_IETF_WEBTRANS_HTTP3_13.md#graceful-shutdown)
   for what each signal costs which browser.
3. One PTO later per connection (`ConnEntry.drain_final_goaway_at`, in the
   entry's deadline), sends phase 2: `completeShutdown()`.
4. Closes each connection with H3_NO_ERROR once `isDrainComplete()` holds,
   no request stream has unacked data, and every rejection's RESET_STREAM
   has been queued — closing sooner would drop the tail of a response.

`isDrained()` is true once every connection is closing or closed and no
HTTP/1.1 request or WebSocket is open; the caller waits on it against its own
deadline, from `onPass` if it likes, and then calls `stop()`, which is also the
fallback when the deadline passes first. On a server that owns its loop, a
signal handler or another thread starts it with `requestDrain()` and ends it
with `requestStop()`, which wake the loop to do it there. WebTransport sessions
keep their connection open until the handler or the peer closes them, and the
connection then closes as `Config.wt_close_after_sessions` says.
`Session.drainConnection` runs steps 2-4 for one connection.

## Request-body backpressure

`H3Connection.pauseBody(stream_id)` / `resumeBody`, surfaced as
`Session.pauseRequestBody` / `resumeRequestBody`. While paused, `poll()` skips
the stream's data and FIN (a peer reset is still reported), so its bytes stay
unread in QUIC and MAX_STREAM_DATA stops advancing: the client is held to one
stream window rather than the server buffering the body. Pausing mid-frame is
allowed: what `recvBody` has not returned stays buffered and is surfaced
first after the resume, and other streams are not blocked behind it. `resumeRequestBody` asks the event loop for
another pass (`ConnEntry.repoll`), since no packet may arrive to trigger one.

## Answers the client doesn't read

An `onHttpHead` handler's answer waits `Config.stall_timeout_ms` at most for
its client to make room, and is then reset with `H3_REQUEST_CANCELLED`. One
already finished (`respond`, `finish`) has no exchange any more, so its stream
is timed (`SendStream.waited`) and the handler isn't told. What the client
acknowledges starts that wait over: of the stream itself once only its own
window holds it back, of any while others may go first. An answer queued
behind another is thus kept for as long as that one is read.

Not done: a client that takes a few bytes each time keeps a finished answer,
and those of `onRequest` handlers aren't timed.

## §5.3 Immediate Closure — ✅ Done

`closeWithError(H3Error, reason)` sends `CONNECTION_CLOSE` with an
application error code. Error-code tests verify all 17 RFC 9114 §8.1
codes + QPACK §6 codes match the spec values (connection.zig:1451).

## §6.1 Bidirectional Streams — ✅ Done

Client-initiated bidi streams carry requests. Server poll loop iterates
`quic_conn.streams.streams` and attempts to parse H3 frames from each. A bidi
stream the server opens is `H3_STREAM_CREATION_ERROR` to our client, unless
it is a WebTransport session's; one that ended before it could say so passes
for one, when WebTransport is in use.

## §6.2 Unidirectional Streams — ✅ Done

Identified by their type varint prefix (`UniStreamType` in frame.zig:121):

| Type | Purpose |
|-----:|---------|
| 0x00 | Control |
| 0x01 | Push (refused from a server; H3_STREAM_CREATION_ERROR from a client) |
| 0x02 | QPACK encoder |
| 0x03 | QPACK decoder |

A stream of any other type is refused with STOP_SENDING
(`abandonUniStream`), and one that ends before its type is in is let go;
either is freed once the peer has ended it (see
[RFC9000_3.md](RFC9000_3.md#receive-only-streams)). The WebTransport layer
takes its own 0x54 prefix before H3 sees the stream.

### §6.2.1 Control Streams — ✅ Done

- Local control stream opened in `initConnection()` with type byte then
  an immediate SETTINGS frame. `event_loop.Server` builds the layer once
  the connection has 1-RTT keys (`Connection.canSendHalfRtt`), so they
  leave as 0.5-RTT data with the handshake flight; it reads no events and
  calls no handler until the handshake completes.
- Peer control stream identified by `identifyPeerUniStreams()` on the
  first read; remaining bytes after the type byte are buffered for
  SETTINGS parsing.
- Critical stream closure (reset or FIN) on any of control / QPACK
  encoder / QPACK decoder triggers `H3_CLOSED_CRITICAL_STREAM` in
  `checkCriticalStreams()` (runs first in `poll()`).
- First frame on the peer control stream must be SETTINGS; anything
  else yields `H3_MISSING_SETTINGS`. Duplicate SETTINGS yields
  `H3_FRAME_UNEXPECTED`.
- Control-stream frames are bounded: SETTINGS and PRIORITY_UPDATE past
  `MAX_CONTROL_FRAME` (16 KiB) are `H3_EXCESSIVE_LOAD`, GOAWAY /
  CANCEL_PUSH / MAX_PUSH_ID longer than one varint are `H3_FRAME_ERROR`, and
  unknown frames are discarded as they arrive.

### §6.2.2 Push Streams — ❌ N/A

Deferred with Server Push.

## §7.1 Frame Layout — ✅ Done

`h3/frame.zig:parse()` reads `varint type | varint length | payload`.
Short buffers return `error.BufferTooShort`. The connection reads the
header alone first (`parseHeader`) and decides from the type and declared
length whether to stream, cap or skip the payload, so only bounded frames
are ever accumulated whole.

## §7.2 Frame Definitions

| Frame | Type | Status |
|-------|-----:|--------|
| DATA | 0x00 | ✅ parse + serialize |
| HEADERS | 0x01 | ✅ parse + serialize |
| CANCEL_PUSH | 0x03 | ❌ N/A (push deprecated; parsed defensively) |
| SETTINGS | 0x04 | ✅ parse + serialize |
| PUSH_PROMISE | 0x05 | ❌ N/A |
| GOAWAY | 0x07 | ✅ parse + serialize |
| MAX_PUSH_ID | 0x0d | ❌ N/A (parsed defensively) |
| PRIORITY_UPDATE (request) | 0xF0700 | ✅ RFC 9218 |
| CLOSE_WEBTRANSPORT_SESSION | 0x2843 | ✅ WT draft |
| DRAIN_WEBTRANSPORT_SESSION | 0x78ae | ✅ WT draft |
| GREASE / unknown | — | ✅ returned as `.unknown`, skipped |

`PRIORITY_UPDATE for Push Streams` (0xF0701) is not implemented because
Server Push is not implemented.

### §7.2.4 SETTINGS — ✅ Done

- Must be the first frame on each control stream; enforced by
  `peer_settings_received` gate.
- Duplicate SETTINGS → `H3_FRAME_UNEXPECTED`.
- Reserved HTTP/2 settings IDs (0x00, 0x02, 0x03, 0x04, 0x05) →
  `H3_SETTINGS_ERROR` (frame.zig:49).
- Supported identifiers:
  - `QPACK_MAX_TABLE_CAPACITY` (0x01) — advertised 4096 by default.
    The peer's value is unused: our QPACK encoder is static-only.
  - `MAX_FIELD_SECTION_SIZE` (0x06) — advertised and enforced; see §4.2.2.
  - `QPACK_BLOCKED_STREAMS` (0x07) — advertised as 0 (no blocked
    streams supported; see caveats).
  - `SETTINGS_ENABLE_CONNECT_PROTOCOL` (0x08, RFC 9220).
  - `SETTINGS_H3_DATAGRAM` (0x33, RFC 9297).
  - `SETTINGS_ENABLE_WEBTRANSPORT` (0x2b603742, draft-06) and
    `SETTINGS_WT_ENABLED` (0x2c7cf000, current WT draft). Both are
    sent for compatibility.
  - `SETTINGS_WT_MAX_SESSIONS` (0xc671706a).
  - Unknown settings are silently ignored.
- Malformed SETTINGS payload (incomplete varint) → `H3_FRAME_ERROR`.

### §7.2.8 Reserved Frame Types — ✅ Done

HTTP/2 frame types `0x02, 0x06, 0x08, 0x09` on any H3 stream trigger
`H3_FRAME_UNEXPECTED`. Unknown types (GREASE `0x1f*N+0x21`, etc.) are
returned from `parse()` as a distinct `.unknown` variant that higher
layers ignore while still advancing the buffer cursor — verified by the
GREASE test in frame.zig. On request and control streams they are skipped
incrementally from the header, whatever length they declare.

## §8 Error Handling — ✅ Done

All RFC 9114 §8.1 error codes defined in `H3Error` (connection.zig:16)
with the RFC-specified numeric values. Codes are emitted at the right
points:

| Error | Trigger |
|-------|---------|
| `H3_CLOSED_CRITICAL_STREAM` | Peer closes/resets control or QPACK stream |
| `H3_FRAME_UNEXPECTED` | Wrong frame on wrong stream (DATA/HEADERS on control; SETTINGS/GOAWAY/PRIORITY_UPDATE on bidi; HTTP/2 frame type; DATA before HEADERS; duplicate SETTINGS) |
| `H3_FRAME_ERROR` | Malformed SETTINGS/GOAWAY/generic varint |
| `H3_SETTINGS_ERROR` | Reserved HTTP/2 settings ID |
| `H3_MISSING_SETTINGS` | First frame on control stream is not SETTINGS |
| `H3_ID_ERROR` | GOAWAY ID increases, or server sends non-bidi GOAWAY ID |
| `H3_MESSAGE_ERROR` | Malformed message (§4.3) |
| `H3_STREAM_CREATION_ERROR` | Second critical stream of a type, push stream from a client, bidi stream from a server |
| `H3_EXCESSIVE_LOAD` | Header section past our limits; QPACK encoder stream that inserts out of proportion; decoder stream given no credit |
| `H3_REQUEST_REJECTED` | Stream above local GOAWAY during shutdown |
| `QPACK_DECOMPRESSION_FAILED` | QPACK decoder error on request stream |
| `QPACK_ENCODER_STREAM_ERROR` | Peer violates encoder stream rules |
| `QPACK_DECODER_STREAM_ERROR` | Peer sends Insert Count Increment of 0 |

## §9 Extensions — ✅ Done

- **DATAGRAM (RFC 9297)** — capsule protocol codec in `h3/capsule.zig`;
  see [RFC9297_S4.md](RFC9297_S4.md).
- **WebTransport** — CONNECT + session management in `src/webtransport/`.
  CLOSE/DRAIN frames and session capsules handled at H3 + WT layers.
- **RFC 9218 Priority** — full integration:
  - `priority.zig` parses/serializes field values (`u=N, i`).
  - Incoming `priority` HTTP header on a request updates
    `stream.send.urgency` / `incremental`.
  - `PRIORITY_UPDATE` frame on the control stream applies to the
    target stream.
  - `sendPriorityUpdate(stream_id, prio)` emits the frame from a
    client and updates local scheduling state.
  - Scheduling (`StreamsMap.getScheduledStreams`): the most urgent level
    only; its incremental streams share packets round-robin, its
    non-incremental ones go one at a time, lowest stream ID first. The
    non-incremental streams behind the current one are backfill: a packet
    whose stream ends partway through carries the start of the next, so a
    run of responses leaves in full-size packets that GSO can send as one.

## §10 Security Considerations — ✅ N/A

Informational.

## Caveats / Known limitations

- **Connection reuse (§3.3)**: not implemented — one origin, one
  QUIC connection. Deferred; not a wire-protocol gap.
- **Server Push (§4.6, §6.2.2, §7.2.3, §7.2.5, §7.2.7)**: intentionally
  deprecated. `MAX_PUSH_ID` is parsed defensively but never acted upon.
- **`qpack_blocked_streams`** is advertised as 0. The decoder handles
  dynamic-table references eagerly when referenced entries are already
  present; header blocks that reference not-yet-inserted entries would
  need blocked-stream bookkeeping which is not implemented. This is
  only visible if a peer actually emits out-of-order header blocks.
- **Decoded header count per frame capped at `MAX_HEADERS = 128`**,
  and the section at `SETTINGS_MAX_FIELD_SECTION_SIZE` (16 KiB by
  §4.2.2's measure). A request over either is answered 431; see §4.2.2.
- **Trailers are dropped.** A HEADERS frame after the head with no
  pseudo-headers is taken as trailers, on requests and responses alike;
  nothing surfaces them yet.
- **`huffman_scratch`**: qpack.zig uses a 16 KiB file-scope scratch
  buffer for decoded field values. Not safe across concurrent decoder
  instances on the same thread.
- **QPACK Huffman encoding**: decoder supports Huffman; encoder always
  emits plain (H=0) strings. Interop works because Huffman is optional
  on the wire.
