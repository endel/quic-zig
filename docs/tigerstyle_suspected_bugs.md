# Suspected bugs found during the TigerStyle pass

The TigerStyle pass (November 2026) read every non-test function in `src/`,
`apps/`, `tools/` and `build.zig`. It was behaviour-preserving, so what looked
wrong was written down here instead of fixed. Line numbers are from the tree
before the pass (main at e42862d); the functions were since split, so search by
function name.

Status of each entry:

- **reproduced**: a throwaway test or a run showed it.
- **read**: argued from the code only. Verify before acting; some of these
  will turn out to be intended.

Delete an entry when it is fixed or shown to be wrong.

## Fixed in the same PR

Each has a test that failed first.

- `src/quic/tls13.zig`, server: a ClientHello body of 35–66 bytes claiming a
  session id up to 32 bytes was copied before its bounds were checked.
- `src/quic/tls13.zig`, server: an ALPN list length of 0xFFFE or 0xFFFF
  overflowed a `u16` sum.
- `src/quic/tls13.zig`, server with `ticket_key`: the same overflow on the
  pre_shared_key identities length.
- `src/quic/tls13.zig`, client: the same overflow on the CertificateRequest
  signature-algorithms length.
- `src/quic/connection.zig`: only ACK_ECN cleared `handshake_done_pending`, so
  a client acknowledging with plain ACK frames was sent HANDSHAKE_DONE again on
  every PTO.

## Transport (`src/quic/`)

### connection.zig

- **A draining connection can be resurrected** (read). `recvPayload` calls
  `advanceHandshake` even when a frame in the same packet moved the state to
  `.draining`, and `.complete` only skips when the state is already
  `.connected`. A Handshake packet carrying CONNECTION_CLOSE plus the final
  CRYPTO puts the connection back to `.connected`. An unconfirmed client can
  also run completion twice this way.
- **Keep-alive is clamped against the default 30 s idle timeout** (read).
  `initOptions` runs before `initLimits` sets `idle_timeout_ns` from the
  config, in both `acceptInto` and `connectInto`. A `keep_alive_period` above
  15 s is cut to 15 s whatever `max_idle_timeout` is; with a short idle timeout
  the clamp is too loose until the peer's parameters arrive.
- **RESET_STREAM dropped silently on OOM** (read). In the RESET_STREAM handler
  the `else => return` after `getOrCreateRecvStream` means the final size never
  reaches connection flow control. The STREAM path logs the same failure.
- **`connectInto` never sets `hs.allocator`** (read), while `acceptInto` does.
  Not checked whether `initClientInto` covers it.
- **The loss-timer path writes no qlog `packet_lost` event** (read), where the
  ACK path does.
- **Two hot-path costs** (read): ACK processing copies the whole
  `TransportParams` per ACK to read `ack_delay_exponent`, and
  `advanceHandshake` hashes every TLS flight with SHA-256 for a debug log
  whatever the log level.

### tls13.zig, crypto.zig

- **Transport parameters can be sent truncated** (read).
  `local_tp.encode(&tp_fbs) catch {}` writes into the 256-byte `tp_encoded` at
  three sites. A set that does not fit is cut and sent. A server with ODCID,
  retry SCID, preferred address and typical limits is estimated at about 256
  bytes (hand arithmetic, not measured).
- **Certificate extension overrun accepted** (read). The per-certificate
  extension length in the server's Certificate is never checked against the
  list end.
- **Tickets never expire server-side** (read). `creation_time` and the ALPN
  are sealed into the ticket; `tryProcessPsk` reads neither.
- **A NewSessionTicket over 512 bytes is stored truncated** (read), not
  dropped.
- **`provideData` silently drops bytes past `in_buf`** (read). Not checked
  whether the caller makes this unreachable.
- **`applyHeaderProtection` returns without protecting** when the sample does
  not fit (read). Not verified that every caller pads.
- **Extension parsing strictness differs** (read). The server's ClientHello
  loop, `parseEncryptedExtensions` and `parseNewSessionTicket` stop silently on
  an overrunning extension and clamp the block length; the client's ServerHello
  and HelloRetryRequest loops return `DecodeError`.
- **CertificateVerify length** (read): the server requires
  `body.len == 4 + sig_len`; the client accepts trailing bytes.
- **`extractEcPrivateKey` / `extractPkcs8EcPrivateKey`** index a malformed key
  file unchecked (read). Operator input only.
- **`parseX509Extensions` fails open** on a parse error (read). Every current
  caller runs `certificateWellFormed` first.
- `tlvsWellFormed` is recursive (depth capped at 16), which TigerStyle forbids.

### ack_handler.zig, congestion.zig, qlog.zig

- **`ack_eliciting_in_flight` is not decremented on loss** (read).
  `detectLostPackets` leaves it; only `takeAcked` lowers it. After any loss the
  counter stays high: the application PTO keeps arming with nothing in flight,
  the idle timeout is extended, and a client may never drop its Handshake keys
  if a Handshake packet was declared lost. The randomized model test encodes
  this behaviour, so it may be intended.
- **`setMaxDatagramSize` can break `cwnd >= 2 × max_datagram_size`** (read)
  after the window collapsed to two packets of the old size.
- **`icbrt` overflows its `u6` shift** for inputs ≥ 2^63 (read). Current
  callers cannot reach it.
- **qlog `serializeFrames`** writes the separating comma before a frame that
  then does not fit, leaving invalid JSON (read). Trace only.

### packet_packer.zig, packet.zig, stream.zig

- **A long header that does not fit discards the Initial** (read). With 64–68
  bytes left in the datagram and 20-byte CIDs, the header `try` returns
  `NoSpaceLeft` out of `packCoalesced`; the Initial already packed is lost and
  the consumed packet number is not rolled back.
- **`FrameSorter.pop` loses bytes on OOM** (read). If the `dupe` fails the
  chunk is freed and removed but `read_pos` does not advance; the stream stalls
  for good, since the peer already has its ACK.
- **`openBidiStream` / `openUniStream`** bump the ID and open count before
  allocating, so an OOM burns the ID; a failed `streams.put` leaks the stream
  (read).
- **`packPing`**: a `target_size` above 1500 would `@memset` past `tmp`
  (read). The only caller is capped at 1452, but `packMtuProbe` is `pub`.
- **`parseQuicHeader`**: an over-long DCID is `error.PacketError`, an
  over-long SCID `error.InvalidPacket` (read).
- Dead code: the second sample-length check in `decrypt`; the `one_rtt` and
  `else` arms of the long-header switch.

### connection_manager.zig, ecn_socket.zig

- `SendBatch.commit` now asserts `len <= max_packet`. `ecn_socket` is exported
  from `lib.zig`, so an outside caller could trip it, though that caller would
  already have overrun its reserved slot. Decide whether this should be an
  error return.

## Event loop (`src/event_loop.zig`)

- **Duplicate FIN under OOM** (read). `finished_streams.put(...) catch {}` at
  three sites in the server's `pollQuicEvents` and two in the client's. If the
  put fails, the FIN is delivered to the handler again in the same pass, and on
  every later poll for a bidi stream.
- **`Client.init` leaks on failure** (read). The errdefers for the owned ALPN
  and CA are registered after the TLS block, so a failure in
  `ca_bundle.system()` or `loadFile` leaks the ALPN slice. No errdefer covers
  the xev loop or timer if `Shutdown.init` fails.
- **`Server.init` leaks on failure** (read). A failure part-way through TLS
  file loading leaks what was already read. The xev loop and timer leak if
  `Shutdown.init`, `http1.Server.init` or `Mailbox.init` fails, and the http1
  server leaks if `Mailbox.init` fails.
- **`Client.recvAllPackets` swallows every socket error** (read). Both arms of
  its `catch` break, so `ConnectionRefused` reads as an empty socket.
- **Client never reports raw-QUIC resets** (read). The client's
  `pollQuicEvents` never calls `onStreamReset` or `onStopSending`, and releases
  a peer uni stream only when finished; the server also releases on
  `reset_err`, so a reset uni stream is never released on the client.
- **Zero-ms timer on the server** (read). The server's `computeNextTimeoutMs`
  returns `@min(ms, poll_interval_ms)` unclamped; the client clamps 0 to 1.
- The server ignores `fireTimers` errors silently; the client and
  `ConnectionManager.tickEntry` log them.

## Syscall seam and C API

### sys.zig

- **Errnos mapped to `unreachable`** (reproduced for `sendto`). `sendto`,
  `recvfrom`, `accept`, `bind`, `listen` and `getsockname` map `.INVAL`,
  `.BADF`, `.NOTSOCK`, `.OPNOTSUPP`, `.ISCONN`, `.DESTADDRREQ` and `.FAULT` to
  `unreachable`: undefined behaviour in ReleaseFast on a syscall failure.
  `interop-client` panics on `sendto` returning `EINVAL` after a
  preferred-address migration from IPv4 to IPv6 on macOS loopback (the
  `connectionmigration` case).
- **`File.writeAll` and `readFileAlloc` busy-spin** on `.AGAIN` with a
  nonblocking descriptor (read).
- **`setNonBlocking`** ORs a failed `F_GETFL` (-1) into the `F_SETFL` argument
  (read).

### c_api.zig

- **`onStreamData` drops a chunk on OOM** (read).
  `allocator.dupe(...) catch return` leaves a gap in a reliable stream with no
  signal. `onConnectRequest` does the same and the CONNECT is never surfaced.
- **`getOrAssignClientId`** (read): if the first `put` succeeds and the second
  fails, events go out once with client id 0 and afterwards with an id that
  `client_to_entry` does not know, so every `qz_*` call for that client returns
  `ERR_INVALID_CLIENT`. `push` can also drop `client_disconnected` on OOM.

## TLS over TCP (`src/tls/`)

- **Asserts on application input** (read). `consume` / `consumeOutput` in
  `server.zig` and `client.zig` assert the caller-supplied `n`. Under the rule
  adopted in this pass these should be error returns or clamps.

## HTTP/3, QPACK, HTTP/0.9

- **h0 `finished_streams.put(...) catch {}`** at three sites (read). On OOM
  the stream is not marked finished: `.finished` is re-emitted on every poll, a
  later `.finished` surfaces for a request already delivered, and a refused
  stream keeps being re-read.
- **h0 `sendRequest`** opens the stream before the `PathTooLong` check, so the
  error path leaves an open stream that is never closed (read).
- **SETTINGS parsing accepts a truncated identifier** (read). A truncated
  identifier at the end of the payload ends the loop silently, while a
  truncated value is `MalformedSettings`; RFC 9114 §7.1 makes both a frame
  error. GOAWAY, MAX_PUSH_ID and CANCEL_PUSH likewise accept trailing bytes
  after their varint.
- **Lost QPACK decoder instructions** (read). If the decoder-stream write
  fails, the Section Ack or Stream Cancellation is gone, because
  `getInstructions()` already cleared the buffer. The peer's encoder then keeps
  those entries pinned.
- **`sendConnectRequestWithHeaders` / `sendConnectResponseWithHeaders`**
  silently drop extra headers beyond 11 and 15 (read).
- The `pos + 8` room check in `qpack.decodeBlock` is looser than the 10 bytes
  a 62-bit stream ID can need; harmless because the `catch return` covers it.
- Dead code: the final `else` in the QPACK field decoders (the bit patterns
  above it are exhaustive); `method_count > 1` after `!= 1` in
  `validateRequestHeaders`.

## WebTransport (`src/webtransport/session.zig`)

- **CONNECT-stream bytes dropped on OOM** (read). The bytes are freed and
  dropped, so the capsule stream desynchronises silently.
- **Uni stream's first bytes vanish on OOM** (read). The uni path uses
  `appendSlice … catch {}` for bytes after the stream header where
  `classifyBidi` uses `try`.
- **`excluded_streams.put(...) catch {}`** on a client's 200, where every
  other site uses `try` (read). On OOM, H3 keeps parsing the capsule stream.

## MoQ (`src/moq/`)

- **Draft-22 FETCH with a range and a priority fails to encode**
  (reproduced). `writeFetch` queues LOCATION_FILTER (0x21) before
  SUBSCRIBER_PRIORITY (0x20), and `writeParams` requires ascending types, so it
  returns `MalformedMessage`.
- **`toStartEnd` overflows** (read). `end_object + 1` with no check: a relay
  re-encoding a peer's draft-22 Absolute Range with end object 2^64-1 as
  draft-17/18 would overflow.
- **`session.zig`: `classify(...) catch continue`** drops every decode error,
  including the `ProtocolViolation` the draft says must close the session
  (read).
- **`STREAM_BUF_SIZE` is 16 KiB but an envelope may be 64 KiB** (read), so a
  legal large control message ends in `StreamStalled`.
- `version.zig`: `WIRE_VERSION` and `ALPN` are draft-17's while `DRAFT_NUMBER`
  follows `DEFAULT` (18) (read).
- `lite/message.zig`: the header says decoders must consume exactly Length;
  none checks (read).
- lite `next`: on a path over 512 bytes, `peer_setup.path` is left pointing
  into the stream buffer when the error returns (read).

## HTTP/1, sockaddr

- **`Ip6Address.parse("::1:2:3:4:5:6:7:8")` is accepted and returns `::`**
  (reproduced). Inherited from the 0.15 std code this was ported from.
- **`http1/socket.zig` `maybeFinishClose`** frees `active` without resetting
  `active_off` (read). If the socket was aborted with a partly completed write
  in flight, `buffered()` underflows until the deferred close;
  `WsConn.bufferedAmount()` and `Exchange.bufferedAmount()` reach it with no
  open-check.
- **`http/exchange.zig` `respond()`** corks, then returns on a `sendHead`
  error without uncorking (read). Calling it on an exchange already answered
  leaves the HTTP/1 socket corked.

## Apps and tools

These are harnesses; most matter only to interop results.

### interop clients and servers

- **`interop_client.zig`, `zerortt`** (reproduced: hangs). The case passes
  `do_migration = true` on the resumed connection (the manual client does
  not); with a file over 100 KB the client rebinds mid-transfer and hangs.
- **`interop_client.zig`**: on a failed `bind` the migration socket is closed,
  then used, then closed again on exit (read).
- **0-RTT stream tracking** (read, both clients): if a stream open fails
  partway, tracking still assumes every URL has stream ID `idx*4`, and the
  missing ones wait out the timeout.
- **`interop_server_manual.zig`, `interop_wt_server.zig`**: after an H3 init
  error the connection is re-initialised every pass with a fresh allocation,
  and a failed map `put` leaks the object (read).
- The close-phase and ticket-wait sends in the interop clients do not set the
  ECN mark while every other send does (read).

### WebTransport interop and WPT

- **`wpt_server.zig`**: `deferred_reason_len` is `u8` but the buffer is 256
  bytes, so a `?reason=` of 256 or more bytes panics on `@intCast`
  (read). Peer-controlled.
- **Unchecked path copies** (read). `interop_wt_server.zig` and
  `interop_wt_client.zig` copy paths into `[4096]u8` with no length check; the
  filename comes from the peer's GET/PUSH. The same applies to `saveFile` in
  the interop clients.
- **Fixed buffers from configuration** (read): `sfv_buf[256]` overflows on a
  `PROTOCOLS` entry over 254 bytes; `ep_buf[256]` on a long endpoint from argv;
  `wt_browser_server.zig` `--server-id` length is cast unchecked.
- **`interop_wt_server.zig`**: `done = pollWtEvents(...)` is assigned per
  connection, so a later connection returning false overwrites an earlier true
  (read). The client uses `or done`.
- **`interop_wt_server.zig` datagram drip-feed**: the three failure paths
  `continue` without advancing the index, so a persistent `sendDatagram` error
  spins on one connection without reading the socket (read).
- **First GET datagram** ignores its send error in both WT interop binaries,
  yet the offset still advances, so that file is never requested again (read).
- The no-protocol handshake branch of `interop_wt_server.zig` ignores a
  `saveFile` error that the negotiated branch logs (read).

### MoQ relay, load balancer, benches

- **`moq_relay.zig`: partial fetch head sent downstream** (read).
  `writeFetchItemHead(...) catch {}` into a 1024-byte buffer is followed by an
  unconditional send of what was written plus the payload. An upstream fetch
  object with properties over about 1 KB corrupts the fetch stream. Only when
  the upstream and downstream delta modes differ.
- **`moq_relay.zig`**: `parseEnvelope(...) catch return` treats a malformed
  envelope like an incomplete one, so the stream stalls until the buffer cap
  (read).
- **`quic_lb.zig`: IPv6 backends truncated** (read). `storeClientMapping`
  copies only `@sizeOf(posix.sockaddr)` (16 bytes), so `sockaddrEql` never
  matches an IPv6 backend.
- **`quic_lb.zig`: config order** (read). Each `server` line is parsed with
  the `server_id_len` in force at that point; a `server_id_len` directive after
  them makes `findBackend` compare bytes that were never written.
- **`bench.zig` `doRequests`** only exits on `.draining` or `.closing`; a
  `.terminated` connection, or `sendRequest` failing with nothing in flight,
  spins forever (read).
- `moq_lite.zig`'s origin ignores a failed `acceptSession` where
  `moq_lite_relay.zig` returns on it (read).
- **`tools/gen_fuzz_corpus.zig` does not compile** on Zig 0.17 (`std.fs.cwd`
  is gone) and is in no build step. It also swallows write failures and then
  prints "Generated".

## Public `usize` that could be sized

The pass left every `pub` field, parameter and return type alone. Candidates,
for an API revision:

- **connection.zig**: `DatagramQueue` fields and `DEFAULT_MAX_ITEMS`,
  `ConnectionConfig.datagram_queue_capacity`, `ConnectionIdPool.count()`,
  `LocalCidPool.activeCount()` / `liveCount()`, `fireTimers()` return,
  `datagramSendQueueLen()`, the datagram high-water-mark setters.
- **connection_manager.zig**: `max_connections`, `retry_threshold`,
  `max_handshakes`, `max_handshakes_per_source`, `connectionCount()`.
- **event_loop.zig**: `Config.retry_threshold`, `max_connections`,
  `max_handshakes`, `max_handshakes_per_source`, `maxDatagramPayloadSize()`.
- **ack_handler.zig**: `SentQueue.live`, `count()`, `trackedPackets()`,
  `onPacketReceived(payload_len)`, `spacePtoDeadline(idx)`.
- **tls13.zig**: `Tls13Handshake.out_len`, `in_len`, `in_offset`,
  `tp_encoded_len`, `selected_alpn_len`; `CipherSuite.keyLen` / `hpKeyLen`.
- **packet.zig, frame.zig, packet_packer.zig, stream.zig**:
  `Header.remainder_len`, `packet_number_len`, `varIntLength`,
  `PacketPacker.max_packet_size`, `MAX_ACK_RANGES`, `MAX_SCHEDULABLE`.
- **ecn_socket.zig**: `SendBatch.count`, `data_len`, `max_packet`;
  `RecvBatch.capacity`, `slot_len`; `RecvResult.bytes_read`.
- **h3, qpack**: `DynamicTable.used`, `count`, `size`, `capacity`;
  `setCapacity(cap)`; `qpack_capacity`.
- **tls/**: `early_data_skip`, `key_public_len`, `leaf_key_len`, `hashLen`.
- **webtransport, moq, http1**: `MAX_SESSIONS`, `MAX_HELD_STREAMS`,
  `flow_control.canSend` / `recordSent` / `recordReceived(len)`,
  `wire.varIntLength`, the MoQ `MAX_*` constants, `parser.Limits`,
  `WebSocketConfig.max_message_size` / `max_send_buffer`.
- **limits.zig**: `datagram_queue_items`, `undecryptable_max_pkts`,
  `pending_frames`, `max_reassembly_chunks`.
