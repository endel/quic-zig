# WebTransport over HTTP/3 — draft-ietf-webtrans-http3-13

What of the draft we implement, and the three decisions inside §5 that a
reader would otherwise have to reconstruct from the code.

Session-level flow control (§5.3–§5.6) is implemented and is what a browser
needs before it will open a client-initiated stream: Safari 26.4 opens none
without it. Conformance numbers across three browsers live in
[webtransport_conformance.md](webtransport_conformance.md); the W3C API gap
analysis in [webtransport_w3c_api.md](webtransport_w3c_api.md); the per-section
table in [STATUS.md](STATUS.md).

## Codepoints

| Item | Value | Where |
| --- | --- | --- |
| `SETTINGS_WT_MAX_SESSIONS` | 0x14e9cd29 | §9.2 |
| ... pre-draft-13 spelling | 0xc671706a | still sent; Chrome and Firefox read it |
| `SETTINGS_WT_INITIAL_MAX_DATA` | 0x2b61 | §9.2 — **not sent by default**, see below |
| `SETTINGS_WT_INITIAL_MAX_STREAMS_UNI` | 0x2b64 | §9.2 |
| `SETTINGS_WT_INITIAL_MAX_STREAMS_BIDI` | 0x2b65 | §9.2 |
| `WT_CLOSE_SESSION` | 0x2843 | §6 |
| `WT_DRAIN_SESSION` | 0x78ae | §5.1 |
| `WT_MAX_DATA` | 0x190B4D3D | §5.6.4 |
| `WT_MAX_STREAMS` bidi / uni | 0x190B4D3F / 0x190B4D40 | §5.6.2 |
| `WT_DATA_BLOCKED` | 0x190B4D41 | §5.6.5 |
| `WT_STREAMS_BLOCKED` bidi / uni | 0x190B4D43 / 0x190B4D44 | §5.6.3 |

Codec: `src/h3/frame.zig`, asserted against the draft's figures as bytes rather
than round-tripped. Accounting: `src/webtransport/flow_control.zig`, which is
pure arithmetic. Capsule I/O: `src/webtransport/session.zig`, which owns the
one function that puts a capsule on the wire.

## Three decisions inside §5

### We do not advertise the initial credits in SETTINGS

§5.5 says initial limits *may* travel in SETTINGS. We send the capsule instead,
because **Safari 26.4 refuses the session outright when it sees those three
identifiers** — every scenario fails, `connect-echo` included, and the CONNECT
never arrives. Measured both ways; `WT_CREDITS=0` / `WT_SETTINGS_CREDITS=1` on
`wpt-server` reproduce each side of it.

Nothing is given up. §9.2 describes exactly this arrangement for the default
case: with no initial credit advertised, "the endpoint needs to send
WT_MAX_STREAMS capsules on each individual WebTransport session before its peer
is allowed to create any streams within that session" — so every session gets
its window as a capsule the moment it opens. The only cost is that a peer
cannot open a stream in the same flight as its CONNECT.
`Config.wt_advertise_credits` turns the announcement back on for a peer that
wants it.

### Silence from a peer is not a limit of zero

§9.2 makes an absent credit a limit of zero, which would be correct and useless:
a peer that never sent the setting is far more often one that does not implement
§5.6 at all than one that means to block us, and reading it strictly would stop
us opening a single stream to Chrome. So a stated limit binds — an explicit zero
included — and silence does not. `StreamLimit.max_send` is `?u64` for that
reason.

The gate above it is §5.1's: the limits bind at all only when **both** endpoints
advertise `WT_MAX_SESSIONS` above one, on the draft-13 codepoint. Chrome,
Firefox and webtransport-go before 0.13 send the pre-draft-13 spelling, so
nothing in this family applies to them and none of it can regress them.

webtransport-go 0.13 speaks draft-16, where the limits bind once both endpoints
announce a non-zero one in SETTINGS. We announce none by default, so it leaves
them off, ignores our capsules, and works with our client and our server alike
(27 Dec 2026: several sessions on a connection, echoes, resets, stops). **With
`wt_advertise_credits` and limits of its own it doesn't:**

- §5.6.2 and §5.6.4 of draft-16 end a session over a capsule that doesn't raise
  the limit, and our first ones repeat what SETTINGS said. Its server closes our
  client's session at once. In a build without the repeats, both ends counted
  alike through 400 resets and as many stops.
- Its client sends no `WT_MAX_SESSIONS`, so our server never raises what it
  announced: such a client is stuck after 100 streams.

Granting is deliberately wider than that gate: we send credit to any peer that
sent the draft-13 `WT_MAX_SESSIONS` at all, whatever its value. §5.1 can be read
as gating on the *server's* value alone, and a peer reading it that way waits
forever for a credit we would otherwise never send. A capsule the peer must
ignore costs a dozen bytes; the deadlock costs every client-initiated stream.
Safari 26.4 sends `WT_MAX_SESSIONS = 1`, which is exactly the case that matters.
So what such a peer sends is counted as any other's, and its credit raised as it
is read. Given 16 MB once and no more, WebKit 27.2 stopped there for good.

### An overrun raises the window, not the connection

The draft names no error for a peer that exceeds `WT_MAX_DATA` or
`WT_MAX_STREAMS` — unlike QUIC, which makes it a FLOW_CONTROL_ERROR. We are
lenient on the receive side: the accounting still runs, the window still slides,
and a peer that outruns its credit is not disconnected over a rule the draft
does not state. Our own send side obeys the peer's limit and says so with
`WT_STREAMS_BLOCKED` / `WT_DATA_BLOCKED`.

## Sizing

The default window is 100 streams each way and 16 MB of session data, mirroring
the QUIC connection defaults so the session limit is never the tighter of the
two by accident: both slide by half a window, but the session's slides on
streams *opened* where QUIC's waits for them to close. A session limit that
binds before QUIC's would be a new way for an application to stall.

There is one all the same. A capsule is stream data and needs connection
credit, so an end that has spent all of its own on streams the other has paused
could not send the WT_MAX_DATA that would let the other write, and resume them:
a client sending 30 MB before it reads any of the echo was enough. So data stops
1024 bytes short of the peer's MAX_DATA, and only the CONNECT streams, which also
go ahead of it, may spend those (`SendStream.signals`,
`BaseFlowController.kept`). They hold some seventy capsules; the peer has long
read on by then.

`WT_STREAMS_BLOCKED` from the peer naming a limit below the one we granted
re-sends the grant rather than waiting for the window to slide: the two crossed,
or the grant came before our SETTINGS and was ignored, as §5.1 has it.

No more than one flow control capsule of each kind is unsent at a time. The next
waits for it to leave, then names the limit as it stands by then: the peer
chooses how often it asks and how much of the CONNECT stream it takes, so
otherwise it would choose how much of this we keep.

## What a stream costs a session (§5.4)

Its final size, less the header we put before it: that is what the other end
goes by. We count bytes as the application writes them, since a write past the
limit is refused rather than buffered, so a reset has to give back what it left
unsent. Neither end would otherwise ever return that credit, and a session that
resets streams, or whose peer stops them, would stall for good.
`WebTransportConnection.charge` keeps the two in line, on every write, reset and
STOP_SENDING; a write to a stream already reset costs nothing.

The peer's credit comes back as its data is read, and for the rest of a stream
once nobody will read that and the peer has said where it ends: by a reset, or by
a FIN on one we stopped (`WebTransportConnection.credit`). A stream that is only
paused gives nothing back, which is what pausing it is for.

Against `WT_MAX_STREAMS` every stream counts, ours opened before the peer's
SETTINGS came and the peer's that came ahead of their CONNECT included.

## RESET_STREAM_AT (§4.3; draft-16 §3.1, §4.4)

Both ends send the `reset_stream_at` transport parameter, as draft-16 §3.1
asks of a client and a server alike; xquic refused our server without it,
with WT_REQUIREMENTS_NOT_MET, before sending its CONNECT. Resetting a data
stream we opened, by the application or because its session ended, goes as
RESET_STREAM_AT whose Reliable Size covers the stream's header, so the peer
can still tell which session it was for. A stream the peer opened carries no
header from us and is reset plainly. The reset waits for the header to be
acknowledged, which it nearly always already is; nothing else of the stream goes
out in the meantime, so its final size is known at once.

§5.3's note still stands: the two ends cannot agree on which streams are open,
which is why our stream limit counts opens rather than closures, and does not
need to. Details: `SPEC/STATUS.md`, Reliable Stream Reset.

## The client's upgrade token (draft-15 §3.1, §3.2)

Draft-15 renamed the CONNECT's `:protocol` to `webtransport-h3`, for a server
whose SETTINGS carry `SETTINGS_WT_ENABLED` (0x2c7cf000); `webtransport` now
names the HTTP/2 variant. The event loop's client sends its CONNECT once the
server's SETTINGS are in, and sends `webtransport-h3` only to a server that
offers draft-15 on and not draft-13 (no 0x14e9cd29). Anything that offers
draft-13, older, or nothing yet gets `webtransport`.

Servers disagree about this in practice:

- xquic, configured for draft-16, resets a CONNECT that says `webtransport`.
  That reset is all a client sees: no status. Its SETTINGS are WT_ENABLED and
  the pre-draft-13 max sessions.
- moxygen at fb.mvfst.net answers `webtransport-h3` with 400, though its
  SETTINGS carry WT_ENABLED. They also offer draft-13.
- moqx sends the same SETTINGS as moxygen and accepts either token.

Draft-16 §7.1 takes the highest draft both ends offer, and our own SETTINGS
carry WT_ENABLED, so by the letter moxygen should get `webtransport-h3`.
Preferring draft-13 whenever the server offers it is the interop choice:
every server seen offering it accepts `webtransport`.

Other clients each send one fixed token (from their sources, Nov 2026):

- webtransport-go sends WT_ENABLED and always `webtransport-h3`, and refuses a
  server without WT_ENABLED. Its server accepts either token.
- moq-dev's web-transport (quinn and quiche backends) sends only pre-draft-13
  SETTINGS and always `webtransport`, and its server accepts nothing else.
  Without WT_ENABLED from the client, xquic falls back to draft-07 and takes
  `webtransport`.

- pywebtransport 0.23 speaks draft-17 alone: it wants `SETTINGS_WT_ENABLED`
  at draft-17's codepoint, 0x20b8933b, and closes the connection on our
  SETTINGS, which carry draft-15's 0x2c7cf000. A reader sees only
  CONNECTION_CLOSE 0xc and no CONNECT. With that one codepoint changed it
  opens a session with our server. **We do not send or read 0x20b8933b**;
  what else draft-17 changed has not been checked.

Both wait for the server's SETTINGS before sending the CONNECT.

Our server accepts either token. `bench_wt` connects before the SETTINGS
arrive, so it sends `webtransport`; it only talks to our server.

Draft-13 §7.1 requires the wait. It costs nothing against a server that sends
its SETTINGS as 0.5-RTT data, with its handshake flight, and a round trip
against one that sends them after the handshake (web-transport, tokio-quiche).
Our server builds its HTTP/3 layer as soon as it has 1-RTT keys, as quic-go's
does; its WebTransport layer, events and handler still wait for the handshake.
At 100 ms RTT that took session setup from about 310 ms to 210 ms, for our
client and for webtransport-go's alike.

## The CONNECT's scheme and path (§3.2)

§3.2 puts the rules on the client: `:scheme` MUST be `https`, `:authority`
and `:path` MUST be set. The server's side is only that it can check
whether it serves `:authority` and `:path`, and SHOULD answer 404 if not.
Nothing tells a server to refuse another scheme, and ours does not.

The client that sends one is @moq/net 0.4 (moq-dev-js, through 0.4.8). Given
`moqt://relay:4443` it sends the URL as it is: `:scheme moqt` and an empty
`:path`. MoQT draft-22 §6.2.1 says to send `https://relay:4443` instead, and
moq-dev's main branch does, unreleased. Its own servers want `https`, so
cdn.moq.dev refuses that client as well.

An empty `:path` is not malformed for a scheme other than http or https
(RFC 9114 §4.3.1), so the session opens. The `connect_request` event
reports the path as `/`: the session is an https resource, and an https
URI with no path asks for `/`. A handler therefore always gets a non-empty
origin-form path. `:scheme` stays in the header list for a handler that
wants to refuse it.

## Keying material exporters (§4.7; §4.8 from draft-14)

`exportKeyingMaterial(session_id, label, context, out)` on `Session` and
`ClientSession` is the TLS exporter of RFC 8446 §7.5 with the label
`EXPORTER-WebTransport` and this context, unchanged from draft-12 to draft-17:

```
Session ID (64) | Label Length (8) | Label | Context Length (8) | Context
```

The session id is eight bytes, not a varint, and an absent context still has
its zero length byte. Label and context are at most 255 bytes each; an empty
label is taken, as the W3C API and its tests have it, though the draft's
`(8..)` asks for one byte. The W3C limits on the output (1 to at least 4096
bytes) are the binding's to enforce: here the limit is HKDF's, 8160.

`Connection.exportKeyingMaterial` is the exporter beneath it, for any QUIC
connection. Only SHA-256 suites are negotiated, so the exporter is SHA-256
only. The connection keeps the 32-byte exporter secret for its lifetime, since
a server frees its handshake once complete.

Chromium, Firefox (neqo) and pywebtransport serialize the same context.
Checked on 1 Dec 2026 against two other stacks:

- Our client against Go's `crypto/tls` through webtransport-go 0.10: its
  export equalled the server's raw TLS exporter over a context serialized by
  hand, as did a plain `Connection.exportKeyingMaterial`.
- Our server against pywebtransport 0.23 (quinn, rustls), which builds the
  context itself: equal bytes. That took a build of ours sending draft-17's
  `SETTINGS_WT_ENABLED`, see below.

Firefox has not been compared.

## Not implemented

| Item | Note |
| --- | --- |
| `WT_MAX_STREAM_DATA` / `WT_STREAM_DATA_BLOCKED` | §5.4 prohibits them — receipt should be a session error. We ignore them instead. |
| Flow control across an intermediary (§5.6.1) | We are not an intermediary. |
| 0-RTT limit retention (§3.2) | No 0-RTT on the WebTransport path. |

## Session termination (§6)

Followed as draft-16 §6 words it, which adds the UTF-8 rules and the optional
STOP_SENDING to draft-13's text. Any end of the CONNECT stream, or a close
capsule sent or received, ends the session: the application gets one
`session_closed`, and the session's streams are reset and stopped with
`WT_SESSION_GONE`.

| Peer sends on the CONNECT stream | `session_closed` | We answer with |
| --- | --- | --- |
| `WT_CLOSE_SESSION` (then FIN) | its code and reason, at once | FIN, then the stream is read to the peer's FIN |
| FIN alone | code 0, reason `""` | FIN |
| RESET_STREAM or STOP_SENDING | `abrupt`, code 0 | RESET_STREAM and, while it may still send, STOP_SENDING, both `H3_REQUEST_CANCELLED` |
| a FIN cutting a capsule short; a close whose reason is past 1024 bytes or not UTF-8; a known capsule that does not parse | `abrupt`, code 0 | both, `H3_MESSAGE_ERROR` (RFC 9297 §3.3, RFC 9114 §4.1.2) |
| bytes after a `WT_CLOSE_SESSION`, in its read or any later one | the close's code, once | both, `H3_MESSAGE_ERROR` |
| a capsule type we do not know | nothing: dropped (RFC 9297 §3.2) | — |

Capsules are acted on before the stream's end, so a close that shares a packet
with the FIN or with a STOP_SENDING (webtransport-go sends all three) keeps its
code. A STOP_SENDING that overtakes the capsule in an earlier packet does not:
the session is gone by the time the code arrives, as in Chrome and Firefox.
After the peer's capsule the session is reported but keeps its slot
(`awaiting_fin`) until the peer's FIN or reset, so the stream is read for the
bytes §6 refuses.

Once we have sent our own close, the session waits for the peer to end its
side, however it does, and then reports our code. Closes that cross keep ours,
as a browser keeps its page's own `closeInfo`. Nothing malformed from the peer
is answered with a reset in that state: the reset could overtake our capsule. A
client whose CONNECT the server finishes or resets without a 200 gets
`session_rejected` with an empty status; our own server does that to a CONNECT
past its session slots. A server's CONNECT that the peer resets before it is
answered is reported `abrupt`, and `acceptSession` then refuses it.

**What we send.** A close is the capsule and a FIN, nothing more: no
STOP_SENDING before the peer's FIN, which Chrome and Firefox turn into an
abrupt close that loses the code (Chrome counts a close clean only once both
FINs have crossed). A reason longer than 1024 bytes is cut at a UTF-8
character boundary. CONNECTION_CLOSE follows only once the connection has no
session left; see *Connection lifetime* below.

**Nothing new on a terminated session.** From the close, sent or received, or
the CONNECT stream's end, `openBidiStream`, `openUniStream` and `sendDatagram`
fail with `error.SessionGone`, and so does a write to one of its streams.
Before the 200 both sides may already use a session (§4), so a session still
connecting is not refused.

**Every stream is reset, a FIN already sent included.** The peer aborts
reading each stream as it learns of the close, so bytes it has not acked are
lost whether or not we reset; resetting stops their retransmission. Only a
side with nothing left to abort is left alone: one the peer has acked every
byte and the FIN of, or sent us all of. A last message therefore cannot ride
out on a close: the sender writes it and FINs its stream, and the side that
has read it ends the session.

**When the connection goes.** Each session the application still holds is
reported once, by its own id, as soon as the QUIC connection starts closing,
and again checked before the connection's entry goes (an idle timeout ends one
with no poll in between): our own close with its code, any other `abrupt` with
code 0, and a client's CONNECT still waiting on its answer as
`session_rejected`. A connection that carried no session reports none.

## Connection lifetime

Draft-16 leaves a connection's end to HTTP/3, and nothing in it ends one whose
sessions are over. Browsers give each WebTransport object a connection of its
own, and Chrome lets it go without a CONNECTION_CLOSE once its FIN is acked:
measured with Chrome 155 and `wpt-server`, the session was reported closed and
the connection dropped 30.0 s later, on the server's idle timeout.

With `Config.wt_close_after_sessions` (on), a connection that carried a session,
has none left connecting or established, and has no HTTP/3 request open is
closed: once the peer has acked the end of its sessions, a server sends
GOAWAY naming the next request it has not seen (RFC 9114 §5.2), so a client
that pools knows what to retry elsewhere, then CONNECTION_CLOSE with
`H3_NO_ERROR` once the peer has ended every CONNECT stream and acked the
GOAWAY too (§6's SHOULD), or after 3 PTO, as RFC 9000 §10.2 bounds a closing
period. The GOAWAY waits because our control stream outranks the CONNECT
streams: sent beside a session's end, it is read first, and
`@fails-components/webtransport` (moq-playa's stack) then takes the session as
draining and rejects its `closed` with "Opening handshake failed". The same Chrome run now drops
the connection 0.18 s after the session. The client does the same, without the
GOAWAY, as Firefox does. Off suits a client known to pool sessions with plain
requests; the connection then idles out.

## Graceful shutdown

`Server.drain(options)` is the first step and closes nothing in use: new
Initials get CONNECTION_REFUSED (RFC 9000 §5.2.2), the HTTP/1.1 listener closes
its socket, each HTTP/3 connection gets a GOAWAY and each session a
`WT_DRAIN_SESSION`. `isDrained()` turns true once every QUIC connection is
closing and no HTTP/1.1 request or WebSocket is open; `stop()` closes the rest.
Both may be called from the handler's own callbacks, `onPass` included.
`Session.drainConnection` does the same for one connection.

What browsers do with the two signals, measured headless in October 2026
against `wpt-server` on macOS 26.6.2:

| | `draining` on `WT_DRAIN_SESSION` | on GOAWAY | after a GOAWAY |
| --- | :--: | :--: | --- |
| Chrome 158.0.8123.0 | ✓ | ✓ | a page that opens a stream loses the session ("Connection lost", the connection dropped silently); streams opened before, datagrams and the page's close still work |
| Chrome 155.0.8059.40, headless shell 150 | no attribute | — | the same loss on a new stream (155) |
| Firefox 158.0.1 | ✗ (dropped as an unknown capsule) | ✓ | the page's `close()` goes out as CONNECTION_CLOSE with no `WT_CLOSE_SESSION`, so its code never arrives; a GOAWAY close behind the 200 that accepts a session crashes the browser (155–158, fixed in 159) |
| Firefox 148.0.2 | no attribute | — | the session carries on |
| WebKit (Playwright 2370) | ✓ once the session is up; ✗ in the 200's flight | ✗ | the page's close arrives with its code |

Firefox also sends CONNECTION_CLOSE right after a page's `close()` without
waiting for its capsule to be acked, GOAWAY or not, so under loss the server
sees an abrupt end (netcode's runs through a relay dropping 20% each way: 2 of
3); §6 makes waiting a SHOULD.

Hence two choices. The GOAWAY waits until the peer has acked what its CONNECT
streams carry (the 200 and the drain capsule), or 3 PTO: sent at once it
crashed Firefox 158 in 5 runs of 6, held it did in 1 of 5, and 200 ms after the
session in none of 5. The crash is Firefox's: until the session's ready callback
has run on the main thread and retargeted it, `WebTransportSessionProxy::OnDraining`
hands the event to the main thread, where `PWebTransportParent::SendDraining`
trips IPC's `MOZ_RELEASE_ASSERT` (not on worker thread!). quic-go and aioquic
reproduce it as quic-zig does: a GOAWAY 0–2 ms behind the 200 crashed 158.0.1
in 5–6 runs of 6 from each, 10 ms in 2 of 6, 50 ms in none. The code shipped
with `draining` in 155. 159 forwards such a stale event to the socket thread
(Bug 2059961), and 159.0b5 survived all 30 runs of the same tests; 160 also
holds it until the session is ready (Bug 2007160, commit 65b088648201). Holding
the GOAWAY only makes it rarer on 155–158.
And `DrainOptions.signal_peers` off sends neither signal, for an application
that tells its clients in band before it closes their sessions; new connections
are refused either way, and a WebTransport connection still closes once its
sessions are over.

## Caveats worth knowing

**Streams and datagrams wait for their session (§4.5).** A stream naming a
session that is still connecting, or whose CONNECT has not been read yet, is
kept from the application with its data unread, and surfaced once the session
is accepted. At most 16 wait at once; past that a stream is reset with
`WT_BUFFERED_STREAM_REJECTED`. One naming a session that is gone, or a request
stream that never was one, is reset with `WT_SESSION_GONE`. Datagrams wait in
the connection's receive queue, 32 by default; past that they are dropped, and
counted in `datagrams_dropped_incoming`.

**A bidi stream's header is read once.** One still short of it waits without
holding up those opened after it, and what a session leaves unread on its
streams as it ends is never taken for another header.

**A server refuses a session with a status, never a capsule (§3.3).**
`rejectSession(id, status)` answers the CONNECT with a 3xx–5xx and its FIN;
the connection's other sessions are untouched. A close capsule there would
come before any response HEADERS, which RFC 9114 §4.1 makes
H3_FRAME_UNEXPECTED: the peer would close the whole connection. So
`closeSession` on a session not yet accepted refuses it with 403.

A refused session's streams go the way of any ended one's: those either side
opened ahead of the answer are reset with `WT_SESSION_GONE`, as are those that
arrive after it. Our client then ends its half of the CONNECT stream itself,
since a server need not send the STOP_SENDING that would.

**A client has as many sessions at once as our SETTINGS offer (§5.2).** A
CONNECT past them, or past the four slots, is reset with H3_REQUEST_REJECTED
before the application sees it. A session counts from its CONNECT until either
side closes it. An offer of 0 is the draft's "not willing to receive any", so
such a server doesn't announce WebTransport to other drafts either. §5.1's one
session where flow control is off isn't enforced: it would hold clients of
every older draft to one, which their drafts don't.

**A capsule may not straddle a DATA frame.** RFC 9297 §3.2 puts the capsule
stream in the HTTP message content, so in HTTP/3 capsules travel inside DATA
frames; we unwrap a DATA frame by dropping its header and reading the capsules
that follow. That is correct as long as each DATA frame holds whole capsules,
which is what every peer we have met writes. A capsule split across two DATA
frames would mis-parse.

**A capsule longer than 4 KB is skipped, not buffered.** The peer chooses
Length, and buffering whatever it names would let it name 2^62. The largest
capsule we parse is `WT_CLOSE_SESSION`, whose reason §6 caps at 1024 bytes; one
announcing more is malformed and ends the session before any of it is read.

**Session flow control is invisible on a Chrome connection.** Nothing in this
family is emitted or enforced unless the peer speaks draft-13, so the Chrome and
quic-go columns of the conformance matrix say nothing about whether it works.
The tests that do are in `src/webtransport/flow_control.zig`,
`src/webtransport/session.zig` ("WT flow control: …"), and `WT_CREDITS=<n>` on
`wpt-server`, which is how you watch a real peer hit the limit and ask for more.
