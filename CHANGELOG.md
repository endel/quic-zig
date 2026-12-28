# Changelog

Notable changes to quic-zig. Versions follow [semantic versioning](https://semver.org);
`Unreleased` collects what has landed on `main` since the last tag.

## Unreleased

### Added

- `moq.auth`: MoQ Transport's authorization tokens, to write into SETUP, PUBLISH
  and PUBLISH_NAMESPACE (`auth_tokens`) and to read from them.
- `moq-client --token` and a field in the video demo, for a relay that takes a
  token to publish.
- `tls()` on `WsRequest`, `HttpRequest`, `HttpExchange`, `Exchange` and
  `RawConn`: the name the client asked for, its certificate and the policy it
  was asked for one under, so that HTTP/1.1 and WebSocket handlers can tell who
  a client is. `Session.serverName()` is the name for QUIC.
- `onLoopTurn()`, an optional handler callback: on the loop's thread before
  its first turn and after each, outside every callback, where a scheduler
  of your own can resume tasks that wait on the loop. Called where the
  library runs the loop: `Server.run()`, the pools, and `http1.Server.run()`,
  new for an HTTP/1.1 server on a loop of its own. `http1.Pool.eventLoop(i)`
  is each server's loop, to put such a scheduler on before `start`.
- `event_loop.Pool`: several QUIC servers on one port, each on an event loop
  and thread of its own, with the HTTP/1.1 listener spread the same way and
  a drain that stops them all. Connections stay with the server that took
  them; a datagram that reaches another's socket is passed to its owner.
  Where the kernel doesn't spread a port's peers (macOS gives them all to
  one socket), new connections are dealt by peer address:
  `Config.deal_new` is the hook for a server set up by hand.
- `Config.connected_sockets`: a UDP socket for each established connection,
  connected to its peer, so the kernel delivers a connection's datagrams to
  the server that has it. `Pool` turns it on where it deals new connections
  (macOS), and a connection's datagrams then stop passing between threads
  once its handshake is done. It costs a file descriptor a connection: raise
  `ulimit -n` to cover `max_connections`.
- `http1.Pool`: several HTTP/1.1 servers on one port, each on an event loop
  and thread of its own, with a drain that stops them all. On Linux each has
  a listener under `reuse_port`; elsewhere one listens and deals its
  connections to the rest in turn (`Server.share`), since macOS gives every
  connection of such a group to one listener.
- `http1.Pool`'s `balance = .shared`: its threads share the connections,
  each request going to whichever is free, so a slow handler holds up its
  own request and not the others its loop would have had. A connection's
  callbacks then come from different threads, one at a time
  (`http1/shared.zig` says what that asks of a handler); WebSockets, and
  handlers with `onHttpExchange` or `onRawOpen`, are served from loops
  beside the queue (`Options.loops`). Linux and macOS; `auto` doesn't pick
  it, and `Balance.preferred` is what suits each system. `Pool.count` is
  the threads that call a handler, the queue's workers first
  (`Pool.queued`). Workers the load doesn't need are parked
  (`Options.follow_load`, `Pool.awake`), back within about 10 ms of being
  needed.
- `h3.authorityOf`: a request's `:authority` from a host and a port, the port
  left out when it is 443 and an IPv6 host in brackets. It replaces
  `moq.url.Locator.authority`, which did not bracket and is removed.
- `ClientSession.exportKeyingMaterial` and `Session.exportKeyingMaterial`:
  keying material both ends of a WebTransport session derive alike from a
  label and a context (draft-ietf-webtrans-http3 §4.8, the W3C
  `exportKeyingMaterial`). `Connection.exportKeyingMaterial` is the TLS
  exporter beneath it (RFC 8446 §7.5), for any QUIC connection.
- `onHttpHead`, `onHttpBody`, `onHttpEnd` and `onHttpGone`: a handler takes
  each request at its head, its body as it arrives (sized or chunked), and
  answers in one go or streamed (`event_loop.Exchange`), over HTTP/1.1 and
  HTTP/3 alike. `onHttpWritable` paces a long answer.
- `quic.Mailbox`: work handed back to a loop's thread from other threads.
  An exchange carries its loop's (`Exchange.mailbox`); a server stopping
  waits for what's owed.
- `sys.connect` and `sys.connectState`: nonblocking TCP connects on every
  platform, for TCP clients.
- `Config.new_while_draining`: a draining server hands a new connection's
  first datagram to one still taking connections, rather than refusing it,
  so a reload beside it under `reuse_port` turns no one away.
- **MoQ Transport draft-22**, beside 17 and 18: the relay serves each peer at
  the draft it asks for, and `moq-test-client` offers all three, newest first.
  `ClientConfig.alpns` lets a native-QUIC client offer several ALPNs.
- The MoQ relay answers draft-18 SUBSCRIBE_TRACKS with a PUBLISH for every
  matching track, present and future, and refuses overlapping namespace
  subscriptions with PREFIX_OVERLAP.
- `moq-test-client` runs the interop runner's `subscribe-namespace-lifecycle`,
  `publish-namespace-multi-publisher-retention` and `data-subgroup-basic`.
- `moq-test-client` runs eight more data-plane cases from MoQT Test tuples:
  a subgroup per object, two subgroups per group, datagrams, End of Group
  markers, extensions, increments and FORWARD=0.
- The MoQ relay ranks its streams by subscriber and publisher priority and
  group order, enforces SUBGROUP_DELIVERY_TIMEOUT and OBJECT_DELIVERY_TIMEOUT,
  passes NEW_GROUP_REQUEST upstream, and on SIGTERM sends its clients GOAWAY
  before stopping.
- The MoQ relay answers FETCH in every draft (standalone, joining, and
  draft-22's fills) from its cache or the track's publisher, and TRACK_STATUS.
  SUBSCRIBE_OK carries LARGEST_OBJECT, and a request type it doesn't serve
  gets REQUEST_ERROR NOT_SUPPORTED instead of no answer.
- `moq.object.writeFetchItem` and `readFetchItem`, `LocationFilter.resolve`,
  and `Subscribe.fill` for draft-22's FILL_PARAMETERS.
- `moq.message.RequestUpdate` takes a fill and the delivery timeouts.
- `moq.object.writeSubgroupObject` and `readSubgroupObject`, and
  `ClientSession.resetQuicStream` and `stopSendingQuicStream` for native-QUIC
  clients.

- Builds for iOS, tvOS, watchOS and visionOS: the UDP socket code treated them
  as unsupported, though they take the same socket options as macOS.
- `event_loop.ClientSocket`: one UDP socket for many clients of one server,
  as a proxy has towards its backend (`ClientConfig.socket`). routez relays
  256 WebTransport clients with 16% less CPU on one, and half the memory.
- `stopSendingQuicStream` on `Session` and `ClientSession`, for native QUIC,
  and `ClientSession.wake`, to send what was queued on `conn` itself.
- `accepted_ticket_keys` in `TlsConfig`, `http1.Config` and
  `tls_server.Config`: tickets sealed with these keys resume too, so replacing
  `ticket_key` no longer costs every client its session.
- `RawConn.peerClosed`: false in `onRawEnd` when a TLS connection was cut off,
  ending without the peer's close_notify.
- `releaseBuffers` on `tls_server.Conn` and `tls_client.Conn` frees what their
  buffers keep for the next message, for a connection that has gone quiet.
- C API: `qz_stream_writable` says whether a stream has room for a write, with a
  STREAM_WRITABLE event (10) once it has, `qz_stream_buffered` how much of one is
  unsent, and `qz_client_close` closes one client's connection. `qz_stream_send`
  still takes everything, so a host has to ask first, or a client that stops
  reading costs it the memory for all it sends.
- C API: STREAM_RESET (11) and STOP_SENDING (12) events, with the client's error
  code. A host that kept something for each stream was never told of one that
  ended this way.
- C API: `qz_session_header` reads a header of a session's request, until the
  session is answered. A host was given only the path, so it couldn't refuse the
  pages of other sites by their `origin`; one that isn't open to all of them has
  to look before `qz_session_accept`.

### Changed

- `moq-relay` and `moq-lite-relay` start only once they are told who may
  publish: `--auth FILE` takes a token for it, and FILE says which token is for
  which namespace; `--open` lets anyone, as both did until now. The
  `quic-zig-moq-relay` image is open unless it is given an argument.
- `moq-lite-relay` and `moq-lite serve` can be reached from other machines, as
  the address they print says. They listened on 127.0.0.1 only.
- A server with several names answers 421 when a request's host has a
  `CertEntry.client_auth` that its connection's handshake didn't ask by. A
  client could open its connection for a name without one, and then ask for the
  other.
- A peer whose address changes is followed there once it has answered from it,
  a round trip later than before. A send loop of your own has to ask
  `Connection.peerAddress()`, `localAddress()` and `getEcnMark()` after every
  `send`, no longer once ahead of them all: a datagram may go to an address
  the connection isn't at yet.
- A header that can't be sent as given isn't: `Exchange.sendHead` fails with
  `error.InvalidHeader` (`error.InvalidStatus` for an interim status), HTTP/3's
  `sendResponse`, `sendRequest` and their kin with `error.InvalidHeader`, and
  each `respond` answers 500 instead. A line break in a value, in a redirect to
  where the client asked, say, became headers of its choosing over HTTP/1.1.
  Over HTTP/3 this holds for names that aren't lowercase too.
- Static files go out without `Access-Control-Allow-Origin: *`: any page could
  read those of a listener only its visitor reaches, on `localhost` or in a
  LAN. To share files with other origins, answer for them in `onHttpRequest`.
- `HttpRequest.respond` and `HttpExchange.respond` leave the body and its length
  out of a 204 or 304, which can't have one: the client read it as the next
  answer. An interim status (100 to 199) becomes a 500.
- An `Exchange`'s answer that ends up longer or shorter than the length given to
  `sendHead` is aborted, so its client can tell: over HTTP/1.1 it read the next
  answer as part of it.
- An HTTP/1.1 request gets a 400 when its `Host` names no host, or its target
  is neither a path, a whole URL, nor what CONNECT and OPTIONS allow. One for
  `http://host/path` reaches a handler as `/path`, with that host as its
  `Host`: a check of either was passed by it before. Static files are served
  for it too.
- An HTTP/3 request is malformed when its `:method`, `:scheme`, `:path` or
  `:authority` holds what an HTTP/1.1 request line couldn't: a space or a
  control character, a `:path` that doesn't start with `/`, a user name before
  the host. Handlers got them as they came, and could pass them on.
- An HTTP/3 client hears of a malformed response through `onRequestCancelled`,
  with `H3_MESSAGE_ERROR`: a `:status` that isn't three digits, no final header
  section, a body that isn't as long as its content-length. A response cut
  short used to end in `onFinished` like a whole one.
- A peer may open another unidirectional stream once one of its earlier ones
  has been read to its end or refused, not as soon as its FIN arrives: a
  stream you leave paused counts against `initial_max_streams_uni`. Code that
  reads `Connection.streams.recv_streams` itself calls
  `streams.releaseRecvStream(id)` when it is done with a stream.
- `Config.cert_path` and `key_path` have no default: a server given neither
  them nor `tls_config` fails with `error.NoCertificate`. They named the test
  certificate, whose key is in this repo for anyone to read.
- A server's UDP port is its own. On Linux and Windows a second one could start
  on the same port and got what was meant for the first; now it fails with
  `error.AddressInUse`, unless both set `reuse_port`.
  `sys.UdpSocketOptions.reuse_addr` is gone.
- Only the addresses and ports of `ConnectionConfig.preferred_address` count:
  each client gets a connection ID and a stateless reset token of its own.
- If you drive an `H3Connection` or a `WebTransportConnection` yourself: once an
  error has closed the connection, `poll()` reports no more requests or data.
- `onH0Finished` is gone. A server called it only for streams that ended
  without a request, which it closes itself now; `onRequestEnd` and
  `onRequestCancelled` no longer fire for those either.
- `quic-lb` opens a UDP socket towards the backends for each client address,
  up to 4096, so answers reach the right client whatever connection IDs it
  uses: two browsers on one backend used to break each other. Backends must
  accept packets from any of its ports.
- The browser demos' certificate is in `interop/certs/browser`, out of the
  folder `moq-relay` and `wt-browser-server` serve. `generate-cert.sh` puts
  it there; move an existing pair from `interop/browser/certs`.
- Clients connect their UDP socket to the server, which makes each send
  cheaper: 30% more round trips a second and twice the upload rate on macOS
  loopback. A server that moves the client to its preferred address is
  still followed.
- `TlsConfig.key_share_groups` defaults to X25519 alone. A server that only
  takes P-256 costs one more round trip (a HelloRetryRequest); list
  `.secp256r1` to send its share up front as before.
- `moq-test-client` says how a connection ended before SETUP, naming the TLS
  alert of a failed handshake (`TLS alert 120 no_application_protocol` for a
  relay that has moved to another draft), where it said "no connection".
- A WebTransport or QUIC stream without a send order now ranks as 0, the
  W3C API's default: behind positive send orders, ahead of negative ones.
  Before, any stream with a send order went ahead of every stream without.
- The MoQ relay gives each subscriber only what its filter passes. A
  Largest Object subscriber is no longer replayed the groups the relay
  holds; the demo pages now ask for Absolute Start {0, 0} to get them. On
  drafts 17 and 18 a subscription ends with its range, once all of it has
  been sent, and a range already over is refused with INVALID_RANGE.
- The MoQ relay takes one request on a stream, and closes the session of a
  client that sends a second one there. A request it refuses gets its FIN
  along with the REQUEST_ERROR.
- The MoQ relay closes the session of a client that opens a stream of a type
  its draft doesn't define, or speaks a draft older than 17. Both were left
  waiting for an answer.
- The MoQ relay allocates as traffic needs: it starts at 7 MB resident instead
  of 318 MB, and its binary is 8.7 MB instead of 177 MB. It takes 256
  clients, 1024 tracks and 1024 subscribers per track.
- The MoQ relay drops a subscriber with 8 MiB waiting in all, not only one
  1 MiB behind on a group, and resets a FETCH it passes on at the same
  point. On drafts 17 and 18 it refuses a client's second subscription to a
  track with DUPLICATE_SUBSCRIPTION, as they ask, and its second PUBLISH of
  one that it still publishes.
- One client of the MoQ relay can hold at most half of its tracks,
  namespaces or waiting subscriptions, less as others fill them, and gets
  EXCESSIVE_LOAD past that; so does a PUBLISH there is no room for, which got
  no answer. The relay waits a minute at most for a publisher to appear, or
  to answer a FETCH or TRACK_STATUS it passed on.
- `moq-lite-relay` resets groups for a client with 8 MiB waiting in all, not
  only for one 1 MiB behind on a group, and lets a client hold at most half
  of its broadcasts, subscriptions and announce streams. An announce stream
  it has no room for is reset; it was answered and then heard nothing more.
- `moq-lite-relay` resets a stream it can't read, such as one of an unknown
  type; it stayed open. `moq.session.Session.onStreamData` fails on a message
  of a type MoQT has retired, where it waited for the rest of it.
- The MoQ relays and clients print a peer's names and payloads escaped, as in
  a Zig string: a control character can't act on the terminal or start a line
  of its own in the log, and a letter outside ASCII reads as `\x..`.
- `moq.lite.session.Session` follows 64 streams, not 32, and `freeStreams`
  says how many more it can.
- `moq.message.writeFetchOk` takes the draft, `Fetch.Standalone` carries its
  range as a `LocationFilter` (`range`) in place of `start` and `end`, and
  `FetchOk.end` is inclusive in every draft, `WHOLE_GROUP` for a whole group.
- `Mailbox.deliver`: a post that runs on the posting thread where it can.
  On HTTP/1.1's shared queue that is whenever the connection is idle, on
  a worker's context that worker isn't using, so a thread that pushes to
  its clients writes to them itself and wakes nobody.
- `Mailbox.post` wakes its loop only when nothing else was waiting there,
  not once a post: a thread posting many in a row made a system call each.
- HTTP/1.1's shared queue serves work posted to many connections at once,
  a broadcast's writes say, in bursts: one wake for the lot where each
  cost a wake and a wait.
- A WebSocket's answers to frames that arrive together leave in one send,
  not a syscall each: pipelined echo runs 6× faster or more. In
  `onWsMessage`, `uncork` now sends with the rest of that read's answers.
- Built and tested with Zig 0.17.1. Nothing needed changing, and 0.17.0
  still builds it.
- `moq.session.Event.namespace_done` carries the namespace suffix.
- On Windows the HTTP/1.1 listener waits for a socket to be readable and
  reads into one 1 MiB buffer per thread, as on Linux into one of 256 KiB,
  where it kept a 16 KiB read posted per socket. An idle connection holds
  2.6 KB instead of 18.6, a message larger than 16 KiB arrives in one read
  rather than one per 16 KiB, and `http1.sharedReadBuffer()` returns that
  buffer there too.
- On Linux, cancelling a libxev operation now calls its callback with
  `error.Canceled`, as on macOS, and closes the descriptor epoll held for
  it. A callback that answered `.rearm` to stay registered for a queued
  cancel must answer `.disarm`; `xev_backend.halted_poll_action`, which said
  which, is gone.
- Static (musl) builds for Linux send a batch of datagrams in one system
  call, as glibc builds do. musl's `sendmmsg` makes one for each.
- A client looks over its connection only when something needs it; each
  datagram a proxy flushed ran a second full pass. Relaying WebTransport
  takes 16% less CPU with this and the change above.
- A peer that takes ACK_FREQUENCY is asked to hold its ACKs as long as we
  hold ours (`ConnectionConfig.max_ack_delay`), if that is longer than its
  own delay. A client that sends once per server tick then acknowledges on
  the packet it sends anyway. Nothing changes at the default of 25 ms.
- TLS over TCP prefers ChaCha20 in a build without AES instructions, as QUIC
  does. Such a build, one without `-Dcpu`, chose AES-128 in software; a game
  server's WebSockets now take 22% less CPU there.
- On Windows, consecutive packets to one peer leave in one system call that
  the network stack splits (`UDP_SEND_MSG_SIZE`, Windows 10 2004 on), as GSO
  does on Linux. HTTP/3 answers of a few packets take 10% less CPU over
  loopback.
- `tls_server` and `tls_client` open a record where it arrived, into the
  buffer it's read from, and seal it where it's sent from: two copies fewer
  of what's received, and no 33 KB of buffers for each connection. On
  Windows an HTTPS upload takes 11% less CPU, and 8% more connections
  open a second.
- An HTTP/3 body reaches the handler where QUIC put it together, not
  through two more buffers: an upload takes 4% less CPU. `onData` gets up
  to 32 KB at a time from a plain HTTP/3 server, where it got 8.
  `H3Connection.takeBody` is `recvBody` without the copy.
- HTTP/1.1 over TLS parses each record as it's opened, not a whole read at
  a time: a body no longer gathers in the connection on its way to the
  handler, and the connection doesn't keep a buffer the size of a read.
  `tls_server.Conn.feedRecord` is `feed` for one record.
- AES-128-GCM uses VAES and VPCLMULQDQ on the x86_64 CPUs that have them,
  when built for one (`-Dcpu`): a TLS record takes 35% less time to open or
  seal with AVX-512, 24% with AVX2. HTTPS uploads take 9 to 16% less CPU on
  Windows, HTTP/3 ones 7%.
- Datagrams can be as large as the path's packets carry, and
  `maxDatagramPayloadSize` says so: both stopped at 1200 bytes.
  `DatagramQueue.MAX_DATAGRAM_SIZE` and `popSkipExpired` are gone.
- `onDatagram` is called as the packet is read on native QUIC and on
  WebTransport clients too, as WebTransport servers do: before the pass's
  `onPollComplete`, not after it.
- `Server.stop()`, `Client.stop()` and `ClientSession.closeConnection()` wait
  3 s at most for QUIC connections to finish closing. A peer that acknowledged
  late could stretch that to hours.
- A write to a stream already closed fails with `error.StreamFinished`, on
  native QUIC and WebTransport as on HTTP/3. Its bytes went out past the FIN,
  and the peer closed the connection over them.
- A native-QUIC server's handler gets a client's 0-RTT data once its handshake
  is complete, as an HTTP/3 one does, not as it arrives: until then it may be
  a recording of another client's, sent again. Datagrams wait in the receive
  queue, 32 of them by default (`datagram_queue_capacity`).
- A QUIC client takes a server's chain from the first certificate that a CA it
  trusts signed, so a cross-signed root sent after it no longer fails the
  handshake. A server it refuses gets `unknown_ca` or `certificate_expired`
  when that is the reason, no longer always `bad_certificate`.
- Whatever issues a certificate has to say it is a CA (basicConstraints
  CA:TRUE), or the chain is refused: a private CA's intermediates need the
  extension. In a CA bundle, a certificate without it is trusted for itself
  alone, unless it is an X.509 v1 root.
- A certificate with a critical extension this library doesn't act on is
  refused, name constraints among them, and one whose basicConstraints,
  keyUsage or extendedKeyUsage is malformed. So is a server's certificate, by
  our clients, if its `keyUsage` leaves out digitalSignature or its
  `extendedKeyUsage` serverAuth: some private CAs issue those. An
  `extendedKeyUsage` on a CA limits what it issues in the same way, for
  servers and for clients.
- A chain with a SHA-1 signature or an RSA key under 2048 bits is refused, so
  a private CA that signs with either stops working until it's replaced. A CA
  you trust may still have a SHA-1 signature on itself.
- A CA you trust stops vouching for others the moment it expires, not at the
  next start of a program that had already loaded it.
- Our clients look for a server's name in its certificate's subjectAltName
  only, and for an IP address among the iPAddress entries there. A private
  certificate with just a Common Name, or with its address as a DNS name, has
  to be issued again.
- A QUIC connection needs an application protocol that both ends name, or it
  closes with `no_application_protocol` (0x178). A peer that named none was
  served as if it had picked our first. If only one of your ends sets `alpn`,
  set it on the other; empty on both still works.
- A server doesn't start with two certificates for one name that differ in
  `client_auth` (`error.ClientAuthDiffers`). Which of them a client got was up to
  the client, so it could get out of showing its own.
- A client's `TlsConfig` that verifies a chain needs a `server_name`: without one,
  any certificate from a CA you trust would do. `connection.connect` and the event
  loop's clients always have it.
- 0-RTT is off, in servers and in clients, until you set `enable_early_data`: in
  `TlsConfig`, or in a server's `Config` with `cert_path`. Whoever saw 0-RTT data
  can send it to a server again. Tickets still resume without it.
- A client offers a `SessionTicket` only to the server it came from, in its
  lifetime, and where the way that server's certificate was checked would do; after
  7 days it wants to see the certificate again. If you store tickets, store the
  new fields too, or they aren't offered.
- A QUIC client fails to connect with `InvalidServerName` if the server's name is
  over 255 bytes, and with `InvalidAlpn` if a protocol is empty or over 255 bytes, or
  all of them together over 2 KB. `tls13.checkOffer` is that check.
- A QUIC client connecting to an IP address doesn't send it as SNI, as clients
  over TCP already didn't: a server with several certificates answers with its
  default one.
- If you drive a `Tls13Handshake` yourself: `step` can fail with
  `CryptoBufferExceeded` and `BadPskBinder`, and `inputRoom` is how much
  `provideData` takes.
- `qpack.decodeHeaders` fails for a block that needs a dynamic table, where it
  left those fields out, and `pauseRequestBody` for a request that is over.
- `Config.source_filter` is asked about the HTTP/1.1 listener's connections
  too, and one it refuses is closed as it is accepted.
  `http1.ListenOptions.source_filter` is the same for a server without QUIC.
- A server's `fingerprint_filter` is asked about TLS clients of its HTTP/1.1
  listener too, and refuses them alike. Their JA4 begins with a `t`: a filter
  that lets in only the fingerprints it knows has to know those as well.
- `Config.webtransport_max_sessions` is enforced, and so is the same setting in
  the `local_settings` of an `H3Connection` you drive: a CONNECT past it is
  reset with `H3_REQUEST_REJECTED`. A client could always have 4 sessions. 0
  turns WebTransport off; more than 4, all there are, is offered as 4.
- `notifyWritable` on a WebTransport stream or session waits for the unsent
  backlog to fall below `min_bytes` too, as on an HTTP/3 stream: on credit
  alone, an application that wrote by it queued without end for a slow client.
  For a stream, its `session_id` is ignored.
- C API: events without a payload count towards the 1 MiB a client may have
  queued too, and all clients together may have 64 MiB. A client over its limit
  that keeps opening streams or sessions is disconnected, and with the queue full
  new sessions get a 503. A host that takes every event after each tick sees none
  of this.

### Fixed

- `moq-lite --url https://relay.example?jwt=TOKEN`, with no slash before the
  query, asks for a path servers accept (`moq.url.Locator.connectPath`).
- A server on port 0 with an HTTP/1.1 listener no longer fails to start now and
  then: it takes a port that is free on TCP as well as on UDP.
- An HTTP/3 answer streamed through an `Exchange` to a client that keeps its
  window under 64 KiB no longer stops short: `onHttpWritable` waited for more
  room than such a client ever gives.
- An HTTP/3 answer still being written isn't reset after `stall_timeout_ms`
  while its client reads, however slowly. One written in large pieces was.
- A client that takes nothing is cut off after `stall_timeout_ms` while its
  WebSocket waits to be handed over (`WsConn.handOver`). Its connection stayed
  for as long as it liked.
- A client that resets its HTTP/1.1 connection before a handler has answered is
  told of at once (`onHttpGone`, `onHttpExchangeGone`, `onRawClose`). Its
  connection counted against `max_connections` until the handler answered.
- An `Exchange`'s headers have a `host` over HTTP/3 too, where a browser names it
  in `:authority` only. A handler checking it against `Origin`, or against the
  names it serves, found none.
- A client whose packets somebody sends on from another address keeps its
  connection: the first copy to arrive before the original took it away.
- A client goes to a server's `preferred_address` once that has answered, and
  stays where it is if it doesn't. It went there unasked, even where nothing
  answers, and could never reach an IPv6 one.
- A slow client of the HTTP/1.1 listener gets its whole answer. It was cut off
  after `keepalive_timeout_ms`, or 5 s with `Connection: close`; now only one
  that takes nothing for `stall_timeout_ms` is. `drain()` waits for these
  answers too, and a WebSocket that only listens stays open while it reads a
  backlog.
- On Windows, what an HTTP/1.1 or WebSocket client leaves unread waits in the
  server's own queue, where `bufferedAmount` counts it and the limits apply.
  Windows took whole answers, whatever their size, into kernel memory.
- A WebTransport stream paused with `pauseStream` keeps all that had arrived,
  its end included, when the application's own half was already finished: it
  was dropped, and the end never reported. A client's `H3Connection.pauseBody`
  and a connection on its way to another server (`Session.handOver`) lost it
  the same way.
- On Windows, UDP sockets queue 1 MiB of what arrives unless
  `Config.recv_buffer_size` says otherwise. Windows' own 64 KB overflowed
  with a few clients sending at once: 16 HTTP/3 uploads go 67% faster with
  40% less CPU each, and their p99 falls from 164 ms to 64. Of 50 clients
  connecting at once some took a second, and all are in within 50 ms.
- On Windows, QUIC's packets go with the don't-fragment bit. Without it path
  MTU discovery took a probe that had arrived in fragments for one that fit.
- A download no longer stalls for good when the one packet carrying its flow
  control credit (MAX_STREAM_DATA or MAX_DATA) is lost with nothing else in
  flight.
- Closing a connection from the application before its handshake finished
  sent a frame the peer had to reject; the peer now sees a clean close.
- On Linux, `init` with no file descriptors left returns the error. It
  panicked.
- HTTP/1.1: out of file descriptors, a server with a loop per thread no
  longer spends every core retrying `accept`: it looks again in 50 ms.
- HTTP/1.1: a streamed response whose client has gone now ends, with
  `onHttpGone`, at the first write that fails. It stayed open, taking
  writes, when the request had been read whole.
- HTTP/1.1: `HttpRequest.respond` and `HttpExchange.respond` send a
  response's head and body in one system call, where `respond` made two:
  a quarter more requests per second on small answers.
- A WebTransport client's CONNECT names its port in `:authority` unless it
  is 443, and brackets an IPv6 host. It sent the host alone, which a server
  matching `:authority` against its own address refused or echoed back
  short.
- A WebTransport client's session opens on any 2xx answer to its CONNECT
  (draft-ietf-webtrans-http3 §3.2). Only 200 did, and a 204 was a rejection.
- MoQ: a peer that opens more streams than `moq.session.Session` tracks (32)
  has the extra ones cancelled with EXCESSIVE_LOAD instead of failing the
  session. The new `Session.refuseRequest` answers a peer's request with
  REQUEST_ERROR and frees its slot; `moq-test-client` now answers every
  request a relay opens toward it with it, such as the announcement a
  moq-net relay sends for every live broadcast.
- The MoQ relay no longer loses a publication's last objects when its
  PUBLISH_DONE arrives before them: it waits, up to 2 s, for the data
  streams PUBLISH_DONE counts before ending the subscriptions. Subscribers
  were told `streams=0` and missed the objects.
- `moq-test-client`'s data cases judge a relay by the runner's data-plane
  rules: a relay may report its own PUBLISH_DONE Stream Count or the unknown
  one, which left the client waiting out the deadline, may signal End of
  Group in cases without markers if it doesn't cut a group short, and may add
  properties of its own.
- `moq-relay`'s PUBLISH_DONE counts the stream a draft-22 fill arrives on, so
  a subscriber that waits for exactly that many streams, as moq-mbt does,
  sees its subscription end.
- `moq-test-client` refuses a relay's SUBSCRIBE for any track but the one it
  publishes, such as the `.session/analytics` aiomoqt's relay asks for.
- HTTP/3: an empty `:path` makes a request malformed only for http and https
  (RFC 9114 §4.3.1). A WebTransport CONNECT without one opens its session at
  `/`, so moq-dev-js clients dialling `moqt://host:port` reach the MoQ relay.
  An `onHttpHead` server answers a request for any other scheme with 421.

- `xev_backend.PortWatch` no longer reorders a tick's completions: it took
  the first packet off the port and posted it back, behind any that came
  meanwhile, so the earliest event of a tick ran last. It now waits on the
  port without taking anything, and `start` returns `error.Unsupported`
  where the port can't be waited on.

- A WebTransport server closing a connection after its last session now sends
  its GOAWAY after the session's end rather than beside it.
  `@fails-components/webtransport` clients rejected `closed` with "Opening
  handshake failed" when the GOAWAY was read first, which failed every
  moq-playa test against the MoQ relay over WebTransport.
- `moq-test-client`'s namespace cases withdraw a publisher only once the relay
  has answered it. Against a relay that tells subscribers first,
  `subscribe-namespace-lifecycle` failed about one run in ten with "publisher
  never got REQUEST_OK".
- A native-QUIC handler now gets `onStopSending` for a bidi stream, as a
  WebTransport one does, and `ClientSession.stopSendingQuicStream` reaches a
  peer's uni streams. The MoQ relay takes a STOP_SENDING as a cancelled
  request, which is how a draft-22 peer that has sent its FIN withdraws:
  moq-dev-rs's `subscribe-namespace-lifecycle` passes at draft-22.
- The MoQ relay refuses a stream it can't keep state for, with STOP_SENDING,
  rather than dropping its bytes or cutting them short. It used to lose a
  client's streams past 64 and a held stream past 64 KiB, and cached groups
  cut mid-object at 256 KiB.
- The demo pages show what a peer sends as text. `moq.html`, `moq_video.html`
  and `index.html` put it into the page as HTML, script and all.
- The MoQ relay subscribed upstream for Largest Object whatever its
  subscriber asked for, so a publisher could start past objects the
  subscriber wanted. It now has no filter there when a subscriber wants more
  than what is new.
- A namespace withdrawn by finishing its PUBLISH_NAMESPACE stream, as moq-net
  does on drafts 17 and 18, is now withdrawn at the relay, and its
  subscribers hear NAMESPACE_DONE.
- The relay no longer drops a group or datagram that arrives before the
  publisher's SUBSCRIBE_OK; it waits up to 2 s for the alias.
- The MoQ relay answers every REQUEST_UPDATE, as both drafts require, and
  resumes a publication that started paused once a subscriber wants objects.
- The MoQ relay does what a REQUEST_UPDATE asks: a new filter, a delivery timeout
  or a draft-22 fill got REQUEST_OK and nothing else. A paused subscription's
  streams end at once, a resumed one goes on in the group under way, and an
  update that fails ends its subscription.
- The MoQ relay and `moq.session.Session` refuse a draft-22 request with a Range
  Filter, which nothing here applies: it was granted, and everything sent. The
  relay also refuses to move a namespace subscription to another prefix.
- NAMESPACE_DONE reaches subscribers even when another publisher holds a
  shorter prefix of the namespace, and the relay's group cache no longer mixes
  two groups that arrive at once.
- Datagrams over 1200 bytes are no longer dropped on arrival. We advertise
  65536, so peers that size theirs from the path, as quic-go does, lost them
  without a sign.
- Datagrams arrive from a peer that takes none itself: a client that only
  sends them had every one dropped.
- A burst of more than 32 datagrams no longer loses the rest on native QUIC
  or on a WebTransport client.
- A WebTransport datagram that comes before its session is accepted waits for
  it, as streams do. A client lost the first one of a server that sends as it
  accepts.
- Datagrams that reach a WebTransport server while it hands a connection over
  go along with it, as native QUIC's do.
- `Connection.recvDatagram` drops a datagram longer than its buffer and goes
  on to the next. It never got past one.
- On native QUIC, `maxDatagramPayloadSize` and `isDatagramSendQueueFull` answer
  for the connection. They always said no datagram would fit.
- A native-QUIC client hears `onStreamReset`, and `onStopSending` for a bidi
  stream, as a server does. It frees the uni streams its server resets, which
  it kept until the connection ended.
- A server or client can be freed from the callback that finds `isStopped()`
  true. On macOS a poll of its own could still be queued, and ran on the freed
  memory.
- A client keeps a session ticket that comes before the server confirms the
  handshake, as BoringSSL's servers send it after 0-RTT. It was dropped.
- 0-RTT works with a server that uses ChaCha20. The client encrypted it with
  AES-128 all the same, so it had to be sent again as 1-RTT.
- 0-RTT is read by a server that moves the connection to QUIC v2. It said it had
  taken it and then dropped every packet, until the client sent them again.
- An upload begun as 0-RTT makes use of a larger stream window than the ticket's
  connection had. It stopped at the old one until the server sent more credit,
  which some, quic-go's for one, may never do.
- `TlsConfig.cert_hashes` still asks the server to prove it has the certificate's
  key when `skip_cert_verify` is set too. A copy of the certificate was enough.
- `drain()` reaches the handler's `onPass` on a server with nobody connected.
  An idle one that waits there for `isDrained()`, as the README shows, never
  stopped.
- The MoQ relay answers nothing more on a request it has finished: a
  REQUEST_UPDATE that crossed the end of its subscription, or a publisher's
  second answer to a FETCH, cost the client its connection. A subscription
  that ends no longer keeps one of the 512 streams the relay follows for a
  client.
- When a publisher leaves `moq-relay` or `moq-lite-relay` in the middle of a
  group, its subscribers get what had arrived and then a reset. Their streams
  stayed open for good.
- A new client of the MoQ relay could lose its session, or be sent another's
  objects, over what the relay still had to do for the client before it.
- The MoQ relay refuses a SUBSCRIBE it can't pass on to a publisher, where it
  answered SUBSCRIBE_OK and nothing came. One client's unanswered requests no
  longer take every stream the publisher allows, and an EXCESSIVE_LOAD error
  says to try again a second later.
- A track that its publisher ends on the MoQ relay and publishes again at once
  goes on for its subscribers, where it could end two seconds later.
- A client of the MoQ relay can publish and end any number of tracks in one
  session. After a hundred it could open no more, and the same after a hundred
  requests it had reset without a STOP_SENDING, as imquic does.
- `moq-relay` and `moq-lite-relay` keep the connection of a client that only
  waits for objects. It timed out after 30 seconds of silence.
- When a publisher fails a track it had already accepted, the MoQ relay ends it
  for those subscribed, who were left waiting.
- When a second client publishes a track that is live on the MoQ relay, the
  first has it back once the second leaves. The track ended for everyone
  watching, while the first went on sending to nobody.
- When a publisher gave a long reason for ending a track or refusing one, the
  MoQ relay's subscribers weren't told. The reason is cut to 200 bytes of text.
- The MoQ relay told those subscribed to namespaces that one only a PUBLISH had
  brought was gone, though never that it was there, and for that a client has to
  close its session. It says both now.
- A namespace at the MoQ relay stays for as long as its publisher has a track
  in it or announces it. It went with the first of its tracks to end by a
  reset, while others were still live, and with the first of two announcements.
- A FETCH at the MoQ relay lost an object with more than 1 KiB of properties,
  and between drafts what came after it couldn't be read.
- A FETCH that the publisher has no objects for ends at once at the MoQ relay,
  where it took a minute.
- The MoQ relay answers a FETCH whose objects reach it before the publisher's
  FETCH_OK, as they do when that packet is lost. The requester waited for good.
- A subscriber of the MoQ relay whose WebTransport session ran out of credit
  got groups with a piece missing. Such a group's stream is reset now.
- `moq-relay` and `moq-lite-relay` refuse a second WebTransport session on a
  connection, with 429, while the first is open. It took over the first one's
  client, and the end of either ended both.
- `moq-lite serve` sends each session the SETUP it owes it.
- The MoQ relay no longer slows down with the square of its connections: with
  256 clients of 200 open streams each, every pass of its loop took some 30 ms.
  With nothing to do it now sleeps, instead of waking every 50 ms.
- A relay could crash `moq-client` with an object that gave its length as 2^64-1.
- `moq-client --addr` takes a host name, as its usage said, and an IPv6 address
  in brackets.
- `moq-lite` goes on to the next group when it can't finish one. A subscriber
  that stopped a group never got another.
- `moq-lite` and `moq-test-client` no longer overrun a buffer when the URL gives
  an IPv6 address with a long row of zeros in front.
- `moq-lite-relay` ended a broadcast for everyone when one of two clients that
  announced it stopped. It ends with the last of them, and new subscribers go
  to the one that remains.
- Viewers of a publisher on `moq-lite-relay` could use up the streams the
  relay follows for it, one of them alone or many just by coming and going,
  and its groups then reached nobody. A viewer gets at most half of them, and
  gives them back when it leaves. It also gets at most half of the streams the
  publisher allows, which subscribing and leaving in a loop used up.
- A request that a `moq` or `moq.lite` session can't write no longer costs it
  a stream and a slot for good.
- What one read of a `moq` or `moq.lite` session held past 16 events was lost,
  and with it the end of a stream that finished there. Call `onStreamData`
  again, with no data, until it returns 0: the rest comes then.
- `moq-lite-relay` and `moq-lite` close their side of a stream when the peer
  closes its own, as moq-lite requires. Each one left half open counted
  against the 100 a peer allows, so after 100 subscriptions on a connection
  there could be no more.
- `tls_client` and `tls_server`: when the peer closes before the handshake is
  done, `feed` fails with `error.PeerAlert`. `peerClosed()` turned true, as if a
  peer you had verified was done sending.
- `tls_client` can connect to a server that asks for another key share and
  compares both ClientHellos, as Go's does. It was refused with
  `illegal_parameter`.
- HTTP/1.1 and WebSocket connections give back the memory a large message or
  answer took. Echoing 1 MB over TLS left a connection holding 3 MB until it
  closed.
- A WebTransport session with a limit of its own (WT_MAX_DATA) no longer runs
  out of it for good, in either direction, after streams are reset or stopped:
  what was never sent, or never read, counted against it.
- Safari can send more than 16 MB in a WebTransport session: it waits for
  credit that a server gave it once and never raised.
- A WebTransport session no longer stalls for good when one end has spent the
  connection's credit on data the other won't read until it can write, as when a
  client sends an echo server 30 MB before it reads anything.
- A server, client or pool that fails to start leaves nothing open. A program
  that tried again until its TCP port was free ran out of file descriptors.
- A client that closes right after connecting is heard. Closed before the
  server's HANDSHAKE_DONE had reached it, it left its connection on the server
  until the idle timeout.
- On macOS and Windows a server or client no longer sleeps past a deadline that
  came up right after a pass. A lost packet was then not resent, nor a closed
  connection freed, until something else arrived or the older deadline came,
  30 seconds away at worst.
- A connection changes its keys before they have protected more packets than
  AES-128-GCM may (RFC 9001 §6.6), and closes with `AEAD_LIMIT_REACHED` when it
  can't. Some packets weren't counted, and past the limit it went on. A peer that
  changes keys faster than it may is closed with `KEY_UPDATE_ERROR`.
- `keep_alive_period` longer than 15 s works with a `max_idle_timeout` longer
  than 30 s: it was held to 15 s whatever that was.
- A server given its own `conn_config` accepts the NEW_TOKENs it issues. Without
  a `token_key` there, a returning client had to prove its address again whenever
  a Retry was asked for.

### Security

The fixes from a second security audit, of the whole library and its programs.
Upgrade any server that others can reach: one packet was enough to stop it. What
is described under Changed and Fixed isn't repeated.

- Anyone could stop a process with one packet: any QUIC server, with a
  ClientHello whose session ID, ALPN list or PSK identities gave a wrong length,
  and on Linux a server with a send loop of its own, with a datagram from UDP
  port 0. On macOS a connection reset before it was accepted did the same to an
  HTTP/1.1 listener.
- A server could crash our clients, QUIC and TLS over TCP, with a wrong length
  in its CertificateRequest, its Certificate message or a certificate. The last
  also reached servers with `client_auth`.
- TLS: a certificate that doesn't say whether it is a CA was taken for one, so
  its holder could issue for any name. A ticket was good at any age, and for
  another protocol than its own. A client whose ticket a server declined, after a
  restart say, couldn't connect. A P-256 key exchange took a time that depended
  on its secret, and keys stayed in memory after use.
- QUIC, what one client could make a server hold or do: streams reset early or
  refused were kept for the life of the connection, and finished ones piled up
  faster than they were freed; replacements for connection IDs it retired queued
  without bound; a silent peer was kept for hours, by its own timing, and after
  half an hour was sent some 2,000 packets a second.
- QUIC, addresses: a server could be made to send 27 times what it got to an
  address nobody had proven, with a NEW_TOKEN for it. With a `preferred_address`,
  all clients knew the reset token that ends any other's connection.
- A QUIC client given a token from an earlier connection sent up to 256 bytes of
  its own memory in its place, for anyone on the path to read. A token can now be
  1000 bytes long.
- QUIC, out of memory: data was lost, or body bytes read as frames. It closes the
  connection now. A closed connection could come back within the same packet.
- HTTP/3: a CONNECT's body wasn't held to its content-length, and through a proxy
  the rest could pass for a request the proxy never saw. More than 10 extra
  headers on a CONNECT, or 14 on its answer, crashed the sender. Every event cost
  a look at each stream the client had open, and what waited on our QPACK decoder
  stream had no limit.
- WebTransport: a stream left over from a closed session could write into another
  one. One stream that never sent its header made every pass walk all the streams
  there had been. A refused session's streams went on reaching the handler, and
  each flow control capsule a client sent queued another in answer.
- HTTP/1.1 and WebSocket: what a client sent on while its answer was pending, or
  while its connection closed, was kept without bound, and a request sent byte by
  byte was parsed from its start for each. A client's reset could leave a raw
  connection open for good, so 4,096 of them shut everyone out.
- HTTP/0.9 (`hq-interop`): on Windows a path with backslashes left the served
  folder; files were held whole in memory, and requests left something behind.
- On Linux with libc, a failed `getrandom` went unnoticed and left keys unset.
- Child processes no longer inherit UDP sockets and files, TLS key logs are
  readable by their owner only, and a server's qlog begins once the client has
  proven its address, not with every packet that claims to be a new client.
- `moq-relay` and `wt-browser-server` served their own private key, in the folder
  the pages come from. If you ran one in public, replace its certificate. The
  WebTransport interop programs read and wrote files outside their folder.
- The echo servers queued without end for a client that doesn't read. `quic-lb`
  ended at one datagram with a long connection ID, and gave one client's answers
  to another. `wpt-server` could be aborted, and made to allocate without end,
  and the samples with a loop of their own never freed a connection.
- `moq-relay` and `moq-lite-relay`: one client could take every place in the
  tables that all share, have megabytes queued for it, and end or redirect the
  streams and broadcasts of others.
- The images are built and published in separate jobs, by actions pinned to a
  commit, so none of them sees credentials it has no use for.

## 0.6.0

Ready for the open internet: the fixes from a security review, a cap on each
source's handshakes, JA4 fingerprints and source filters that refuse a client
before key exchange, and `drain()` for a graceful exit. quic-zig now needs Zig
0.17 and runs natively on Windows, and gains TLS 1.3 over TCP, SNI, RSA and
client certificates, shared event loops and connection handover between servers.

### Added

- Windows. The library, its tests and the apps build and run natively: sockets
  on Winsock, the event loop on libxev's IOCP backend. ECN is not read or set
  on Windows yet. See [SPEC/STATUS.md](SPEC/STATUS.md#platforms).
- JA4 client fingerprints. Set `fingerprint_filter` in `tls_server.Config`
  or a QUIC server's `TlsConfig`, and each connection's first ClientHello
  is fingerprinted and offered to it before any key exchange; false fails
  the handshake. `fingerprint()` on the connection or `Session` returns it,
  and `quic.ja4.compute` takes one from any ClientHello.
- `Config.source_filter`: a server asks it before an Initial opens a
  connection, and drops the datagram without a reply when it says no, so a
  denylist costs a banned client neither a Retry nor a handshake.
- A server can hand a live connection, streams and WebTransport sessions
  included, to a sibling server on another thread sharing its port
  (`Session.handOver`, `Server.adopt`, a shared `Config.moved_cids`); the
  client is moved onto CIDs naming the new server. See QUIC-LB.md.
- Client certificates (mutual TLS) for QUIC servers and `tls_server`: give a
  certificate entry a `ClientAuth` (CA bundle, `.required` or `.optional`)
  and clients reaching it by SNI are asked for a certificate, verified
  against the bundle, and readable through `peerCertificate()` on the
  connection or `Session`. No session tickets are issued or accepted under
  it. `tls_client` and the QUIC client present `client_certificate` when a
  server asks.
- `quic.tls_client`, a sans-IO TLS 1.3 client for TLS over TCP, the
  counterpart of `tls_server`. It verifies the server (chain, host name or IP
  address, CertificateVerify with ECDSA, Ed25519 or RSA-PSS) against the
  platform's trust store, or a `ca_bundle` you give it, unless
  `skip_cert_verify` is set. It does SNI and ALPN, and holds data written
  before the handshake finishes. No resumption or 0-RTT.
- `quic.tls_server`, a sans-IO TLS 1.3 server for TLS over TCP: feed it the
  bytes you read and send what it queues, from any event loop. It negotiates
  AES-GCM or ChaCha20, X25519 or P-256 (with HelloRetryRequest), picks the
  certificate by SNI, and can resume sessions from tickets.
- A QUIC server can serve several certificates and pick one by SNI, via
  `TlsConfig.certs`.
- QUIC servers answer a ClientHello with no key share they can use with a
  HelloRetryRequest for X25519 or P-256, so OpenSSL clients configured with
  `Groups = X25519MLKEM768:X25519` (a share for the first group only) connect.
  The QUIC client follows one too, and `TlsConfig.key_share_groups` sets the
  shares its first ClientHello sends.
- RSA server certificates, for QUIC and `tls_server`: 2048 to 4096-bit keys in
  PKCS#1 or PKCS#8, signing with RSA-PSS. `tls13.extractPrivateKey` reads EC,
  Ed25519 and RSA keys. When several certificates match a name, the server
  picks one whose key the client can verify.
- `Server` can join an event loop you own through `Config.loop`, next to your
  own sockets, timers and `Client`s. `stop()` then leaves the loop running, and
  `isStopped()` says when `deinit()` is safe; `Client` gained the same
  `isStopped()`, so one of several clients on a loop can be torn down alone.
- HTTP/3 responses can be streamed: `sendResponseHeaders` (repeatable for 1xx),
  `sendResponseData`, `finishResponse` with optional trailers, and
  `resetRequest` to abort. Calls out of that order return an error rather
  than sending the peer a malformed response. `notifyWritable` and `streamBufferedBytes` now work
  on request streams, so a body can be paced against the peer.
- New optional server callbacks: `onRequestEnd` when a request body is
  complete, `onRequestCancelled` when the peer resets the request or stops the
  response, and `onConnectionClosed` once per connection before it is freed.
  `Session.id()` gives each connection a stable key.
- A `.webtransport` server also serves ordinary HTTP/3 requests through
  `onRequest` / `onData` / `onRequestEnd`, so one listener can do both.
- `Config.reuse_port`, `recv_buffer_size` / `send_buffer_size`,
  `max_connections` (default still 256) and `alpn`.
- Writes made outside a `Server` or `Client` callback — from a TCP callback on
  a shared loop, say — are sent on the next loop iteration without calling
  `flush()`.
- `Server.drain()` shuts an HTTP/3 server down gracefully: GOAWAY on every
  connection, new connections refused, in-flight requests allowed to finish.
  Poll `isDrained()` against your own deadline, then call `stop()`.
- `Session.pauseRequestBody` / `resumeRequestBody` hold back a request body
  through flow control, so a proxy with a slow upstream no longer has to
  buffer the whole upload.
- `pauseStream` / `resumeStream` on `Session` and `ClientSession` do the same
  for WebTransport streams: `onStreamData` stops for that stream and the peer
  is held back by its window until you resume, so a relay between two
  sessions need not buffer for its slower side.
- Clients get an optional `onRequestCancelled` when the server resets a
  request, including the H3_REQUEST_REJECTED that follows a GOAWAY.
- Workers sharing a port with `reuse_port` can pass a migrated client's
  packets to the worker that owns its connection instead of resetting it:
  give each worker its own id in `Config.quic_lb`, and hand what
  `Config.foreign_datagram` reports to the owner's `Server.injectDatagram`.
  See QUIC-LB.md.
- `Config.retry_threshold` makes new clients validate their address with a
  Retry once that many connections are live, and `Server.setRequireRetry`
  switches it on for load signals of your own.
- `Config.stateless_reply_rate` caps Version Negotiation, stateless reset and
  CONNECTION_REFUSED replies per second, each kind separately (default 200).
- `websocket.min_receive_rate` (default 500 bytes/s): a WebSocket peer holding a
  half-sent message, or leaving its output unread, must keep up this rate or is
  dropped as silent. `0` counts any byte as a sign of life.
- `Connection.sendBufferedBytes()` and `Session.sendBufferedBytes()`: bytes
  written to all of a connection's streams and not yet sent.
- C API: `ERR_INVALID_ARG` (-6) for a NULL handle, or a NULL pointer with a
  non-zero length.
- `Config.max_handshakes`: past that many connections still in their
  handshake, a new client must answer a Retry before it gets any state. It
  defaults to a quarter of `max_connections`.
- `ConnectionConfig.handshake_timeout` (default 10 s): a handshake not done in
  that time closes the connection, client or server.
- `Session.rejectSession(id, status)` (C: `qz_session_reject`) refuses a
  WebTransport session with an HTTP status and leaves the connection's other
  sessions open.
- `ConnectionConfig.datagrams_before_streams` (or `Config.datagrams_before_streams`
  on a server) packs datagrams ahead of stream data, so a backlogged stream no
  longer holds them back. Off by default.
- `WsConn.rtt()`: the kernel's smoothed round trip for a WebSocket's TCP
  connection, in nanoseconds (Linux and macOS).
- `onSessionClosed` may take a sixth parameter, `abrupt` (and
  `WtEvent.session_closed` has the field): true when the peer reset or stopped
  the session's CONNECT stream, or sent it a malformed capsule, instead of
  closing it. That is when a browser rejects `closed` rather than resolving it.
- A connection closes once the WebTransport sessions it carried are over and
  no HTTP/3 request is open: GOAWAY, then CONNECTION_CLOSE with H3_NO_ERROR
  when the peer has the end of its sessions, or after 3 PTO. Chrome leaves
  such a connection without a word, so the server used to hold it for the
  idle timeout. `wt_close_after_sessions` (on, server and client) turns it off
  for a client that pools sessions with plain requests.
- `Session.drainConnection()` drains one connection as `Server.drain()`
  drains them all, and `drain()` takes `DrainOptions`: `.signal_peers = false`
  refuses newcomers without the GOAWAY and WT_DRAIN_SESSION, for an
  application that tells its clients itself. C: `qz_server_drain`,
  `qz_server_is_drained`, `qz_session_drain`, `qz_client_drain`.
- The conformance suite runs Playwright's WebKit headless (`--webkit`), keys
  its expected failures by browser version, and has a `server-goaway`
  scenario.

### Changed

- **Breaking:** quic-zig now needs Zig 0.17.0; 0.16 no longer builds it.
- **Breaking:** when a connection ends, `onSessionClosed` reports each
  WebTransport session it still held, once, by its own id: our close with its
  code, any other as `abrupt`. It used to fire once with session 0, a real id,
  for every connection, sessions or not. A handler that freed per-connection
  state there should do it in `onConnectionClosed`. Clients now report it too,
  and a CONNECT still waiting on its answer as `onSessionRejected`.
- **Breaking:** a closed WebTransport session takes no new stream or datagram
  and its streams take no writes: `error.SessionGone`. Its streams are reset
  even after their FIN, so a last message can't ride out on a close: FIN it,
  and let the side that read it end the session. `sendStreamData` writes only
  WebTransport streams, and `acceptSession` only a session not yet answered.
- **Breaking:** `Server.drain()` takes `DrainOptions` (`drain(.{})` as before),
  closes no connection in use, raw QUIC and HTTP/0.9 included, and closes the
  HTTP/1.1 listener's socket instead of accepting connections to close them.
  `isDrained()` also waits for WebSockets. Its GOAWAY waits for the peer to ack
  each session's 200 and drain capsule: one right behind the 200 can crash
  Firefox 158. `stop()` closes HTTP/3 connections with H3_NO_ERROR, and both
  may be called from the handler's callbacks, `onPass` included.
- C API: SESSION_CLOSED carries `abrupt` in flags bit 0, every client gets
  CLIENT_DISCONNECTED after its sessions' SESSION_CLOSED, and a send on a
  closed session returns `ERR_SESSION_GONE`.
- **Breaking:** the event-loop `Client` now verifies servers against the
  platform's trust store by default (`ClientConfig.ca = .system`, loaded once
  per process), and a server whose chain ends at no trusted anchor is refused.
  `.ca = .none` is gone. `tls13.TlsConfig.skip_cert_verify` now defaults to
  `false`, and verifying with neither `ca_bundle` nor `cert_hashes` fails.
  `skip_cert_verify = true` still accepts any certificate, now whatever `ca`
  says.
- A server opens a new client's first Initial before giving it any state, so
  datagrams that only look like Initials no longer hold a connection slot.
- A QUIC server now aborts with `missing_extension` when a ClientHello without
  a PSK has no `signature_algorithms`, and with `handshake_failure` when it
  offers no scheme for the certificate, instead of signing anyway.
- A server at `max_connections` now answers new clients with
  CONNECTION_REFUSED instead of ignoring them until they time out.
- Request headers, and a CONNECT's path, are valid only during their callback:
  every connection on an event loop decodes into one buffer. Copy what you keep.
- HTTP/3 requests are held to RFC 9114: connection-specific fields, a second
  request on one stream and a body that disagrees with `content-length` are
  refused.
- WebTransport endpoints hold peers to the QPACK table capacity they advertise,
  which is zero.
- Servers under `reuse_port` that share a `static_reset_key` send no stateless
  resets unless `foreign_datagram` steers packets to their owner.
- The HTTP/1.1 listener stops reading from a connection while more than 256 KiB
  of its responses are unsent.
- C API: `qz_server_poll` hands out stream data in parts when it doesn't fit
  the buffer (FIN on the last part), drops a datagram that doesn't fit and
  refuses a CONNECT whose path doesn't. Past 1 MiB queued for a client, its
  streams are paused until the host catches up.
- MoQ relays drop a subscriber more than 1 MiB behind on a group
  (TOO_FAR_BEHIND in the MoQT relay), and the MoQT relay refuses namespaces
  whose key would pass 256 bytes (NAMESPACE_TOO_LARGE).
- Handling an ACK now costs what it acknowledges, not a pass over every
  packet in flight: 14× less with 512 packets in flight, 184× with 8192.
- The event loop's server and client look for flow-control frames to send
  once per burst of packets instead of before every packet: 4% less CPU per
  10 KB HTTP/3 response in routez. A send loop of your own gets the same from
  `Connection.beginBurst` and `endBurst`.
- A connection keeps up to two large send buffers that streams have drained
  or finished with, and hands them to the next stream that needs one, instead
  of freeing them. A server streaming large responses no longer maps, faults
  in and unmaps a buffer for each burst: routez serves 1 MB HTTP/3 responses
  26% faster, with 17% less CPU each. The buffers go when the connection has
  no bidirectional streams left.
- Outgoing datagrams now expire after max(1.25 × min RTT, 20 ms) unless
  `setOutgoingDatagramMaxAge` sets an age; `null` restores that default rather
  than meaning no limit. Expired ones count in `Stats.datagrams_expired_outgoing`.
- `sendDatagram` fails with `error.DatagramTooLarge` for anything over
  `maxDatagramPayloadSize()`, which now also respects the peer's
  `max_datagram_frame_size`.
- `tls_server` and `tls_client` key AES-128-GCM once per connection instead
  of once per record: a 16 KB record seals in 2.8 µs, where std's AES-GCM
  took 4.5 µs (8.7 µs under Zig 0.17), and routez serves 10 KB files over
  HTTPS with 18% less CPU each. It costs about 1 KB per connection.

### Fixed

- A signal handler can now end `Server.run()`: call the new `requestStop()` or
  `requestDrain()` there, or from another thread. `stop()`, as the README
  showed, left an idle server's `run()` waiting forever. `Client.requestStop()`
  too. Thanks @ChrisTrenkamp! [#48](https://github.com/endel/quic-zig/issues/48)

- Bytes after a peer's WT_CLOSE_SESSION now reset the CONNECT stream with
  H3_MESSAGE_ERROR whichever packet brings them; only the capsule's own read
  was checked.
- When both sides close a session at once, each reports its own close, as a
  browser does; the peer's capsule could overwrite ours.
- A client hears a drain once per session whether GOAWAY or WT_DRAIN_SESSION
  brought it; GOAWAY reached only the first session.
- A server's CONNECT that the peer resets before it is answered is reported
  closed; its slot used to stay taken, and a later accept answered it 200.
- A WebTransport session whose peer finished, reset or stopped the CONNECT
  stream without a close capsule stayed open until the connection ended. A
  bare FIN now closes it with code 0, answered with our own FIN, and a reset
  or STOP_SENDING closes it as `abrupt`.
- A client whose CONNECT the server reset without answering, as a quic-zig
  server does past its session slots, now gets `onSessionRejected` with an
  empty status instead of waiting out its idle timeout.
- Close reasons over 1024 bytes are now cut at a UTF-8 character boundary;
  cut mid-character, Firefox failed the session rather than report its code.
- Unknown capsule types on a CONNECT stream are ignored, as RFC 9297 asks;
  after our own close they reset the stream, which could cost the peer our
  close code. A malformed capsule, or a peer's close reason over 1024 bytes or
  not UTF-8, now ends the session with H3_MESSAGE_ERROR.
- A WebTransport server's `closeSession` on a session it hadn't accepted made
  the client close the whole connection, ending its other sessions too. It now
  refuses the session with 403.
- A queued datagram too large for any packet (about 1168–1199 bytes) blocked
  every datagram behind it for good.
- qlog traces now have a `packet_sent` event for every packet, under its own
  type; coalesced packets and those sent while congestion-limited or closing
  were missing.
- A connection whose peer updated its keys a second time could stop dead,
  every later packet dropped. OpenSSL, which updates again as soon as it may,
  hit it from either side.
- A client that heard nothing back during its handshake never gave up, since
  each probe restarted the idle timer; it now closes after the idle timeout,
  and `event_loop.Client.run()` returns once the connection closes, as
  documented, rather than only after `stop()`. Past 60 s, an application
  calling `onTimeout()` in a loop made the same client send ~38,000 probes a
  second.
- The QUIC client accepts servers with P-384 certificates.
- QUIC servers choose AES-128-GCM over ChaCha20 when AES runs in hardware,
  unless the client lists ChaCha20 first; OpenSSL clients always got ChaCha20.
  No cipher suite in common is now `handshake_failure`, not `protocol_version`.
- A peer's malformed certificate could crash the TLS and QUIC clients (an
  out-of-bounds read in std's DER parser); certificates are now checked for
  a well-formed structure before they are parsed.
- A stream's send buffer now shrinks back to 64 KiB once a burst is
  acknowledged, instead of holding its peak size (megabytes for a relay writing
  ahead of a slow peer) until the stream closes.
- On macOS/BSD, a busy event loop could log "invalid state in submission queue"
  and lose or double-queue a socket event. libxev now comes from the
  [endel/libxev](https://github.com/endel/libxev/tree/kqueue-fixes) fork,
  which carries the kqueue fix.
- On macOS/BSD, a non-blocking loop tick (`.no_wait`) no longer leaves a
  disarmed socket registered with kqueue, where it could fire again for a freed
  completion.
- Stateless resets now work in both directions: a client whose server lost the
  connection (after an idle timeout or restart) stops sending and closes instead of
  retransmitting until its own timeout, and a server drops a connection its
  client reset. `Connection.received_stateless_reset` tells the two apart from
  other closes.
- A QPACK encoder- or decoder-stream instruction that arrived split across
  two packets closed the connection; it is now held until the rest arrives.
- A request or response body whose last packet overtook an earlier one could
  lose the earlier data: the stream was freed once both FINs had crossed, and
  the retransmission was then discarded. It now stays open until every byte
  has arrived.
- A MoQ relay now answers a subscriber that arrived before its publisher as
  soon as the publisher sends PUBLISH, instead of leaving it to wait out its
  rendezvous timeout. [#34](https://github.com/endel/quic-zig/pull/34)
- HTTP/3 header sets over 4 KiB (large cookies) failed to encode; there is no
  fixed limit now, and up to 128 headers are accepted instead of 64.
- A Huffman-encoded header name or value that decodes past 4 KiB, such as a
  large cookie from a browser, no longer closes the connection.
- Peers that keep a QPACK dynamic table (Firefox, quic-go, ngtcp2) could
  decode the wrong headers from us. The QPACK encoder is now static-only:
  header blocks are larger, but always decode as sent.
- QPACK Duplicate and dynamic Insert With Name Reference instructions from a
  peer picked the wrong table entry, giving the wrong header or closing the
  connection.
- A malformed QPACK header block or encoder-stream instruction from a peer
  could crash the process or read out of bounds; it now closes the connection.
- An HTTP/3 body larger than one poll's worth could stall on the event-loop
  client and server until the next packet arrived, and a response could lose
  its tail once the stream was reclaimed.
- `stop()` on an idle server that owns its loop now ends `run()` at once,
  instead of waiting for the next packet.
- Rescheduling a server or client timer right as it fired could corrupt
  libxev's queue when the loop is run blocking (`.once`, `.until_done`).
- A paused stream (WebTransport `pauseStream`, HTTP/3 `pauseRequestBody`)
  receiving over a path that reorders packets no longer has its connection
  closed with "too many reassembly gaps".
- A peer can no longer send past a stream's flow-control window; it now gets
  FLOW_CONTROL_ERROR instead of having the server buffer whatever it sends.
- Peer-opened unidirectional streams (HTTP/3 control, WebTransport, MoQ)
  stalled once their first 1 MiB was used, as their window was never raised.
  A raw-QUIC server also stalled, or closed the connection, when a peer sent
  faster than one read per loop pass.
- Lost control frames — RESET_STREAM, STOP_SENDING, MAX_DATA,
  MAX_STREAM_DATA, NEW_CONNECTION_ID and the like — are now resent, and a busy
  connection no longer drops them when its queue fills. A lost window update
  could stall a stream for good.
- Hardening for servers on the open internet: an ACK for a packet never sent
  or with malformed ranges closes the connection; a new connection needs a
  full-size Initial with a DCID of at least 8 bytes; Version Negotiation is
  sent only for full-size datagrams; a closing connection no longer answers
  every packet with CONNECTION_CLOSE; stateless resets are not sent for small
  packets; and CRYPTO buffering, received-packet tracking and the congestion
  window are all bounded.
- A client sending an oversized Retry token could crash a server that
  requires Retry.
- Trailers on an HTTP/3 request or response no longer close the connection
  with H3_MESSAGE_ERROR. They are accepted, though not yet surfaced.
- `Server.stop()` now refuses connections that arrive while it finishes;
  under steady arrivals they could keep it from ever finishing.

### Security

A security review found about 70 issues, all fixed below except three that
need a design decision. Thanks @notramo for suggesting it
([#44](https://github.com/endel/quic-zig/issues/44)).

- Reachable with one packet or handshake: a stack overflow from an oversized
  PSK identity; an infinite loop on a PADDING frame type encoded longer than
  needed; crashes on overflowing ACK Delay and ACK_FREQUENCY values; a
  use-after-free through retired connection IDs; buffer overflows and path
  traversal in the `hq-interop` file server; padding written past an
  amplification-limited buffer; Retry and NEW_TOKEN tokens that didn't bind an
  IPv4 client on a dual-stack socket.
- TLS and the handshake: the QUIC client could finish a handshake without
  verifying the server (an empty Certificate message); the server accepted
  1-RTT data before the client's Finished; ServerHello extensions were read
  past the message. Handshake connection IDs, transport parameters and CRYPTO
  levels are now validated, and a QUIC v2 client no longer switches versions
  on an unauthenticated header.
- QUIC: reset streams inflated flow-control and stream credit; replayed 0-RTT
  and duplicate packets were processed again; clients followed server address
  changes, and unvalidated paths escaped the amplification limit; BLOCKED,
  PATH_CHALLENGE and datagram floods could starve the server; `reuse_port`
  workers sharing a reset key could leak stateless reset tokens.
- HTTP/3 and WebTransport: a stalled WebTransport stream let later ones be
  read as HTTP/3 requests; a closed session's streams reached the HTTP/3 and
  QPACK parsers; session limits weren't enforced before answering 200; QPACK
  decoded around errors and could be made to copy a table's worth per
  encoder-stream byte; a kept header slice could show another client's headers.
- HTTP/1.1 and WebSocket: a client that doesn't read grew the send queue, and a
  WebSocket peer could pin a half-sent message by trickling bytes.
- MoQ relays: any client could end any broadcast; namespaces could collide or
  be empty; slots leaked on resets and failed subscriptions; a leaving
  subscriber's group went to the next client in its slot; a reused track slot
  could replay another track's cache; slow subscribers were queued for without
  bound.
- C API: the event queue had no bound, an event larger than the host's buffer
  stalled every client, and NULL handles were dereferenced.
- One host that answers Retry could fill a server's connection table with
  handshakes it never finished, and one Retry token opened any number of
  connections. A source (an IPv4 address or IPv6 /64) now holds at most
  `Config.max_handshakes_per_source` handshakes once its address is proven,
  and a Retry token admits only the connection it was issued for. Thanks
  @wallace0409 ([#45](https://github.com/endel/quic-zig/issues/45)).
- A peer that acknowledged nothing could run the server out of memory. Thanks
  @wallace0409 ([#46](https://github.com/endel/quic-zig/issues/46)).

## 0.5.0

Servers that stay up: finished unidirectional streams are freed, a WebTransport
writer can see its peer's flow-control credit and wait for it instead of
queueing, and a peer can no longer grow stream reassembly without bound.

### Added

- WebTransport applications can tell when they are ahead of the peer's
  flow-control credit. `sendCapacity` / `streamSendCapacity` report how much
  more fits, and `notifyWritable` asks for an `onWritable` callback when there
  is room again. A server writing to Safari, which never raises MAX_DATA, can
  now hold instead of queueing without bound.

### Fixed

- Unidirectional streams we open are freed once the peer has all of their
  data, or once they are reset. A server sending a stream per message kept
  every message until the connection closed: 178 MiB after 40 s of Chrome's
  firehose, where it now holds at 6 MiB.
- A lost tail on a unidirectional stream is resent by the PTO probe instead of
  waiting for loss detection. [#25](https://github.com/endel/quic-zig/issues/25)
- A peer's STOP_SENDING on a unidirectional stream we opened closed the whole
  connection with STREAM_STATE_ERROR; it now stops that stream. A late STREAM,
  STOP_SENDING or MAX_STREAM_DATA for a stream we had already freed hit the
  same error.
- Resetting a unidirectional stream never told the peer, leaving its side of
  the stream hanging.
- RESET_STREAM gave the bytes written rather than the bytes sent as the final
  size, so resetting a stream with data queued past the peer's window was a
  flow-control violation on the peer's side.
- A peer could burn a server's CPU and memory by sending stream data full of
  gaps: nothing capped how many out-of-order pieces were buffered, and each
  cost more to place than the last — 236 ms once 32k were held. A stream now
  closes the connection past 1000 gaps, and CRYPTO data has a ceiling of its
  own. [#24](https://github.com/endel/quic-zig/issues/24)
- A malformed packet could crash a server on Linux.

## 0.4.0

WebTransport, held to what browsers actually do: one conformance suite that the
Zig client and Chrome, Firefox and Safari all run against the same server, and
the draft-13 session flow control Safari needs before it will open a stream.
MoQ relay and certificate fixes ride along from the same cycle.

### Fixed

- A WebTransport connection never read its peer's SETTINGS. The WebTransport
  layer looks at the peer's unidirectional streams before HTTP/3 does, and it
  consumed the control stream's first read — SETTINGS and all. Nothing looked
  broken (`webtransport_max_sessions` quietly read as 1, the QPACK dynamic
  table stayed off) until a feature needed to know what the peer advertised.
- Datagrams larger than 8 KB were dropped as decryption failures. A peer may
  fill the path MTU, which on loopback is 16 KB, and the receive buffer was
  8 KB: such a datagram arrived truncated and failed AEAD authentication. A
  64 KB WebTransport stream write from Safari lost its first packets and
  stalled for good. The buffer is now sized from the `max_udp_payload_size` we
  advertise, and a datagram that still does not fit is reported as truncated
  rather than left to surface as a decryption error.
- Every browser lost the WebTransport session close code. Outgoing capsules
  were written bare instead of inside an HTTP/3 DATA frame (RFC 9297 §3.2), so
  peers discarded them as an unknown frame type and the session ended on the
  FIN alone: Chrome and Safari timed out, Firefox reported `closeCode: 0`.
- A peer's RESET_STREAM or STOP_SENDING on a WebTransport stream never reached
  the application — the code was recorded and nothing was emitted, so a stream
  died silently. `onStreamReset` and `onStopSending` now report it with the
  application error code the peer sent.
- The draft-13 `WT_MAX_SESSIONS` setting was never sent, despite a comment
  saying it was emitted alongside the older codepoint. Safari 26.4 reads only
  the new one.
- A MoQ subscription through the relay never ended. Our relay ignored the
  publisher's PUBLISH_DONE, so a subscriber sat waiting for objects that were
  never coming — for moq-rs's test client, until its ten-second deadline. Each
  subscriber is now told the publication has finished, with the number of data
  streams the relay opened for it, and a publisher that disconnects without a
  PUBLISH_DONE has one sent on its behalf.
- The relay's WebTransport side answered no namespace discovery at all:
  SUBSCRIBE_NAMESPACE was dropped, so a subscriber that waits to be told a
  namespace exists before subscribing — moq-dev-rs's client does — never got
  past it. The raw-QUIC side did answer, but parsed draft-18 with draft-17's
  field list and sent the whole namespace where only the part after the
  subscribed prefix belongs.
- Every subgroup stream the relay forwarded said it did not start at the
  subgroup's first object, whether or not it did; draft-18 §2.2 requires the
  FIRST_OBJECT bit in exactly that case.
- A parameter value the draft makes session-fatal — an undefined subscription
  filter type, an unknown parameter type, a GROUP_ORDER or FORWARD outside its
  range — is answered with the PROTOCOL_VIOLATION session close it asks for
  rather than a REQUEST_ERROR. A peer sending one used to get an error that
  read as "that track is malformed", which let a subscribe test pass on a
  message we had never parsed.
- Certificate validity was checked against the monotonic clock, whose zero is
  the last boot, so every real certificate looked not-yet-valid and no chain
  could verify — which is why `skip_cert_verify` was the only way to connect
  anywhere. Session tickets carried the same timestamp, making a ticket
  issued by one host meaningless to another, and one older than 49 days
  aborted the process instead of wrapping.
- A server asking for a client certificate ended the handshake. Cloudflare's
  edge does, so `cdn.moq.dev` — and presumably any relay behind Cloudflare —
  could not be reached at all, over either transport. The request is now
  answered the way RFC 8446 says to when there is nothing to offer: with an
  empty certificate. `cdn.moq.dev` now runs a full session over either
  transport, verified against the system trust store.
- A peer could abort the process before the handshake completed. A QUIC packet
  whose Length field was below its packet number length read gigabytes past
  the datagram, and one below the 16-byte AEAD tag tripped an assertion; an
  Initial carrying a token of ~500 bytes or more overflowed the buffer the
  associated data is built in; and a QPACK integer with a long enough
  continuation run overflowed its accumulator, which any HTTP/3 peer can send.
- A peer's QPACK encoder stream could corrupt our dynamic table. `Duplicate`
  and `Insert With Name Reference` both name an entry the table already holds,
  and inserting the copy can evict the original first — so the insert read
  from the bytes it was overwriting. The visible effect is one header's value
  filed under another header's name, which for a proxy means attributing a
  request field it was never sent.
- QPACK header encoding wrote past the end of its output buffer when the
  headers did not fit. The size check only covered the first byte of each one.
- Rejecting a peer's packet no longer logs at error level. An unsupported QUIC
  version, a failed decryption and an undecryptable packet are ordinary events
  a peer chooses, so a junk-packet flood was also a log flood.

### Added

- WebTransport session flow control (draft-ietf-webtrans-http3-13 §5.3-§5.6):
  `WT_MAX_STREAMS`, `WT_MAX_DATA` and their `*_BLOCKED` partners. Safari 26.4
  opens no client-initiated stream without them, so bidirectional and
  unidirectional streams from Safari now work against a quic-zig server — nine
  of the ten conformance scenarios it used to fail. Peers that do not speak
  draft-13, Chrome and Firefox among them, see none of it.
- `Session.peerSettings()` reports what the peer advertised in its HTTP/3
  SETTINGS, which is what says which WebTransport draft it speaks.
- A WebTransport conformance suite: one scenario list that the Zig client and
  Chrome, Firefox and Safari all run against the same Zig server, so our own
  client is held to the bar a browser sets. `./tools/wt_conformance.sh`; the
  Zig leg runs in CI.
- `ClientConfig.ca = .{ .pinned_hashes = … }` accepts a server by the SHA-256
  of its leaf certificate, which is how a browser reaches a self-signed test
  server — the `serverCertificateHashes` equivalent. CertificateVerify still
  runs.
- Server-side `Session.drainSession()`, so a Zig server can resolve a browser's
  `WebTransport.draining` promise. It existed on the client only.
- `ClientConfig.ca` loads trust anchors — `.system` for the platform store,
  `.file` for a PEM bundle of your own — and turns certificate verification
  on when set. The `ca_cert_path` it replaces had done nothing but log a
  warning since the Zig 0.16 migration, so a client could not verify a server
  against anything. `moq-lite` and `moq-test-client` now use the trust store
  unless `--tls-disable-verify` is passed.
- `ClientConfig.loop` joins an event loop instead of creating one, so several
  clients share it and one `run()` drives them all. A client needing two
  connections at once no longer means two loops and a caller spinning `tick()`
  over both.
- Randomized sweeps over the QUIC packet, frame, transport-parameter, HTTP/3
  frame, QPACK, Huffman and capsule parsers, and over a connection fed a
  stream of datagrams. They are what found the above; `zig build fuzz` runs
  them. Zig 0.16's `-ffuzz` does not compile, so until it does this is the
  only thing feeding those parsers bytes they did not expect.

## 0.3.0

Media over QUIC, in both dialects the ecosystem uses, and an interop client
for the runner that tests them. Closes
[#21](https://github.com/endel/quic-zig/issues/21).

### Added

- **MoQ Transport draft-18**, alongside draft-17 and chosen by ALPN per
  peer, so a relay serves each client at the draft it asked for. draft-18
  is what the MoQ interop runner targets.
- **moq-lite** (draft-lcurley-moq-lite-05), the dialect `moq-relay`,
  `cdn.moq.dev` and the `@moq/net` browser client actually speak. Wire and
  message codecs, a session layer, and a `moq-lite` binary that publishes,
  subscribes, discovers broadcasts, or serves as an origin. Verified in both
  directions against `moq-relay` v0.14.16 and `moq-clock`, and from a browser.
- **`moq-test-client`**, the interop client for
  [moq-interop-runner](https://github.com/englishm/moq-interop-runner): seven
  control-plane test cases over either transport, TAP 14 output, packaged as a
  container. `tools/moq_interop.sh` runs it against a relay list. Registering
  with the runner is prepared but not submitted — see `SPEC/moq-interop.md`.
  [#21](https://github.com/endel/quic-zig/issues/21)
- **WebTransport application-protocol negotiation** (`WT-Available-Protocols` /
  `WT-Protocol`). Both moq-lite and moq-transport from draft-15 on choose their
  wire version this way over WebTransport, so nothing browser-facing could
  negotiate one before.
- MoQ relays hold a `SUBSCRIBE` open when the subscriber asks them to, and
  answer `DOES_NOT_EXIST` when it does not.
- An event-loop handler can declare `poll_interval_ms` to be woken on a
  cadence rather than only when the peer sends something.
- A `.quic` handler receives QUIC datagrams, and MoQ objects can be
  published over them (`moq-client --mode publish --datagrams`).
- `Connection.negotiatedAlpn()` reports the protocol in force.
- The WebTransport MoQ relay negotiates its draft per session and enforces
  the same namespace rules as the raw-QUIC one.

### Fixed

- A TLS server that advertised several ALPN protocols echoed
  `config.alpn[0]` to every client rather than the one that matched, so
  the client and server could disagree about what they were speaking.
- An event-loop client queued its `CONNECTION_CLOSE` and never flushed it,
  so the connection ended with the process and the peer held the session
  until its own idle timeout — half a minute of a server's capacity per
  short-lived client.
- The browser MoQ demos encoded `PUBLISH` without its request id, delta or
  parameter count, and subscribed with no `RENDEZVOUS_TIMEOUT`.
- **MoQ draft-17 control messages did not match the draft.** Most were
  encode-only, so their round-trip tests agreed with a shape no peer spoke.
  PUBLISH_NAMESPACE, SUBSCRIBE_NAMESPACE, PUBLISH, REQUEST_UPDATE and FETCH
  were missing their Request ID and Required Request ID Delta; GOAWAY its
  Timeout, REQUEST_ERROR its Retry Interval, PUBLISH_DONE its Stream Count;
  FETCH had no Fetch Type and so no joining form; FETCH_OK, PUBLISH_OK and
  PUBLISH_BLOCKED had invented bodies; NAMESPACE_DONE carried nothing. The
  error codes were a pre-draft-17 list that mixed the session and request
  number spaces.
- A MoQ peer could abort the process with one byte: a `GroupOrder` outside
  `0x00`-`0x02` reached `@enumFromInt` in four decoders.
- `decodeSubscribe` and `decodePublish` returned a track namespace that
  pointed into their own stack frame.
- The MoQ relay tracked stream roles in a 256-entry array indexed by stream
  id, so a long-lived connection stopped being able to tell a control stream
  from a subgroup header. It also read a connection pointer the event loop
  had already freed.
- `interop/runner/matrix.sh` removed every container on the machine between
  test cases, not just its own.

- Unidirectional receive streams were never freed. A connection kept a receive
  buffer and its reassembly state for every uni stream it had ever accepted, so
  anything that puts messages on uni streams — MoQ objects, WebTransport uni
  streams — grew for the life of the connection. They are released once the
  application has been handed the stream's FIN.
- `RESET_STREAM` on a peer-initiated unidirectional stream was ignored
  completely. The sender counts the whole final size against connection flow
  control when it sends, so a reset stream permanently consumed that much of the
  connection window; enough of them stall the connection. A retransmitted FIN on
  a uni stream also counted twice against the stream limit.
- A `STREAMS_BLOCKED` frame was answered with the limit the peer had just said
  it was stuck at, which unblocks nothing. The peer is now granted the credit
  its closed streams have earned, and the current limit is resent only when the
  peer's view of it is behind ours.
- A send stream held every byte it had ever sent until it closed, so a long
  transfer held the whole transfer in memory. Acknowledged data is released as
  it goes.
- `closeConnection()` on a client session closed the connection but left the
  run loop spinning forever, so a client that finished its work never exited.
- A connection no longer holds on to the streams it has finished with. They were
  marked closed but never removed, so a long-lived connection serving many
  short-lived streams — a relay, a WebTransport session pulling byte ranges —
  grew for its whole lifetime, and every PTO walked every stream it had ever
  opened. Underneath, a stream that sent a FIN counted as unacknowledged forever,
  because the FIN is not a byte and the check compared byte offsets; it is now
  tracked from the flag on the acknowledged frame. HTTP/3's own per-stream
  bookkeeping is pruned alongside. Reported in
  [#29](https://github.com/endel/quic-zig/pull/29) — thanks @MKS2508!

  8000 sequential HTTP/3 requests on one connection: 6364 live streams at the
  end, now 6; peak server memory 18.3 MB above idle, now 2.8 MB; 3183 → 3623
  requests/s.
- Every server in `apps/` allocated from an arena, where freeing does nothing, so
  a server's memory grew for as long as the process ran no matter what the
  library released. They now use an allocator that reuses it. Clients keep the
  arena; they exit.
- PTO could push data past the peer's `MAX_STREAM_DATA`. It queued everything
  from the last acknowledged byte to the last byte the *application* had written,
  including bytes never sent, and the retransmit path is the one send path with
  no window check of its own. quic-go closed our transfer with FLOW_CONTROL_ERROR
  under the blackhole test.
- The Application-space PTO ran before the handshake was confirmed, concluded
  that 0-RTT data the peer had not yet had a chance to acknowledge was lost, and
  re-sent every early request at 1-RTT — spending the round trip 0-RTT exists to
  save. RFC 9002 §6.2.1 gives that space no timer until confirmation.
- A server that accepted a resumption ticket sent the `early_data` extension in
  EncryptedExtensions whether or not the client had offered early data.
  BoringSSL calls that an unexpected extension, so every quiche client resuming
  against us was closed with alert 110.
- Stream credit was only extended once a quarter of the initial limit had been
  consumed, so a peer whose remaining work was smaller than that batch waited
  forever for credit it would never be offered — quiche's client stalled at 1988
  of 1999 requests. The remainder is now granted once the peer has opened
  everything it was allowed.
- A `CRYPTO`, `NEW_TOKEN` or `CONNECTION_CLOSE` frame whose declared length ran
  past the end of the datagram read out of bounds — an 8-byte datagram claiming
  16383 bytes of crypto data panicked. `NEW_CONNECTION_ID` never checked its
  declared connection ID length at all. All four are reachable from the network
  before the handshake completes. Transport parameters, `STREAM`, `DATAGRAM`,
  QPACK strings and the MoQ wire layer had the same shape and are fixed too.
- QPACK decoding shared one process-wide buffer and handed out `Header` slices
  into it, so two connections decoding on different threads corrupted each
  other's headers.
- Closing a server connection leaked its HTTP/3 and WebTransport state — nine
  hash maps per connection — because nothing ever deinitialised them.
- A peer's advertised QPACK table capacity is no longer trusted: it is clamped to
  what we can hold, and the clamped value is what we announce back.

### Changed

- Per-connection memory. A connection speaking raw QUIC used to carry HTTP/3 and
  WebTransport state it never touched; those layers are now allocated only when a
  protocol needs them, and the connection table entry goes from 181,640 bytes to
  256. The HTTP/3 layer itself goes from 175,776 to 21,160 bytes, almost all of it
  QPACK: every dynamic table entry reserved a 128-byte name and a 512-byte value,
  twice per connection, so a table advertising 4 KB of capacity reserved 82 KB to
  hold it. Entries now share one capacity-sized arena.
- Entries larger than 128/512 bytes are now indexable in the QPACK dynamic
  table, which they were not before.
- `Connection` and the TLS 1.3 handshake are no longer returned by value, so
  constructing one no longer costs 185 KB and 52 KB of the caller's stack.
- The interop image's binaries are cross-compiled on the host rather than built
  inside the linux/amd64 image. On an Apple-silicon host that stage ran the
  x86_64 Zig compiler under emulation and produced a server whose ECDSA
  CertificateVerify no peer would accept. Building the image is now 7 seconds
  rather than 25-30 minutes.

Measured on an interleaved A/B over loopback against the pre-merge tree: on the
workload the reclamation is about — 8000 sequential HTTP/3 requests on one
connection — 3192 → 3652 requests/s. Single-stream bulk download is unchanged;
48 order-balanced runs a side put the two within 1% of each other, which is well
inside this benchmark's ±5% per-run spread.

### Added

- `tools/interop_local.sh` runs eleven interop cases — handshake, transfer,
  http3, chacha20, keyupdate, multiconnect, retry, v2, resumption, zerortt, ecn —
  against our own client and server, with no Docker.
- `tools/bench_local.sh` reports single-stream download throughput and
  handshake/request rate over loopback.
- `interop/runner/matrix.sh` runs the quic-interop-runner matrix against a peer
  in both directions, one case at a time, recording each verdict so an
  interrupted run resumes where it stopped.
- `interop/run_local_tests.sh` covers quic-zig against quiche directly, in both
  directions and over HTTP/3; previously quiche was only ever run against
  quic-go. Every client now runs under a watchdog, so a client that does not exit
  no longer stalls the rest of the suite.

## 0.2.0

Baseline for this changelog. See `SPEC/STATUS.md` for the state of each RFC.
