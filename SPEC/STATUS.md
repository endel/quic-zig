# QUIC Implementation Status Tracker

## RFC 9000 — QUIC: A UDP-Based Multiplexed and Secure Transport

| § | Section | Status | Notes |
|---|---------|--------|-------|
| **2** | **Streams** | | |
| 2.1 | Stream Types and Identifiers | ✅ Done | Bidi + uni, client/server initiated, proper ID bits |
| 2.2 | Sending and Receiving Data | ✅ Done | FrameSorter, SendStream, ReceiveStream. Reassembly keeps chunks sorted by offset and caps holes at 1000 per sorter; abutting pieces merge into chunks of up to 64 KiB, so unread contiguous data, reordered or not, never counts toward that cap — see [RFC9000_21.7.md](RFC9000_21.7.md). Send buffers drop acknowledged bytes and shrink back to 64 KiB after a burst — see [RFC9000_3.md](RFC9000_3.md) |
| 2.3 | Stream Prioritization | ✅ Done | RFC 9218 extensible priorities: urgency (0-7), incremental, PRIORITY_UPDATE frame |
| 2.4 | Operations on Streams | ✅ Done | Open, send, recv, close, reset |
| **3** | **Stream States** | | |
| 3.1 | Sending Stream States | ✅ Done | Ready→Send→DataSent→DataRecvd/ResetSent; our uni streams are reclaimed at Data Recvd or once RESET_STREAM is queued — see [RFC9000_3.md](RFC9000_3.md) |
| 3.2 | Receiving Stream States | ✅ Done | Recv→SizeKnown→DataRecvd→DataRead; any frame about a peer's stream opens it and every lower one; the peer's uni streams are reclaimed once their final size is known and their reader is done — see [RFC9000_3.md](RFC9000_3.md) |
| 3.3 | Permitted Frame Types | ✅ Done | Frame-in-wrong-state enforcement |
| 3.4 | Bidirectional Stream States | ✅ Done | Composite of send + recv states; reclaimed once fully acked — see [RFC9000_3.md](RFC9000_3.md) |
| 3.5 | Solicited State Transitions | ✅ Done | STOP_SENDING triggers RESET_STREAM |
| **4** | **Flow Control** | | |
| 4.1 | Data Flow Control | ✅ Done | Connection + stream level. Each receive stream's window is enforced on STREAM and RESET_STREAM (FLOW_CONTROL_ERROR), and re-granted by MAX_STREAM_DATA as data is read, peer uni streams included. The connection window bounds the sum of every stream's highest offset (final size on reset, counted once) and MAX_DATA is re-granted only as data is read or abandoned: see [RFC9000_3.md](RFC9000_3.md). The send credit left is exposed to applications as `sendCapacity` / `streamSendCapacity` |
| 4.2 | Increasing Flow Control Limits | ✅ Done | Auto-tuning window (up to 6MB) |
| 4.3 | Flow Control Performance | ✅ Done | Auto-tuning prevents stalls |
| 4.4 | Handling Stream Cancellation | ✅ Done | RESET_STREAM/STOP_SENDING, final_size validation, conn flow ctrl accounting |
| 4.5 | Stream Final Size | ✅ Done | FIN/RESET_STREAM final_size validation, FINAL_SIZE_ERROR on mismatch |
| 4.6 | Controlling Concurrency | ✅ Done | MAX_STREAMS + STREAMS_BLOCKED; blocked peers are granted accumulated credit, and the last partial batch is granted once the peer is at the limit (bidi and uni). A uni stream is counted as it is reclaimed, so a peer has no more of them held than its window; a bidi stream as both sides finish, a round trip sooner, until more than two windows and 128 of them await the peer's ACK — see [RFC9000_3.md](RFC9000_3.md) |
| **5** | **Connections** | | |
| 5.1 | Connection ID | ✅ Done | LocalCidPool + ConnectionIdPool. A client's zero-length SCID is accepted (Safari sends one); only a short header is refused as a connection's first packet |
| 5.1.1 | Issuing Connection IDs | ✅ Done | NEW_CONNECTION_ID with stateless reset tokens, up to the peer's `active_connection_id_limit` but at most half the 8-slot pool, so a rotation always fits |
| 5.1.2 | Consuming and Retiring CIDs | ✅ Done | RETIRE_CONNECTION_ID, retire_prior_to. Only held CIDs are retired; more than 2× `active_connection_id_limit` unacked retirements is CONNECTION_ID_LIMIT_ERROR. A server raises Retire Prior To itself when a connection is handed to another server (`Connection.rotateLocalCids`); the old CIDs route until the peer retires them — see [QUIC-LB.md](../QUIC-LB.md) |
| 5.2 | Matching Packets to Connections | ✅ Done | CID-based routing via ConnectionManager |
| 5.2.1 | Client Packet Handling | ✅ Done | DCID matching |
| 5.2.2 | Server Packet Handling | ✅ Done | Multi-connection demux via CID→ConnEntry HashMap. A new connection needs a ≥1200-byte datagram and a ≥8-byte DCID; past `max_connections` (or while draining) the client gets CONNECTION_REFUSED in an Initial, rate-limited |
| 5.2.3 | Simple Load Balancers | ❌ N/A | Informational; no implementation needed |
| 5.3 | Operations on Connections | ✅ Done | Open, close, send, recv |
| **6** | **Version Negotiation** | | |
| 6.1 | Sending Version Negotiation Packets | ✅ Done | Server generates VN packet, only for datagrams of ≥1200 bytes and within the shared stateless-reply rate limit |
| 6.2 | Handling Version Negotiation Packets | ✅ Done | Client validates VN, detects downgrade, closes on incompatible |
| 6.3 | Using Reserved Versions | ✅ Done | Greased 0x?a?a?a?a version in VN packets |
| **7** | **Cryptographic and Transport Handshake** | | |
| 7.1 | Example Handshake Flows | ✅ Done | Full 1-RTT handshake works |
| 7.2 | Negotiating Connection IDs | ✅ Done | Client→Server DCID swap |
| 7.3 | Authenticating Connection IDs | ✅ Done | ODCID + retry_scid validation via transport params |
| 7.4 | Transport Parameters | ✅ Done | All parameters encode/decode |
| 7.4.1 | Values of Transport Parameters for 0-RTT | ✅ Done | Session ticket stores 7 params; client restores on 0-RTT, refuses a server that took its 0-RTT and reduces one, and goes on under a higher one, also in the streams it has open. A server that has reduced one since the ticket refuses the 0-RTT: every stream then starts over as 1-RTT data under the new limits, and those past the new stream limit wait for MAX_STREAMS — see [RFC9001_4.6.md](RFC9001_4.6.md) |
| 7.4.2 | New Transport Parameters | ✅ Done | Unknown params skipped per spec |
| 7.5 | Cryptographic Message Buffering | ✅ Done | CryptoStreamManager per encryption level; CRYPTO data more than 16 KiB past what TLS has consumed is CRYPTO_BUFFER_EXCEEDED — see [RFC9000_21.7.md](RFC9000_21.7.md) |
| **8** | **Address Validation** | | |
| 8.1 | Address Validation during Connection Establishment | ✅ Done | Anti-amplification 3:1 limit |
| 8.1.1 | Token Construction | ✅ Done | AES-128-GCM encrypted tokens |
| 8.1.2 | Address Validation Using Retry Packets | ✅ Done | Retry send + client handling; always, past `retry_threshold` live connections, past `max_handshakes` half-open ones (a quarter of `max_connections` by default), or via `setRequireRetry`. A new client's first Initial must decrypt before it gets any state. One source (IPv4 address, IPv6 /64) holds at most `max_handshakes_per_source` handshakes on a proven address |
| 8.1.3 | Address Validation for Future Connections | ✅ Done | NEW_TOKEN issuance + client reuse |
| 8.1.4 | Address Validation Token Integrity | ✅ Done | AES-128-GCM + timestamp validation; a Retry token is valid only on an Initial to the SCID its Retry gave |
| 8.2 | Path Validation | ✅ Done | A new address is asked before anything else goes there, and either end moves to it only once it has answered. RFC 9000 §9.3 has a server send there at once; waiting costs a peer behind a rebound NAT about a round trip, and a forwarded packet nothing |
| 8.2.1 | Initiating Path Validation | ✅ Done | 1200 bytes where the 3x limit allows; asked again after a PTO (999 ms at least for another host), then after twice as long each time, with the same data, so that an answer to any copy will do (§13.3 has new data in each). Not done: a second, full-size challenge after one that the limit kept small |
| 8.2.2 | Path Validation Responses | ✅ Done | Echoed the way the challenge came, in 1200 bytes where the 3x limit allows. On the path in use it goes past the congestion window, like receiver credit, by at most two datagrams |
| 8.2.3 | Successful Path Validation | ✅ Done | Validates the path the challenge went by, whichever way the answer comes |
| 8.2.4 | Failed Path Validation | ✅ Done | Given up after 3 times the PTO, or 999 ms where that is longer. The connection is still where it was |
| **9** | **Connection Migration** | | |
| 9.1 | Probing a New Path | ✅ Done | A peer's probe is answered, and its path asked, from there; nothing else moves. Of its own our client probes only a server's preferred address |
| 9.2 | Initiating Connection Migration | ✅ Done | The client sends from its new address after `initiateClientMigration` |
| 9.3 | Responding to Connection Migration | ✅ Done | The server follows the highest-numbered non-probing packet, once its address has answered (see 8.2). What was in flight to the old one is then sent again at once |
| 9.3.1 | Peer Address Spoofing | ✅ Done | Path validation + amplification limits prevent spoofed address attacks |
| 9.3.2 | On-Path Address Spoofing | ✅ Done | Path validation detects on-path spoofing per spec |
| 9.3.3 | Off-Path Packet Forwarding | ✅ Done | The address that forwards has to answer for itself, and the client is asked where it was too: what it sends from there calls the move off |
| 9.4 | Loss Detection and Congestion Control | ✅ Done | CC/RTT/MTU/ECN reset on IP change, the preferred address's included, not for another port; the peer's max_ack_delay is kept. Probes of another path aren't recorded, and their ACKs find nothing lost |
| 9.5 | Privacy Implications of Connection Migration | ✅ Done | Each path asked has a CID of its own, while the peer has given us one to spare; those of paths left behind are retired |
| 9.6 | Server's Preferred Address | ✅ Done | PreferredAddress struct, encode/decode, client migration |
| 9.6.1 | Communicating a Preferred Address | ✅ Done | Sent in the transport parameters (`ConnectionConfig.preferred_address`), with a connection ID and a stateless reset token of each connection's own |
| 9.6.2 | Migration to a Preferred Address | ✅ Done | The client asks it once the handshake is confirmed, from the same socket, in the family in use if it has one there, and goes once it has answered. Not from a server that sent `disable_active_migration`, which §18.2 would allow, nor from a shared `ClientSocket` |
| 9.6.3 | Interaction of Client Migration and Preferred Address | ✅ Done | A client that comes to the preferred address from elsewhere is followed as in 9.3. Our client asks for the preferred address alone: moving itself meanwhile, it doesn't also ask for the original one from its new address |
| 9.7 | Use of IPv6 Flow Label and Migration | ❌ N/A | Not applicable (IPv6 flow label is OS-level) |
| **10** | **Connection Termination** | | |
| 10.1 | Idle Timeout | ✅ Done | Negotiated min(local, peer), 30s default, or 3×PTO where that is longer, which stops at 3 minutes (RFC 9002 §6.2.1). Restarted by a packet received, or by the first ack-eliciting packet sent after one, never by later sends. A handshake not done 10 s after its first packet closes the connection the same way (`handshake_timeout`) |
| 10.1.1 | Liveness Testing | ✅ Done | PING frames |
| 10.1.2 | Deferring Idle Timeout | ✅ Done | Keep-alive PINGs; see 10.1 for what restarts the timer |
| 10.2 | Immediate Close | ✅ Done | CONNECTION_CLOSE frame |
| 10.2.1 | Closing Connection State | ✅ Done | Resends CONNECTION_CLOSE on the 1st, 2nd, 4th, 8th… packet received, not on every one; 3×PTO drain, 3 minutes at most. A handshake that never finished keeps its own deadline there, and `stop()` waits 3 s at most |
| 10.2.2 | Draining Connection State | ✅ Done | Proper draining state after close. What follows the CONNECTION_CLOSE in its packet is still read, and can't reopen the connection |
| 10.2.3 | Immediate Close during Handshake | ✅ Done | Can close at any handshake stage. An application's close leaves Initial and Handshake packets as a transport CONNECTION_CLOSE with APPLICATION_ERROR, and as itself (0x1d, the application's code) only in 1-RTT. Both go in one datagram: a server that is done has no Handshake keys left |
| 10.3 | Stateless Reset | ✅ Done | HMAC-SHA256 tokens, generation, detection |
| 10.3.1 | Detecting a Stateless Reset | ✅ Done | Undecryptable short header checked against peer tokens → draining; server indexes tokens for resets with a random DCID |
| 10.3.2 | Calculating a Stateless Reset Token | ✅ Done | Deterministic HMAC-SHA256 |
| 10.3.3 | Looping | ✅ Done | Response always smaller than the trigger, never sent for triggers under 43 bytes, and rate-limited server-wide with VN and CONNECTION_REFUSED |
| **11** | **Error Handling** | | |
| 11.1 | Connection Errors | ✅ Done | CONNECTION_CLOSE with transport error codes |
| 11.2 | Stream Errors | ✅ Done | RESET_STREAM + STOP_SENDING |
| **12** | **Packets and Frames** | | |
| 12.1 | Protected Packets | ✅ Done | AEAD + header protection |
| 12.2 | Coalescing Packets | ✅ Done | Multiple packets per UDP datagram |
| 12.3 | Packet Numbers | ✅ Done | Per-space, monotonic, varint encoded. The application space skips a packet number at doubling intervals (§21.4); an ACK naming a skipped or never-sent number is PROTOCOL_VIOLATION |
| 12.4 | Frames and Frame Types | ✅ Done | All 24 frame types |
| 12.5 | Frames and Number Spaces | ✅ Done | Frame-in-wrong-space enforcement |
| **13** | **Packetization and Reliability** | | |
| 13.1 | Packet Processing | ✅ Done | Decrypt→parse→process pipeline |
| 13.2 | Generating Acknowledgments | ✅ Done | ACK generation with delay. A 1-RTT ACK not yet due rides behind other frames and never goes alone; Initial and Handshake packets are acknowledged at once |
| 13.2.1 | Sending ACK Frames | ✅ Done | max_ack_delay honored: the alarm is set 1 ms short of it, so a timer firing late still lands within what we advertise (§18.2). 25 ms unless `ConnectionConfig.max_ack_delay` says otherwise. A packet out of order or past a gap is acknowledged at once |
| 13.2.2 | Acknowledgment Frequency | ✅ Done | Ack-elicit threshold = 2. `ConnectionConfig.ack_bytes_threshold` (off by default) also requires that many ack-eliciting payload bytes: small packets wait for data to ride on or for the alarm, full-size ones are still acknowledged every two, as the RFC 5681 rule this SHOULD cites counts full-sized segments. Once half of it is owed, about a full packet, the alarm uses 25 ms rather than a longer max_ack_delay, so a bulk sender's window isn't held. An ACK_FREQUENCY frame replaces it |
| 13.2.3 | Managing ACK Ranges | ✅ Done | RangeSet with descending order, capped at 64 ranges per space (oldest dropped; their gaps then read as duplicates) |
| 13.2.4 | Limiting Ranges by Tracking ACK Frames | ✅ Done | ACK-of-ACK pruning via largest_acked in ack-eliciting SentPackets. ACK-only packets aren't recorded, so pruning waits for the peer to acknowledge an ack-eliciting one; received ranges are capped at 64 |
| 13.2.5 | Measuring and Reporting Host Delay | ✅ Done | ACK delay field |
| 13.2.6 | ACK Frames and Packet Protection | ✅ Done | ACKs at correct encryption level |
| 13.2.7 | PADDING Frames Consume Congestion Window | ✅ Done | Counted as in-flight bytes |
| 13.3 | Retransmission of Information | ✅ Done | STREAM, CRYPTO and HANDSHAKE_DONE are resent from the lost packet's record, and so are control frames: credit (MAX_*) at its current value, BLOCKED only while still blocked, RESET_STREAM rebuilt from the record, STOP_SENDING until the stream's final size is known, NEW_CONNECTION_ID while the CID is live, a fresh NEW_TOKEN if the address is validated, ACK_FREQUENCY again with the next sequence number. PING and PATH_* are not resent — see [RFC9000_3.md](RFC9000_3.md) |
| 13.4 | Explicit Congestion Notification | ✅ Done | IP-level ECT(0) marking + reading via recvmsg |
| 13.4.1 | Reporting ECN Counts | ✅ Done | ACK_ECN frames with counters |
| 13.4.2 | ECN Validation | ✅ Done | Full validation state machine (ecn.zig) |
| **14** | **Datagram Size** | | |
| 14.1 | Initial Datagram Size | ✅ Done | 1200 byte minimum for Initial; a server opens no connection from a smaller datagram |
| 14.2 | Path Maximum Transmission Unit | ✅ Done | PMTUD binary search |
| 14.2.1 | Handling of ICMP Messages by PMTUD | ❌ N/A | Requires IP_RECVERR (Linux) / raw sockets; DPLPMTUD used instead |
| 14.3 | DPLPMTUD | ✅ Done | Full state machine in mtu.zig |
| 14.3.1 | DPLPMTUD and Initial Connectivity | ✅ Done | Starts at 1200 base |
| 14.3.2 | Validating Network Path with DPLPMTUD | ✅ Done | Probe-based validation |
| 14.3.3 | Handling of ICMP Messages by DPLPMTUD | ❌ N/A | Requires IP_RECVERR (Linux) / raw sockets; probe-based discovery used |
| 14.4 | Sending QUIC PMTU Probes | ✅ Done | PING + PADDING probes |
| 14.4.1 | PMTU Probes Containing Source Connection ID | ❌ N/A | Optional ("could"); long header keys discarded post-handshake |
| **15** | **Versions** | ✅ Done | Version 1 (0x00000001) + Version 2 (0x6b3343cf) supported |
| **16** | **Variable-Length Integer Encoding** | ✅ Done | 1/2/4/8 byte varint |
| **17** | **Packet Formats** | | |
| 17.1 | Packet Number Encoding and Decoding | ✅ Done | Truncated PN with window decoding |
| 17.2 | Long Header Packets | ✅ Done | Version, DCID, SCID fields |
| 17.2.1 | Version Negotiation Packet | ✅ Done | Parsing + generation |
| 17.2.2 | Initial Packet | ✅ Done | Token field, 1200 byte padding |
| 17.2.3 | 0-RTT | ✅ Done | Packet parsing, decryption, and sending |
| 17.2.4 | Handshake Packet | ✅ Done | Full support |
| 17.2.5 | Retry Packet | ✅ Done | Integrity tag + token, which a client echoes up to 1000 bytes long |
| 17.3 | Short Header Packets | ✅ Done | 1-RTT with key phase + spin bit |
| 17.3.1 | 1-RTT Packet | ✅ Done | Full support |
| 17.4 | Latency Spin Bit | ✅ Done | Tracked in header |
| **18** | **Transport Parameter Encoding** | | |
| 18.1 | Reserved Transport Parameters | ✅ Done | Greasing with 31*N+27 IDs; unknown params skipped on decode |
| 18.2 | Transport Parameter Definitions | ✅ Done | All 17 standard params |
| **19** | **Frame Types and Formats** | | |
| 19.1 | PADDING (0x00) | ✅ Done | |
| 19.2 | PING (0x01) | ✅ Done | |
| 19.3 | ACK (0x02-0x03) | ✅ Done | Including ECN variant |
| 19.3.1 | ACK Ranges | ✅ Done | Varint-encoded gap+ack ranges; one reaching below packet number 0 is FRAME_ENCODING_ERROR |
| 19.3.2 | ECN Counts | ✅ Done | Three counters in ACK_ECN |
| 19.4 | RESET_STREAM (0x04) | ✅ Done | Final size is the bytes sent, not written; uni streams included |
| 19.5 | STOP_SENDING (0x05) | ✅ Done | Uni streams included; one naming a stream we reclaimed is ignored, not a STREAM_STATE_ERROR |
| 19.6 | CRYPTO (0x06) | ✅ Done | |
| 19.7 | NEW_TOKEN (0x07) | ✅ Done | |
| 19.8 | STREAM (0x08-0x0f) | ✅ Done | All flag combinations |
| 19.9 | MAX_DATA (0x10) | ✅ Done | |
| 19.10 | MAX_STREAM_DATA (0x11) | ✅ Done | |
| 19.11 | MAX_STREAMS (0x12-0x13) | ✅ Done | Bidi + uni |
| 19.12 | DATA_BLOCKED (0x14) | ✅ Done | |
| 19.13 | STREAM_DATA_BLOCKED (0x15) | ✅ Done | Uni streams included |
| 19.14 | STREAMS_BLOCKED (0x16-0x17) | ✅ Done | Bidi + uni |
| 19.15 | NEW_CONNECTION_ID (0x18) | ✅ Done | From a peer that uses no connection ID a PROTOCOL_VIOLATION, as its preferred_address is a TRANSPORT_PARAMETER_ERROR (§18.2) |
| 19.16 | RETIRE_CONNECTION_ID (0x19) | ✅ Done | One for a CID the peer was not sent yet, or the one its packet came on, is PROTOCOL_VIOLATION |
| 19.17 | PATH_CHALLENGE (0x1a) | ✅ Done | |
| 19.18 | PATH_RESPONSE (0x1b) | ✅ Done | |
| 19.19 | CONNECTION_CLOSE (0x1c-0x1d) | ✅ Done | Transport + application variants |
| 19.20 | HANDSHAKE_DONE (0x1e) | ✅ Done | |
| 19.21 | Extension Frames | ✅ Done | DATAGRAM 0x30/0x31 (RFC 9221) |
| **20** | **Error Codes** | | |
| 20.1 | Transport Error Codes | ✅ Done | All standard codes |
| 20.2 | Application Protocol Error Codes | ✅ Done | Passed through CONNECTION_CLOSE |

### Summary — RFC 9000

| Status | Count | Percentage |
|--------|-------|------------|
| ✅ Done | 128 | 100% |
| ⚠️ Partial | 0 | 0% |
| ❌ Missing | 0 | 0% |
| ❌ N/A | 5 | — |

### Remaining Work — RFC 9000

| Priority | Section | Item | Effort |
|----------|---------|------|--------|
| ~~P3~~ | ~~§2.3~~ | ~~Stream Prioritization (RFC 9218)~~ | ~~Done~~ |
| ~~P2~~ | ~~§5.2.2~~ | ~~Multi-connection server (CID-based demux)~~ | ~~Done~~ |
| ~~P2~~ | ~~§6.2-6.3~~ | ~~Compatible Version Negotiation (RFC 9368/9369)~~ | ~~Done~~ |
| ~~P3~~ | ~~§7.4.1~~ | ~~0-RTT transport parameter remember/restore~~ | ~~Done~~ |
| ~~P2~~ | ~~§9.6~~ | ~~Server's Preferred Address~~ | ~~Done~~ |
| ~~P3~~ | ~~§10.3.3~~ | ~~Stateless Reset loop detection~~ | ~~Done~~ |
| ~~P2~~ | ~~§13.4~~ | ~~ECN IP-level marking + full validation~~ | ~~Done~~ |
| ~~P3~~ | ~~§13.2.4~~ | ~~ACK range pruning via ACK-of-ACK tracking~~ | ~~Done~~ |
| ~~P3~~ | ~~§14.2.1/14.3.3~~ | ~~ICMP message handling for PMTUD~~ | ~~N/A (requires raw sockets; DPLPMTUD used)~~ |
| ~~P3~~ | ~~§14.4.1~~ | ~~PMTU probes with SCID~~ | ~~N/A (optional, keys discarded)~~ |
| ~~P3~~ | ~~§17.2.3~~ | ~~0-RTT data sending~~ | ~~Done~~ |
| ~~P3~~ | ~~§18.1~~ | ~~Transport parameter greasing~~ | ~~Done~~ |

---

## RFC 9001 — Using TLS to Secure QUIC

| § | Section | Status | Notes |
|---|---------|--------|-------|
| 2 | Notational Conventions | ✅ N/A | |
| 3 | Protocol Overview | ✅ Done | TLS 1.3 integrated via tls13.zig |
| 4 | Carrying TLS Messages | | |
| 4.1 | Interface to TLS | ✅ Done | Action-based step() pattern. HelloRetryRequest both ways (X25519, P-256): the server asks for a share it can use, the client answers one; `TlsConfig.key_share_groups` sets the client's first shares, X25519 alone by default. The P-256 key pair is made only for a ClientHello that carries its share |
| 4.2 | TLS Version | ✅ Done | TLS 1.3 only |
| 4.3 | ClientHello Size | ✅ Done | Initial packet padded to 1200 bytes (RFC 9001 requires packet padding, not CH padding) |
| 4.4 | Peer Authentication | ✅ Done | Chain validation, hostname verify, trust anchors via `ClientConfig.ca`; asks for client certificates per SNI entry (`ClientAuth`: required or optional, CA bundle, no tickets while it applies) and presents one as a client. The client verifies ECDSA P-256 and P-384, Ed25519 and RSA-PSS. The server signs with ECDSA P-256, Ed25519 or RSA-PSS, picking the scheme (and, among certificates for the same name, the certificate) from the client's `signature_algorithms`; `handshake_failure` when nothing fits. See [RFC5280_CHAIN_VALIDATION.md](RFC5280_CHAIN_VALIDATION.md) for what is still not checked |
| 4.5 | Session Resumption | ✅ Done | PSK/tickets, binder, NewSessionTicket. A ticket resumes for 7 days, under the server name and QUIC version it was given for; one that the server declines, as after a restart, costs a full handshake. A client offers one only where the certificate check behind it holds as well — see [RFC9001_4.6.md](RFC9001_4.6.md) |
| 4.6 | 0-RTT | ✅ Done | Off at both ends unless `enable_early_data`. Early key install, 0-RTT packing; `early_data` answered in EncryptedExtensions only when the ClientHello offered it (RFC 8446 §4.2.10). A server's handler hears 0-RTT data once the client's Finished is in, on native QUIC as on HTTP/3: until then it may be a replay (§9.2). A server takes it only as it is sent, and both ends only in the ticket's cipher suite and protocol — see [RFC9001_4.6.md](RFC9001_4.6.md) |
| 4.7 | Cryptographic Message Buffering | ✅ Done | CryptoStreamManager |
| 4.8 | TLS Errors | ✅ Done | Maps HandshakeError to CRYPTO_ERROR (0x100 + TLS alert) with CONNECTION_CLOSE |
| 4.9 | Discarding Unused Keys | ✅ Done | Initial/Handshake keys cleared post-handshake |
| 5 | Packet Protection | | |
| 5.1 | Packet Protection Keys | ✅ Done | HKDF-SHA256 derivation |
| 5.2 | Initial Secrets | ✅ Done | Per RFC 9001 §5.2 salt |
| 5.3 | AEAD Usage | ✅ Done | AES-128-GCM and ChaCha20-Poly1305, nonce = IV XOR pn. The server takes AES-128-GCM when AES is in hardware unless the client lists ChaCha20 first. No AES-256-GCM-SHA384 (`TODO.md` I4) |
| 5.4 | Header Protection | ✅ Done | AES-128-ECB 5-byte mask |
| 5.4.1 | Header Protection Application | ✅ Done | |
| 5.4.2 | Header Protection Sample | ✅ Done | |
| 5.5 | Receiving Protected Packets | ✅ Done | |
| 5.6 | Use of 0-RTT Keys | ✅ Done | Early key install + 0-RTT packing |
| 5.7 | Receiving Out-of-Order Protected Packets | ✅ Done | Packet number window. A server holds the client's 1-RTT packets until its handshake completes, and sends 0.5-RTT data once it has 1-RTT keys, under the client's transport parameters from the ClientHello: ACK (of 0-RTT only), CRYPTO and STREAM frames. Control frames, PINGs and PMTU probes wait for the handshake, since a 1-RTT PING draws a 1-RTT ACK instead of the Handshake one the server needs. HTTP/3's SETTINGS go out this way |
| 5.8 | Retry Packet Integrity | ✅ Done | AES-128-GCM tag verification |
| 6 | Key Update | ✅ Done | 3-generation keys, phase bit |
| 6.1 | Initiating a Key Update | ✅ Done | Halfway to the limit of 6.6, and only once a packet sent with the current keys is acknowledged; old read keys kept until a packet opens with the new ones |
| 6.2 | Responding to a Key Update | ✅ Done | A packet opened with the next keys rolls ours, send keys included |
| 6.3 | Timing of Receive Key Generation | ✅ Done | Next keys pre-generated |
| 6.4 | Send Key Update | ✅ Done | |
| 6.5 | Receiving with Different Keys | ✅ Done | The other phase is the previous keys below the lowest packet number opened with the current ones, the next above it; previous keys go 3×PTO after that first packet. Choosing by time alone dropped a peer's second update for good |
| 6.6 | Limits on AEAD Usage | ✅ Done | Every packet counts, by its number: 2^23 for one set of AES-128-GCM keys, no limit for ChaCha20-Poly1305. An end with only ACKs to send asks for the acknowledgment an update needs with a PING. Keys that can't be changed in time end the connection with AEAD_LIMIT_REACHED, and so do 2^52 packets (2^36 for ChaCha20-Poly1305) that fail to open |
| 6.7 | Key Update Error Code | ✅ Done | KEY_UPDATE_ERROR for a second update that comes before we sent anything with the keys of the first |
| 7 | Security of Initial Messages | ✅ Done | Known keys, anti-amplification |
| 8 | Handshake Done | ✅ Done | Server sends HANDSHAKE_DONE |
| 8.1 | Protocol Negotiation | ✅ Done | Both ends close with `no_application_protocol` (0x178) when ALPN agrees on nothing, also when the peer leaves it out. An empty `alpn` on both leaves it out |
| 9 | Key Derivation Changes | ✅ Done | Follows RFC 8446 key schedule |
| A | Sample Initial Packet | ✅ Done | Test vectors pass |
| B | Change Log | ✅ N/A | |

### Summary — RFC 9001

| Status | Count |
|--------|-------|
| ✅ Done | 34 |
| ⚠️ Partial | 0 |
| ❌ Missing | 0 |

### Remaining Work — RFC 9001

| Priority | Section | Item | Effort |
|----------|---------|------|--------|
| ~~P3~~ | ~~§4.3~~ | ~~ClientHello padding~~ | ~~Done (packet-level padding is compliant)~~ |
| ~~P3~~ | ~~§4.8~~ | ~~Comprehensive TLS error mapping~~ | ~~Done~~ |

---

## RFC 9002 — QUIC Loss Detection and Congestion Control

| § | Section | Status | Notes |
|---|---------|--------|-------|
| 4 | Generating Acknowledgments | ✅ Done | Ack-eliciting threshold, delay |
| 5 | Estimating the Round-Trip Time | | |
| 5.1 | Generating RTT Samples | ✅ Done | Latest RTT from ACK, when the largest acknowledged is ack-eliciting |
| 5.2 | Estimating min_rtt | ✅ Done | Lifetime minimum |
| 5.3 | Estimating smoothed_rtt and rttvar | ✅ Done | EWMA + mean deviation. The ACK delay comes off a sample that is at least min_rtt plus it, the boundary included |
| 6 | Loss Detection | | |
| 6.1 | Acknowledgment-Based Detection | ✅ Done | Packet + time thresholds. Packets not in flight get no record: nothing would ever release one |
| 6.1.1 | Packet Threshold | ✅ Done | kPacketThreshold = 3 |
| 6.1.2 | Time Threshold | ✅ Done | 9/8 × max(srtt, latest_rtt) |
| 6.2 | Probe Timeout | | |
| 6.2.1 | Computing PTO | ✅ Done | srtt + max(4×rttvar, 1ms) + ack_delay, 60 s at most with or without backoff, since the peer's timing sets it; no Application-space timer before handshake confirmation |
| 6.2.2 | Handshakes and New Paths | ✅ Done | No ack_delay for Initial/Handshake. The client's anti-deadlock probe (6.2.2.1) is the handshake-space PTO, armed with nothing in flight and backed off like any other |
| 6.2.3 | Speeding Up Handshake Completion | ✅ Done | |
| 6.2.4 | Sending Probe Packets | ✅ Done | PTO probes prefer data retransmit; CRYPTO data is resent only while a packet carrying it is in flight, else the probe is a PING. Probes bypass the congestion window. Past the record limit (the largest window so far in full-size packets, plus 1024) nothing else ack-eliciting goes out, and a probe is a bare PING that keeps no record. With only control frames in flight (a lost MAX_STREAM_DATA and nothing behind it) the probe is a PING too: an ACK-only one would never have the loss declared |
| 6.3 | Handling Retry Packets | ✅ Done | Reset RTT + congestion state |
| 6.4 | Discarding Keys and Packet State | ✅ Done | Clear PN space on key discard |
| 7 | Congestion Control | | |
| 7.1 | Explicit Congestion Notification | ✅ Done | IP-level ECT(0) marking + CE→congestion response |
| 7.2 | Initial and Minimum Congestion Window | ✅ Done | 14720 bytes initial, 2×MSS min, 10000×MSS max |
| 7.3 | Slow Start | ✅ Done | Exponential growth |
| 7.3.1 | Recovery | ✅ Done | Single reduction per RTT |
| 7.3.2 | Congestion Avoidance | ✅ Done | Linear growth |
| 7.4 | Ignoring Loss of Undecryptable Packets | ✅ Done | PMTU probes excluded |
| 7.5 | Probe Timeout | ✅ Done | PTO sends don't reduce window |
| 7.6 | Persistent Congestion | ✅ Done | 3×PTO threshold, reset to 2×MSS |
| 7.7 | Pacing | ✅ Done | Token bucket, 1.25× cwnd; burst of 10 packets or 2 ms at the pacing rate, whichever is more (quic-go's rule) |
| 7.8 | Under-utilizing the Congestion Window | ✅ Done | An ACK grows the window only while it is in use: within three packets of full, or past half in slow start (Chromium and quic-go's rule), so a sender waiting on its pacer still counts |
| B | NewReno Pseudocode | ✅ Done | Matches appendix B |
| - | CUBIC (RFC 8312) | ✅ Done | Default CC algorithm, fast convergence |

### Summary — RFC 9002

| Status | Count |
|--------|-------|
| ✅ Done | 24 |
| ⚠️ Partial | 0 |
| ❌ Missing | 0 |

### Remaining Work — RFC 9002

| Priority | Section | Item | Effort |
|----------|---------|------|--------|
| ~~P2~~ | ~~§7.1~~ | ~~ECN IP-level marking + CE response~~ | ~~Done~~ |
| ~~P3~~ | ~~§7.8~~ | ~~Application-limited cwnd tracking~~ | ~~Done~~ |
| P2 | §6.2.1 | Bursty loss (~9%, Gilbert-Elliott, both directions) can outlast the connection. Once a sender is down to PTO probes, each round is two probes and one ACK, so a burst that spans them fails the round and doubles the next wait; about nine failed rounds put the next probe past the 30 s idle timeout. The backoff is the RFC's MUST, so avoiding this is a policy choice (a backoff ceiling well under the idle timeout, or an idle timeout that grows with the backoff). Reproduced on a virtual clock by `src/quic/lossy_link_test.zig` | M |

---

## RFC 9114 — HTTP/3

| § | Section | Status | Notes |
|---|---------|--------|-------|
| 2 | HTTP/3 Protocol Overview | ✅ Done | |
| 3 | Connection Setup and Management | | |
| 3.1 | Discovering an HTTP/3 Endpoint | ❌ N/A | Alt-Svc is application-level |
| 3.2 | Connection Establishment | ✅ Done | ALPN "h3" |
| 3.3 | Connection Reuse | ❌ Missing | Single connection per session |
| 4 | Expressing HTTP Semantics | | |
| 4.1 | HTTP Message Framing | ✅ Done | HEADERS + DATA frames |
| 4.2 | Request Cancellation | ✅ Done | cancelRequest/rejectRequest, RESET_STREAM+STOP_SENDING emission, request_cancelled event |
| 4.3 | Malformed Requests and Responses | ✅ Done | Pseudo-header validation, lowercase check, te header, CONNECT/extended CONNECT rules |
| 4.4 | The CONNECT Method | ✅ Done | Extended CONNECT (RFC 9220) for WT |
| 4.5 | HTTP Upgrade | ❌ N/A | Not applicable to H3 |
| 4.6 | Server Push | ❌ N/A | Deprecated — Chrome removed support (RFC 9218 prioritization replaces it) |
| 5 | Connection Closure | | |
| 5.1 | Idle Connections | ✅ Done | Via QUIC idle timeout |
| 5.2 | Connection Shutdown | ✅ Done | Two-phase GOAWAY, stream rejection, drain detection, shutdown_complete event. `event_loop.Server.drain()` runs it server-wide — see [RFC9114_HTTP3.md](RFC9114_HTTP3.md) |
| 5.3 | Immediate Closure | ✅ Done | H3 error codes in CONNECTION_CLOSE |
| 6 | Stream Mapping and Usage | | |
| 6.1 | Bidirectional Streams | ✅ Done | Request/response streams |
| 6.2 | Unidirectional Streams | ✅ Done | Control + QPACK encoder/decoder |
| 6.2.1 | Control Streams | ✅ Done | SETTINGS sent on open; a server opens it as 0.5-RTT data, with its handshake flight |
| 6.2.2 | Push Streams | ❌ N/A | Deprecated with Server Push |
| 7 | HTTP Framing Layer | | |
| 7.1 | Frame Layout | ✅ Done | Varint type + length. DATA is streamed as it arrives, unknown frames skipped as they arrive, HEADERS and control frames capped — nothing is buffered whole on a peer's say-so |
| 7.2 | Frame Definitions | | |
| 7.2.1 | DATA (0x00) | ✅ Done | |
| 7.2.2 | HEADERS (0x01) | ✅ Done | |
| 7.2.3 | CANCEL_PUSH (0x03) | ❌ N/A | Deprecated with Server Push |
| 7.2.4 | SETTINGS (0x04) | ✅ Done | |
| 7.2.5 | PUSH_PROMISE (0x05) | ❌ N/A | Deprecated with Server Push |
| 7.2.6 | GOAWAY (0x07) | ✅ Done | Parsed and generated |
| 7.2.7 | MAX_PUSH_ID (0x0d) | ❌ N/A | Deprecated with Server Push |
| 7.2.8 | Reserved Frame Types | ✅ Done | HTTP/2 types rejected |
| 8 | Error Handling | ✅ Done | All 17 error codes; frame errors, critical stream closure, SETTINGS order, frame-unexpected checks |
| 9 | Extensions to HTTP/3 | ✅ Done | DATAGRAM + WT settings |
| 10 | Security Considerations | ✅ N/A | Informational |

### Summary — RFC 9114

| Status | Count |
|--------|-------|
| ✅ Done | 22 |
| ⚠️ Partial | 0 |
| ❌ Missing | 0 |
| ❌ N/A | 8 |

Server Push (§4.6, §6.2.2, §7.2.3, §7.2.5, §7.2.7) is intentionally not implemented.
It is deprecated in practice — Chrome removed support, and RFC 9218 Extensible
Prioritization replaces its use cases.

---

## RFC 9204 — QPACK: Field Compression for HTTP/3

| § | Section | Status | Notes |
|---|---------|--------|-------|
| 2 | Compression Overview | ✅ Done | Static table encoding/decoding |
| 3 | Reference Tables | | |
| 3.1 | Static Table | ✅ Done | 99-entry table per RFC 9204 Appendix A |
| 3.2 | Dynamic Table | ✅ Done | FIFO ring buffer, insert/evict/lookup |
| 3.2.1 | Dynamic Table Size | ✅ Done | name.len + value.len + 32 per entry |
| 3.2.2 | Dynamic Table Capacity | ✅ Done | Set via SETTINGS, eviction on overflow |
| 3.2.3 | Absolute and Relative Indices | ✅ Done | Absolute, relative, post-base indexing |
| 4 | Wire Format | | |
| 4.1 | Encoder Instructions | ✅ Done | Decoded (insert with name ref, literal name, duplicate, set capacity); the static-only encoder emits none |
| 4.2 | Decoder Instructions | ✅ Done | Header ack, stream cancellation, insert count increment |
| 4.3 | Encoder Stream | ✅ Done | Opened; nothing sent (static-only encoder) |
| 4.4 | Decoder Stream | ✅ Done | Sends header ack after decoding |
| 4.5 | Field Line Representations | ✅ Done | Decoder: all. Encoder: static indexed, static name ref, literal |
| 5 | Configuration | ✅ Done | QPACK_MAX_TABLE_CAPACITY=4096 advertised |

### Summary — RFC 9204

| Status | Count |
|--------|-------|
| ✅ Done | 11 |
| ⚠️ Partial | 0 |
| ❌ Missing | 0 |

### Remaining Work — RFC 9204

No remaining work — all sections implemented. Optional improvements:
- A dynamic-table encoder (the encoder is static-only: see
  [RFC9204_QPACK.md](RFC9204_QPACK.md#caveats--known-limitations))
- Huffman encoding in the encoder (currently plain only)
- Stream blocking support (qpack_blocked_streams > 0)

**Huffman table history (Apr 2026):** the RFC 7541 Appendix B table in
`src/h3/huffman.zig` was originally incorrect for ~130 symbols (22-31,
127, 128-256 including EOS). Zig↔Zig interop was unaffected because the
table was self-consistent; cross-impl interop silently corrupted any
Huffman-encoded header value containing bytes ≥128 or a handful of
control characters. Surfaced while writing RFC 9114 adversarial tests,
fixed by transcribing Appendix B. Regression tests: per-byte round-trip
(`encode+decode every byte 0..255 round-trips`) and a quic-go
cross-impl byte-exact UTF-8 header check.

---

## RFC 9297 — HTTP Datagrams and the Capsule Protocol

| § | Section | Status | Notes |
|---|---------|--------|-------|
| 2 | HTTP Datagram Negotiation | ✅ Done | H3_DATAGRAM setting (0x33) |
| 3 | HTTP Datagrams | ✅ Done | QUIC DATAGRAM frames 0x30/0x31 |
| 4 | Capsule Protocol | ✅ Done | `h3/capsule.zig`: TLV codec, DATAGRAM type (0x00), reserved type check, iterator |
| 5 | The CONNECT Method | ✅ Done | Extended CONNECT support |

### Summary — RFC 9297

| Status | Count |
|--------|-------|
| ✅ Done | 4 |

---

## RFC 9221 — QUIC Datagrams

| § | Section | Status | Notes |
|---|---------|--------|-------|
| 3 | Transport Parameter | ✅ Done | max_datagram_frame_size |
| 4 | Datagram Frame Types | ✅ Done | 0x30 (no length) + 0x31 (with length) |
| 5 | Behavior and Usage | ✅ Done | Sent and taken by what each side advertised for itself. Received ones go to `onDatagram` as their packet is read; `DatagramQueue` holds 32 for whoever polls, and for what comes before the handshake is done or its WebTransport session accepted. `sendDatagram` refuses what no packet of the path holds (`maxDatagramPayloadSize`); queued ones expire after max(1.25 × min RTT, 20 ms) unless the application sets an age. Packed after STREAM frames, or before them with `datagrams_before_streams` |

### Summary — RFC 9221: ✅ Complete

---

## WebTransport (draft-ietf-webtrans-http3)

| § | Section | Status | Notes |
|---|---------|--------|-------|
| — | Extended CONNECT handshake | ✅ Done | RFC 9220. The client sends `webtransport-h3` to a server offering only draft-15 on, otherwise `webtransport`; see DRAFT_IETF_WEBTRANS_HTTP3_13.md |
| — | WT SETTINGS negotiation | ✅ Done | ENABLE_WEBTRANSPORT + WT_MAX_SESSIONS, under both the pre-draft-13 and draft-13 (0x14e9cd29) codepoints |
| — | Bidi streams (0x41 prefix) | ✅ Done | Type prefix + session ID |
| — | Uni streams (0x54 prefix) | ✅ Done | Type prefix + session ID |
| — | Datagram demux | ✅ Done | quarter_stream_id routing |
| — | Session management | ✅ Done | WebTransportConnection |
| — | Multiple sessions | ✅ Done | Up to 4 sessions; the server's advertised limit holds on both sides |
| — | CLOSE_WEBTRANSPORT_SESSION (0x2843) | ✅ Done | Capsule send/receive, error code + reason (up to 1024 bytes) |
| — | DRAIN_WEBTRANSPORT_SESSION (0x78ae) | ✅ Done | Graceful shutdown capsule, session_draining event |
| — | WEBTRANSPORT_SESSION_GONE (0x170d7b68) | ✅ Done | Streams reset with this code on session close |
| — | WEBTRANSPORT_BUFFERED_STREAM_REJECTED (0x3994bd84) | ✅ Done | Resets a stream past the 16 that may wait for their session. Datagrams past 32 are dropped |
| — | Stream error code remapping | ✅ Done | appErrorCodeToH3() maps 32-bit codes to H3 range, resetStream() API |
| — | H3_ID_ERROR validation | ✅ Done | Invalid session IDs (not client-initiated bidi) close connection |
| — | H3_MESSAGE_ERROR post-close | ✅ Done | Bytes after a received WT_CLOSE_SESSION, a truncated or malformed capsule, or a close reason past 1024 bytes or not UTF-8, reset the CONNECT stream. Unknown capsule types are dropped |
| — | Session termination by the CONNECT stream (§6) | ✅ Done | A bare FIN is a close with code 0 and is answered with a FIN; a RESET_STREAM or STOP_SENDING ends the session as `abrupt`. Reasons sent are cut at a UTF-8 boundary; nothing but the capsule and FIN follows our close. A terminated session takes no new stream or datagram (`error.SessionGone`), and all its streams are reset, a FIN already sent included. A connection's end reports each session once, by its id. `SPEC/DRAFT_IETF_WEBTRANS_HTTP3_13.md` |
| — | Connection close after the last session | ✅ Done | GOAWAY once the peer has acked the end of its sessions, then CONNECTION_CLOSE(H3_NO_ERROR) once it has ended its CONNECT streams and acked the GOAWAY, or 3 PTO; `wt_close_after_sessions`. Chrome leaves such a connection silently |
| — | Application-protocol negotiation | ✅ Done | draft-13 §3.3 `WT-Available-Protocols` / `WT-Protocol`, RFC 8941 structured fields (`src/webtransport/protocol.zig`). The older `sec-webtransport-protocol` spelling survives only in the interop apps |
| — | Session prioritization | ✅ Done | Priority header on CONNECT parsed by H3 layer, PRIORITY_UPDATE frames supported |
| — | GOAWAY → session interaction | ✅ Done | A GOAWAY or a WT_DRAIN_SESSION drains a session, reported once per session whichever came. `Server.drain` / `Session.drainConnection` send both, the GOAWAY once each session's 200 is acked |
| — | Capsules ride in H3 DATA frames | ✅ Done | RFC 9297 §3.2. Sent bare until Sep 2026, which cost every browser the close code |
| — | Peer RESET_STREAM / STOP_SENDING reported | ✅ Done | `stream_reset` / `stream_stop_sending` events, `onStreamReset` / `onStopSending` callbacks; codes mapped back with `h3ToAppErrorCode` |
| — | Send backpressure | ✅ Done | `sendCapacity` / `streamSendCapacity` report the peer's remaining credit — QUIC MAX_DATA and MAX_STREAM_DATA, narrowed by WT_MAX_DATA where it binds. `notifyWritable` asks for one `writable` event (`onWritable`) once enough fits and less than that is left unsent. Advisory, like a browser `WritableStream`: a write past QUIC's credit is buffered, one past WT_MAX_DATA refused |
| — | Session flow control (§5.3-§5.6) | ✅ Done | `WT_MAX_STREAMS` / `WT_MAX_DATA` and their `*_BLOCKED` partners, granted per session and raised as the peer spends them. Binds only when both endpoints sent the draft-13 `WT_MAX_SESSIONS` above one (§5.1), which is what keeps it invisible to Chrome and quic-go. This is what lets Safari 26.4 open a client-initiated stream. The last 1024 bytes of the peer's MAX_DATA are kept for these capsules, so data can't shut them in |
| — | draft-13 §5.5 initial credits in SETTINGS | ⚠️ Partial | `WT_INITIAL_MAX_DATA` / `_STREAMS_BIDI` / `_STREAMS_UNI` serialize and are configurable, but are **not advertised by default**: Safari 26.4 refuses the session outright when it sees them. The same credit reaches every peer as a capsule instead — `SPEC/DRAFT_IETF_WEBTRANS_HTTP3_13.md` |
| — | RESET_STREAM_AT reliable reset | ✅ Done | A reset of a data stream we opened covers its header (draft-16 §4.4), a session's end included; see Reliable Stream Reset below. xquic refused our server without the transport parameter |
| — | Keying material exporters (§4.8) | ✅ Done | `exportKeyingMaterial` on `Session` and `ClientSession`: RFC 8446 §7.5's exporter, labelled `EXPORTER-WebTransport`, over the session id and the application's label and context. `Connection.exportKeyingMaterial` is the plain TLS exporter. Matches Go's `crypto/tls` (our client, context serialized by hand) and pywebtransport (our server); Firefox's has not been compared — `SPEC/DRAFT_IETF_WEBTRANS_HTTP3_13.md` |

### Summary — WebTransport: 25 done, 1 partial

| Status | Count |
|--------|-------|
| ✅ Done | 25 |
| ⚠️ Partial | 1 |
| ❌ Missing | 0 |

Conformance against three browsers and our own client:
`SPEC/webtransport_conformance.md`. What of draft-13 is implemented, and the
decisions inside §5: `SPEC/DRAFT_IETF_WEBTRANS_HTTP3_13.md`. API gap analysis
against the W3C spec: `SPEC/webtransport_w3c_api.md`.

---

## RFC 6455 — The WebSocket Protocol (server, over HTTP/1.1)

| § | Section | Status | Notes |
|---|---------|--------|-------|
| 4.2 | Server opening handshake | ✅ Done | Request checks, Sec-WebSocket-Accept, subprotocol selection, 426 for other versions |
| 5.1–5.3 | Framing and masking | ✅ Done | Unmasked client frames, RSV bits and reserved opcodes → 1002 |
| 5.4 | Fragmentation | ✅ Done | Bounded by `max_message_size` (1009), control frames interleaved |
| 5.5 | Control frames | ✅ Done | Ping → pong, close handshake both ways |
| 5.6 | Data frames | ✅ Done | Text checked as UTF-8 (1007) as it arrives, within a frame and across fragments |
| 7 | Closing | ✅ Done | Close codes validated; 1006 on a dropped connection; idle ping and timeout |
| 9 / RFC 7692 | permessage-deflate | ❌ Missing | Not negotiated; browsers carry on without it |
| RFC 8441 / 9220 | WebSockets over HTTP/2 or HTTP/3 | ❌ Missing | HTTP/1.1 only |

### Summary — RFC 6455: 6 done, 2 missing

Autobahn fuzzingclient, `ws://` and `wss://`, macOS and Linux: 298 OK, 3
INFORMATIONAL, 0 NON-STRICT, 0 FAILED of 301 cases (`tools/autobahn.sh`, run
in CI). Details, API and caveats: [RFC6455_WEBSOCKET.md](RFC6455_WEBSOCKET.md).
Requests the listener doesn't answer itself can go to the handler as raw
connections (`onRawOpen`), for a host with an HTTP/1.1 implementation of its
own, or be answered by it later as exchanges (`onHttpExchange`).

---

## RFC 9369 — QUIC Version 2

| § | Section | Status | Notes |
|---|---------|--------|-------|
| 3 | Version Field Values | ✅ Done | 0x6b3343cf wire version |
| 4 | Version Negotiation Considerations | ✅ Done | Compatible VN via version_information (0x11) transport param |
| 5 | QUIC v2 Differences | | |
| 5.1 | Long Header Packet Types | ✅ Done | Remapped type bits (encode + decode) |
| 5.2 | Initial Salt | ✅ Done | v2 salt for initial key derivation |
| 5.3 | HKDF Labels | ✅ Done | "quicv2 key/iv/hp/ku" labels |
| 5.4 | Retry Integrity Tag | ✅ Done | v2-specific key/nonce |
| 6 | Version Negotiation | ✅ Done | version_information transport param (RFC 9368) |

### Summary — RFC 9369: ✅ Complete

---

## RFC 9368 — Compatible Version Negotiation for QUIC

| § | Section | Status | Notes |
|---|---------|--------|-------|
| 2 | Version Negotiation Mechanism | ✅ Done | Client advertises v1+v2, server selects v2 |
| 3 | version_information Transport Parameter (0x11) | ✅ Done | chosen_version + available_versions encode/decode |
| 4 | Asymmetric Key Switching | ✅ Done | Server keeps v1 open + v2 seal; client keeps v1 seal + v2 open. The client moves only for an Initial that opens under the new keys, and checks the server's Chosen Version |

### Summary — RFC 9368: ✅ Complete

---

## QLOG — Structured Logging (draft-ietf-quic-qlog)

| § | Section | Status | Notes |
|---|---------|--------|-------|
| — | JSON-SEQ (.sqlog) output format | ✅ Done | Per-connection files with ODCID naming. A server's is opened once the client has proven its address, with the log's start held until then |
| — | transport:connection_started/closed | ✅ Done | |
| — | transport:packet_sent/received | ✅ Done | With frame serialization (all 24+ types). packet_sent is one event per packet, coalesced ones included, logged as the packer seals it; sent PINGs and PADDING are not shown |
| — | transport:packet_dropped | ✅ Done | |
| — | recovery:metrics_updated | ✅ Done | RTT, cwnd, bytes_in_flight |
| — | recovery:packet_lost | ✅ Done | |
| — | recovery:congestion_state_updated | ✅ Done | |
| — | security:key_updated/discarded | ✅ Done | |
| — | QLOGDIR env var integration | ✅ Done | Interop server + client |

### Summary — QLOG: ✅ Complete

---

## ACK Frequency (draft-ietf-quic-ack-frequency-14, 2026-02-05)

**Note:** This is an active Internet-Draft (not yet an RFC). Our implementation targets
draft-14. Frame types (0xaf, 0x1f) and transport parameter ID (0xff04de1b) are provisional
and may change when the RFC is published. Check for updates at:
https://datatracker.ietf.org/doc/draft-ietf-quic-ack-frequency/

| § | Section | Status | Notes |
|---|---------|--------|-------|
| — | ACK_FREQUENCY frame (0xaf) | ✅ Done | Parse, serialize; frames packed after it in a packet are read too (picoquic puts HANDSHAKE_DONE there). A requested delay under our min_ack_delay, or of 2^14 ms or more, is PROTOCOL_VIOLATION (§4). We ask for the longer of the peer's max_ack_delay and ours, and our PTO allows for it (§7) |
| — | IMMEDIATE_ACK frame (0x1f) | ✅ Done | Parse, serialize, triggers immediate ACK. Once we sent ACK_FREQUENCY, the packet that fills the congestion window (§8.1.1) and each PTO probe (§7) carry one |
| — | min_ack_delay transport parameter (0xff04de1b) | ✅ Done | Advertised by both client and server: 1 ms, or max_ack_delay if that is lower. A peer's above its max_ack_delay is TRANSPORT_PARAMETER_ERROR |
| — | Dynamic ACK thresholds | ✅ Done | ack_eliciting_threshold (an ACK after more than it: 1 is every second packet), max_ack_delay, reordering_threshold |
| — | Sequence number tracking | ✅ Done | Obsolete ACK_FREQUENCY frames ignored |
| — | Negotiation via min_ack_delay | ✅ Done | ACK_FREQUENCY goes only to a peer that advertised it, and is accepted whenever we advertised ours, whatever the peer did (§3) |
| — | Server sends ACK_FREQUENCY | ✅ Done | With HANDSHAKE_DONE, to a client that advertises min_ack_delay (quinn and quic-zig do, no browser does): threshold 10, the client's own max_ack_delay, so our PTO is unchanged, reorder 1. Sent again if lost. `ConnectionConfig.request_ack_frequency` turns it off. A client never asks |

### Summary — ACK Frequency: ✅ Complete (7/7)

---

## Reliable Stream Reset (draft-ietf-quic-reliable-stream-reset-08)

An active Internet-Draft. The transport parameter's codepoint (0x1d) is
provisional; the drafts-06/07 one (0x17f7586d2cb571) is still sent and read,
as quic-go does, since webtransport-go images built on quic-go 0.59 know only it.

| § | Section | Status | Notes |
|---|---------|--------|-------|
| 3 | reset_stream_at transport parameter | ✅ Done | Always advertised, client and server, on both codepoints; a value is TRANSPORT_PARAMETER_ERROR |
| 4 | RESET_STREAM_AT frame (0x24) | ✅ Done | Parsed as a RESET_STREAM with a Reliable Size; one past the Final Size is FRAME_ENCODING_ERROR. Written only to a peer that advertised the parameter, and only when the Reliable Size is not zero |
| 5 | Resetting streams | ✅ Done | Received: the reset takes effect once the Reliable Size has been read, so every consumer (raw QUIC, H3, WebTransport) sees the data, then the reset. Sent: `SendStream.resetAt` holds the reset back until those bytes are acknowledged, which spares the send paths a partly reset stream (§3.2 lets a reset be withheld), and sends nothing new past them |
| 5.2 | Multiple RESET_STREAM_AT | ✅ Done | A lower Reliable Size takes effect, a higher one is ignored, a changed error code is STREAM_STATE_ERROR and a changed Final Size FINAL_SIZE_ERROR |
| 3 | 0-RTT | — | Not remembered across resumption: a 0-RTT reset goes out as a plain RESET_STREAM |

### Summary — Reliable Stream Reset: ✅ Complete (4/4)

---

## Multipath QUIC (draft-ietf-quic-multipath)

**Status: Not implemented.** The draft is still evolving and no major QUIC implementation
(quic-go, quiche, msquic) has production support yet. Would require per-path packet number
spaces, path scheduling, PATH_ABANDON/PATH_STATUS frames, and significant architectural
changes to the connection and congestion control layers.

Track at: https://datatracker.ietf.org/doc/draft-ietf-quic-multipath/

---

## Linux in-kernel QUIC (`IPPROTO_QUIC`, draft-lxin-quic-socket-apis)

**Status: Experimental groundwork.** The kernel runs the transport and leaves
the TLS handshake to userspace. We have the socket ABI and a driver that runs
our TLS 1.3 over a kernel socket; HTTP/3, WebTransport and MoQ do not run over
one yet. Mainline has only half of the series (no socket calls), so this is
checked against the out-of-tree module and the full series built as a kernel.
There is a loopback benchmark against our own transport. See
[LINUX_KERNEL_QUIC.md](LINUX_KERNEL_QUIC.md).

---

## Platforms

Every call into the OS goes through [`src/sys.zig`](../src/sys.zig); Windows
lives in [`src/sys/windows.zig`](../src/sys/windows.zig).

| Platform | Event loop | Tested |
|---|---|---|
| Linux | libxev epoll | CI |
| macOS | libxev kqueue | CI |
| Windows | libxev IOCP, readiness through AFD poll | CI |

### Windows caveats

- **libxev.** The event loop waits for readiness (`xev.File.poll`), which
  upstream libxev's IOCP backend does not have. `build.zig.zon` pins a fork
  that adds it by polling through the AFD driver, the mechanism beneath
  `WSAPoll`, so the result completes on the loop's port.
- **ECN** is neither read nor set: receive is plain `recvfrom`, with no
  `WSARecvMsg` control data, and marking is a no-op. ECN validation sees an
  unmarked path.
- **Batching is per peer.** Consecutive packets to one peer leave in one
  `WSASendMsg` that the stack splits (USO), where the socket knows
  `UDP_SEND_MSG_SIZE`: Windows 10 2004 on, and Wine since November 2026.
  There is no `sendmmsg`, so another peer's is another call. Receive takes
  one datagram a call, with no URO: the loopback interface doesn't coalesce,
  so it is unmeasured.
- **Timer resolution.** Timed waits round up to the system tick, about 15.6 ms.
  The event loop's timers wait on the completion port in milliseconds and share
  the tick. `sys.sleepNs` under a millisecond yields in a loop instead, so it
  stays accurate and the manual-loop apps (`bench`, `*_manual`) measure the
  stack, at the cost of a busy core while they wait.
- **ICMP resets are off.** Winsock fails a UDP socket's next receive after an
  ICMP port-unreachable (`WSAECONNRESET`), so one departed client could break a
  server's receive loop. `sys.udpSocket` turns that off.
- **`SO_REUSEADDR` is not set**: on Windows it lets a second socket take a port
  that is still in use.
- **No Unix sockets or `SO_REUSEPORT`.** `Http1Config.unix_path` fails with
  `error.UnixSocketsUnsupported`, and `reuse_port` with an error from `setReusePort`.
- **An HTTP/1.1 connection can't move between loops.** A socket stays on its
  first completion port, so `Socket.rebind` onto another loop isn't supported.
- **TCP output goes to Winsock 64 KiB at a time** (`sys.max_send`). It would take
  a nonblocking `send` whole, whatever room is left: what a client doesn't read
  would then sit in kernel memory, and one that reads slowly would look like one
  that doesn't.
- The interop servers find their preferred address with `getifaddrs`, which is
  POSIX; on Windows they advertise none.

---

## Overall Progress

| RFC | Done | Partial | Missing | Completion |
|-----|------|---------|---------|------------|
| RFC 9000 (QUIC) | 128 | 0 | 0 | 100% |
| RFC 9001 (TLS) | 34 | 0 | 0 | 100% |
| RFC 9002 (Loss/CC) | 24 | 0 | 0 | 100% |
| RFC 9114 (HTTP/3) | 22 | 0 | 0 | 100% |
| RFC 9204 (QPACK) | 11 | 0 | 0 | 100% |
| RFC 9297 (Datagrams) | 4 | 0 | 0 | 100% |
| RFC 9221 (QUIC DG) | 3 | 0 | 0 | 100% |
| RFC 9368 (Version Neg) | 3 | 0 | 0 | 100% |
| RFC 9369 (QUIC v2) | 7 | 0 | 0 | 100% |
| WebTransport | 25 | 1 | 0 | 96% |
| RFC 6455 (WebSocket, server) | 6 | 0 | 2 | 75% |
| ACK Frequency | 7 | 0 | 0 | 100% |
| Reliable Stream Reset | 4 | 0 | 0 | 100% |
| MoQ Transport (draft-17, -18, -22) | 18 | 2 | 0 | see below |
| moq-lite (draft-05) | 6 | 2 | 1 | see below |

### MoQ Transport (draft-ietf-moq-transport-17, -18 and -22)

See [DRAFT_IETF_MOQ_TRANSPORT.md](DRAFT_IETF_MOQ_TRANSPORT.md) for
details, and [moq-interop.md](moq-interop.md) for the interop runner.

| Component | Status |
|---|---|
| Wire primitives (leading-ones varint, KV codec, tuples) | ✅ Done |
| Control messages — all 18 encode and decode, matched to the §9 figures | ✅ Done |
| Message parameters (§9.3 type→shape table) | ✅ Done |
| Object framing (subgroup streams, datagrams, fetch streams) | ✅ Done |
| Session state machine, shared by every app | ✅ Done |
| Subscribe / publish flows (raw QUIC) | ✅ Done |
| Relay: fanout, namespace registry, rendezvous timeouts, PUBLISH_DONE | ✅ Done |
| Relay: WebTransport and native QUIC on one port, chosen by ALPN | ✅ Done |
| Relay: SUBSCRIBE routed to the namespace's publisher; each subscriber's filter applied at the relay; FORWARD, REQUEST_UPDATE; withdrawal by reset or (17/18) FIN | ✅ Done |
| Relay: SUBSCRIBE_TRACKS answered with PUBLISH; PREFIX_OVERLAP; early data streams and datagrams held for their alias | ✅ Done |
| WebTransport browser client/server + protocol negotiation | ✅ Done |
| Interop test client (18 cases incl. namespace discovery, `data-subgroup-basic` and eight more MoQT Test tuples, TAP 14, containerised) | ✅ Done |
| Datagram objects, relayed with alias remapping | ✅ Done |
| FETCH (standalone, joining, draft-22 fills) and TRACK_STATUS, from the relay's cache or its publisher | ✅ Done — aiomoqt `fetch` and `join` pass at drafts 18 and 22 |
| AUTHORIZATION TOKEN in SETUP, PUBLISH and PUBLISH_NAMESPACE; the relay's `--auth` asks for one to publish | ✅ Done — with aiomoqt and moq-dev's CLI at drafts 18 and 22; no token cache, and none for watching |
| draft-18, alongside draft-17 | ✅ Done — chosen by ALPN, per peer |
| draft-22 (LOCATION_FILTER, new parameters, FIN semantics, resuming paused publications, FETCH's new shape, fills) | ✅ Done — PUBLISH_STATE_NOTIFY not yet |
| Interop: our relay, both transports, both drafts | ✅ 7/7 each |
| Interop: our relay against every registered draft-18 client | ✅ all pass (23 Sep 2026) |
| Interop: moq-relay v0.14.16 (both transports, both drafts) | ⚠ 6/7 — their non-standard error code |
| Interop: cdn.moq.dev | ✅ moq-lite over both transports, verified against the system trust store |

### moq-lite (draft-lcurley-moq-lite-05)

See [DRAFT_LCURLEY_MOQ_LITE_05.md](DRAFT_LCURLEY_MOQ_LITE_05.md). A
separate wire format from the IETF draft — QUIC varints, no message-type
table — and the one the deployed ecosystem speaks.

| Component | Status |
|---|---|
| Wire primitives (QUIC varint, zigzag, paths, optional groups) | ✅ Done |
| Messages — every message in the draft, pinned to the reference's golden vector | ✅ Done |
| Session: stream dispatch, setup, announce/subscribe/track/probe/goaway | ✅ Done |
| Group framing and FrameReader | ✅ Done |
| `moq-lite` client: publish, subscribe, announce, serve | ✅ Done |
| Relay (`moq-lite-relay`) | ✅ Done — with `--auth`, `?jwt=` in the URL says what a session may publish |
| Datagram delivery | ⚠ Codec only |
| Fetch | ⚠ Codec only |
| lite-03 / lite-04 | ❌ Not implemented; the ALPN offer says so |
| Interop: WT protocol negotiation vs moq-relay | ✅ moq-lite-05 |
| Interop: announce plane vs moq-relay | ✅ |
| Interop: our pub → moq-relay → our sub | ✅ Data plane verified |
| Interop: our pub → our relay → browser | ✅ |

### Top Priority Items Across All RFCs

| # | Item | RFC | Effort | Impact |
|---|------|-----|--------|--------|
| ~~1~~ | ~~Multi-connection server~~ | ~~9000 §5.2~~ | ~~Done~~ | ~~Done~~ |
| ~~2~~ | ~~Certificate chain validation~~ | ~~9001 §4.4~~ | ~~Done~~ | ~~Done~~ |
| ~~3~~ | ~~Session resumption (PSK/tickets)~~ | ~~9001 §4.5~~ | ~~Done~~ | ~~Done~~ |
| ~~4~~ | ~~0-RTT data sending~~ | ~~9001 §4.6~~ | ~~Done~~ | ~~Done~~ |
| ~~5~~ | ~~ECN IP-level marking~~ | ~~9000 §13.4~~ | ~~Done~~ | ~~Done~~ |
| ~~6~~ | ~~Server's Preferred Address~~ | ~~9000 §9.6~~ | ~~Done~~ | ~~Done~~ |
| ~~7~~ | ~~QPACK dynamic table~~ | ~~9204 §3.2~~ | ~~Done~~ | ~~Done~~ |
| ~~8~~ | ~~Server Push (H3)~~ | ~~9114 §4.6~~ | ~~N/A~~ | ~~Deprecated (Chrome removed support)~~ |
| ~~9~~ | ~~Graceful H3 shutdown~~ | ~~9114 §5.2~~ | ~~Done~~ | ~~Done~~ |
| ~~10~~ | ~~Capsule Protocol~~ | ~~9297 §4~~ | ~~Done~~ | ~~Done~~ |
