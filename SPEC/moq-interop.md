# MoQ Interop Runner Integration

Reference: <https://github.com/englishm/moq-interop-runner>

Not to be confused with `SPEC/interop.md`, which covers the QUIC interop
runner. The two share no conventions: this one has no network simulator, no
pcap capture, and none of `ROLE` / `REQUESTS` / `SSLKEYLOGFILE` / `QLOGDIR`.

## Architecture

Bash + jq + Docker Compose. The matrix is **test-client × relay**: a client
container drives every connection a test needs, including both legs of the
two-connection cases, and reports the verdicts. A nightly cron publishes to
<https://englishm.github.io/moq-interop-runner/>.

An implementation participates as a client, as a relay, or both. A relay
can be a Docker image or just a public URL.

## Test client contract

| Env | Meaning |
|---|---|
| `RELAY_URL` | Relay locator; the scheme selects the transport |
| `TESTCASE` | One test name, or unset/empty for all |
| `TLS_DISABLE_VERIFY` | `1` to skip certificate verification; the harness sets it either way, so the image defaults to `0` |
| `VERBOSE` | `1` for diagnostics on stderr |

CLI: `--relay URL`, `--test NAME`, `--list`, `--verbose`,
`--tls-disable-verify`, `--draft 17|18|22`. Flags win over env.

The client offers every draft it implements, newest first: in the QUIC ALPN
list over native QUIC, in WT-Available-Protocols over WebTransport. It then
speaks whichever the relay picked. The runner has no way to ask for a draft,
so `--draft` is ours, for narrowing the offer to one.

Output is **TAP version 14 on stdout** and nothing else:

```
TAP version 14
# moq-test-client v0.1.0
# Relay: moqt://127.0.0.1:4455/
# Draft: draft-17
1..7
ok 1 - setup-only
  ---
  duration_ms: 16
  implementation_version: "quic-zig/0.1.0"
  sessions:
    client:
      moqt_version: "moqt-17"
      transport: "quic"
  ...
not ok 4 - subscribe-error
  ---
  message: "received SUBSCRIBE_OK instead of REQUEST_ERROR"
  ...
```

`--list` prints one test name per line — not TAP. Exit codes: `0` all
passed, `1` one or more failed, `127` unsupported. A test that is not
implemented is `ok N - name # SKIP reason`, which counts separately from
both passes and failures.

## Test cases

The first seven are control-plane, with namespace `moq-test/interop` and
track `test-track` fixed by the spec. The last three have prose specs of their
own under the runner's `docs/tests/` and report `test_spec_revision`; they run
under a fresh 128-bit run id, so state another run left at the relay can't
satisfy them.

| Test | What it does | Passes when |
|---|---|---|
| `setup-only` | SETUP both ways, then close | peer SETUP arrives, clean close |
| `announce-only` | PUBLISH_NAMESPACE | REQUEST_OK |
| `publish-namespace-done` | as above, then cancel the request stream with `CANCELLED` (0x1) | REQUEST_OK, clean cancel |
| `subscribe-error` | SUBSCRIBE `nonexistent/namespace` | REQUEST_ERROR |
| `rendezvous-timeout` | SUBSCRIBE `nonexistent/rendezvous` with `RENDEZVOUS_TIMEOUT` 500 ms | REQUEST_ERROR with code `TIMEOUT` |
| `announce-subscribe` | publisher announces, then a second connection subscribes | SUBSCRIBE_OK |
| `subscribe-before-announce` | subscriber first, publisher 500 ms later | SUBSCRIBE_OK **or** REQUEST_ERROR |
| `subscribe-namespace-lifecycle` (rev 1) | SUBSCRIBE_NAMESPACE, then a second connection announces that namespace and withdraws it once seen | NAMESPACE, then NAMESPACE_DONE |
| `publish-namespace-multi-publisher-retention` (rev 1) | two publishers announce one namespace; the duplicate withdraws; two late subscribers discover it; the first publisher withdraws | both late subscribers see NAMESPACE then NAMESPACE_DONE |
| `data-subgroup-basic` (rev 2) | publisher announces a 3-field prefix and serves the canonical MoQT Test tuple beneath it; subscriber SUBSCRIBEs to the 19-field namespace with no FORWARD, priority or filter | exactly objects (0..2, 0..4), subgroup 0, priority 128, 64/32 bytes of `t`, then PUBLISH_DONE TRACK_ENDED |

Eight more data-plane cases are our client's own. They run the tuples of
moq-rs-draft-18's moq-test-client scenarios (aiomoqt runs them as
`moq-test-*`) under the runner's publisher-first flow and its suite's
Publisher Priority 128, so they are named `data-*` instead:

| Case | Tuple's point |
|---|---|
| `data-subgroup-per-group-eog` | End of Group status objects |
| `data-subgroup-per-object` | a stream, and a subgroup, per object |
| `data-two-subgroups-eog` | two subgroups per group, by object parity, with End of Group |
| `data-datagram`, `data-datagram-eog` | datagrams, and End of Group as a status datagram |
| `data-extensions` | an integer and a variable test extension on every object |
| `data-increments` | groups 10, 17, 24 and objects 3, 5, 7 |
| `data-forward-zero` | the subscriber asks for FORWARD=0: no objects, Stream Count 0 or unknown |

Each checks every object once, on its subgroup or as a datagram, with its
size, payload, priority and extensions, the End of Group markers, and
PUBLISH_DONE TRACK_ENDED. All nine follow the runner's data-plane rules:

- **Stream Count:** the relay's own. It says how many streams to drain,
  not how many the publisher opened. With the unknown count (2^62 - 1, or
  2^64 - 1 from draft-22) the client waits for the whole object set, or
  the deadline.
- **End of Group outside the marker cases:** a relay may signal it, as a
  status object past the group's last object or as the datagram type on
  the group's last datagram. One that ends a group early fails.
- **End of Track:** a relay may end the track with one anywhere past the
  last object (draft-22 §11.1.1); it is not counted. moq-net sends it at
  the next group's object 0. At or before the last object it fails.
- **Marker cases** (`-eog`): the publisher's status objects, at its
  locations, and no End of Group datagram type.
- **Properties:** the tuple's own must arrive; one a relay adds is ignored.
  Draft-22 contradicts itself here: §8.4 forbids a relay to add a property
  it supports unless that property's rules allow it, while §7.1 and §11.2
  let properties be added in transit. moq-net adds TIMESTAMP (0x10) to
  every object; decided 10 Dec 2026 to let it. Against `cdn.moq.dev` on
  22 Dec 2026 that leaves five of the nine failing: a group's second and
  later subgroups never arrive (`data-subgroup-per-object`,
  `data-two-subgroups-eog`), the datagram End of Group type is set on
  (0, 0), and FORWARD=0 gets no PUBLISH_DONE.

These cases are proposed to the runner as data-plane specs (branch
`data-plane-moq-test-tuples` of the runner fork, not yet posted).

Timeouts 2 s, except `announce-subscribe` (3 s),
`subscribe-before-announce` (3.5 s), the two namespace cases (8 s) and
the data cases (20 s: two 5 s setup phases, then 10 s to deliver).

Our data publisher starts once the subscriber has its SUBSCRIBE_OK, as
aiomoqt's does, and sends PUBLISH_DONE once what it sent is acknowledged
(its streams' FINs, or for datagrams everything in flight) rather than
as soon as it is finished: imquic ends the subscription on PUBLISH_DONE and
drops whatever is still in flight. Our relay doesn't: it holds a publisher's
PUBLISH_DONE until the data streams its Stream Count names have closed, up
to 2 s (§9.9), since PUBLISH_DONE can overtake them.

A relay opens requests toward the client too, and draft-22 wants exactly
one answer to each (§4.1, §9). One left unanswered holds a slot in the
session's 32-stream table for the session's life, so the client answers
all of them:

| Request | Answer |
|---|---|
| SUBSCRIBE for the track it publishes | served |
| any other SUBSCRIBE, `.session` tracks included (§6.5) | `DOES_NOT_EXIST` |
| PUBLISH_NAMESPACE, PUBLISH | `UNINTERESTED`: no case wants what a relay offers unasked |
| SUBSCRIBE_NAMESPACE, SUBSCRIBE_TRACKS, FETCH, TRACK_STATUS | `NOT_SUPPORTED` |

moq-net relays (moq-dev-rs, stitcher-moq) send every client a
SUBSCRIBE_NAMESPACE (stitcher four) and a PUBLISH_NAMESPACE for every live
broadcast under the path: about 30 at once on `cdn.moq.dev/anon` filled the
table. moq-net logs a refused SUBSCRIBE_NAMESPACE and carries on without it.
A stream past the table is cancelled with `EXCESSIVE_LOAD` (§15.5) rather
than failing the session.

The runner's own spec cites `RENDEZVOUS_TIMEOUT` as draft-18 §10.2.6, which
reads as though draft-17 cannot run that case. It can: the parameter is
§9.3.4 in draft-17, type `0x04`, and "if RENDEZVOUS_TIMEOUT is absent, the
default is 0", which is what makes `subscribe-error` expect an immediate
`DOES_NOT_EXIST` rather than an open subscription.

Two cases `moq-relay` does not pass, both its side:

- `rendezvous-timeout`: it answers `REQUEST_ERROR` with code `404`, which
  is in neither draft's error table.
- `announce-subscribe`: it passes against a freshly started relay and fails
  once the earlier cases have run, so it is holding state from publishers
  that have since withdrawn or disconnected. Our relay passes it either
  way. The runner drives all seven against one relay in sequence, so this
  is the shape a real run would see.

Both are what the matrix is for, and the harness records them rather than
working around them.

## Relay contract

`MOQT_ROLE=relay`, `MOQT_PORT=4443`, certs at `/certs/cert.pem` and
`/certs/priv.key`, logs under `/mlog`, `EXPOSE 4443/udp`, running as uid
1000. The compose file defaults `RELAY_URL=https://relay:4443`, but several
clients dial native QUIC at that port whatever the scheme says, so
`apps/moq_relay.zig` serves both: ALPN `h3` is WebTransport, `moqt-18` and
`moqt-17` native QUIC.

The runner's clients have no tokens, so the image starts the relay with
`--open`. An argument to the container replaces that: `--auth /path/in/it`.

Two clients (moqtopus, xquic-draft-18) refuse an `https://` URL outright, so
the registration lists both as `roles.relay.docker.endpoints`:
`moqt://relay:4443` and `https://relay:4443`, one run each. See
[`moq-interop-results.md`](moq-interop-results.md).

moq-dev-js (@moq/net through 0.4.8) dials the `moqt://` endpoint over
WebTransport and copies the URL into the CONNECT as it is: `:scheme moqt`,
an empty `:path`. Our relay accepts that and opens the session at `/`,
which took moq-dev-js from 0/8 to 8/8 on that endpoint locally. MoQT
draft-22 §6.2.1 has a client send the https URI instead; moq-dev's main
branch does, unreleased. The other servers in the runner, cdn.moq.dev
included, refuse this CONNECT. See
[`DRAFT_IETF_WEBTRANS_HTTP3_13.md`](DRAFT_IETF_WEBTRANS_HTTP3_13.md), "The
CONNECT's scheme and path".

## URL schemes

`https://` is WebTransport and `moqt://` is native QUIC. draft-18 §3.1
makes `moqt://` canonical for both, with the transport chosen by the ALPN
offer and the https URI derived for the CONNECT; the runner still accepts
`https://` as a legacy WebTransport locator. `src/moq/url.zig` takes both.

## Running it here

```sh
zig build

# Our own binaries end to end: both drafts, streams, datagrams, moq-lite.
tools/moq_local.sh

# One relay, one case, verbose.
zig-out/bin/moq-test-client --relay moqt://127.0.0.1:4455/ \
    --test setup-only --verbose --tls-disable-verify

# The local matrix at both drafts, written to SPEC/moq-interop-results.md.
tools/moq_interop.sh
DRAFTS=18 tools/moq_interop.sh         # just one
PUBLIC=1 tools/moq_interop.sh          # also cdn.moq.dev

# The containers the runner would pull.
interop/moq-runner/build_image.sh        # client and relay images
docker run --rm -e RELAY_URL=moqt://host.docker.internal:4455/ \
    -e TLS_DISABLE_VERIFY=1 quic-zig-moq-client:latest

# Both sides containerised, the way compose runs them.
docker network create moqnet
docker run -d --rm --name relay --network moqnet \
    -v "$PWD/certs:/certs:ro" quic-zig-moq-relay:latest
docker run --rm --network moqnet \
    -e RELAY_URL=https://relay:4443/moq -e TLS_DISABLE_VERIFY=1 \
    quic-zig-moq-client:latest
```

Peers to test against:

| Peer | How |
|---|---|
| our relay | `zig build run-moq-relay -- --open --port 4455` |
| moq-rs (draft-17) | `cargo install moq-relay`, then `moq-relay <config.toml>` |
| `cdn.moq.dev` | public; reachable, certificate verifies |

## Registering with the runner

Both images publish to GHCR on every push to `main`
([`.github/workflows/docker.yml`](../.github/workflows/docker.yml)), as
`ghcr.io/endel/quic-zig-moq-client` and `…-moq-relay`. The entry to send is
[`interop/moq-runner/implementations-entry.json`](../interop/moq-runner/implementations-entry.json);
validate it against their `implementations.schema.json` first. Opening the PR
is what remains, and that is not ours to do.

Both packages came out public on first publish, inheriting the repository's
visibility — `docker manifest inspect` and `docker pull` both succeed with no
credentials. Worth re-checking if that ever changes: the runner cannot pull a
private image.

The images pass 7/7 against each other over a compose-style network, with
certificates generated exactly the way the runner's `generate-certs.sh` does.

As a relay, every registered draft-18 client passes all it runs (23 Sep
2026), moq-test-client's eighteen included. moxygen's non-spec subscription
filter ([moxygen#225](https://github.com/facebookexperimental/moxygen/issues/225))
is read as Largest Object rather than refused. Full write-up:
[`moq-interop-results.md`](moq-interop-results.md).

Against the registry's eight public relays, through the runner's own harness:
three pass 7/7 both transports (moq-rs-draft-18, moqt-nr, moxygen), the rest
miss only `rendezvous-timeout`, and `moqt://cdn.moq.dev` does not speak IETF
draft-18 at all. Full table and the conformance question that accounts for
every remaining failure: [`moq-interop-results.md`](moq-interop-results.md).

**Relay keys.** Our TLS signs with ECDSA P-256, Ed25519 or RSA-PSS (RSA keys
of 2048 to 4096 bits, PKCS#1 or PKCS#8). The runner generates P-256
deliberately: browsers pin a certificate by hash only when it is ECDSA.

`draft_versions` is `["draft-17", "draft-18", "draft-22"]`. draft-18 is the
runner's `current_target`; a pair runs only on a shared draft, so without
draft-22 the relays and clients that speak nothing else (moq-go, moqtail,
moqt-nr-draft-22, red5-moq-relay, moqxr) never met ours. moq-go passes every
case both ways at draft-22 (12 Nov 2026).

## Known blockers

- **(Cleared) `cdn.moq.dev` is reachable.** A full moq-lite session runs over
  both transports, with Cloudflare's certificate verified against the system
  trust store — hostname, every link's signature, CA:TRUE/keyCertSign,
  validity dates, and a trusted root.

  It used to fail outright, with `error.UnexpectedMessage` on both transports,
  and that was recorded here as a missing HelloRetryRequest. Two unrelated
  bugs, neither of them HRR:

  1. The message was a **CertificateRequest** (handshake type 13). Cloudflare's
     edge asks for a client certificate, and refusing to answer ended the
     handshake.
  2. Certificate validity was compared against `CLOCK_MONOTONIC`, so every
     real certificate read as not-yet-valid and no chain could ever verify.
  3. There was no trust store to root a chain in: `ca_cert_path` had done
     nothing but log a warning since the Zig 0.16 migration.

  We still implement no HelloRetryRequest — it would fail as `DecodeError`.
