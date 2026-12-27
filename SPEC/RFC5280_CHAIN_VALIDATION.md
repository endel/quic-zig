# RFC 5280 - X.509 Certificate Chain Validation

## Implementation Status: Partial

### What's Implemented

#### Chain Validation (`tls13.verifyPeerChainFor`, for clients and servers, QUIC and TCP)
- **Trust anchor**: the chain ends at the first certificate that a CA in the
  `Certificate.Bundle` (CA trust store) signed; what the peer sent beyond it,
  a cross-signed root say, is not looked at. Three signatures at most may
  turn out not to be the anchor's before the chain is given up
- **Signature verification**: Each certificate's signature is verified against
  its issuer's public key, from the anchor down, so a chain that no anchor
  vouches for costs no more than those three
- **Weak algorithms**: SHA-1 signatures and RSA keys under 2048 bits are
  refused, the trust anchor's key included. Its signature on itself proves
  nothing either way and is not looked at
- **Issuer/subject name matching**: before any signature
- **Length**: ten certificates at most
- **Time validity**: Not-before/not-after checked against `sys.realtimeSeconds()`,
  the trust anchor's too, since one may expire long after it was loaded.
  Until Sept 2026 this read `sys.nanoTimestamp()`, which is `CLOCK_MONOTONIC`
  — its zero is the last boot, so every real certificate came back
  `CertificateNotYetValid` and nothing here could ever succeed. See
  [`../TODO.md`](../TODO.md) I2b.
- **Hostname verification** (`tls13.verifyServerName`): a DNS name has to be
  among the dNSName entries of the leaf's subjectAltName, where `*.` stands for
  one label, and an IP literal among the iPAddress ones. The Common Name
  doesn't count (RFC 9525 §2). A client that verifies a chain with no
  `server_name` to look for refuses it

#### Extension Validation (custom implementation in `tls13.zig`)
- **Basic Constraints (§4.2.1.9)**: every issuer the peer sends must say
  `CA:TRUE`; one without the extension, X.509 v1 included, issues nothing
- **Path Length Constraint**: `pathLenConstraint` enforced on every issuer
- **Key Usage (§4.2.1.3)**: when present, an issuer's must have `keyCertSign`,
  and a leaf's `digitalSignature` (RFC 8446 §4.4.2.2)
- **Extended Key Usage (§4.2.1.12)**: when present, a server's leaf must list
  `id-kp-serverAuth` and a client's `id-kp-clientAuth`, or either
  `anyExtendedKeyUsage`. So must each CA above it that has the extension, the
  trust anchor included: the RFC leaves that open, Go and OpenSSL ask for it
- **Critical extensions (§4.2)**: a certificate with one that is not acted on
  is refused, wherever in the chain it is. Acted on: those above and
  subjectAltName. A critical certificatePolicies passes, since no policy is
  asked for
- **Malformed or repeated extensions**: so is one where any of those can't be
  read or is there twice. Taken for absent, it would lift the limit it set
- **Trust anchors** are held to the rules for issuers, as Go's crypto/x509 and
  OpenSSL do, with one allowance: a v1 root, which has no extension to say
  `CA:TRUE` with, is a CA because you trust it. A v3 certificate in the bundle
  that is no CA (a self-signed server's) is accepted for itself, byte for
  byte, and vouches for no other

#### System Root CAs
- `src/quic/ca_bundle.zig`: `loadSystem()` for the OS store, `loadFile()` for a
  PEM bundle of your own. Zig 0.16 moved certificate loading behind `Io`, and
  this module is where that `Io` is built and torn down so it stays out of the
  library's signatures (the same call `src/sys.zig` documents).
- Supports macOS (Keychain), Linux (`/etc/ssl/certs/`), FreeBSD, OpenBSD, etc.
- Event-loop clients trust `.system` by default (`ClientConfig.ca`), or a
  `.{ .file = path }` of their own. The system store is loaded once per
  process (`ca_bundle.system()`, about 13 ms for the 163 certificates in the
  macOS store) and shared by every client.

### Configuration

```zig
const tls_config = TlsConfig{
    .cert_chain_der = cert_chain,
    .private_key_bytes = key_bytes,
    .alpn = &.{"h3"},
    .server_name = "example.com", // Who the certificate has to be for
    .skip_cert_verify = false,    // Enable validation
    .ca_bundle = &ca_bundle,      // Trust anchor bundle
};
```

### What's NOT Implemented

- **Certificate Revocation Lists (CRL)** — RFC 5280 §5
- **OCSP stapling** — RFC 6960
- **Name Constraints** — RFC 5280 §4.2.1.10. A CA with critical ones, as the
  RFC wants them, can't be used; ones not marked critical are ignored
- **Policy Constraints** — RFC 5280 §4.2.1.11. The same

#### Client certificates
- A server asks for one when the certificate SNI selected has
  `CertEntry.client_auth` (or, without `certs`, `TlsConfig.client_auth`):
  a `CertificateRequest` (RFC 8446 §4.3.2) with an empty context, our
  `signature_algorithms`, and `certificate_authorities` when
  `ClientAuth.authorities` is set (`tls13.certificateAuthorities` builds it
  from the bundle, or nothing past 8 KiB). Same for QUIC and `tls_server`.
- Whether it asks depends on the name alone. Of several certificates for one
  name, a client gets one its `signature_algorithms` can verify, so if they
  differed in `client_auth` it could choose not to be asked: a server refuses
  to start with such entries (`tls13.checkClientAuth`). Without SNI, or with a
  name no entry has, only entries that agree with `certs[0]` stand in for it
- A client asks for one name in SNI and may name another in a request. One
  whose clients owe a certificate this one wasn't asked for gets a 421
  (RFC 9110 §15.5.20), over HTTP/1.1 (which then closes), HTTP/3 and for a
  WebTransport session alike, as nginx answers (`tls13.servesHost`). After its
  first request, a raw connection's are the handler's to check
- The client's chain is judged as a server's is (`tls13.verifyPeerChainFor`),
  anchored in `ClientAuth.ca_bundle`. No name is checked; the application
  reads the leaf from `peerCertificate()`, or a request's `tls()`, and decides
  what it proves.
- `ClientAuth.mode = .required` fails a client that sends no certificate
  with `certificate_required`; `.optional` lets it in with no identity. A
  certificate that does not verify fails either way (`bad_certificate`,
  `unknown_ca`, `certificate_expired`), and a bad `CertificateVerify` with
  `decrypt_error`.
- Session tickets are neither issued nor accepted under a client-auth
  policy: a ticket carries no client identity, so resuming would skip the
  certificate. Every connection proves it afresh (and so never gets 0-RTT).
- A client answers a `CertificateRequest` with `client_certificate` when its
  key can sign with a scheme the server offers, and with an empty
  `Certificate` otherwise. Refusing to answer used to end the handshake,
  which is what made every Cloudflare edge — `cdn.moq.dev` among them —
  unreachable.
- Post-handshake authentication (RFC 8446 §4.6.2) is not supported; RFC 9001
  §4.4 forbids it over QUIC anyway.

#### Malformed certificates
`std.crypto.Certificate.der.Element.parse` checks no length against its
buffer, so a truncated or lying certificate indexes out of bounds inside
`Certificate.parse`. Every certificate a peer sends first passes
`tls13.certificateWellFormed`: the X.509 skeleton std walks, each element
within its parent, extension values well-formed DER, an RSA key's
`SEQUENCE { INTEGER, INTEGER }`. A fuzz target and a random-corruption test
feed what it accepts to std's parser and our extension readers.

### Caveats

- An IP address in `server_name` is what the certificate has to be for, but is
  not sent as SNI (RFC 6066 §3): the server picks as for a client that names
  none
- `skip_cert_verify` defaults to `false`, and verifying with neither
  `ca_bundle` nor `cert_hashes` fails closed: a chain no anchor vouches for
  proves only that someone made a certificate with the right name
- `cert_hashes` stand in for the chain, the name and the dates, not for
  CertificateVerify (RFC 8446 §4.4.3), which is checked even with
  `skip_cert_verify`: a certificate is public, its key isn't
- The interop client always uses `skip_cert_verify=true` since interop test
  peers use various self-signed certs. The MoQ interop image's
  `TLS_DISABLE_VERIFY` defaults to `1` for the same reason.

### TLS over TCP client (`quic.tls_client`)

Same checks, from the same helpers (`tls13.verifyPeerChainFor`,
`tls13.verifyServerName`, `tls13.verifyCertificateVerifySignature`), with
these differences:

- Verification is all or nothing: chain, host name and CertificateVerify are
  all checked unless `Config.skip_cert_verify`, which checks none. A null
  `ca_bundle` means the platform's store (`ca_bundle.system()`), and `init`
  fails with `NoTrustAnchors` when it can't be loaded. There is no "chain
  without trust anchor" middle ground.
- A wrong name is an error of its own, `CertificateHostMismatch`; over QUIC it
  is `BadCertificate`.

### Verified against

`cdn.moq.dev` (Cloudflare, ECDSA chain) over both raw QUIC and WebTransport
with `ClientConfig.ca = .system`, and our own `interop/certs/ca.crt` with
`.file`. Sept 2026.

The chains 31 public sites sent on 27 Dec 2026, names included, against the
macOS store, and QUIC handshakes with eight servers.
