# quic-perf

quic-zig against quic-go and quiche over loopback, one workload spoken by all
three: ALPN `perf`, a bidirectional stream per request, the client sends an
8-byte big-endian response size (then upload bytes, then FIN) and the server
answers with that many bytes and FIN.

| | |
|---|---|
| quic-zig | `apps/perf.zig`, `zig build -Doptimize=ReleaseFast` → `zig-out/bin/perf` |
| quic-go v0.66.0 | `go/`, `go build -o perf-go .` |
| quiche 0.30.1 | `quiche/`, `cargo build --release` (mio loop after quiche's own apps, UDP GSO on Linux) |

```bash
bench/quic-perf/run.py --rounds 5 --pairs self   # each implementation against itself
bench/quic-perf/run.py --rounds 3 --pairs all    # every client against every server
```

Rounds are interleaved and rotated so drift on the machine lands on every pair
alike; the table is the median across rounds, and each pair gets a fresh server.

## What is held equal

16 MiB connection window, 6 MiB stream window, no window auto-tuning, 100
streams, 1452-byte UDP payloads, Cubic, AES-128-GCM, the same ECDSA P-256
certificate, clients that skip verification, every client bound to the
wildcard address, socket buffers left at the system's defaults. Each runs with
the defaults of its library otherwise: one thread for quic-zig and quiche,
the Go runtime's for quic-go.

## Scenarios

| | |
|---|---|
| download, upload | one connection, one stream of 512 MiB |
| round trip | one connection, 20000 requests in turn, 64-byte replies |
| handshake | 100 connections in turn from one process, from creating the socket to the handshake's end, TLS context reused |
| 8 clients | eight client processes at once: 64 MiB down each, or 5000 round trips each (percentiles over all 40000) |

## Results, 4 Dec 2026

Same implementation on both ends, median of 5 rounds.

macOS 26 (arm64, Apple Silicon):

| | quic-zig | quiche | quic-go |
|---|---:|---:|---:|
| download Mbit/s | 3087 | 1941 | 1339 |
| upload Mbit/s | 4810 | 1698 | 1043 |
| round trip p50 µs | 21 | 28 | 76 |
| round trip p99 µs | 34 | 46 | 125 |
| round trips/s | 45046 | 33875 | 12609 |
| handshake p50 µs | 299 | 352 | 681 |
| 8 clients download Mbit/s | 3091 | 1961 | 1199 |
| 8 clients round trip p50 µs | 70 | 101 | 215 |
| 8 clients round trip p99 µs | 141 | 170 | 526 |
| 8 clients round trips/s | 100412 | 74572 | 33904 |

Linux 6.1 (x86-64, 2 vCPU Skylake VM, Debian 12):

| | quic-zig | quiche | quic-go |
|---|---:|---:|---:|
| download Mbit/s | 3487 | 2061 | 1567 |
| upload Mbit/s | 3581 | 1752 | 1649 |
| round trip p50 µs | 40 | 52 | 185 |
| round trip p99 µs | 84 | 102 | 408 |
| round trips/s | 23151 | 17855 | 5054 |
| handshake p50 µs | 793 | 1056 | 2002 |
| 8 clients download Mbit/s | 2706 | 2021 | 1335 |
| 8 clients round trip p50 µs | 137 | 219 | 779 |
| 8 clients round trip p99 µs | 412 | 498 | 8202 |
| 8 clients round trips/s | 46986 | 31847 | 6514 |

## Mixed pairs

`--pairs all` runs every client against every server; all nine complete on
both systems. On macOS each pair with quic-zig on one end does at least as
well as the other implementation against itself. On Linux one does not:
quic-zig sending bulk to a quiche receiver (1336 Mbit/s up, 1643 down) trails
quiche sending to itself (1801, 2173). About 0.7% of the packets are dropped
at the receiver's 208 KB socket buffer, which quiche drains a datagram at a
time, and Cubic holds the window near that size.

## Reading them

- Loopback, so no loss, no reordering and no real RTT: this measures the
  stacks' own cost per packet and per wake-up, not their congestion control.
- The Linux box has two cores for a server and up to eight clients; the
  eight-client rows there measure sharing them as much as anything.
- Zig's AES only takes AES-NI when the target also has AVX, so a Linux
  cross-build needs the host's features (`-Dcpu=x86_64_v2+aes+pclmul+avx+avx2+…`);
  without them it runs software AES at well under half the throughput.
- On macOS a wildcard bind costs about 18 µs more than a loopback one, which
  is why every client binds the same way.
