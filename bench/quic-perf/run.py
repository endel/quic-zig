#!/usr/bin/env python3
"""quic-zig against quic-go and quiche over loopback: the perf workload
(apps/perf.zig) on every client/server pair, rounds interleaved so drift on
the machine lands on every pair alike. Medians across rounds.

    bench/quic-perf/run.py [--rounds 5] [--pairs self|all] [--out results.json]

Scenarios, per pair:
    download, upload   one connection, one stream of --mb MiB
    rr                 one connection, --count requests in turn, 64-byte replies
    handshake          --handshakes connections in turn from one process, socket to established
    multi-download     --clients connections at once, --multi-mb MiB each
    multi-rr           --clients connections at once, --multi-count requests each
"""
import argparse, json, os, statistics, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))

ap = argparse.ArgumentParser()
ap.add_argument("--zig", default=f"{ROOT}/zig-out/bin/perf")
ap.add_argument("--go", default=f"{HERE}/go/perf-go")
ap.add_argument("--quiche", default=f"{HERE}/quiche/target/release/perf-quiche")
ap.add_argument("--certs", default=f"{ROOT}/interop/certs")
ap.add_argument("--rounds", type=int, default=5)
ap.add_argument("--pairs", default="all", choices=["self", "all"])
ap.add_argument("--impls", default="quic-zig,quic-go,quiche")
ap.add_argument("--scenarios", default="download,upload,rr,handshake,multi-download,multi-rr")
ap.add_argument("--mb", type=int, default=512)
ap.add_argument("--count", type=int, default=20000)
ap.add_argument("--handshakes", type=int, default=100)
ap.add_argument("--clients", type=int, default=8)
ap.add_argument("--multi-mb", type=int, default=64)
ap.add_argument("--multi-count", type=int, default=5000)
ap.add_argument("--port", type=int, default=24500)
ap.add_argument("--out")
args = ap.parse_args()

BIN = {"quic-zig": args.zig, "quic-go": args.go, "quiche": args.quiche}
# quic-go's flag package takes one dash; it accepts two as well.
impls = args.impls.split(",")
scenarios = args.scenarios.split(",")
pairs = [(s, c) for s in impls for c in impls if args.pairs == "all" or s == c]
tmp = tempfile.mkdtemp(prefix="quic-perf-")


def client(impl, port, *opts):
    return subprocess.Popen([BIN[impl], "client", "--port", str(port), *map(str, opts)],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)


def result(proc, what):
    out, err = proc.communicate(timeout=300)
    for line in out.splitlines() + err.splitlines():
        if line.startswith("{"):
            return json.loads(line)
    raise RuntimeError(f"{what}: exit {proc.returncode}: {(out + err)[-400:]}")


def pct(sorted_values, q):
    return sorted_values[int((len(sorted_values) - 1) * q)]


def run_pair(server, cl, port):
    """One round of every scenario for one pair: {metric: value}."""
    srv = subprocess.Popen([BIN[server], "server", "--port", str(port),
                            "--cert", f"{args.certs}/server.crt", "--key", f"{args.certs}/server.key"],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.3)
    m = {}
    what = f"{cl} -> {server}"
    try:
        if "download" in scenarios:
            m["download_mbps"] = result(client(cl, port, "--workload", "download", "--mb", args.mb), what)["mbps"]
        if "upload" in scenarios:
            m["upload_mbps"] = result(client(cl, port, "--workload", "upload", "--mb", args.mb), what)["mbps"]
        if "rr" in scenarios:
            r = result(client(cl, port, "--workload", "rr", "--count", args.count), what)
            m["rr_p50_us"], m["rr_p99_us"], m["rr_rps"] = r["p50_us"], r["p99_us"], r["rps"]
        if "handshake" in scenarios:
            m["handshake_p50_us"] = result(client(cl, port, "--workload", "handshake", "--count", args.handshakes), what)["p50_us"]
        if "multi-download" in scenarios:
            t0 = time.monotonic()
            procs = [client(cl, port, "--workload", "download", "--mb", args.multi_mb) for _ in range(args.clients)]
            for p in procs:
                result(p, what)
            m["multi_download_mbps"] = args.clients * args.multi_mb * (1 << 20) * 8 / 1e6 / (time.monotonic() - t0)
        if "multi-rr" in scenarios:
            dumps = [f"{tmp}/dump{i}" for i in range(args.clients)]
            t0 = time.monotonic()
            procs = [client(cl, port, "--workload", "rr", "--count", args.multi_count, "--dump", d) for d in dumps]
            for p in procs:
                result(p, what)
            wall = time.monotonic() - t0
            ns = sorted(int(x) for d in dumps for x in open(d).read().split())
            m["multi_rr_p50_us"], m["multi_rr_p99_us"] = pct(ns, 0.5) / 1000, pct(ns, 0.99) / 1000
            m["multi_rr_rps"] = len(ns) / wall
    finally:
        srv.kill()
        srv.wait()
    return m


runs = {p: [] for p in pairs}
for rnd in range(args.rounds):
    # Rotate so no pair always runs first.
    order = pairs[rnd % len(pairs):] + pairs[:rnd % len(pairs)]
    for i, pair in enumerate(order):
        try:
            runs[pair].append(run_pair(*pair, args.port + (rnd * len(pairs) + i) % 500))
        except Exception as e:
            print(f"round {rnd + 1} {pair}: {e}", file=sys.stderr)
    print(f"round {rnd + 1}/{args.rounds} done", file=sys.stderr)

median = {}
for pair, rs in runs.items():
    keys = sorted({k for r in rs for k in r})
    median[pair] = {k: statistics.median(r[k] for r in rs if k in r) for k in keys}

METRICS = [  # key, title, higher is better
    ("download_mbps", "download Mbit/s", True), ("upload_mbps", "upload Mbit/s", True),
    ("rr_p50_us", "round trip p50 µs", False), ("rr_p99_us", "round trip p99 µs", False),
    ("rr_rps", "round trips/s", True), ("handshake_p50_us", "handshake p50 µs", False),
    ("multi_download_mbps", f"{args.clients} clients download Mbit/s", True),
    ("multi_rr_p50_us", f"{args.clients} clients round trip p50 µs", False),
    ("multi_rr_p99_us", f"{args.clients} clients round trip p99 µs", False),
    ("multi_rr_rps", f"{args.clients} clients round trips/s", True),
]

print(f"\n{os.uname().sysname} {os.uname().machine}, {args.rounds} rounds, median\n")
print("| client -> server | " + " | ".join(t for _, t, _ in METRICS) + " |")
print("|---|" + "---:|" * len(METRICS))
for (s, c), m in median.items():
    print(f"| {c} -> {s} | " + " | ".join(f"{m[k]:.0f}" if k in m else "-" for k, _, _ in METRICS) + " |")

if "quic-zig" in impls:
    print("\nquic-zig against each peer, same implementation on both ends:\n")
    ours = median.get(("quic-zig", "quic-zig"), {})
    for peer in impls:
        if peer == "quic-zig":
            continue
        theirs = median.get((peer, peer), {})
        for k, title, higher in METRICS:
            if k not in ours or k not in theirs:
                continue
            a, b = ours[k], theirs[k]
            ahead = (a / b - 1) if higher else (b / a - 1)
            print(f"  {'WIN ' if ahead > 0 else 'LOSS'} vs {peer:8} {title:38} {a:9.0f} vs {b:9.0f}  ({ahead * 100:+.0f}%)")

if args.out:
    json.dump({"system": list(os.uname()), "args": vars(args),
               "runs": {f"{c}->{s}": rs for (s, c), rs in runs.items()}}, open(args.out, "w"), indent=1)
