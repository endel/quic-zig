#!/usr/bin/env bash
# MoQ end-to-end checks against our own binaries. No docker, no peers.
#
#   tools/moq_local.sh
#
# Covers what the unit tests cannot: that the pieces talk to each other
# over a real connection. Peer interop is tools/moq_interop.sh.
set -uo pipefail
# Backgrounded peers are killed on purpose; without this the shell prints
# a "Terminated" line for each, which buries the results.
set +m

cd "$(dirname "$0")/.."

TMP=$(mktemp -d)
PIDS=()
kill_quietly() {
  for p in "$@"; do kill "$p" 2>/dev/null; done
  wait "$@" 2>/dev/null
}
cleanup() {
  kill_quietly "${PIDS[@]:-}"
  rm -rf "$TMP"
}
trap cleanup EXIT

PASS=0
FAIL=0
report() { # name, ok?, detail
  if [ "$2" = 1 ]; then
    printf '  PASS  %s\n' "$1"; PASS=$((PASS + 1))
  else
    printf '  FAIL  %s%s\n' "$1" "${3:+ — $3}"; FAIL=$((FAIL + 1))
  fi
}

for bin in moq-relay moq-client moq-test-client moq-lite moq-lite-relay; do
  [ -x "zig-out/bin/$bin" ] || { echo "build first: zig build" >&2; exit 1; }
done

# Ports unlikely to collide with the interop runner's.
IETF_PORT=4461
LITE_RELAY_PORT=4462
LITE_ORIGIN_PORT=4463
CERT=interop/certs/browser/server.crt
KEY=interop/certs/browser/server.key

start() { # logfile, cmd...
  local log=$1; shift
  "$@" > "$log" 2>&1 &
  PIDS+=($!)
  sleep 1.5
}

# All the tests the client plans, whose number it says itself.
interop() { # name, url, draft
  local log ok plan
  log="$TMP/tap-${2%%:*}-$3.txt"
  zig-out/bin/moq-test-client --relay "$2" --draft "$3" --tls-disable-verify > "$log" 2>&1
  ok=$(grep -cE '^ok ' "$log")
  plan=$(sed -n 's/^1\.\.//p' "$log")
  [ "$ok" = "$plan" ] && report "$1, draft-$3 ($ok/$plan)" 1 \
                      || report "$1, draft-$3" 0 "$ok/${plan:-?}"
}

echo "=== IETF MoQ Transport ==="
start "$TMP/ietf-relay.log" zig-out/bin/moq-relay --open --port "$IETF_PORT"

for draft in 17 18 22; do
  interop "interop client" "moqt://127.0.0.1:$IETF_PORT/" "$draft"
done

# Objects on subgroup streams, and the same over datagrams.
for draft in 17 18 22; do
  for mode in streams datagrams; do
    ns="d$draft-$mode"
    flag=""; [ "$mode" = datagrams ] && flag="--datagrams"
    zig-out/bin/moq-client --addr "127.0.0.1:$IETF_PORT" --ns "$ns" --track cam \
        --mode publish --draft "$draft" $flag > "$TMP/pub.log" 2>&1 &
    pub=$!; PIDS+=($pub)
    sleep 1
    zig-out/bin/moq-client --addr "127.0.0.1:$IETF_PORT" --ns "$ns" --track cam \
        --draft "$draft" > "$TMP/sub-$ns.log" 2>&1 &
    sub=$!; PIDS+=($sub)
    sleep 4
    kill_quietly $pub $sub
    pat='Object track'; [ "$mode" = datagrams ] && pat='Datagram track'
    n=$(grep -cE "$pat" "$TMP/sub-$ns.log")
    [ "$n" -ge 2 ] && report "$mode, draft-$draft ($n received)" 1 \
                   || report "$mode, draft-$draft" 0 "$n received"
  done
done

echo
echo "=== MoQ over WebTransport ==="
WT_PORT=4467
start "$TMP/wt-relay.log" zig-out/bin/moq-relay --open --port "$WT_PORT"
for draft in 17 18 22; do
  interop "WebTransport relay" "https://127.0.0.1:$WT_PORT/moq" "$draft"
done

echo
echo "=== moq-lite ==="
start "$TMP/lite-origin.log" zig-out/bin/moq-lite serve \
    --port "$LITE_ORIGIN_PORT" --broadcast clock --track seconds \
    --cert "$CERT" --key "$KEY"
start "$TMP/lite-relay.log" zig-out/bin/moq-lite-relay --open \
    --port "$LITE_RELAY_PORT" --cert "$CERT" --key "$KEY"

zig-out/bin/moq-lite subscribe --url "https://127.0.0.1:$LITE_ORIGIN_PORT/" \
    --broadcast clock --track seconds --tls-disable-verify --seconds 4 \
    > "$TMP/lite-origin-sub.log" 2>&1
n=$(grep -cE '^  ts=' "$TMP/lite-origin-sub.log")
[ "$n" -ge 4 ] && report "origin -> subscriber ($n frames)" 1 \
               || report "origin -> subscriber" 0 "$n frames"

zig-out/bin/moq-lite publish --url "https://127.0.0.1:$LITE_RELAY_PORT/" \
    --broadcast clock --track seconds --tls-disable-verify --seconds 10 \
    > "$TMP/lite-pub.log" 2>&1 &
PIDS+=($!)
sleep 1.5
zig-out/bin/moq-lite subscribe --url "https://127.0.0.1:$LITE_RELAY_PORT/" \
    --broadcast clock --track seconds --tls-disable-verify --seconds 5 \
    > "$TMP/lite-relay-sub.log" 2>&1
n=$(grep -cE '^  ts=' "$TMP/lite-relay-sub.log")
[ "$n" -ge 3 ] && report "publisher -> relay -> subscriber ($n frames)" 1 \
               || report "publisher -> relay -> subscriber" 0 "$n frames"

# A subscription for something nobody publishes is a stream reset, not a
# message, so the subscriber simply gets nothing.
zig-out/bin/moq-lite subscribe --url "https://127.0.0.1:$LITE_RELAY_PORT/" \
    --broadcast nothing --track here --tls-disable-verify --seconds 3 \
    > "$TMP/lite-missing.log" 2>&1
n=$(grep -cE '^  ts=' "$TMP/lite-missing.log")
[ "$n" = 0 ] && report "unknown broadcast is refused" 1 \
             || report "unknown broadcast is refused" 0 "$n frames arrived"

echo
echo "=== Who may publish ==="
AUTH_PORT=4464
LITE_AUTH_PORT=4465
echo 'a-token live/alice' > "$TMP/tokens"

for bin in moq-relay moq-lite-relay; do
  start "$TMP/unsaid.log" "zig-out/bin/$bin" --port "$AUTH_PORT"
  kill -0 "${PIDS[${#PIDS[@]}-1]}" 2>/dev/null && ok=0 || ok=1
  report "$bin doesn't start until told" "$ok"
done

start "$TMP/auth-relay.log" zig-out/bin/moq-relay --auth "$TMP/tokens" --port "$AUTH_PORT"
start "$TMP/lite-auth-relay.log" zig-out/bin/moq-lite-relay --auth "$TMP/tokens" \
    --port "$LITE_AUTH_PORT" --cert "$CERT" --key "$KEY"

# All at once: the publishers, each with its token if any, then a viewer for
# each, who has none.
CASES="own:alice:a-token none:alice: other:bob:a-token unknown:alice:x"
for mode in publish subscribe; do
  for c in $CASES; do
    IFS=: read -r name who token <<< "$c"
    [ "$mode" = publish ] || token=
    for draft in 17 18 22; do
      zig-out/bin/moq-client --addr "127.0.0.1:$AUTH_PORT" --ns "live,$who" --track "$name-$draft" --draft "$draft" \
          --mode "$mode" ${token:+--token "$token"} > "$TMP/auth-$mode-$name-$draft.log" 2>&1 &
      PIDS+=($!)
    done
    zig-out/bin/moq-lite "$mode" --url "https://127.0.0.1:$LITE_AUTH_PORT${token:+?jwt=$token}" \
        --broadcast "live/$who/$name" --track seconds --tls-disable-verify --seconds 5 \
        > "$TMP/auth-$mode-$name-lite.log" 2>&1 &
    PIDS+=($!)
  done
  sleep 2.5
done
for c in $CASES; do
  name=${c%%:*}
  for draft in 17 18 22 lite; do
    n=$(grep -cE 'Object track|^  ts=' "$TMP/auth-subscribe-$name-$draft.log")
    if [ "$name" = own ]; then
      [ "$n" -ge 1 ] && ok=1 || ok=0
    else # moq-lite has no answer to an announcement
      [ "$n" = 0 ] && { [ "$draft" = lite ] || grep -q 'REQUEST_ERROR code=1 ' "$TMP/auth-publish-$name-$draft.log"; } && ok=1 || ok=0
    fi
    case $name in
      own) what="publishes with its token" ;;
      none) what="refused without a token" ;;
      other) what="refused another's namespace" ;;
      unknown) what="refused with a token nobody has" ;;
    esac
    report "$what, $([ "$draft" = lite ] && echo moq-lite || echo "draft-$draft") ($n received)" "$ok"
  done
done
grep -q 'a-token' "$TMP"/*auth*.log && ok=0 || ok=1
report "no log has the token" "$ok" "$(grep -l 'a-token' "$TMP"/*auth*.log | xargs -n1 basename 2>/dev/null | tr '\n' ' ')"

echo
echo "  $PASS passed, $FAIL failed"
[ "$FAIL" = 0 ]
