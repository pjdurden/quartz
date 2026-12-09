#!/usr/bin/env bash
# End-to-end check of a coordinated upgrade on this machine.
#
#   1. Two validators run with the same halt height and both stop exactly
#      there, refusing to start again while the halt height is set.
#   2. `pd migrate` is run on each node (the upgrade step).
#   3. The validators restart without the halt height, the chain continues
#      from the next block, and a payment goes through.
#
# Usage: deployments/scripts/devnet-upgrade-test.sh [dir]
#
# Needs the same binaries as devnet-smoke-test.sh, plus curl.
set -euo pipefail

dir="${1:-$(mktemp -d)}"
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
pd="${PD:-$repo_root/target/release/pd}"
pcli="${PCLI:-$repo_root/target/release/pcli}"
halt=12

fail() { echo "FAIL: $*"; exit 1; }
height() { curl -sf "http://127.0.0.1:$((46657 + 1000 * $1))/status" | sed -n 's/.*"latest_block_height": *"\([0-9]*\)".*/\1/p'; }
pd_running() { pgrep -f "pd start --home $dir/net/network/node" > /dev/null; }

mkdir -p "$dir"
a=("$pcli" --home "$dir/wallet-a" --node http://127.0.0.1:48080)
b=("$pcli" --home "$dir/wallet-b" --node http://127.0.0.1:48080)
"${a[@]}" init --unencrypted > /dev/null
"${b[@]}" init --unencrypted > /dev/null
addr_a="$("${a[@]}" view address | tail -1)"
addr_b="$("${b[@]}" view address | tail -1)"

net_pid=""
stop_net() {
    [ -n "$net_pid" ] || return 0
    kill "$net_pid" 2>/dev/null || true
    wait "$net_pid" 2>/dev/null || true
    net_pid=""
}
trap stop_net EXIT

echo "== running until the halt height ($halt)"
ALLOCATION_ADDRESS="$addr_a" GAS_PRICE_SIMPLE=500 QUARTZ_PD_HALT_HEIGHT="$halt" \
    "$repo_root/deployments/scripts/run-local-testnet.sh" 2 "$dir/net" > "$dir/testnet-1.out" 2>&1 &
net_pid=$!
for _ in $(seq 90); do
    if [ "$(height 0 || true)" = "$halt" ] && ! pd_running; then break; fi
    sleep 1
done
pd_running && fail "the nodes did not stop at the halt height"
for i in 0 1; do
    grep -q "reached the halt height" "$dir/net/pd-$i.log" || fail "node $i did not report the halt"
done
h0="$(height 0 || true)"; h1="$(height 1 || true)"
echo "both nodes stopped; consensus engines are at heights ${h0:-?} and ${h1:-?}"
[ "${h0:-$halt}" -le "$halt" ] && [ "${h1:-$halt}" -le "$halt" ] || fail "a node went past the halt height"
stop_net

echo "== a halted node refuses to start while the halt height is set"
QUARTZ_PD_HALT_HEIGHT="$halt" "$pd" start --home "$dir/net/network/node0/pd" \
    --grpc-bind 127.0.0.1:48080 --metrics-bind 127.0.0.1:46900 --abci-bind 127.0.0.1:46658 \
    > "$dir/pd-refuse.log" 2>&1 || true
grep -q "not starting" "$dir/pd-refuse.log" || fail "a halted node started again"

echo "== the upgrade step"
for i in 0 1; do
    "$pd" migrate --home "$dir/net/network/node$i/pd" | tail -1
done

echo "== restarting without the halt height"
"$repo_root/deployments/scripts/run-local-testnet.sh" 2 "$dir/net" > "$dir/testnet-2.out" 2>&1 &
net_pid=$!
for _ in $(seq 90); do
    h="$(height 0 || true)"
    [ -n "$h" ] && [ "$h" -ge $((halt + 3)) ] && break
    sleep 1
done
[ -n "$h" ] && [ "$h" -ge $((halt + 3)) ] || fail "the chain did not continue after the halt"
echo "the chain continued to height $h"

echo "== a payment after the restart"
"${a[@]}" tx send 5 --to "$addr_b" | tail -1
"${b[@]}" view balance | tee "$dir/b.txt"
grep -Eq "(^|[^0-9.])5quartz" "$dir/b.txt" || fail "the payment did not arrive"

echo "PASS (network, logs and wallets in $dir)"
