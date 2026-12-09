#!/usr/bin/env bash
# End-to-end check of a Quartz network on this machine.
#
# Starts a local network (two validators by default), creates two wallets and
# checks that:
#   1. wallet A, funded at genesis, can pay wallet B with a memo;
#   2. B sees the money and can spend it, with its password and not without;
#   3. A can delegate to a validator and receives delegation tokens.
#
# Usage: deployments/scripts/devnet-smoke-test.sh [validators] [dir]
#
# Needs release builds of pd and pcli (`./x build --release -p pd -p pcli`)
# and the consensus engine (`consensus/build.sh consensus/bin/cometbft-quartz`).
# Set PD, PCLI or COMETBFT to use binaries from elsewhere.
set -euo pipefail

n="${1:-2}"
dir="${2:-$(mktemp -d)}"
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
pcli="${PCLI:-$repo_root/target/release/pcli}"
node="http://127.0.0.1:48080"

mkdir -p "$dir"
a=("$pcli" --home "$dir/wallet-a")
# Wallet B keeps its spend key encrypted under a password.
echo "smoke test password" > "$dir/password"
b=("$pcli" --home "$dir/wallet-b" --password-file "$dir/password")
"${a[@]}" --node "$node" init --unencrypted > /dev/null
"${b[@]}" --node "$node" init > /dev/null
grep -q '^encrypted_spend_key' "$dir/wallet-b/config.toml" || { echo "FAIL: wallet B's key is not encrypted"; exit 1; }
if grep -q '^spend_key' "$dir/wallet-b/config.toml"; then echo "FAIL: wallet B's key is stored in the clear"; exit 1; fi
addr_a="$("${a[@]}" view address | tail -1)"
addr_b="$("${b[@]}" view address | tail -1)"

ALLOCATION_ADDRESS="$addr_a" GAS_PRICE_SIMPLE="${GAS_PRICE_SIMPLE:-500}" EPOCH_DURATION=20 \
    "$repo_root/deployments/scripts/run-local-testnet.sh" "$n" "$dir/net" > "$dir/testnet.out" 2>&1 &
net_pid=$!
trap 'kill "$net_pid" 2>/dev/null || true; wait "$net_pid" 2>/dev/null || true' EXIT

echo "== waiting for the network to produce blocks"
for _ in $(seq 60); do
    if "${a[@]}" view sync > /dev/null 2>&1; then break; fi
    sleep 2
done

fail() { echo "FAIL: $*"; exit 1; }

echo "== wallet A at genesis"
"${a[@]}" view balance | tee "$dir/a0.txt"
grep -q "100000" "$dir/a0.txt" || fail "wallet A has no genesis allocation"

echo "== A pays B 100 with a memo"
"${a[@]}" tx send 100 --to "$addr_b" --memo "smoke test" | tail -2

echo "== wallet B"
"${b[@]}" view balance | tee "$dir/b1.txt"
grep -Eq "(^|[^0-9.])100quartz" "$dir/b1.txt" || fail "wallet B did not receive 100"
"${b[@]}" view notes | grep -q "smoke test" || fail "wallet B cannot read the memo"

echo "== B pays A 40"
"${b[@]}" tx send 40 --to "$addr_a" | tail -2
"${b[@]}" view balance | tee "$dir/b2.txt"
grep -q "59\." "$dir/b2.txt" || fail "wallet B's balance after paying 40 plus a fee is unexpected"

echo "== B cannot spend with a wrong password"
echo "not the password" > "$dir/wrong-password"
if "$pcli" --home "$dir/wallet-b" --password-file "$dir/wrong-password" tx send 1 --to "$addr_a" > "$dir/wrong.txt" 2>&1; then
    fail "wallet B spent with a wrong password"
fi
grep -q "wrong password" "$dir/wrong.txt" || fail "unexpected error for a wrong password"

echo "== A delegates 1000 to a validator"
validator="$("${a[@]}" query validator list | grep -o 'quartzvalid1[a-z0-9]*' | head -1)"
[ -n "$validator" ] || fail "no validator found"
"${a[@]}" tx delegate 1000 --to "$validator" | tail -2
"${a[@]}" view balance | tee "$dir/a2.txt"
grep -q "delegation_quartzvalid1" "$dir/a2.txt" || fail "wallet A holds no delegation tokens"

echo "PASS (network, logs and wallets in $dir)"
