#!/usr/bin/env bash
# Boots a throwaway single-validator devnet with one native asset and two
# wallets, then checks the v1 acceptance flow:
#   1. wallet A pays wallet B, and B sees the funds
#   2. B spends what it received
#   3. a second spend of an already-spent note is rejected by the validator
#
# Requires: `cometbft` v0.37.x on PATH (or COMETBFT=/path/to/cometbft), and
# the ports 8080, 26656, 26657 and 26658 to be free.
#
# Usage: deployments/scripts/devnet-smoke-test.sh [scratch-dir]
set -euo pipefail

repo_root="$(git rev-parse --show-toplevel)"
dir="${1:-$(mktemp -d)}"
cometbft="${COMETBFT:-cometbft}"
cargo="${CARGO:-cargo}"

cd "$repo_root"
"$cargo" build -p pd -p pcli
pd="$repo_root/target/debug/pd"
pcli="$repo_root/target/debug/pcli"

mkdir -p "$dir"
for w in a b; do
    "$pcli" --home "$dir/wallet-$w" init --grpc-url http://127.0.0.1:8080 \
        soft-kms generate </dev/null >/dev/null 2>&1
done
addr_a="$("$pcli" --home "$dir/wallet-a" view address 0 | tail -1)"
addr_b="$("$pcli" --home "$dir/wallet-b" view address 0 | tail -1)"
addr_b2="$("$pcli" --home "$dir/wallet-b" view address 5 | tail -1)"

printf 'amount,denom,address\n1_000__000_000,upenumbra,%s\n' "$addr_a" > "$dir/allocations.csv"
cat > "$dir/validators.json" <<'EOF'
[
  {
    "name": "devnet validator",
    "website": "https://example.invalid",
    "description": "Local devnet validator",
    "funding_streams": [],
    "sequence_number": 0
  }
]
EOF

"$pd" network --network-dir "$dir/network" generate \
    --chain-id quartz-devnet \
    --unbonding-delay 50 --epoch-duration 50 \
    --gas-price-simple 500 --timeout-commit 500ms \
    --allocations-input-file "$dir/allocations.csv" \
    --validators-input-file "$dir/validators.json" >/dev/null 2>&1

"$pd" start --home "$dir/network/node0/pd" > "$dir/pd.log" 2>&1 &
pd_pid=$!
sleep 4
"$cometbft" start --home "$dir/network/node0/cometbft" > "$dir/cometbft.log" 2>&1 &
comet_pid=$!
trap 'kill "$pd_pid" "$comet_pid" 2>/dev/null || true' EXIT
sleep 12

echo "== wallet A balance at genesis"
"$pcli" --home "$dir/wallet-a" view balance | tail -2

echo "== building two transactions that spend the same note"
"$pcli" --home "$dir/wallet-a" tx --offline "$dir/tx1.json" send --to "$addr_b" 100penumbra | tail -1
"$pcli" --home "$dir/wallet-a" tx --offline "$dir/tx2.json" send --to "$addr_b2" 250penumbra | tail -1

echo "== broadcasting the first (expected: confirmed)"
"$pcli" --home "$dir/wallet-a" tx broadcast "$dir/tx1.json" | tail -1

echo "== broadcasting the second (expected: rejected, nullifier already spent)"
if "$pcli" --home "$dir/wallet-a" tx broadcast "$dir/tx2.json" > "$dir/tx2.out" 2>&1; then
    echo "FAIL: double-spend was accepted"
    exit 1
fi
grep -q "was already spent" "$dir/tx2.out" || { echo "FAIL: unexpected rejection:"; cat "$dir/tx2.out"; exit 1; }
echo "rejected as expected"

echo "== wallet B balance, then B spends"
"$pcli" --home "$dir/wallet-b" view balance | tail -2
"$pcli" --home "$dir/wallet-b" tx send --to "$addr_a" 40penumbra | tail -1
"$pcli" --home "$dir/wallet-b" view balance | tail -2

echo "PASS (logs and wallets in $dir)"
