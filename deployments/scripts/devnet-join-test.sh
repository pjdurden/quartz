#!/usr/bin/env bash
# End-to-end check of open staking on this machine.
#
# Starts a local network of two validators, then:
#   1. a third node joins with `pd network join` and syncs;
#   2. its operator uploads a validator definition;
#   3. a wallet delegates to it;
#   4. after the next epoch the newcomer is in the consensus validator set and
#      every validator signs blocks.
#
# Usage: deployments/scripts/devnet-join-test.sh [dir]
#
# Needs the same binaries as devnet-smoke-test.sh, plus curl.
set -euo pipefail

dir="${1:-$(mktemp -d)}"
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
pd="${PD:-$repo_root/target/release/pd}"
pcli="${PCLI:-$repo_root/target/release/pcli}"
cometbft="${COMETBFT:-$repo_root/consensus/bin/cometbft-quartz}"
rpc0="http://127.0.0.1:46657"
rpc_j="http://127.0.0.1:49657"

fail() { echo "FAIL: $*"; exit 1; }
height() { curl -sf "$1/status" | sed -n 's/.*"latest_block_height": *"\([0-9]*\)".*/\1/p'; }
validator_count() { curl -sf "$rpc0/validators" | sed -n 's/.*"total": *"\([0-9]*\)".*/\1/p'; }

mkdir -p "$dir"
a=("$pcli" --home "$dir/wallet-a" --node http://127.0.0.1:48080)
v=("$pcli" --home "$dir/wallet-v" --node http://127.0.0.1:48089)
"${a[@]}" init --unencrypted > /dev/null
addr_a="$("${a[@]}" view address | tail -1)"

pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true; wait 2>/dev/null || true' EXIT

ALLOCATION_ADDRESS="$addr_a" GAS_PRICE_SIMPLE=500 EPOCH_DURATION=20 \
    "$repo_root/deployments/scripts/run-local-testnet.sh" 2 "$dir/net" > "$dir/testnet.out" 2>&1 &
pids+=($!)

echo "== waiting for the network to produce blocks"
for _ in $(seq 60); do
    if "${a[@]}" view sync > /dev/null 2>&1; then break; fi
    sleep 2
done
for _ in $(seq 30); do
    [ "$(height "$rpc0" || true)" -ge 2 ] 2>/dev/null && break
    sleep 2
done
[ "$(validator_count)" = 2 ] || fail "expected two validators at the start"

echo "== a third node joins"
"$pd" network --network-dir "$dir/join" join --moniker joiner \
    --tendermint-p2p-bind 127.0.0.1:49656 --tendermint-rpc-bind 127.0.0.1:49657 \
    "$rpc0" > "$dir/join.log" 2>&1
peers=""
for i in 0 1; do
    id="$("$cometbft" show-node-id --home "$dir/net/network/node$i/cometbft" 2>/dev/null | tail -1)"
    peers="${peers:+$peers,}$id@127.0.0.1:$((46656 + 1000 * i))"
done
jhome="$dir/join/node0"
sed -i.orig \
    -e "s#^proxy_app = .*#proxy_app = \"tcp://127.0.0.1:49658\"#" \
    -e "s#^prometheus_listen_addr = .*#prometheus_listen_addr = \":49660\"#" \
    -e "s#^addr_book_strict = .*#addr_book_strict = false#" \
    -e "s#^persistent_peers = .*#persistent_peers = \"$peers\"#" \
    "$jhome/cometbft/config/config.toml"
"$pd" start --home "$jhome/pd" --grpc-bind 127.0.0.1:48089 --metrics-bind 127.0.0.1:49900 \
    --abci-bind 127.0.0.1:49658 --cometbft-addr "$rpc_j" > "$dir/pd-join.log" 2>&1 &
pids+=($!)
sleep 3
"$cometbft" start --home "$jhome/cometbft" > "$dir/cometbft-join.log" 2>&1 &
pids+=($!)

for _ in $(seq 60); do
    hj="$(height "$rpc_j" || true)"; h0="$(height "$rpc0")"
    if [ -n "$hj" ] && [ "$hj" -ge $((h0 - 1)) ]; then break; fi
    sleep 2
done
[ -n "$hj" ] && [ "$hj" -ge $((h0 - 1)) ] || fail "the joining node did not sync"
echo "joined and synced at height $hj"

echo "== its operator uploads a validator definition"
"${v[@]}" init import-spend-key --unencrypted "$jhome/cometbft/config/validator_spend_key.txt" > /dev/null
addr_v="$("${v[@]}" view address | tail -1)"
"${a[@]}" tx send 10 --to "$addr_v" | tail -1
"${v[@]}" validator definition template \
    --consensus-key-file "$jhome/cometbft/config/priv_validator_key.json" \
    --file "$dir/validator.toml" > /dev/null
sed -i.orig -e 's/^enabled = false/enabled = true/' "$dir/validator.toml"
grep -q '^enabled = true' "$dir/validator.toml" || fail "could not enable the validator definition"
# Without the proof that its operator holds the consensus key, the chain
# refuses the definition: nobody can register a key they only saw.
grep -v '^consensus_key_proof' "$dir/validator.toml" > "$dir/validator-no-proof.toml"
if "${v[@]}" validator definition upload --file "$dir/validator-no-proof.toml" > "$dir/no-proof.txt" 2>&1; then
    fail "a definition without proof of the consensus key was accepted"
fi
"${v[@]}" validator definition upload --file "$dir/validator.toml" | tail -1
identity="$("${v[@]}" validator identity | grep -o 'quartzvalid1[a-z0-9]*' | head -1)"

echo "== wallet A delegates to it"
"${a[@]}" tx delegate 30000 --to "$identity" | tail -1

echo "== waiting for the next epoch"
for _ in $(seq 60); do
    [ "$(validator_count)" = 3 ] && break
    sleep 2
done
[ "$(validator_count)" = 3 ] || fail "the newcomer did not enter the validator set"

# Let a few blocks pass under the new set, then require full sets of
# signatures (a slow vote may miss an individual block).
h="$(height "$rpc0")"
for _ in $(seq 30); do
    [ "$(height "$rpc0")" -ge $((h + 6)) ] && break
    sleep 2
done
full=0
for k in 2 3 4 5; do
    signed="$(curl -sf "$rpc0/commit?height=$((h + k))" | grep -o '"block_id_flag": *2' | wc -l | tr -d ' ')"
    echo "block $((h + k)) was signed by $signed of 3 validators"
    [ "$signed" = 3 ] && full=$((full + 1))
done
[ "$full" -ge 3 ] || fail "validators are missing from most blocks"

echo "PASS (network, logs and wallets in $dir)"
