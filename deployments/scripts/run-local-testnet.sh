#!/usr/bin/env bash
# Runs a multi-validator Quartz network on this machine, for testing.
#
# Every validator gets its own pd and consensus engine, each on its own ports:
# validator N uses base port 46000 + 1000*N (p2p +656, rpc +657, abci +658,
# metrics +660) and gRPC port 48080 + N.
#
# Usage: deployments/scripts/run-local-testnet.sh [validators] [dir]
#   validators   number of validators (default 4)
#   dir          where to put the network (default: a new temporary directory);
#                if it already holds a network, that network is started again
#
# Needs `pd` and `cometbft-quartz`; set PD and COMETBFT to their paths, or
# build them first (`./x build --release -p pd`, `consensus/build.sh`).
# Stop the network with Ctrl-C. Options of `pd start` can be given through its
# environment variables, for example QUARTZ_PD_HALT_HEIGHT.
set -euo pipefail

n="${1:-4}"
dir="${2:-$(mktemp -d)}"
repo_root="$(cd "$(dirname "$0")/../.." && pwd)"
pd="${PD:-$repo_root/target/release/pd}"
cometbft="${COMETBFT:-$repo_root/consensus/bin/cometbft-quartz}"

base() { echo $((46000 + 1000 * $1)); }

# An existing network directory is started again as it is.
if [ ! -d "$dir/network" ]; then
    mkdir -p "$dir"
    {
        echo "["
        for i in $(seq 0 $((n - 1))); do
            [ "$i" -gt 0 ] && echo ","
            printf '  {"name": "local validator %s", "website": "", "description": "", "funding_streams": [], "sequence_number": 0}' "$i"
        done
        echo
        echo "]"
    } > "$dir/validators.json"

    "$pd" network --network-dir "$dir/network" generate \
        --chain-id quartz-local \
        --timeout-commit "${TIMEOUT_COMMIT:-1s}" \
        --epoch-duration "${EPOCH_DURATION:-50}" \
        --unbonding-delay "${UNBONDING_DELAY:-50}" \
        --validators-input-file "$dir/validators.json" \
        ${ALLOCATION_ADDRESS:+--allocation-address "$ALLOCATION_ADDRESS"} \
        ${GAS_PRICE_SIMPLE:+--gas-price-simple "$GAS_PRICE_SIMPLE"} \
        > "$dir/generate.log" 2>&1

    # Every node is generated with the default ports and with the other nodes
    # listed as seeds on the default p2p port. Give each node its own ports and
    # point it at the others directly.
    peers=()
    for i in $(seq 0 $((n - 1))); do
        id="$("$cometbft" show-node-id --home "$dir/network/node$i/cometbft" 2>/dev/null | tail -1)"
        peers+=("$id@127.0.0.1:$(( $(base "$i") + 656 ))")
    done

    for i in $(seq 0 $((n - 1))); do
        b="$(base "$i")"
        others=""
        for j in $(seq 0 $((n - 1))); do
            [ "$j" -eq "$i" ] && continue
            others="${others:+$others,}${peers[$j]}"
        done
        cfg="$dir/network/node$i/cometbft/config/config.toml"
        sed -i.orig \
            -e "s#^proxy_app = .*#proxy_app = \"tcp://127.0.0.1:$((b + 658))\"#" \
            -e "s#^laddr = \"tcp://0.0.0.0:26657\"#laddr = \"tcp://127.0.0.1:$((b + 657))\"#" \
            -e "s#^laddr = \"tcp://0.0.0.0:26656\"#laddr = \"tcp://127.0.0.1:$((b + 656))\"#" \
            -e "s#^prometheus_listen_addr = .*#prometheus_listen_addr = \":$((b + 660))\"#" \
            -e "s#^addr_book_strict = .*#addr_book_strict = false#" \
            -e "s#^seeds = .*#seeds = \"\"#" \
            -e "s#^persistent_peers = .*#persistent_peers = \"$others\"#" \
            "$cfg"
    done

fi

pids=()
trap 'kill "${pids[@]}" 2>/dev/null || true' EXIT INT TERM

for i in $(seq 0 $((n - 1))); do
    b="$(base "$i")"
    "$pd" start --home "$dir/network/node$i/pd" \
        --grpc-bind "127.0.0.1:$((48080 + i))" \
        --metrics-bind "127.0.0.1:$((b + 900))" \
        --abci-bind "127.0.0.1:$((b + 658))" \
        --cometbft-addr "http://127.0.0.1:$((b + 657))" \
        > "$dir/pd-$i.log" 2>&1 &
    pids+=($!)
done
sleep 3
for i in $(seq 0 $((n - 1))); do
    "$cometbft" start --home "$dir/network/node$i/cometbft" > "$dir/cometbft-$i.log" 2>&1 &
    pids+=($!)
done

echo "network directory: $dir"
echo "gRPC endpoints:    $(for i in $(seq 0 $((n - 1))); do printf 'http://127.0.0.1:%s ' $((48080 + i)); done)"
echo "validator wallets: $dir/network/node*/cometbft/config/validator_spend_key.txt"
echo "logs:              $dir/pd-*.log $dir/cometbft-*.log"
wait
