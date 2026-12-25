#!/bin/sh
# Check the size model (model.py) against sizes encoded by the patched CometBFT.
#
# Usage: consensus/loadtest/check-sizes.sh [OUTPUT.jsonl]
#
#   QUARTZ_COMETBFT_SRC     a CometBFT tree that already has the patches (it is
#                           not modified). Default: clone and patch a new one
#                           in a temporary directory with consensus/build.sh.
#   VALIDATORS              comma-separated validator counts to encode
#
# Fails if any modelled size differs from the encoded one by a single byte.
set -eu

here=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/quartz-sizes.XXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
out=${1:-$tmp/sizes.jsonl}
case $out in /*) ;; *) out=$(pwd)/$out ;; esac

src=${QUARTZ_COMETBFT_SRC:-}
if [ -z "$src" ]; then
	src=$tmp/cometbft
	QUARTZ_COMETBFT_SRC=$src "$here/../build.sh" "$tmp/cometbft-quartz"
fi
src=$(CDPATH= cd -- "$src" && pwd)
[ -d "$src/crypto/mldsa65" ] || { echo "check-sizes.sh: $src does not have the Quartz patches" >&2; exit 1; }

printf '{"Replace": {"%s": "%s"}}\n' \
	"$src/types/quartz_encoded_sizes_test.go" "$here/encoded_sizes_test.go" > "$tmp/overlay.json"
(
	cd "$src"
	QUARTZ_SIZES_OUT=$out \
	QUARTZ_SIZES_VALIDATORS=${VALIDATORS:-1,4,10,25,50,80,100,140,150,200,300} \
		go test -mod=readonly -overlay "$tmp/overlay.json" -count=1 -run '^TestQuartzEncodedSizes$' ./types/
)
python3 "$here/model.py" check "$out"
