#!/bin/sh
# Build the Quartz post-quantum fork of CometBFT.
#
# Clones CometBFT v0.37.18, applies patches/*.patch and builds the binary.
#
# Usage: build.sh [OUTPUT]
#
#   OUTPUT                 path of the binary to write (default: ./cometbft-quartz)
#
# Environment:
#   QUARTZ_COMETBFT_SRC    source directory to use instead of a temporary one.
#                          If it does not exist, CometBFT is cloned into it and
#                          it is kept. If it is an existing clone, it must have
#                          no uncommitted changes; v0.37.18 is checked out
#                          (detached HEAD) and the patches are applied on top.
#   QUARTZ_COMETBFT_REPO   repository to clone
#                          (default: https://github.com/cometbft/cometbft)
#
# Requires git and Go >= 1.27 (the fork uses crypto/mldsa and crypto/mlkem).

set -eu

TAG=v0.37.18
REPO=${QUARTZ_COMETBFT_REPO:-https://github.com/cometbft/cometbft}

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
patch_dir=$script_dir/patches

out=${1:-./cometbft-quartz}
case $out in
	/*) ;;
	*) out=$(pwd)/$out ;;
esac

die() {
	echo "build.sh: $*" >&2
	exit 1
}

command -v git >/dev/null 2>&1 || die "git not found"
command -v go >/dev/null 2>&1 || die "go not found"

set -- "$patch_dir"/*.patch
[ -f "$1" ] || die "no patches found in $patch_dir"

# Go >= 1.27 is required.
go_version=$(go env GOVERSION)
go_minor=$(echo "$go_version" | sed -n 's/^go1\.\([0-9][0-9]*\).*/\1/p')
if [ -z "$go_minor" ] || [ "$go_minor" -lt 27 ]; then
	die "Go >= 1.27 is required, found $go_version"
fi

tmp_dir=
cleanup() {
	if [ -n "$tmp_dir" ]; then
		rm -rf "$tmp_dir"
	fi
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM

if [ -n "${QUARTZ_COMETBFT_SRC:-}" ]; then
	src=$QUARTZ_COMETBFT_SRC
else
	tmp_dir=$(mktemp -d "${TMPDIR:-/tmp}/cometbft-quartz.XXXXXX")
	src=$tmp_dir/cometbft
fi

if [ -e "$src" ]; then
	[ -d "$src/.git" ] || [ -f "$src/.git" ] || die "$src exists but is not a git checkout"
	echo "build.sh: reusing $src" >&2
	if [ -n "$(git -C "$src" status --porcelain --untracked-files=no)" ]; then
		die "$src has uncommitted changes"
	fi
	if ! git -C "$src" rev-parse -q --verify "refs/tags/$TAG^{commit}" >/dev/null; then
		git -C "$src" fetch -q --depth 1 "$REPO" "refs/tags/$TAG:refs/tags/$TAG"
	fi
	git -C "$src" checkout -q --detach "$TAG"
else
	echo "build.sh: cloning $REPO at $TAG into $src" >&2
	git clone -q --depth 1 --branch "$TAG" -c advice.detachedHead=false "$REPO" "$src"
fi

echo "build.sh: applying patches" >&2
git -C "$src" \
	-c user.name="Quartz developers" -c user.email="noreply@quartz.invalid" \
	-c commit.gpgsign=false \
	am -q --3way "$@" || {
	git -C "$src" am --abort >/dev/null 2>&1 || true
	die "applying patches failed"
}

# Identify the build by the patch set, independent of commit timestamps.
patch_id=$(cat "$@" | git hash-object --stdin | cut -c1-8)

echo "build.sh: building $out" >&2
mkdir -p "$(dirname -- "$out")"
(
	cd "$src"
	CGO_ENABLED=0 go build -mod=readonly -trimpath -tags cometbft \
		-ldflags "-X github.com/cometbft/cometbft/version.TMGitCommitHash=quartz.$patch_id" \
		-o "$out" ./cmd/cometbft
)

echo "build.sh: built $out ($("$out" version))" >&2
