#!/bin/sh
# Regenerate crates/proto/src/gen from the .proto files. Needs pixi (for protoc and the pinned Rust).
set -e
cd "$(dirname "$0")/proto-compiler"
export CC=/usr/bin/clang CXX=/usr/bin/clang++
exec pixi exec --spec libprotobuf --spec rust=1.95.0 -- cargo run
