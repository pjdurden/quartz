#!/bin/sh
# Run cargo with the pinned toolchain (rust-toolchain.toml) and the system C/C++ compiler.
export CC=/usr/bin/clang CXX=/usr/bin/clang++
exec pixi exec --spec rust=1.83.0 -- cargo "$@"
