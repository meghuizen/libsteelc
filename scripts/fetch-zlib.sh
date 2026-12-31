#!/usr/bin/env bash
# Fetches zlib (zlib license) into tests/smoke/zlib/upstream (gitignored).
# `cargo xtask smoke` builds it against the take-charge sysroot and runs
# its self-test: the first real-world program gate.
set -euo pipefail
cd "$(dirname "$0")/.."
dst=tests/smoke/zlib/upstream
[ -d "$dst" ] && { echo "already fetched: $dst"; exit 0; }
git clone --depth 1 --branch v1.3.1 https://github.com/madler/zlib "$dst"
echo "zlib at $dst ($(git -C "$dst" rev-parse --short HEAD))."
