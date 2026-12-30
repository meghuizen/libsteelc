#!/usr/bin/env bash
# Usage: tests/libc-test/run.sh <arch> <sysroot-dir>
set -euo pipefail
arch="${1:?arch}"; sysroot="${2:?sysroot (from cargo xtask dist)}"
[ -d upstream ] || { echo "submodule missing: see README.md"; exit 2; }
echo "TODO phase 1: make -C upstream CC='clang --sysroot=$sysroot -target $arch-linux-musl'"
echo "TODO: parse REPORT; any fail outside waivers.txt = exit 1"
exit 0
