#!/usr/bin/env bash
# Pinned musl checkout + build (MIT, the ABI oracle): provides
# vendor/musl-install/bin/musl-gcc and lib/libc.a for the cross-libc
# bench. Build input only, gitignored, never shipped.
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p vendor
[ -d vendor/musl ] || git clone --depth 1 --branch v1.2.5 git://git.musl-libc.org/musl vendor/musl
cd vendor/musl
./configure --prefix="$(pwd)/../musl-install" --disable-shared >/dev/null
make -j"$(nproc)" >/dev/null
make install >/dev/null
echo "musl: $(../musl-install/bin/musl-gcc -dumpversion 2>/dev/null || echo installed)"
