#!/usr/bin/env bash
# Fetches upstream libc-test (MIT) into tests/libc-test/upstream
# (gitignored, like headers/musl). `cargo xtask libc-test` builds a
# growing subset against the take-charge libc.a; see
# tests/libc-test/README.md.
set -euo pipefail
cd "$(dirname "$0")/.."
dst=tests/libc-test/upstream
[ -d "$dst/.git" ] && { echo "already fetched: $dst"; exit 0; }
git clone --depth 1 https://repo.or.cz/libc-test.git "$dst" 2>/dev/null ||
    git clone --depth 1 https://github.com/bminor/libc-test "$dst"
echo "libc-test at $dst ($(git -C "$dst" rev-parse --short HEAD); MIT, see COPYRIGHT)."
