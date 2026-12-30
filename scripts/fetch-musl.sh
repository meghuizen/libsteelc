#!/usr/bin/env bash
# Fetches the pinned musl reference: headers (vendored under headers/musl)
# and the reference libc.so that `xtask abi-check` diffs against.
set -euo pipefail
MUSL_TAG="${MUSL_TAG:-v1.2.5}"   # pinned; bumping deliberately = ABI review
git clone --depth 1 --branch "$MUSL_TAG" git://git.musl-libc.org/musl headers/musl
echo "musl $MUSL_TAG under headers/musl; COPYRIGHT preserved (MIT)."
