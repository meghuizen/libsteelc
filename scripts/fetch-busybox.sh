#!/usr/bin/env bash
# Fetches busybox (GPL-2.0 — BUILD INPUT for smoke testing only, never
# linked into libsteelc artifacts we ship; gitignored) into
# tests/smoke/busybox/upstream. `cargo xtask smoke` builds a minimal
# applet set against the take-charge sysroot.
set -euo pipefail
cd "$(dirname "$0")/.."
dst=tests/smoke/busybox/upstream
[ -d "$dst" ] && { echo "already fetched: $dst"; exit 0; }
git clone --depth 1 --branch 1_37_0 https://git.busybox.net/busybox "$dst" 2>/dev/null ||
    git clone --depth 1 --branch 1_37_0 https://github.com/mirror/busybox "$dst"
echo "busybox at $dst ($(git -C "$dst" rev-parse --short HEAD))."
