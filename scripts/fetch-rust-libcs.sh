#!/usr/bin/env bash
# Study checkouts of Rust libc implementations (gitignored, never
# linked): relibc (MIT — porting allowed with attribution in the
# commit), c-ward/origin (Apache-2.0/MIT dual — use the MIT option).
set -euo pipefail
cd "$(dirname "$0")/.."
mkdir -p vendor
[ -d vendor/relibc ] || git clone --depth 1 https://gitlab.redox-os.org/redox-os/relibc vendor/relibc
[ -d vendor/c-ward ] || git clone --depth 1 https://github.com/sunfishcode/c-ward vendor/c-ward
[ -d vendor/origin ] || git clone --depth 1 https://github.com/sunfishcode/origin vendor/origin
for d in relibc c-ward origin; do echo "$d: $(git -C vendor/$d rev-parse --short HEAD)"; done
