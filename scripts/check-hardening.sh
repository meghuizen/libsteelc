#!/usr/bin/env bash
# Fast security lint on built artifacts (milliseconds, runs in loop tier 2).
# Usage: scripts/check-hardening.sh <path to libc.so or binary>...
set -euo pipefail
fail=0
for f in "$@"; do
  echo "== $f"
  # Full RELRO + BIND_NOW
  readelf -ld "$f" | grep -q 'GNU_RELRO'  || { echo "FAIL: no GNU_RELRO"; fail=1; }
  readelf -d  "$f" | grep -q 'BIND_NOW\|FLAGS.*NOW' || { echo "FAIL: no BIND_NOW"; fail=1; }
  # No executable stack
  readelf -l "$f" | awk '/GNU_STACK/ && /RWE/ {exit 1}' || { echo "FAIL: executable stack"; fail=1; }
  # CET (x86-64) / BTI+PAC (aarch64) property notes
  case "$(readelf -h "$f" | awk '/Machine/ {print $NF}')" in
    *X86-64*)  readelf -n "$f" | grep -q 'IBT' || { echo "FAIL: no CET/IBT note"; fail=1; } ;;
    *AArch64*) readelf -n "$f" | grep -q 'BTI' || { echo "FAIL: no BTI note"; fail=1; } ;;
  esac
done
exit $fail
