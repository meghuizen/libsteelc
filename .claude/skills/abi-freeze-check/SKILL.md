---
name: abi-freeze-check
description: Verify a change does not break the frozen musl ABI — run before merging anything that touches abi/, cabi/, headers/ or linker behavior.
---

# ABI freeze check

The ABI is the product. This check is cheap; breaking the ABI is not.

1. `cargo xtask abi-check` — symbol and layout diff against the pinned musl
   reference (fetch with scripts/fetch-musl.sh if missing).
2. Any diff is a bug unless ALL of these hold:
   - it is an addition (tier-2 extension), never a change or removal;
   - it cannot collide with a current or future musl symbol;
   - docs/requirements.md tier-2 rationale exists (proof of real-world breakage).
3. Struct layouts: size/align/offset identical per arch. A "better" layout is
   still a bug.
4. Check `verify::symbol_coverage` did not go down.
5. Loader behavior (phase 3+): ld.so changes need a libc-test + smoke run with
   dynamically linked binaries, both arches.

Never bump MUSL_TAG casually: that is an ABI review with its own PR.
