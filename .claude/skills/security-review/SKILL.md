---
name: security-review
description: Security review checklist for libsteelc changes — hardening regressions, unsafe audit, parser exposure, supply chain. Use on every PR that touches unsafe code, parsers, the allocator, rt/asm or dependencies.
---

# Security review

Baseline: SECURITY.md. Hardening is on by default; this review guards that.

1. unsafe audit: every new `unsafe` block has a `// SAFETY:` comment proving
   the contract. unsafe outside sys/rt/cabi/simdstr-lanes is a design smell.
2. Hardening regression: `scripts/check-hardening.sh` on all built artifacts
   (RELRO, BIND_NOW, no exec stack, CET/BTI notes). New asm: endbr64/bti c on
   every indirect-call target, pointer mangling where applicable.
3. Parser exposure: new or changed input parsing -> fuzz target exists and ran
   locally (`cargo +nightly fuzz run <t> -- -max_total_time=60`). Crash inputs
   go into fuzz/corpus as regression tests.
4. Allocator invariants: metadata stays out-of-band; detection (double free,
   invalid free) still aborts; randomization not weakened. Perf changes to the
   allocator need bench output AND this list.
5. Entropy: getrandom(2) only. Any new RNG, hash or crypto primitive in libc
   is rejected — that belongs above us (post-quantum boundary, SECURITY.md).
6. Supply chain: new/changed dependency -> cargo-deny green, cargo-vet entry,
   MIT or dual-with-MIT only, lockfile pinned.
7. Secrets hygiene: no key material, no test credentials, no network calls in
   build scripts.
