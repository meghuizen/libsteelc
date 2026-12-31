# Lessons from existing Rust libc implementations (surveyed 2026-12)

Projects studied: relibc (Redox, MIT), c-ward/c-gull + Eyra + Origin
(sunfishcode, Apache-2.0/MIT dual), rustix (safe syscall layer),
historical: steed, rlibc. License note: relibc is MIT and the
c-ward/origin family carries an MIT option, so READING both is fine;
port only from MIT-licensed revisions and say so in the commit.

## What they validate about our design

- **Thin C-ABI layer over idiomatic-Rust internals** is exactly
  c-ward's stated architecture ("a C ABI layer on top of
  Rust-idiomatic libraries, rather than significant implementation
  code of its own") — our cabi (delegation-only) over cstd/simdstr/
  rt/sys mirrors it independently. Keep enforcing it.
- **A stable libc ABI above a swappable platform layer** is relibc's
  model (Linux raw syscalls vs redox-rt behind one API) — our sys
  crate is that seam; multi-kernel is possible later without touching
  cabi.
- **Origin** (program/thread startup-shutdown in Rust) covers the same
  ground as our rt: they also hit the detached-thread
  stack-unmap-on-exit problem we solved; their asm trampoline answer
  matches ours.

## What they teach us to avoid

- relibc's own retrospective: "writing libc in Rust doesn't
  automatically make it safe" — some functions use slices unsafely,
  some use raw pointers directly. Our counter: every unsafe block
  carries a SAFETY comment (clippy enforces), kernels get differential
  tests + fuzz targets, and logic lives in no_std crates with narrow
  contracts. Keep the bar.
- Eyra/c-ward are nightly-only and lack dynamic linking — staying on
  stable Rust and treating dlopen/ld.so as a first-class (secure)
  phase is a differentiator worth protecting.
- relibc generates C headers from Rust (cbindgen); we deliberately
  ship musl's headers instead — the ABI oracle IS the header set, so
  drift is impossible by construction. Documented choice, keep it.

## What to adopt

- **rustix's typed-fd / typed-flags discipline** inside our own layers:
  sys stays raw (numbers in, -errno out), but cstd/rt code calling sys
  should use the narrow safe wrappers we already write per family —
  never re-derive flag bits locally. When a sys wrapper grows a second
  caller with the same prelude, promote the prelude into sys.
- **c-ward's coexist-with-libc mode** parallels our hosted feature;
  their experience says the seam must be per-symbol, not per-crate —
  our env_cell()/HOSTED pattern already does this; apply the same
  pattern to future stateful families (locale, dl).
- **Upstream test reuse**: relibc leans on ported test programs; we
  already ratchet musl's libc-test (24 suites) + three real-program
  smokes + abi coverage floor. The lesson that scales: every new
  family lands WITH its upstream functional test wired in, never
  "tests later" (this is now the standing rule for the POSIX breadth
  waves).

## Code-level study checkouts (vendor/, gitignored)

`scripts/fetch-rust-libcs.sh` clones relibc, c-ward and origin into
vendor/ as study material. Porting policy: relibc is MIT — port with
"parts ported from relibc (MIT)" in the commit; c-ward/origin are
Apache-2.0/MIT dual — use the MIT option, same attribution rule.
Mechanics may be ported; their (laxer) security policy never is.
High-value references found:

- vendor/relibc/src/ld_so/ — a complete Rust dynamic linker (~4.5k
  lines): TLS module ids, static-TLS-block placement per arch,
  STT_TLS resolution, Tcb allocation. THE reference for our dlopen
  TLS phase.
- vendor/relibc/src/header/spawn/ — posix_spawn attr/file_actions
  structures and child-side apply order.
- vendor/relibc/src/header/ifaddrs/ — getifaddrs over netlink.
- vendor/origin/src/relocate.rs — compact self-relocation ordering.
- vendor/relibc/src/sync/ — their mutex/cond (informational; musl
  stays the behavioral oracle).

## Status of the field (for positioning)

- relibc: active (Jan 2026: rustc+cargo self-hosting on Redox; April
  2026: hardware-focused improvements), POSIX-oriented, Redox-first.
- Eyra/c-ward: working on x86-64/x86/aarch64/riscv64 Linux, nightly
  Rust, "not as mature as major libcs", no dynamic linking.
- Nobody in the Rust-libc field ships: hardened allocator with mseal'd
  metadata, SIMD string kernels with proven worst-case bounds,
  in-process DNS cache, or a secure-by-default dlopen. That set is
  libsteelc's lane.
