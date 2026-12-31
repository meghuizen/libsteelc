# Plan: libc-level hardening inspired by Fil-C (deferred)

Status: PLANNED, not started. Written 2026-12-31 after studying
https://fil-c.org/how, /invisicaps.html and /runtime.html.

## Scope decision

Fil-C gets full spatial + temporal memory safety by rewriting every
unsafe operation in LLVM IR, giving pointers a second trusted word
(InvisiCaps), running a concurrent GC, and using its own ABI with
`pizlonated_` symbol mangling. That is compiler territory: it needs
codegen cooperation and breaks the frozen musl ABI. **None of that
belongs in libsteelc.**

What does belong in a libc is everything that passes through our hands:
the heap, streams, stored handlers, and control-flow metadata at
startup/longjmp. Fil-C's own runtime split confirms the boundary — its
"libc sandwich" keeps a plain musl (`libyoloc.so`) underneath for
syscalls and startup, and layers the capability world on top.

The tracks below are ordered by value/cost. Each stays inside the musl
ABI, hardening-on-by-default or opt-in per SECURITY.md rules.

## Track 1 — `_FORTIFY_SOURCE` runtime family

The `__*_chk` symbols (`__memcpy_chk`, `__strcpy_chk`, `__snprintf_chk`,
`__vfprintf_chk`, `__read_chk`, ...) plus musl-style fortify headers.
The compiler computes `__builtin_object_size`; we only supply the
checked fall-through implementations that abort on overflow.

- ABI-compatible: these are ordinary exports; glibc-built binaries that
  reference them start working on us, and hardened-distro builds
  (`-D_FORTIFY_SOURCE=2/3`) get real protection.
- Implementation: thin wrappers over the existing kernels; abort path
  via rt::abort with a diagnostic. Each wrapper is delegation (cabi) to
  one bounds check + the real routine (cstd).
- Tests: libc-test fortify cases where available + our own overflow
  conformance tests (must abort, not corrupt).
- Effort: small. Highest compat value per line of code in this plan.

## Track 2 — pointer mangling + internal vtable checks

Protect libc-owned function pointers at rest, like glibc PTR_MANGLE and
musl's FILE-vtable hardening:

- Mangle (XOR with a per-process secret from AT_RANDOM + rotate) every
  function pointer stored long-lived in writable memory: atexit/
  at_quick_exit handlers, pthread_atfork lists, mq_notify SIGEV_THREAD
  thunks, timer callbacks.
- FILE: validate the operations table pointer against the known set
  before indirect calls (musl's `__ofl` style check), so a heap
  overflow into a FILE cannot redirect fwrite.
- The sealed-RELRO string dispatch table already follows this
  philosophy; this track extends it to mutable structures.
- Effort: small-medium. No ABI impact, no measurable overhead.

## Track 3 — ARM MTE opt-in in the allocator

The hardware analog of InvisiCaps' deterministic use-after-free: tag
heap granules, retag on free, faults are synchronous.

- aarch64 is a tier-A arch; probe HWCAP2_MTE, `PROT_MTE` on slab
  mappings, random tag per object (exclude-mask so adjacent objects
  always differ), retag + lock on free. SYNC mode default when enabled;
  env/tunable opt-in (`STEELC_MTE=sync|async|off`), documented in
  SECURITY.md as an opt-in (it changes malloc's memory, so default-off
  until burned in).
- Interacts with: zero-on-free (tag write can combine with the zeroing
  store via STZG), quarantine (tag reuse spacing), realloc.
- Tests under QEMU with MTE emulation (`-cpu max,mte=on`); bench row to
  prove the ~0 cost when disabled.
- Effort: medium. Biggest security payoff in this plan.

## Track 4 — GWP-ASan-style sampling guards

Probabilistic production detection of UAF/OOB at ~zero overhead, purely
in the allocator: sample 1/N allocations into a dedicated pool of
guard-paged slots (PROT_NONE on both sides, right-aligned to catch
overflow, left-aligned alternately for underflow), delayed reuse to
catch UAF as faults with a readable report.

- Opt-in via tunable (`STEELC_GWP=rate`), report through the existing
  abort diagnostic path.
- Effort: small-medium; independent of Track 3 and useful on x86 too.

## Track 5 — CET / shadow-stack enablement (x86_64)

We own crt1, steelc-ld, setjmp/longjmp, ucontext and signal return —
exactly where CET support must live:

- Emit GNU property notes (IBT + SHSTK) from our asm/crt; `ENDBR64` at
  indirect-entry points; make steelc-ld check/merge property notes when
  loading objects.
- setjmp/longjmp save/restore SSP (`rdsspq`/`incsspq` walk), ucontext
  and sigreturn paths likewise; pthread stacks get shadow stacks via
  `map_shadow_stack(2)`.
- aarch64 twin: BTI notes + `bti c` landing pads (likely cheaper to do
  first), GCS later.
- Effort: medium. Mostly mechanical but touches every context-switch
  primitive; needs careful qemu + real-hardware testing.

## Track 6 — Fil-C compatibility as the Yolo layer

Fil-C's sandwich uses a mostly-unmodified musl underneath, reached only
through `libpizlo.so` for syscalls and a few low-level functions. Being
a drop-in musl means we should slot in there.

- Verify libsteelc works as the `libyoloc.so` substitute (build Fil-C's
  stack against our dist; run their test suite's Yolo side).
- Optional follow-up: a shim exposing their `pizlonated_syscalls.h`
  surface directly over steelc-sys, skipping the C libc layer entirely
  (their API, from the `deluge` branch, is small and syscall-shaped).
- Effort: mostly integration testing; the shim is small but only worth
  it if the verification shows demand.

## Track 7 — CHERI readiness (horizon)

True hardware capabilities (Morello, RISC-V CHERI) give the InvisiCaps
guarantee without a GC or new ABI-on-x86. A Rust codebase ports to
purecap far more cleanly than C musl (provenance is already explicit in
our sys/alloc layers). No work now; keep `usize`-vs-pointer provenance
discipline (strict-provenance lints) so the door stays open.

- Near-term action: enable `lossy_provenance_casts` /
  `fuzzy_provenance_casts` lints as warnings in sys/alloc/rt and fix
  what surfaces.

## Explicitly rejected (does not fit a libc)

- InvisiCaps/per-pointer capabilities, capability propagation, GC,
  two-word pointers, `pizlonated_` ABI: requires owning codegen; breaks
  the frozen musl ABI (non-negotiable #1).
- App-wide CFI or bounds on application pointers: a libc cannot enforce
  what lives in the app's codegen.

## Ordering and gates

Suggested order: 1 → 2 → 4 → 3 → 5 → 6 (7 is ambient discipline).
Every track follows the standing rules: hardening stays on or is a
documented opt-in in SECURITY.md; new parsers (property-note parsing in
track 5) get a same-day fuzz target; performance claims only with bench
output; `cargo xtask ci --full` green per merge.
