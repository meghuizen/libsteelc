# libm performance plan (phase 2+)

Status: phase 1 (in flight) is a correctness-first port of musl's
src/math — bit-exact against the musl oracle, scalar, FMA-free, no
tables beyond musl's own. This document plans the performance work on
top of it. Nothing here may regress correctness: every step is gated
by the ulp test suite and the exhaustive-f32 runs described below.

## Ground rules

- Correctness gates first: a perf change lands only with (a) the
  differential/ulp suite green, (b) for unary f32 functions an
  exhaustive 2^32-input sweep against the reference (hours on this VM;
  run per release, not per commit — `cargo xtask bench --exhaustive`),
  (c) bench numbers in the commit message (CLAUDE.md: no "feels
  faster").
- License boundaries: ARM optimized-routines (AOR) is MIT — porting is
  allowed and is the main source. musl is MIT. core-math (CNRS) and
  RLIBM need a license check before any porting (action item A0).
  LLVM libc is Apache-2-with-exception: do NOT port from it.
- `#![no_builtins]` stays on steelc-math; perf work must never
  reintroduce compiler libcalls (self-recursion lesson).

## Baseline measurement (do this first)

- `cargo xtask bench math`: per-function latency (serial dependency
  chain) and throughput (independent calls) in ns/call over
  distribution-aware inputs (uniform exponent, subnormals, near
  branch-cuts like |x| near pi/2 for tan, x near 1 for log), compared
  against (1) host glibc, (2) the built musl in target/musl-build.
- Record a checked-in baseline JSON; xtask flags regressions > 5%.
- perf stat (cycles, branch-misses, L1d misses) for the top offenders.

## Phase A — scalar fast paths (biggest win/effort ratio)

1. FMA variants of exp/log/pow/sin/cos polynomial kernels. musl's
   generic C avoids FMA; AOR's variants use it and cut 20-40% latency.
   aarch64: FMA is baseline — use it unconditionally. x86_64: runtime
   dispatch on FMA3 via the existing hwcaps/RELRO-sealed dispatch table
   planned for simdstr (shared mechanism — build it once, both crates
   use it). riscv64: D extension baseline, fmadd is always there.
2. Branch-layout passes on the ported code: musl's special-case checks
   (NaN/inf/subnormal) first; restructure to the AOR pattern (single
   top-exponent-range test, cold path out of line, `#[cold]`).
3. sqrt/fabs/floor/ceil/trunc/rint as single hardware instructions via
   inline asm per arch (already phase-1 scope; verify codegen emits no
   calls and no spills).

## Phase B — float32 functions on AOR algorithms

expf/logf/log2f/powf/sinf/cosf/tanf: AOR's f32 routines use small
tables + f64 arithmetic internally and are 2-4x faster than computing
via the f64 path. Port them (MIT) as the f32 entry points, keeping the
musl-ported versions as the reference in tests. Exhaustive 2^32 sweeps
make this the safest category to optimize.

## Phase C — vector math

- Target API: glibc libmvec ABI (`_ZGVbN2v_sin`, `_ZGVcN4v_expf`, ...)
  so `-ffast-math -ftree-vectorize` binaries link; plus a plain
  steelc batch API (`steelc_vsin(dst, src, n)`).
- Kernels from AOR's AdvSIMD (aarch64) and port the same algorithms to
  AVX2 (x86_64) via the Lanes-style abstraction; riscv64 RVV is TODO
  phase 3 (hardware to test on is scarce).
- Dispatch through the same sealed hwcaps table as phase A.
- Gate: vector results must match the scalar function within 1 ulp
  per lane (libmvec's own tolerance is 4 ulp; we aim tighter and
  document where we accept 2).

## Phase D — correct rounding where it is free

core-math has shown several functions where correctly-rounded is as
fast as or faster than traditional 1-ulp code (cbrt, log2, exp10).
After the license check (A0), adopt per-function where the bench shows
no regression; advertise `cr` status per function in docs. If the
license blocks porting, RLIBM's published polynomial coefficients +
our own implementation is the fallback path.

## Non-goals

- No -ffast-math-style shortcuts in the default build: hardening and
  IEEE conformance stay on (CLAUDE.md).
- No per-call errno elision: musl's errno behavior is ABI.
- No long-double (x87 80-bit) fast paths: correctness-only, lowest
  priority (f128 on aarch64/riscv64 is softfloat anyway).

## Order of execution

A0 license check -> baseline bench -> A1 FMA kernels (exp/log/pow) ->
A2 branch layout (sin/cos/tan) -> B (f32 family) -> C vector (aarch64
first, then AVX2) -> D per-function CR adoption.
