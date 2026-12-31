# Architecture

The full rationale and the layer diagram live in the design document
("Rust libc - architecture, orchestration and scaffolding"); this is the
in-repo working copy.

## Layers (dependencies point strictly downward)

C software -> cabi -> { alloc, simdstr, stdio, math, thread, net, dns } -> rt -> sys -> kernel.
`abi` is the only shared crate (the contract, no logic). `ld` stands beside the
stack (uses only sys) and is a separate artifact. `compat-glibc` is a separate
package, never part of libc.so.

## Rules

- cabi contains no logic: every export delegates. Audit = cabi vs the abi symbol list.
- Components do not import each other, except named edges
  (thread -> sys, stdio -> thread, dns -> net: getaddrinfo's
  `%interface` scope ids and getnameinfo's scope names resolve through
  if_nametoindex/if_indextoname). stdio buffers default to the pipe
  capacity (64 KiB) with writev/readv coalescing — a shell-pipeline
  filter pays one syscall per pipe-full, not per line — and offers an
  opt-in lossless async writer (ring + flusher thread) so a slow peer
  (terminal, pipe) never throttles the program; see stdio/src/lib.rs.
  Multi-process: one flush is one write(2) ending on a newline boundary
  for line-buffered streams, so kernel pipe atomicity (<= PIPE_BUF)
  keeps parallel writers' lines intact, and the atfork prepare hook
  flushes so children never duplicate buffered bytes. The printf engine
  formats floats exactly (base-1e9 big-limb expansion, half-even) and
  rejects %n by design; scanf mirrors it. Both parsers are fuzzed
  (fuzz/printf_format, fuzz/scanf_format) and the hosted smoke test uses
  the host libc as a byte-for-byte printf oracle.
- Per-arch asm only in rt/asm and sys (start, setjmp/longjmp, syscall stubs).
- No Rust panic/unwind across the C boundary; panic = abort.
- unsafe only at the edges (sys, rt, cabi, simdstr/lanes); core logic is safe.
- musl is the reference oracle: a behavioral difference is a bug unless documented.

## SIMD strategy (1 kernel, 3 tiers)

Kernels are generic over the `Lanes` trait (simdstr): tier A core::arch
intrinsics, tier B vector trait impls, tier C SWAR. Dispatch: runtime table
filled before the RELRO seal, or compile-time via --tune (devirtualized,
smallest binary). Property tests verify every tier against the SWAR reference.

## libm (math)

steelc-math is a function-by-function port of musl 1.2.5 src/math
(double + float surface; long double, fma, gamma/erf/Bessel and the
l-variants are phase 2). No errno: musl's math_errhandling is
MATH_ERREXCEPT only, so neither implementation ever writes errno; the
exception FLAGS are raised by really executing the offending arithmetic
behind volatile barriers (math/src/support.rs), and fenv.h readback is
phase 2. sqrt/sqrtf use the hardware instruction per arch with musl's
integer Goldschmidt algorithm as fallback — IEEE fully specifies the
result, and the tests assert hw == soft bit-for-bit. Proof: every
function has a differential test against the host libm (hosted = glibc,
with small documented ulp budgets where the two correctly-rounded-ish
implementations legitimately differ; qemu musl targets = musl itself,
where ported paths must be bit-exact), plus libc-test's strtod_simple
(sin-generated round trips). The crate carries #![no_builtins]: LLVM
recognizes float idioms and rewrites them into libm calls, which inside
libm itself is self-recursion (enforced by cargo xtask check).
