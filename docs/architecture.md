# Architecture

The full rationale and the layer diagram live in the design document
("Rust libc - architecture, orchestration and scaffolding"); this is the
in-repo working copy.

## Layers (dependencies point strictly downward)

C software -> cabi -> { alloc, simdstr, stdio, math, thread, net } -> rt -> sys -> kernel.
`abi` is the only shared crate (the contract, no logic). `ld` stands beside the
stack (uses only sys) and is a separate artifact. `compat-glibc` is a separate
package, never part of libc.so.

## Rules

- cabi contains no logic: every export delegates. Audit = cabi vs the abi symbol list.
- Components do not import each other, except named edges
  (thread -> sys, stdio -> thread).
- Per-arch asm only in rt/asm and sys (start, setjmp/longjmp, syscall stubs).
- No Rust panic/unwind across the C boundary; panic = abort.
- unsafe only at the edges (sys, rt, cabi, simdstr/lanes); core logic is safe.
- musl is the reference oracle: a behavioral difference is a bug unless documented.

## SIMD strategy (1 kernel, 3 tiers)

Kernels are generic over the `Lanes` trait (simdstr): tier A core::arch
intrinsics, tier B vector trait impls, tier C SWAR. Dispatch: runtime table
filled before the RELRO seal, or compile-time via --tune (devirtualized,
smallest binary). Property tests verify every tier against the SWAR reference.
