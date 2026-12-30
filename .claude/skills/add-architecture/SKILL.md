---
name: add-architecture
description: Bring up a new target architecture (tier B or C) for libsteelc — trait impl, runners, CI, never new kernel code. Use when adding riscv64, s390x, ppc64le, loongarch or any other musl-supported arch.
---

# Add an architecture

A new arch is ONE Lanes impl + wiring. If you find yourself writing kernel
logic, stop: that is a design violation (docs/architecture.md).

1. Classify the tier (docs/requirements.md): B (has vector unit with
   intrinsics) or C (SWAR baseline only). Tier A additions need a maintainer
   decision — hand-tuned code is a permanent cost.
2. abi: generate/add the arch module under `abi/src/arch/` from the musl
   headers for that target. Layout tests must pass against real musl for that
   arch before anything else.
3. rt/sys: syscall numbers + the per-arch asm files (start, setjmp/longjmp,
   syscall stub). This is the only new asm allowed.
4. Tier B only: one `Lanes` impl in `simdstr/src/lanes/<isa>.rs` using that
   ISA's intrinsics. Tier C: nothing — SWAR already covers it.
5. Wiring: add the target + qemu runner to `.cargo/config.toml`; add the
   target to the xtask test matrix and CI.
6. Prove: the SAME property tests (kernels vs SWAR reference) green under
   qemu-user; libc-test once the arch has a sysroot; hardening script knows
   the arch's control-flow notes (extend scripts/check-hardening.sh).

Done = property tests green under qemu for the new target + CI matrix entry +
no new kernel code.
