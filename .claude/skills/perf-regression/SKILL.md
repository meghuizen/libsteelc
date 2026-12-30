---
name: perf-regression
description: Investigate or gate a performance change in libsteelc with deterministic measurements — instruction counts first, wall clock last. Use for any perf claim, regression or optimization PR.
---

# Performance work

Claims need numbers; numbers need determinism. Never accept "feels faster".

1. Reproduce deterministically: `cargo xtask bench` (gate subset) measures
   instruction counts (qemu icount / cachegrind) on the string + malloc
   microbenches. Same count on every machine -> a diff is real.
2. Dependency graph first (debugging doctrine): locate the change in the layer
   stack (kernel? dispatch? allocator size class? buffering?) before touching
   code. Most "string perf" issues are dispatch or alignment, not the kernel.
3. Compare three ways: libsteelc before/after, vs musl, vs glibc. A win vs
   musl that loses vs glibc on a hot routine is unfinished work.
4. Check both dispatch modes: runtime table AND --tune devirtualized. An
   optimization that only helps one mode must say so.
5. Size is a gate too: re-run the size budget (bench/size-budget.txt). A perf
   win that blows the +10% size budget needs a maintainer decision.
6. Hardening stays on during measurement. Measuring with hardening off is
   only allowed to quantify the cost of a specific mitigation, labeled as such.
7. Wall clock (nightly bench) is the trend report for humans, never the gate.
