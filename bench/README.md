# Benchmarks

Two kinds, deliberately separated:

1. Regression gate (PR, deterministic): instruction counts via qemu-user
   (icount) or valgrind/cachegrind on the string and malloc microbenches.
   No wall clock -> no noise -> usable as a hard gate on any agent.
2. Informational (nightly): wall clock vs musl and glibc (mimalloc-bench suite
   for malloc; an sqlite workload as the macro bench), reported as a trend, not a gate.

Size is also a gate: see size-budget.txt (stripped libc.so and a static
hello-world vs the musl reference).

`cargo xtask bench` (gate subset) / `cargo xtask bench --full`.

## mallocbench

`cargo xtask bench` runs bench/mallocbench (release) against steelc-alloc
and the system allocator — glibc on the host, real musl under
`--target <musl triple>` via qemu (wall time only there).

- `cargo xtask bench --record` writes bench/insn-baseline-<arch>.txt
  (instructions/op per scenario, via perf_event_open).
- `cargo xtask bench --check` fails when a scenario exceeds its baseline
  +10% (headroom for placement randomization). This is the deterministic
  regression gate from docs/requirements.md #4.

perf_event_open needs a PMU: inside VMs without vPMU (e.g. Hyper-V default)
and under qemu-user it reports n/a and only wall time prints. Record the
baseline on PMU-capable hardware.
