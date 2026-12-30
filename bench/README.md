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
