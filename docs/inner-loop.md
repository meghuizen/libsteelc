# Inner loop: feedback in three tiers

Principle: the cheapest check that can catch a mistake runs first; everything
slow is deterministic and incremental. Local and CI use exactly the same xtask
commands.

| tier | command | duration | catches |
| --- | --- | --- | --- |
| 1. save | `bacon` -> `cargo xtask check` | seconds | fmt, clippy, type errors, changed crates only |
| 2. pre-commit | `cargo xtask test --fast` | < 1 min | unit + property tests on the host arch, hardening lint on artifacts |
| 3. pre-push / PR | `cargo xtask ci --quick` | minutes | abi diff, libc-test subset, kernels on all tiers via qemu-user, fuzz smoke (60s/target), bench regression on instruction counts |
| nightly | `cargo xtask ci --full` | hours | full libc-test + glibc subset on all arches, long fuzz budgets, full bench vs musl/glibc |

Why this is fast:

- Affected-only: `xtask check`/`test --fast` use `git diff` + the crate graph
  to build/test only the crates that changed.
- QEMU user mode, not system emulation: a cross-built test binary starts in
  tens of ms via the runners in `.cargo/config.toml`. Multi-arch kernel tests
  are a local step, not CI wait time.
- Property tests share ONE behavior definition: every SIMD kernel is tested
  against the scalar reference (lengths 0-512, all alignments, page
  boundaries). A new arch = the same tests under a different runner.
- Performance without noise: regression gates measure instruction counts
  (qemu icount or cachegrind), not wall clock. Deterministic -> usable on any
  laptop and any CI agent, no flaky benchmarks. Wall-clock benches exist too,
  but informational only, in the nightly run.
- Tiered fuzzing: 60s smoke per target per PR with a shared corpus (regressions
  on known crashes are nearly free); long budgets nightly. New crash inputs are
  added to the corpus as permanent regression tests.
- Security checks are made cheap: `scripts/check-hardening.sh` is readelf in
  milliseconds and already runs in tier 2; cargo-deny/vet only run when
  Cargo.lock changes.
- CI: same steps, with sccache + target cache and fail-fast ordering
  (check -> hardening -> abi -> test -> smoke -> bench -> fuzz).
