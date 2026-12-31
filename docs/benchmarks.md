# Cross-libc benchmark (`cargo xtask bench --libc`)

One C source (tests/bench/libcbench.c), identical flags
(-O2 -fno-builtin -static), statically linked per libc; min of 3
rounds, ns/op. c-ward cannot link a C program (Rust-only via Eyra
take-charge, nightly), so its column runs the same measurements as a
Rust program whose libc calls go through c-gull/c-scape via extern "C"
declarations with black_box'd arguments (the -fno-builtin equivalent);
build recipe documented below. relibc built from vendor/relibc
(`make all DESTDIR=sysroot install-libs`, needs cbindgen + submodules).

Snapshot 2026-12-31, x86_64 Hyper-V VM (4 vCPU), no pinning — relative
ratios are the signal, absolute numbers are noisy:

| bench (ns/op)   | size  | steelc | glibc | relibc | c-ward |
|-----------------|-------|-------:|------:|-------:|-------:|
| memcpy          | 64    |   2.76 |  0.38 |   1.99 |   0.76 |
| memcpy          | 4096  |  49.40 | 29.72 |  53.89 |  36.70 |
| memcpy          | 64KiB |  801   |  803  |  809   |  802   |
| memset          | 4096  |  48.68 | 25.17 |  53.56 |  33.95 |
| memmove         | 4096  |  49.22 | 25.11 |  55.43 | 170.34 |
| strlen          | 8     |   1.35 |  1.15 |   2.34 |   1.16 |
| strlen          | 4096  | 175.16 | 16.95 | 968.90 |  98.65 |
| strcmp          | 64    |  14.26 |  1.55 |  19.10 |  14.20 |
| strchr          | 4096  | 340.43 | 21.98 | 1178.9 | 783.88 |
| strstr          | 4096  | 1551.4 | 26.38 | 2345.0 | 2360.5 |
| malloc_free     | 64    |  25.60 |  3.99 |  25.21 |  10.08 |
| malloc_free     | 4096  |  69.18 |  9.40 |  24.81 |   9.71 |
| snprintf %d:%d  | -     |  44.51 | 32.62 | 150.15 | 216.10 |
| strtol          | -     |   9.31 | 10.12 |   8.30 |  15.54 |

New rows `arc4random` (4 B/call) and `arc4random_buf` (256 B) build
behind `-DSTEELC_BENCH_ARC4` (steelc + glibc 2.36+ only — relibc and
the pinned musl 1.2.5 lack arc4random; the bench declares its own
prototypes since feature-test macros hide them). Numbers land with the
next full bench run.

## Reading of the numbers

- **vs the Rust libcs**: steelc wins most string work (strchr 2.3-3.5x,
  strstr 1.5x, strlen-4096 5.5x vs relibc; memmove 3.5x and snprintf
  4-5x vs c-ward) and ties strcmp with c-ward. c-ward wins strlen-4096
  (LLVM-vectorized) and bulk memcpy/memset; relibc wins large
  malloc_free (its dlmalloc keeps the 4 KiB class cached; our hardened
  path re-protects metadata).
- **vs glibc**: strtol already wins; 64 KiB memcpy is DRAM-bound and
  equal. Everything else loses 2-20x for one known reason: the exports
  pin the SWAR instantiation (cabi/src/string.rs "Phase 2: dispatch
  table (hwcaps)") while glibc dispatches to AVX2/ERMS kernels at
  runtime. The SIMD kernels exist generically; the hwcaps RELRO
  dispatch table is the single highest-leverage perf item and is
  already the plan in docs/libm-performance.md (shared sealed table).
- **malloc**: 25/69 ns vs glibc's 4/9.4 reflects hardening-by-default
  (sealed metadata, canaries) plus a not-yet-tuned small-class fast
  path; relibc's 4 KiB number shows caching that class is cheap —
  worth adopting without weakening hardening (never a hardening
  trade, CLAUDE.md).

## c-ward recipe (not in-tree: nightly + crates.io patch)

Scratch crate with c-gull path-dep (take-charge,std,thread,call-main,
malloc-via-crates,threadsafe-setenv), build.rs emitting
`-nostartfiles`, `[patch.crates-io] origin = vendor/origin` (crates.io
origin 0.26 breaks on that nightly) and rustix pinned `--precise 1.0.7`
(1.1.7 renamed the experimental runtime module origin imports);
toolchain file copied from vendor/c-ward (nightly-2026-06-11).
