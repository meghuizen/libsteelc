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

## Reading of the numbers

- **vs the Rust libcs**: steelc wins most string work (strchr 2.3-3.5x,
  strstr 1.5x, strlen-4096 5.5x vs relibc; memmove 3.5x and snprintf
  4-5x vs c-ward) and ties strcmp with c-ward. c-ward wins strlen-4096
  (LLVM-vectorized) and bulk memcpy/memset; the table's relibc
  malloc_free-4096 win predates the zero-on-free bound fix below, which
  moves steelc ahead of relibc on both malloc sizes.
- **vs glibc**: strtol already wins; 64 KiB memcpy is DRAM-bound and
  equal. Everything else loses 2-20x for one known reason: the exports
  pin the SWAR instantiation (cabi/src/string.rs "Phase 2: dispatch
  table (hwcaps)") while glibc dispatches to AVX2/ERMS kernels at
  runtime. The SIMD kernels exist generically; the hwcaps RELRO
  dispatch table is the single highest-leverage perf item and is
  already the plan in docs/libm-performance.md (shared sealed table).
- **malloc**: 25.2/23.4 ns (was 25.6/69.2 before the zero-on-free bound
  fix below) vs glibc's 4/9.4 reflects hardening-by-default: per-pair
  ablation on this host attributes ~6 ns to the two shard lock
  round-trips, ~8 ns to randomized placement (compute plus the scattered
  write pattern it forces) and ~4 ns to quarantine bookkeeping over a
  ~13 ns base path. 64 B ties relibc's dlmalloc (25.2 vs 25.2), 4 KiB
  now beats it (23.4 vs 24.8). glibc/c-ward run no quarantine, no
  zero-on-free and no placement randomization; closing further without
  touching those means the phase-B per-thread magazine (rt TLS hooks),
  not a hardening trade (CLAUDE.md).

### malloc fast-path fix (2026-12-31)

Profiling the malloc_free pair per size class showed cost scaling
inversely with slots-per-slab (64 B = 25.2, 4 KiB = 48.3, 16 KiB =
158.4 ns/op in-crate) while `insecure-perf` was flat at ~13.9 ns. The
cause was the owner free path zeroing the whole class size for every
class — the documented policy (SECURITY.md, docs/alloc-design.md) bounds
zero-on-free to small classes (`ZERO_MAX` = 1 KiB), and the cross-shard
path already honored that bound. Bounding the owner path the same way
(alloc/src/heap.rs) made the in-crate pair flat: 64 B 25.1, 4 KiB 24.3,
16 KiB 24.0 ns/op; cross-libc malloc_free 4096 went 68.9 -> 23.4 ns/op
and mallocbench churn-mixed-16k 62.1 -> 21.4, bulk-10k 25.6 -> 21.1,
realloc-grow 92.9 -> 77.1 ns/op. Not a hardening change: >`ZERO_MAX`
classes are zeroed by calloc at allocation and by the kernel on slab
decommit, exactly as before on the cross-shard path.

## c-ward recipe (not in-tree: nightly + crates.io patch)

Scratch crate with c-gull path-dep (take-charge,std,thread,call-main,
malloc-via-crates,threadsafe-setenv), build.rs emitting
`-nostartfiles`, `[patch.crates-io] origin = vendor/origin` (crates.io
origin 0.26 breaks on that nightly) and rustix pinned `--precise 1.0.7`
(1.1.7 renamed the experimental runtime module origin imports);
toolchain file copied from vendor/c-ward (nightly-2026-06-11).
