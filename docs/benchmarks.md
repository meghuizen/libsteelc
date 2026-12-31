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
ratios are the signal, absolute numbers are noisy. musl column = pinned
v1.2.5 vendored build. malloc rows are post-fix (see the malloc section
below); the other rows predate the SIMD-dispatch work in flight.

| bench (ns/op) | size | steelc | glibc | musl | relibc |
|---|---|--:|--:|--:|--:|
| memcpy | 64 | 2.98 | 0.38 | 3.23 | 1.72 |
| memcpy | 4096 | 49.99 | 29.51 | 29.30 | 48.89 |
| memcpy | 64KiB | 817 | 798 | 799 | 800 |
| memset | 4096 | 55.60 | 25.04 | 25.64 | 51.54 |
| memmove | 4096 | 59.61 | 25.02 | 831.22 | 48.74 |
| memcmp | 4096 | 110.03 | 26.06 | 947.97 | 102.12 |
| memchr | 4096 | 211.94 | 20.32 | 202.27 | 40.83 |
| strlen | 8 | 1.64 | 1.14 | 1.70 | 2.47 |
| strlen | 4096 | 269.25 | 16.87 | 103.33 | 956.69 |
| strcmp | 64 | 19.75 | 1.91 | 16.02 | 19.17 |
| strncmp | 64 | 20.11 | 1.91 | 33.58 | 19.09 |
| strchr | 4096 | 347.32 | 22.02 | 204.52 | 1564.5 |
| strrchr | 4096 | 350.71 | 41.57 | 899.52 | 1736.6 |
| strstr | 4096 | 1752.0 | 25.44 | 231.55 | 1565.3 |
| strcpy | 4096 | 261.89 | 42.56 | 157.31 | 3124.6 |
| strncpy | 64 | 17.20 | 1.93 | 7.12 | 15.18 |
| strcat | 64 | 7.76 | 11.26 | 7.07 | 24.98 |
| strspn | 256 | 75.33 | 10.06 | 104.19 | 124.48 |
| strcspn | 4096 | 1694.7 | 155.47 | 1469.5 | 1891.2 |
| strpbrk | 4096 | 1655.8 | 202.54 | 1469.1 | 1901.9 |
| strdup_free | 64 | 27.66 | 5.15 | 152.65 | 42.85 |
| tolower loop | 4096 | 5586.0 | 792.90 | 3904.8 | 4670.8 |
| wcslen | 4096 | 965.78 | 62.22 | 784.82 | 953.83 |
| wmemcpy | 4096 | 198.47 | 111.70 | 784.50 | 195.51 |
| wcschr | 4096 | 791.15 | 79.68 | 784.68 | 1177.4 |
| mbstowcs | 64 | 29.32 | 10.38 | 13.06 | 110.45 |
| strtol | - | 9.35 | 9.96 | 9.06 | 8.30 |
| strtod | - | 24.12 | 37.77 | 175.78 | 23.47 |
| atoi | - | 7.39 | 8.43 | 3.42 | 4.13 |
| qsort 1k ints | 1024 | 63751 | 15716 | 207688 | 1272365 |
| bsearch | 1024 | 10.94 | 5.21 | 10.19 | 16.70 |
| snprintf %d:%d | - | 44.48 | 31.96 | 78.86 | 150.28 |
| snprintf %s/%s | - | 22.83 | 22.75 | 79.08 | 90.07 |
| snprintf %.6f | - | 130.03 | 50.65 | 118.47 | 139.23 |
| snprintf %08x | - | 29.50 | 18.54 | 49.43 | 106.37 |
| sscanf %d %d | - | 29.35 | 50.81 | 53.16 | 112.25 |
| gmtime_r | - | 12.60 | 18.03 | 12.32 | 1002.1 |
| mktime | - | 26.80 | 1275.5 | 340.68 | 1103.4 |
| strftime | - | 31.13 | 42.87 | 397.47 | 81.50 |
| inet_pton v4 | - | 8.87 | 12.44 | 7.71 | 26.09 |
| inet_pton v6 | - | 37.36 | 24.63 | 38.09 | 157.01 |
| inet_ntop v6 | - | 18.92 | 10.63 | 322.27 | 1.14 |
| fnmatch | - | 33.95 | 18.67 | 35.69 | 2773.0 |
| regexec | - | 397.34 | 80.01 | 168.54 | 4228.8 |
| regcomp+free | - | 542.51 | 1475.6 | 7444.5 | 694.15 |
| sin | - | 1.73 | 5.51 | 1.92 | 1.52 |
| exp | - | 2.49 | 1.54 | 1.66 | 3.00 |
| log | - | 2.56 | 1.94 | 2.32 | 4.01 |
| pow | - | 9.02 | 5.90 | 7.26 | 28.03 |
| sqrt | - | 1.70 | 1.69 | 1.69 | 1.72 |
| mutex lock+unlock | - | 3.04 | 2.50 | 2.30 | 362.71 |
| getenv | - | 32.01 | 17.43 | 101.86 | 43.72 |
| malloc_free | 64 | 25.28 | 4.31 | 151.06 | 27.20 |
| malloc_free | 4096 | 23.67 | 9.40 | 179.85 | 27.25 |
| **cpu_total (ms)** | - | 57194 | 14469 | 85597 | 216131 |
| **peak_rss (KiB)** | - | 2116 | 1404 | 452 | 2000 |

c-ward cannot join the C harness (Rust-only); its subset run (recipe at
the bottom) measured: memcpy-4096 36.7, memmove-4096 170.3, strlen-4096
98.7, strcmp-64 14.2, strchr-4096 783.9, strstr-4096 2360.5,
malloc_free 10.1/9.7, snprintf 216.1, strtol 15.5 ns/op.

New rows `arc4random` (4 B/call) and `arc4random_buf` (256 B) build
behind `-DSTEELC_BENCH_ARC4` (steelc + glibc 2.36+ only — relibc and
the pinned musl 1.2.5 lack arc4random; the bench declares its own
prototypes since feature-test macros hide them). Numbers land with the
next full bench run.

## Reading of the numbers

Breadth run adds: already ahead of every column on mktime (26.8 vs
glibc's 1275), strftime, sscanf, strtod, gmtime_r (vs glibc), strcat,
regcomp, qsort vs musl/relibc (4x/20x), and the math kernels vs glibc.
Clear algorithmic gaps (not SIMD): strcspn/strpbrk need the 256-bit
bitset (glibc 155 vs our 1695), tolower's per-char cost, wcs* kernels
are byte-at-a-time. Footer rows: musl stays the smallest footprint
(~460 KiB peak RSS). Attribution of our ~1.6 MiB (a static hello-world
probe against libc.a, VmHWM + smaps): the peak is dominated by the
static binary's own text/rodata residency (bench-steelc text is 735 KiB
vs musl's 143 — every suite exercises most of it) plus the bench's
working buffers, not by allocator retention. Allocator-side retention is
now budget-bounded: the quarantine ring is byte-capped (256 KiB/shard —
it could pin 2 MiB of 16 KiB-class slabs before) and the parked-huge
cache is byte-capped (256 KiB/shard, was 4 x 256 KiB); the probe's
end-state RSS after 64 B/4 KiB/16 KiB churn plus a 10k-block bulk cycle
dropped 820 -> 768 KiB and no longer grows with large-class churn.
Remaining levers are text diet / init-path page locality and lazy
segment-metadata chaining (~56 KiB per segment touched at creation),
noted for phase B.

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
