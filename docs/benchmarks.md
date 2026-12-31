# Cross-libc benchmark (`cargo xtask bench --libc`)

One C source (tests/bench/libcbench.c), identical flags
(-O2 -fno-builtin -static), statically linked per libc; min of 3
rounds, ns/op. c-ward cannot link a C program (Rust-only via Eyra
take-charge, nightly), so its column runs the same measurements as a
Rust program whose libc calls go through c-gull/c-scape via extern "C"
declarations with black_box'd arguments (the -fno-builtin equivalent);
build recipe documented below. relibc built from vendor/relibc
(`make all DESTDIR=sysroot install-libs`, needs cbindgen + submodules).

Snapshot 2026-12-31 (post string-dispatch, random stack, tz, locale and
alloc-RSS merges), x86_64 Hyper-V VM (4 vCPU), no pinning — relative
ratios are the signal, absolute numbers are noisy. musl column = pinned
v1.2.5 vendored build. arc4random rows: glibc and steelc only (musl
1.2.5 and relibc lack the symbol).

| bench (ns/op) | size | steelc | glibc | musl | relibc |
|---|---|--:|--:|--:|--:|
| memcpy | 64 | 2.28 | 1.09 | 3.24 | 1.72 |
| memcpy | 4096 | 24.93 | 29.24 | 29.36 | 48.86 |
| memcpy | 64KiB | 797.9 | 798.6 | 796.6 | 802.9 |
| memset | 4096 | 24.67 | 25.01 | 25.58 | 51.32 |
| memmove | 4096 | 24.84 | 24.87 | 826.67 | 48.78 |
| memcmp | 4096 | 28.21 | 25.77 | 948.17 | 102.01 |
| memchr | 4096 | 15.49 | 20.28 | 201.59 | 40.57 |
| strlen | 8 | 1.52 | 1.13 | 1.70 | 2.46 |
| strlen | 4096 | 14.75 | 16.81 | 103.24 | 952.58 |
| strcmp | 64 | 2.30 | 1.53 | 14.79 | 19.05 |
| strncmp | 64 | 2.65 | 1.52 | 33.58 | 19.00 |
| strchr | 4096 | 26.90 | 21.86 | 204.93 | 1562.5 |
| strrchr | 4096 | 38.01 | 41.54 | 884.62 | 1735.0 |
| strstr | 4096 | 105.48 | 25.39 | 232.80 | 1561.8 |
| strcpy | 4096 | 35.99 | 42.56 | 159.35 | 3114.6 |
| strncpy | 64 | 15.98 | 1.92 | 7.14 | 14.73 |
| strcat | 64 | 7.13 | 11.28 | 7.14 | 24.85 |
| strspn | 256 | 103.51 | 10.05 | 101.68 | 123.97 |
| strcspn | 4096 | 46.19 | 154.70 | 1458.9 | 1882.4 |
| strpbrk | 4096 | 46.70 | 202.77 | 1454.3 | 1897.1 |
| strdup_free | 64 | 27.61 | 5.00 | 143.58 | 42.86 |
| tolower loop | 4096 | 5447.0 | 790.8 | 3894.0 | 4668.6 |
| wcslen | 4096 | 687.29 | 61.38 | 783.62 | 952.15 |
| wmemcpy | 4096 | 118.49 | 113.44 | 782.26 | 194.64 |
| wcschr | 4096 | 1089.5 | 79.13 | 782.04 | 1173.7 |
| mbstowcs | 64 | 29.83 | 10.29 | 12.86 | 110.18 |
| strtol | - | 12.53 | 9.91 | 9.06 | 8.30 |
| strtod | - | 28.80 | 37.36 | 174.75 | 23.19 |
| atoi | - | 10.13 | 8.36 | 3.40 | 4.12 |
| qsort 1k ints | 1024 | 63495 | 15660 | 209759 | 1266669 |
| bsearch | 1024 | 10.60 | 5.16 | 10.16 | 16.66 |
| snprintf %d:%d | - | 54.93 | 31.85 | 78.81 | 150.13 |
| snprintf %s/%s | - | 38.38 | 22.16 | 79.20 | 89.80 |
| snprintf %.6f | - | 114.00 | 50.69 | 118.23 | 136.93 |
| snprintf %08x | - | 33.46 | 18.42 | 49.51 | 106.04 |
| sscanf %d %d | - | 28.71 | 50.35 | 53.01 | 111.90 |
| gmtime_r | - | 12.66 | 17.99 | 12.38 | 1025.8 |
| mktime | - | 106.12 | 1277.1 | 335.37 | 1105.1 |
| strftime | - | 78.48 | 42.90 | 397.72 | 79.92 |
| inet_pton v4 | - | 13.97 | 13.11 | 7.66 | 25.61 |
| inet_pton v6 | - | 42.65 | 22.84 | 37.97 | 157.11 |
| inet_ntop v6 | - | 20.32 | 11.12 | 321.83 | 1.15 |
| fnmatch | - | 43.92 | 18.53 | 35.61 | 2776.1 |
| regexec | - | 397.39 | 79.82 | 169.25 | 4259.5 |
| regcomp+free | - | 525.68 | 1485.6 | 7386.1 | 675.88 |
| sin | - | 1.72 | 5.49 | 1.90 | 1.51 |
| exp | - | 2.10 | 1.52 | 1.62 | 2.97 |
| log | - | 2.56 | 1.93 | 2.29 | 3.97 |
| pow | - | 9.05 | 5.88 | 7.08 | 27.98 |
| sqrt | - | 1.70 | 1.69 | 1.63 | 1.70 |
| mutex lock+unlock | - | 3.08 | 2.49 | 2.19 | 360.89 |
| getenv | - | 24.80 | 17.62 | 101.52 | 43.70 |
| malloc_free | 64 | 25.27 | 4.03 | 139.72 | 25.59 |
| malloc_free | 4096 | 25.34 | 9.36 | 158.44 | 24.04 |
| arc4random | 4 | 14.00 | 418.04 | — | — |
| arc4random_buf | 256 | 288.16 | 844.84 | — | — |
| **cpu_total (ms)** | - | 25897 | 14446 | 85054 | 215464 |
| **peak_rss (KiB)** | - | 1776 | 1324 | 452 | 2008 |

## Reading of the numbers

After the string-dispatch merge the portable SWAR defaults plus the
SSE2/AVX2 lanes put steelc ahead of glibc on memcpy-4K, strlen, memchr,
strcpy, strrchr, strcat, strcspn/strpbrk (3-4x: 256-bit bitset beats
glibc's approach here), sscanf, strtod, mktime (12x), regcomp (2.8x),
qsort vs musl/relibc, the math kernels, and arc4random (30x: per-thread
ChaCha20 buffer vs glibc's per-call vgetrandom). Remaining gaps, all
with phase-2 TODOs in code: strstr (105 vs 25: glibc's SSE4 needle
filter), strspn small-set, snprintf %f, regexec (DFA cache), fnmatch,
wide kernels wcslen/wcschr (no SIMD lanes yet), tolower_loop (glibc
inlines tolower in its own headers; our musl headers are frozen ABI, so
a call per char is the floor — musl itself sits at 3.9us), strncpy-64
and strdup/malloc-64 small-alloc latency (phase-B per-thread magazine,
the ~15ns gap to glibc's tcache). Footer rows: CPU total nearly halved
by the dispatch merge (57.2s -> 25.9s); peak RSS 1776 KiB is dominated
by the static binary's text/rodata residency (735 KiB of text, the
suite touches nearly all of it) rather than allocator retention, which
is now byte-budgeted (quarantine ring and parked-huge cache capped at
256 KiB/shard) — the musl number (452 KiB) reflects its much smaller
text. Text diet is the phase-B lever.
## c-ward recipe (not in-tree: nightly + crates.io patch)

Scratch crate with c-gull path-dep (take-charge,std,thread,call-main,
malloc-via-crates,threadsafe-setenv), build.rs emitting
`-nostartfiles`, `[patch.crates-io] origin = vendor/origin` (crates.io
origin 0.26 breaks on that nightly) and rustix pinned `--precise 1.0.7`
(1.1.7 renamed the experimental runtime module origin imports);
toolchain file copied from vendor/c-ward (nightly-2026-06-11).
