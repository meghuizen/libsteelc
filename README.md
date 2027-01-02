<p align="center">
  <img src="docs/libsteelc-logo.png" alt="libsteelc" width="480">
</p>

# libsteelc

A libc in Rust: a full musl-ABI drop-in replacement, MIT-licensed, secure by
default, with SIMD acceleration on every architecture musl runs on — while
staying small enough for minimal containers and distros.

- ABI contract: musl (`/lib/ld-musl-<arch>.so.1`, identical symbols and layouts).
  100% of musl's dynsym surface is the minimum bar; `verify` reports coverage.
- glibc portability: source compatibility in the core, binary shim as a separate
  package (`compat-glibc`)
- Hardening on by default; performance modes are opt-in, never the reverse
- Size is a CI gate (`bench/size-budget.txt`): small images pay only for what
  they use (per-function sections + `--gc-sections`, `--tune` devirtualization)

## Layers

```
C software (musl ABI)
        |
      cabi  <- extern "C" export layer, no logic           ld (dynamic linker, phase 3)
        |
 alloc simdstr stdio math thread net                       abi <- the contract (types,
        |                                                         layouts, symbols; CI
       rt   <- _start, TLS, crt, thread bring-up                  diffs against real musl)
        |
       sys  <- raw syscalls
        |
   Linux kernel
```

Dependencies point strictly downward; `abi` is the only shared crate.

## Orchestration

Everything goes through `cargo xtask <command>` (identical locally and in CI):

| command | does |
| --- | --- |
| `dist --arch <a>` | builds libc.a, libc.so, crt objects and the header sysroot |
| `abi-check` | symbol and layout diff against the pinned musl reference |
| `test` | unit/Miri + musl libc-test + glibc ABI-neutral subset |
| `smoke` | busybox/zlib/sqlite + TLS smoke (OpenSSL and rustls, incl. X25519+ML-KEM) |
| `bench` | malloc/string vs musl and glibc; wall clock + instruction counts (QEMU) |
| `fuzz --budget <min>` | fuzzes the printf/strtod/DNS/reloc parsers |
| `ci` | all release-blocking stages in order |

## Third-party test suites

- musl `libc-test`: submodule under `tests/libc-test/upstream` (see its README). Gate: 100% pass.
- glibc test suite: ABI-neutral subset only; `tests/glibc-subset/nvt-list.txt`
  documents what is not applicable by construction (versioning, tunables, NSS).

## Security & hardening

Performance shares top billing with security: every number in the table
below is measured with the hardening on. A perf optimization that
weakens hardening is rejected unless it is an explicit, documented
opt-in ([SECURITY.md](SECURITY.md)).

Always on:

- **Use-after-free / double-free** — the most common class of C memory
  bugs: freed slots enter a byte-budgeted quarantine ring that delays
  reuse and randomizes placement, small frees (≤1 KiB) are zeroed so
  dangling reads yield nothing, and free() validates ownership — a
  double free, invalid free or foreign-pointer free aborts instead of
  corrupting state. ARM MTE (planned) upgrades this to a hardware fault
  on the dangling access itself.
- **Heap**: allocator metadata out-of-line (never addressable through
  the heap), per-thread shards, hardened size-class checks on free.
- **Control flow**: SIMD dispatch tables are sealed read-only (RELRO)
  after startup; thread-control blocks carry a NUL-leading terminator
  canary from kernel entropy.
- **Dynamic linking**: W^X enforced, `DT_TEXTREL` rejected, hard limits
  on every loader structure.
- **Parsers**: every parser ships with a same-day fuzz target (TZif,
  POSIX TZ, iconv, crypt settings, vDSO, printf, strtod, DNS, reloc).
  Routines where both inputs are untrusted carry a proven worst-case
  bound — quadratic blowup is rejected (two-way strstr, heap qsort,
  Pike-VM regex). SIMD loads past a proven length are aligned-only and
  never cross a page.
- **Randomness**: `getrandom` via vDSO, `arc4random` from a per-thread
  ChaCha20 buffer wiped on fork (`MADV_WIPEONFORK`).
- **Crypto**: `crypt` speaks only modern schemes (sha256/512crypt,
  bcrypt `$2b$`) in constant time; DES/MD5 are deliberately absent.
  iconv's UTF-8 core makes CVE-2025-26519-class bugs structurally
  impossible, pinned by a regression test.
- **Supply chain**: MIT-only dependencies (prefer none, enforced by
  `cargo deny`); glibc source is never read or copied.

Planned next (see
[docs/plans/hardening-fil-c-lessons.md](docs/plans/hardening-fil-c-lessons.md)):
`_FORTIFY_SOURCE` runtime family, pointer mangling for stored handlers,
ARM MTE and GWP-ASan-style sampling in the allocator, CET/BTI
enablement.

## Benchmarks

Static-linked C harness, identical flags per libc (`cargo xtask bench
--libc`). Snapshot 2026-12-31, x86_64 (4 vCPU VM) — ratios are the
signal. Full table and methodology: [docs/benchmarks.md](docs/benchmarks.md).

| ns/op | steelc | glibc | musl 1.2.5 | relibc |
|---|--:|--:|--:|--:|
| memcpy 4 KiB | **24.9** | 29.2 | 29.4 | 48.9 |
| strlen 4 KiB | **14.8** | 16.8 | 103.2 | 952.6 |
| memchr 4 KiB | **15.5** | 20.3 | 201.6 | 40.6 |
| strcspn 4 KiB | **46.2** | 154.7 | 1458.9 | 1882.4 |
| strstr 4 KiB | 105.5 | **25.4** | 232.8 | 1561.8 |
| malloc+free 4 KiB | 25.3 | **9.4** | 158.4 | 24.0 |
| qsort 1k ints | 63.5 µs | **15.7 µs** | 209.8 µs | 1266.7 µs |
| mktime | **106** | 1277 | 335 | 1105 |
| regcomp+free | **526** | 1486 | 7386 | 676 |
| sscanf "%d %d" | **28.7** | 50.4 | 53.0 | 111.9 |
| arc4random (4 B) | **14.0** | 418.0 | — | — |
| bench CPU total | 25.9 s | **14.4 s** | 85.1 s | 215.5 s |
| bench peak RSS | 1776 KiB | 1324 KiB | **452 KiB** | 2008 KiB |

No benchmark is run in a weakened mode: every row above was measured
with all of the hardening from the previous section enabled.

## License

MIT. Dependencies strictly MIT or dual-with-MIT; enforced via `cargo deny`.
glibc code is never copied (LGPL). musl headers are vendored under
`headers/musl` with the musl copyright notice preserved.
