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

Hardening stays on in every row (canaries, zero-on-free ≤1 KiB,
quarantine, sealed dispatch tables); no benchmark is run in a weakened
mode.

## License

MIT. Dependencies strictly MIT or dual-with-MIT; enforced via `cargo deny`.
glibc code is never copied (LGPL). musl headers are vendored under
`headers/musl` with the musl copyright notice preserved.
