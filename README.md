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

## License

MIT. Dependencies strictly MIT or dual-with-MIT; enforced via `cargo deny`.
glibc code is never copied (LGPL). musl headers are vendored under
`headers/musl` with the musl copyright notice preserved.
