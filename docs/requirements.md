# Requirements

## Hard (release-blocking)

1. Full musl replacement, 100% minimum: the complete dynsym symbol set of the
   pinned musl reference is implemented with identical struct layouts and
   behavior; same loader path (/lib/ld-musl-<arch>.so.1); static (libc.a) and
   dynamic (libc.so). `verify::symbol_coverage` must report 100%; anything
   below that is by definition not a release. "More" than musl = tier 2 (GNU
   extensions on proof of breakage) and the compat-glibc shim, never at the
   cost of the musl ABI.
2. glibc portability: software written against glibc compiles and runs
   (source-compat core + tier 2); unmodified glibc binaries via the separate shim.
3. Small for small containers and distros, despite "100% + more":
   - size is a CI gate: stripped libc.so and a static hello-world may exceed
     the musl reference by at most 10% (per-artifact budget in
     bench/size-budget.txt); any overrun blocks.
   - static linking is first class: per-function sections + --gc-sections so a
     binary only pays for what it uses;
   - `--tune <arch-level>` devirtualizes the SIMD dispatch: smallest and
     fastest binary for images that know their target platform;
   - no NSS, no plugins, musl locale model.
4. Faster than musl where musl is slow: allocator and mem*/str* (SIMD tiers);
   instruction counts as the deterministic regression gate.
5. Secure by default (Dec 2026 standards): see SECURITY.md; hardening on,
   performance modes opt-in.
6. Test gates: musl libc-test 100%; glibc ABI-neutral subset 100% with a
   documented n/a list; abi diff byte-identical; hardening regression; fuzzing
   without crashes; TLS smoke with OpenSSL (current major) and rustls
   including a hybrid X25519+ML-KEM handshake.
7. License: MIT; dependencies MIT or dual-with-MIT (cargo-deny); never copy
   glibc code (LGPL).

## Non-goals

- No symbol versioning in the core ABI (that is glibc; the shim handles binaries).
- No TLS/public-key crypto in the libc (PQ belongs in the stack above).
- No NSS plugins, no full glibc locales.

## Architectures

- Tier A (hand-tuned SIMD): x86-64, aarch64.
- Tier B (same kernels, vector trait impl): riscv64, ppc64le, s390x, loongarch.
- Tier C (SWAR baseline): all other musl arches. Never worse than musl.
