# Testing and gates

Inner loop: see docs/inner-loop.md (three tiers; qemu-user for multi-arch).

Release-blocking (cargo xtask ci --full):
1. musl libc-test 100% (tests/libc-test, waivers.txt musl-documented only)
2. glibc ABI-neutral subset 100% (tests/glibc-subset, nvt-list.txt)
3. abi diff byte-identical against pinned musl (scripts/fetch-musl.sh, verify)
4. hardening regression (scripts/check-hardening.sh on every artifact)
5. fuzzing without crashes (fuzz/), Miri + ASan clean on the safe layer
6. size budget (bench/size-budget.txt)
7. smoke: busybox/zlib/sqlite/curl; TLS with OpenSSL and rustls incl. X25519+ML-KEM
8. supply chain: cargo-deny, cargo-vet, pinned lockfile, provenance
