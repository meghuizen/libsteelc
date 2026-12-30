# abi/gen

Generator (phase 1): reads the vendored musl headers and generates
1. Rust type definitions per arch in `abi/src/arch/`,
2. layout tests (size/align/offset per field) that CI diffs against a real
   musl build,
3. the expected symbol list (dynsym of musl's libc.so) for `verify`.
