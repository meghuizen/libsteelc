//! Dynamic linker (phase 3): reloc processing, TLS models, dlopen/dlsym.
//! No symbol versioning (musl ABI). Parsers here are fuzz target number one.
//! Enforces GNU property notes (CET/BTI) and rejects mismatches explicitly.
#![no_std]
