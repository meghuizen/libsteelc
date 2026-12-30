---
name: add-libc-function
description: Add or implement a libc function in libsteelc, end to end — contract first, then implementation, tests, exports and fuzzing. Use whenever a new C symbol is implemented or an existing stub is filled in.
---

# Add a libc function

Order is contract-first; never start at the implementation.

1. Contract. Find the symbol in the musl reference (`headers/musl`, man pages,
   POSIX). Record in `abi`: prototype, types, constants, errno behavior. If a
   struct is involved: layout test (size/align/offset) in `abi/gen` output.
2. Place it. Pick the owning component crate (docs/architecture.md). The
   function body lives there, in safe Rust where possible. If it is a mem*/str*
   routine: write it as a `Lanes`-generic kernel in `simdstr/src/kernels/`,
   never per-arch.
3. Behavior tests before code. Write the conformance test first: expected
   outputs including edge cases (0 lengths, NULL where allowed, errno). Check
   whether musl libc-test already covers it (then wiring is enough).
4. Implement. No panic paths that can cross the C boundary; no allocation in
   async-signal-safe functions; errno via the component, not ad hoc.
5. Export. Thin wrapper in `cabi` (delegate only), symbol added to the abi
   symbol list so `verify::symbol_coverage` moves up.
6. Security. Does the function parse input (formats, strings, network data)?
   Add a fuzz target in `fuzz/` the same day. Does it handle secrets or
   pointers from C? Note the hardening implications in SECURITY.md if new.
7. Prove. `cargo xtask check` -> `cargo xtask test --fast` ->
   `cargo test -p <crate> --target aarch64-unknown-linux-musl` (qemu) ->
   `cargo xtask ci --quick` before push.

Done = symbol in abi list + layout/conformance tests green on host and one
non-host arch + cabi export + fuzz target if it parses.
