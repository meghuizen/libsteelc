# libsteelc - working instructions for agents

Read first: docs/requirements.md (what), docs/architecture.md (how),
docs/testing.md + docs/inner-loop.md (proof), SECURITY.md (boundaries).

## Non-negotiable

- The musl ABI is frozen: symbols, layouts, behavior. In doubt? `headers/musl`
  and a real musl are the oracle; deviating is a bug.
- cabi: delegation only, never logic. abi: contract only, never logic.
- Never read or copy glibc source for implementation work (LGPL). Reconstruct
  behavior from man pages, POSIX and observed test behavior.
- Hardening stays on; a perf optimization that weakens hardening is rejected,
  unless explicitly designed as an opt-in mode and documented in SECURITY.md.
- Dependencies: MIT or dual-with-MIT, otherwise cargo-deny fails. Prefer none.
- Every new parser gets a fuzz target in fuzz/ the same day.
- Loads past a proven length: ALIGNED only (never cross a page). Any crate
  defining a mem*/str* symbol carries `#![no_builtins]` (LLVM turns loops
  back into libcalls — self-recursion). Enforced by `cargo xtask check`.
- Both-inputs-untrusted routines need a proven worst-case bound (two-way
  strstr, heap-based qsort, Pike-VM regex); quadratic blowup = rejected.

## Workflow

- Everything via `cargo xtask ...`; never add loose scripts/CI steps outside xtask.
- Inner loop: `cargo xtask check` at every step; `cargo xtask test --fast`
  before commit; `cargo xtask ci --quick` before push. Multi-arch testing is
  just `cargo test --target <t>` (qemu-user runner is in .cargo/config.toml).
- New libc function: follow .claude/skills/add-libc-function/SKILL.md.
- New architecture: follow .claude/skills/add-architecture/SKILL.md.
- Performance claims only with instruction counts or bench output, never "feels faster".
- Mark TODOs in code with a phase ("TODO phase 2: ...") to guard scope.

## Definition of done (every PR)

1. `cargo xtask ci --quick` green locally.
2. No new waivers/n-a lines without justification in the line itself.
3. New exports: abi symbol list updated + layout test + covered by libc-test
   or an added conformance test.
4. Documentation updated when behavior or architecture changes.
