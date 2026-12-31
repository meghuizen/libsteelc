# String & character handling design

Scope: string.h, strings.h, ctype.h, the multibyte/wide layer (wchar.h,
uchar.h, wctype.h) and the locale model behind it. This is the design for
the breadth sprint that follows the abi-check coverage gate (10.9% at
time of writing); the worklist is target/abi-missing.txt.

Status: design accepted; implementation lands in tiers (A/B/C below).

## Layering (unchanged, now explicit for strings)

Tiering principle: SIMD is additive. The portable tier (SWAR over
`usize` words, plus the lane-generic kernels instantiated with the
`Swar` lane) must stand on its own on every architecture — aarch64 and
riscv64 run it today — and the SSE2/AVX2 lanes only accelerate the
kernels where word width is the ceiling. The same holds inside a
routine: strcspn's 256-bit-bitmap word scan and the wide (wchar_t)
kernels' two-lanes-per-u64 Mycroft scan are portable code, with vector
fastpaths only layered on top (small reject sets). Per-lane numbers:
`cargo run -p steelc-simdstr --release --example lanebench`.

1. **steelc-simdstr** — every scan/compare/copy primitive, one generic
   source per routine over `Lanes`, `#![no_std]` + `#![no_builtins]`.
   Tiers: SWAR (every arch), SSE2 (x86_64 compile-time baseline) and
   AVX2, selected through the runtime dispatch table in
   `simdstr/src/dispatch.rs`. The table is a struct of atomic function
   pointers, statically initialized to the SSE2 tier (always correct on
   x86_64, even if no init runs). rt boot step 6 probes hwcaps (CPUID
   AVX2 + OS ymm state via xgetbv) and upgrades it to AVX2 BEFORE
   `seal_relro()`; with the `relro-dispatch` feature (enabled by
   rt/boot, i.e. every freestanding build) the table lives in
   `.data.rel.ro`, so after the seal there are no writable function
   pointers (SECURITY.md). Hosted builds upgrade from a pre-main
   `.init_array` constructor instead (glibc protects the executable's
   RELRO before constructors run, so the table stays in `.data` there).
   AVX2 compilation model: `#[target_feature(enable = "avx2")]` sits on
   the per-routine dispatch entries; kernels and `Lanes` methods are
   `#[inline(always)]`, so the intrinsics collapse into the enabled
   entry (the memchr-crate pattern — `target_feature` is not allowed on
   trait impl methods). NEON (aarch64) / RVV (riscv64) join the same
   table in a later phase; those arches instantiate SWAR directly today.
2. **cabi** — `extern "C"` delegation only. Logic in a cabi file is a
   review rejection.
3. **Compiler contract** — memcpy/memset/memcmp/strlen/bcmp stay in
   `compiler_mem`; LLVM may emit calls to these behind our back.

## Hard rules (lessons, December 2026)

- **Aligned loads only past a proven length.** An aligned vector load
  never crosses a page, so reading past a NUL inside the final vector is
  safe even at the end of a mapping. Unaligned/overlapping loads are
  allowed only within `n` proven bytes (memcpy/memcmp style). This is
  the single load-safety rule for every kernel; a kernel that can't
  state which case it is in doesn't merge.
- **`#![no_builtins]` on every crate that defines a mem*/str* symbol.**
  LLVM lowered our memset's byte tail back into a memset call — infinite
  self-recursion in the take-charge build. In these crates we ARE the
  libcall.
- **No algorithmic-complexity landmines.** Any routine that takes two
  untrusted inputs must have a proven worst-case bound: strstr/memmem
  are two-way (O(n+m), O(1) space), never quadratic naive scan; qsort
  is heap-based (O(n log n) worst case, O(1) space), never a quicksort
  that an adversarial comparator/input drives quadratic with deep
  recursion. Same principle that made the regex engine a Pike VM.
- **Oracle-driven.** Behavior comes from musl (MIT: reading its source
  is allowed and it is the frozen ABI), verified three ways: libc-test,
  the hosted glibc differential smoke, and — new since gen-abi — the
  real musl built in target/musl-build as a second runtime oracle.
  glibc source stays unread (LGPL).

## Tier A — byte-string kernels (pure, no allocation)

strncmp, strchr + strchrnul, strrchr, memrchr (GNU ext, musl exports
it), strspn/strcspn/strpbrk (one 256-bit bitmap = 32 bytes of stack, no
heap, one pass), strcat/strncat, stpcpy/stpncpy (the primitives;
strcpy/strncpy delegate to them like musl), strncpy with its exact
zero-fill-to-n semantics, mempcpy, strtok_r (strtok = static-state
wrapper), strcasecmp/strncasecmp (ASCII fold only — C locale), swab,
and a real memmove kernel (forward/backward vectorized, replacing the
byte-loop TODO).

strstr/memmem: two-way algorithm as in musl, with short-needle fast
paths (1 byte = memchr; 2/3/4 bytes = word-compare rolling match).
SIMD prefiltering of the first byte reuses the memchr kernel; a Teddy
style multi-byte prefilter stays in regex, not here.

explicit_bzero: volatile byte stores + compiler fence; must survive LTO
and dead-store elimination (test: build at opt-level 3 and assert the
stores happen via a read-back through an opaque pointer).

Security notes to document in SECURITY.md: memcmp is not constant-time
(no libc's is); explicit_bzero is the erasure API; strncpy's padding is
semantics, not hardening.

## Tier B — allocating / stateful / environment

- strdup/strndup via steelc-alloc (ENOMEM on failure).
- strerror_r (both XSI and GNU forms — musl exports `strerror_r` with
  XSI semantics and `__xpg_strerror_r`), strsignal (musl's table).
- qsort + qsort_r: musl-style smoothsort (see docs/distro-patch-lessons.md: CVE-2026-40200 guards required) — O(n log n) worst case, O(1)
  extra memory, no recursion, adversarial-comparator safe. bsearch is
  trivial. Bench against glibc's mergesort later; correctness and
  bounded resources first.
- getenv/setenv/putenv/unsetenv + the `environ` data symbol. environ is
  initialized from the envp the rt boot path already captures. musl's
  model: getenv takes no lock (POSIX allows it; concurrent setenv is
  UB by spec), setenv keeps an internal map of allocations it owns so
  repeated setenv doesn't leak unboundedly — copy that model, document
  it in SECURITY.md (env is a process-lifetime arena, not a heap churn
  surface). AT_SECURE: getenv stays honest; it is dynamic-linker
  behavior (LD_*) that secure-mode filters, not getenv itself.
- exit(): the full C sequence — atexit stack (exists), stdio flush
  (exists), then exit_group. `_Exit` = `_exit`.

## Tier C — ctype, multibyte, wide, locale

**Locale model is musl's, frozen:** the only locale is the C locale
with UTF-8 as the one multibyte encoding ("C.UTF-8" built in).
setlocale accepts names and returns the built-in; there is no locale
file parser, no gconv/iconv module loader, no $LOCPATH — that entire
attack surface (historically a rich CVE source in glibc) does not
exist here, and behavior is bit-identical on every host. localeconv
and nl_langinfo return the static C.UTF-8 answers. iconv itself (musl
has a small built-in table set) is out of scope for this sprint.

- ctype.h: musl's approach — locale-independent range checks, no
  256-entry tables, branchless where it matters (`isdigit` is a
  subtract+compare). glibc's `__ctype_b_loc` family is NOT in the musl
  ABI and is not provided.
- **UTF-8 is validated strictly**: no overlongs, no surrogates
  (U+D800..DFFF), no values above U+10FFFF; EILSEQ + stream position
  exactly where musl reports it. Decoder: a small DFA (Hoehrmann
  class) — table-driven, branch-poor, no per-byte multiply; encode is
  arithmetic. wchar_t is UTF-32 (musl: 4 bytes, values are scalar
  values).
- mb* API set: mbrtowc, wcrtomb, mbrlen, mblen, mbtowc, wctomb,
  mbsinit, mbstowcs/wcstombs, mbsrtowcs/wcsrtombs(+_n). mbstate_t uses
  musl's opaque 8-byte layout and its exact resume semantics.
- **UTF-16 via uchar.h (C11)**: mbrtoc16/c16rtomb carry a pending
  surrogate half in mbstate_t (musl's encoding of that state, bit for
  bit); mbrtoc32/c32rtomb ride the wchar path. This is the whole UTF-16
  story for a libc — UTF-16 is a conversion boundary (Windows/JVM/JS
  interop), never an internal representation.
- wide kernels: wcslen/wcschr/wcscmp/wmemchr/wmemcmp/wmemcpy/wmemset —
  SWAR over u32 elements; simple correct versions first (wide strings
  are rare on the hot path; UTF-8 is where the cycles go).
- wctype.h (iswalpha etc.): musl's generated property tables, taken
  verbatim (MIT); phase after mb*, since libc-test's wcs tests need
  them.
- Bulk-path optimization (phase 2): SIMD UTF-8 validation
  (simdutf-style classification) inside mbstowcs/mbsrtowcs when the
  state is initial — the scalar DFA stays the reference; differential
  fuzz keeps them agreeing.

## Modern kernel / stack position (checked December 2026)

Nothing in Linux 7.4 (close_range flags, sched_ext work; 7.3 is the
2026 LTS) touches string handling — this layer is syscall-free by
design. Kernel modernity continues to live in rt/alloc (clone3, rseq,
MADV_GUARD_INSTALL, vDSO getrandom), where it already is. What the
modern stack DOES dictate here: UTF-8-only as the sane default
(matching systemd, musl distros, Rust/Go runtimes), strict validation
as a security boundary, and worst-case-bounded algorithms because
libc routines are the inner loop of everything above them.

## Lessons → enforcement (not prose)

Every lesson this project pays for gets an enforcement point, so it is
applied automatically instead of remembered:

| Lesson (what it cost) | Enforced by |
| --- | --- |
| no_builtins on libcall crates (memset self-recursion hang) | `cargo xtask check` textual lint; CLAUDE.md non-negotiable |
| Aligned loads only past proven length (page-crossing OOB) | CLAUDE.md non-negotiable; every kernel's SAFETY comment must name its case |
| Worst-case-bounded algorithms (regex ReDoS class) | CLAUDE.md non-negotiable; design choices fixed here (two-way, smoothsort) |
| Host/musl type mixing corrupts oracles (regoff_t int vs long) | dist layout: sysroot include/ vs include-hosted/ are physically separate |
| Self-unmap races (rseq, CHILD_CLEARTID) | rt stress test in-tree; pattern documented at the exit path |
| Behavior guessing drifts (scanf "10e") | three oracles wired into xtask: libc-test ratchet, glibc differential smoke, built-musl runtime oracle |

A new lesson that cannot be wired into a gate gets a CLAUDE.md line at
minimum; silent knowledge is how the same bug ships twice.

## Proof obligations (per CLAUDE.md)

- Every mb*/uchar routine lands with a fuzz target the same day:
  `fuzz/mb_roundtrip` (decode→encode bit-exactness, EILSEQ agreement
  with a reference validator), `fuzz/strstr_oracle` (two-way vs naive
  find on random haystacks), qsort under an adversarial comparator.
- libc-test ratchet grows with each tier: string, string_strchr,
  string_strcspn, string_strstr, string_memmem, qsort, search
  (tier A/B); the wcs/mb functional tests (tier C).
- strbench joins strtobench/regexbench: memcpy/strlen/strchr/strstr/
  qsort/mbstowcs vs host glibc AND the built musl oracle.
- abi-check coverage is the sprint's progress metric; symbols.rs
  inventory stays the hard gate.
