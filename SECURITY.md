# Security policy

Principle: every hardening measure is on by default; performance modes are opt-in.

## Baseline (release-blocking, see `cargo xtask ci`)

- Artifacts: full RELRO + BIND_NOW, PIE by default via the toolchain wrapper,
  stack-protector symbols with a random guard from getrandom(2).
- _FORTIFY_SOURCE=3: all __*_chk variants implemented.
- Control flow: x86-64 CET (IBT + shadow stack), aarch64 BTI + PAC; ld.so
  enforces GNU property notes. Check: `scripts/check-hardening.sh`.
- Allocator: out-of-band metadata, double-free/invalid-free abort, randomized
  placement, quarantine; zero-on-free for small classes by default, full opt-in.
- setjmp/longjmp pointer mangling; %n rejected in writable format strings.
- Performance opt-in: the `insecure-perf` build feature of steelc-alloc
  disables quarantine, zero-on-free and randomized placement (calloc then
  zeroes at allocation; double-free aborts and out-of-band metadata stay).
  Never a default; shipping artifacts build without it.
- Entropy: getrandom(2) only.
- crypt(): yescrypt and bcrypt; DES/MD5 verify-only.

## The post-quantum boundary

libsteelc contains no TLS and no public-key crypto. ML-KEM/ML-DSA belong in the
stack above. The libc duty here: block nothing, provide one reliable entropy
source, implement no RNG of its own. The TLS smoke test (OpenSSL and rustls,
hybrid X25519+ML-KEM handshake) is release-blocking.

## Fuzzing

Targets under `fuzz/fuzz_targets`: printf format parser, strtod, DNS answer
parser, ld.so reloc parser. Corpus lives in the repo;
`cargo xtask fuzz --budget <min>` runs in CI.

## Reporting a vulnerability

Report privately to the maintainers (TODO: contact). No public issues for
unreleased fixes.

## Fork-bomb damping

The real fork-bomb limit is the kernel's (`RLIMIT_NPROC`, cgroup
`pids.max`); no libc can stop an exponential bomb. What `fork` here does
stop is the retry storm that makes a bomb (or a buggy respawn loop) lethal
once that limit is hit: consecutive `EAGAIN`/`ENOMEM` fork results sleep
with exponential backoff (1 ms doubling to 1 s) before returning. A failure
loop converges to one syscall per second per process; one incidental
failure costs ~1 ms; any success resets the backoff. Always on.

## Regex: linear time, no ReDoS

`regexec` matching runs on a Pike VM: guaranteed O(pattern x input)
time and bounded memory, so hostile patterns like `(a+)+$` cannot hang
the process (glibc and musl both backtrack and are exploitable this
way). Pattern compilation caps nesting depth, instruction count and
`{m,n}` bounds (RE_DUP_MAX 255), and parses iteratively or with capped
recursion, so hostile patterns cannot overflow the stack either.

The exception POSIX forces: back-references (`\1`..`\9`) cannot be
matched by any finite automaton. Those patterns — and only those — run
on a backtracker with a hard step budget; when the budget is exhausted,
regexec returns REG_ESPACE instead of hanging. This is a deliberate,
documented deviation: the alternatives are refusing backrefs entirely
(RE2) or unbounded exponential blowup (glibc, musl).
