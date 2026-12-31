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
- Entropy: the kernel CSPRNG only — getrandom(2), via the vDSO when
  available (see "Randomness" below). Never time, pids or AT_RANDOM.
- crypt(): yescrypt and bcrypt; DES/MD5 verify-only.
- SIMD dispatch: the string kernels' function-pointer table (simdstr's
  hwcaps dispatch, x86_64) lives in `.data.rel.ro`. The boot path fills it
  once from CPUID (AVX2 gated on OS ymm state via xgetbv) BEFORE the
  PT_GNU_RELRO re-protect + mseal — after bring-up there are no writable
  function pointers. Hardware-derived, never environment-derived: no env
  variable selects a kernel, so there is nothing for AT_SECURE to filter.
  Hosted builds (host libc owns boot) keep the table writable but
  upgrade it only in a pre-main constructor; its compile-time default
  (SSE2 baseline) is always correct, so a missed init can never select
  an unsupported kernel.

## Randomness

One engine (`rt/src/random.rs`) serves every random consumer, rooted in
the kernel CSPRNG at all times:

- **vDSO getrandom** (Linux 6.11+): `__vdso_getrandom` with a
  per-thread opaque state, allocated exactly as the vDSO's discovery
  call dictates (its mmap flags include `MAP_DROPPABLE`, so the kernel
  zeroes state pages in fork children and under memory pressure, and
  the vDSO reseeds a zeroed state itself). This is getrandom(2) with
  identical semantics and no syscall; the `getrandom`/`getentropy`
  exports and bulk `arc4random_buf` requests run here. No vDSO (qemu-
  user, old kernels) means the real syscall — behavior, not security,
  changes.
- **Per-thread ChaCha20 buffer** for small requests (`arc4random`,
  mkstemp/mkdtemp names, DNS query ids/0x20 bits/cookies): a 256-byte
  fast-key-erasure keystream buffer (full ChaCha20, 20 rounds — not a
  reduced-round variant), keyed from the kernel, rekeyed from its own
  keystream every refill and from the kernel every 64 refills (16 KiB).
  Consumed bytes are wiped as they are read; the whole state is wiped
  and returned at thread exit. Fork safety is double: the state pages
  carry `MADV_WIPEONFORK`, and a process-wide fork generation counter
  (bumped in the fork child) forces a kernel reseed even on kernels
  without that madvise, so a child can never repeat or continue the
  parent's stream.
- **getrandom(2) syscall** otherwise; `/dev/urandom` only on -ENOSYS.
  No entropy source at all is fatal (trap), the same rule as the stack
  canary. `getentropy` caps requests at 256 bytes with EIO (POSIX).
- `arc4random_uniform` is bias-free (Lemire multiply-shift with
  rejection). rand/random/rand_r and the drand48 family remain musl's
  deterministic, seedable generators — never used for anything
  security-relevant; keys and identifiers come only from the paths
  above.
- The vDSO ELF lookup is a bounds-checked, overflow-checked parser
  (fuzzed: `fuzz/fuzz_targets/vdso_parse.rs`).

## The post-quantum boundary

libsteelc contains no TLS and no public-key crypto. ML-KEM/ML-DSA belong in the
stack above. The libc duty here: block nothing and provide one reliable
entropy source. The only RNG of our own is the arc4random ChaCha20
buffer above — keyed from, and periodically rekeyed from, that one
source, never a second entropy path. The TLS smoke test (OpenSSL and rustls,
hybrid X25519+ML-KEM handshake) is release-blocking.

## Fuzzing

Targets under `fuzz/fuzz_targets`: printf format parser, strtod, DNS wire
parser (`dns_parse`), resolv.conf/nsswitch.conf (`resolv_conf`),
hosts/services (`hosts_parse`), rtnetlink dump parser + getifaddrs/
if_nameindex builders (`netlink_parse`), ld.so reloc parser, crypt
setting-string parser (`crypt_setting`). Corpus lives
in the repo; `cargo xtask fuzz --budget <min>` runs in CI.

## DNS resolver threat model

The resolver (`dns/`, exported through `cabi` as getaddrinfo/getnameinfo,
the hostent/servent legacy API and `res_*`) assumes a hostile network and
hostile configuration files.

Spoofing (off-path answer injection) — layered mitigations, all on by
default:

- Query IDs from the kernel-rooted CSPRNG (rt::random; never
  clock-derived).
- Source port randomization: a fresh kernel-chosen ephemeral port per
  lookup.
- DNS 0x20 (qname case randomization): queries randomize the case of the
  qname; answers must echo the question byte-for-byte or they are
  dropped. `STEELC_DNS_0X20=0` downgrades the check to case-insensitive
  matching for broken middleboxes (documented opt-OUT of hardening).
- DNS Cookies (RFC 7873): every query carries a random client cookie in
  an EDNS0 OPT record (UDP payload size 1232, the DNS-flag-day value —
  small enough to avoid fragmentation-based attacks).
- Answers must come from a configured nameserver address, match the
  query ID and the question section, and parse within packet bounds.

Parser bounds (`dns/src/wire.rs`): every length is distrusted; name
decompression accepts backwards pointers only, with a hard 128-jump
budget and the RFC name-length cap; no recursion, no unsafe code in the
parse path. There is deliberately NO limit on the number of records in
an answer (musl's historic qdcount+ancount <= 64 rejection broke large
replies and is patched out by distributions); only the packet bounds and
the caller's result buffer (48 addresses) cap the work. TCP fallback
answers are bounded at 64 KiB (the length-prefix maximum).

Cache (`dns/src/cache.rs`): one fixed 64 KiB arena, 4-way
set-associative, per-slot seqlock. Positive TTLs are clamped to
[1, 300] s, negative entries to a fixed 10 s, so even a successfully
spoofed or poisoned record cannot persist. `STEELC_DNS_CACHE=0`
disables it.

No dynamic code: no NSS `dlopen`, ever, in the default build
(nsswitch.conf is read only for the files/dns ordering of its `hosts:`
line; unknown modules are skipped — TODO phase N4: optional NSS module
loading behind an off-by-default build flag, and an nscd protocol
bridge, so NSS-based distros keep working without steelc loading
foreign code by default).

Interface enumeration (`net/`, exported as getifaddrs and the if_*
APIs): the rtnetlink dump parser distrusts every length in the packet
(an nlmsg/rtattr length that does not fit the receive buffer ends
parsing — musl trusts `nlmsg_len` past the receive boundary), accepts
datagrams only from the kernel (sender `nl_pid` 0; musl parses any
sender), and builds the whole ifaddrs list with a size pass and a fill
pass over the same immutable buffer, so one allocation holds the list
and `freeifaddrs` is a single exact free. if_nametoindex/if_indextoname
use the SIOCGIFINDEX/SIOCGIFNAME ioctls on a throwaway socket (musl's
approach) — no netlink parse on those paths.

Steelc extensions (test/ops hooks, all read once per lookup from the
environment by `cabi`, never by the core): `STEELC_RESOLV_CONF`
(alternative resolv.conf path), `STEELC_DNS_PORT` (alternative server
port), `STEELC_DNS_CACHE=0`, `STEELC_DNS_0X20=0`. Setuid hardening of
these variables follows the same rules as the rest of the environment
surface (secure-mode scrubbing, TODO phase 2 tracked with the other
`getenv` consumers).

## Time zones (TZif / TZ)

`localtime` and friends read attacker-influenceable input on two paths:
the `TZ` environment variable and zoneinfo files. Hardening (all
stricter than musl, semantics otherwise musl-exact):

- The TZif parser (`cstd/src/tz.rs`) is a bounded cursor over the
  mapped bytes: counts are capped (4096 transitions, 256 types, 512
  abbreviation bytes, 1 MiB file size), every file-supplied index is
  validated (type indexes < typecnt, abbreviation offsets < charcnt,
  NUL-terminated abbreviations, strictly increasing transition times).
  A file failing validation falls back to UTC; it is never indexed
  raw (musl trusts the file layout). Fuzz targets: `tzif_parse`,
  `tz_posix` (both parsers, seeded from real zoneinfo files).
- Relative `TZ` zone names are validated before the zoneinfo search:
  components of `[A-Za-z0-9_+-]+` separated by `/` only — no `.`, so
  no `..` traversal (the modern distro-patch rule). Absolute and
  `:`-prefixed paths follow musl's secure-mode rule: ignored under
  AT_SECURE except `/etc/localtime`. `TZDIR` is not honored.
- TZ/TZDIR are on the phase-2 secure-mode env scrub list with the
  other `getenv` consumers.
- The parsed zone lives in one static arena behind a seqlock (same
  discipline as the DNS cache): no allocation, lock-free reads, and no
  syscalls in `localtime_r` after the first load. The POSIX TZ parser
  saturates instead of wrapping on absurd digit strings (musl's
  accumulation can overflow).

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

## Strings, locale and the multibyte engine

- **No locale attack surface.** The only locales are C and C.UTF-8
  (musl's builtins): no locale file parser, no gconv/iconv module
  loader, no LOCPATH/MUSL_LOCPATH. setlocale selects between byte-based
  C and C.UTF-8 and nothing else; locale_t is a pointer to one of two
  STATIC immutable tables, so newlocale/duplocale never allocate,
  freelocale never frees, and a locale_t can never dangle or be
  use-after-freed. Deliberate boundary: dynamic locale loading will not
  be added. (Deviation from musl, documented in cstd/src/locale.rs:
  musl remembers arbitrary locale names for gettext; we normalize them
  to "C.UTF-8" — behavior identical, only the reported name differs.)
- **iconv fails closed.** Only the Unicode charsets are built (UTF-8,
  UTF-16/32/UCS-2 in all endiannesses, Latin-1, ASCII, wchar_t); every
  legacy 8-bit/CJK name gets EINVAL at iconv_open. CVE-2025-26519
  (musl's EUC-KR OOB write) is structurally absent: that decoder does
  not exist here, and the regression test pins the EINVAL outcome
  (cstd/src/iconv.rs). The engine is bounds-checked safe Rust, fuzzed
  by fuzz/iconv_conv.rs. Legacy tables, when they come (TODO phase 2),
  go behind the `iconv-legacy` cargo feature (OpenWrt size-hack
  lesson) with the standing table-bounds rules.
- **Strict UTF-8.** The multibyte engine rejects overlong forms,
  surrogates and values above U+10FFFF with EILSEQ at musl's exact
  position (musl's state machine, ported). UTF-16 exists only at the
  uchar.h conversion boundary.
- **Worst-case bounds.** strstr/memmem are two-way (O(n+m), O(1)
  space); qsort is heapsort (O(n log n) worst case, no recursion, no
  allocation). Adversarial needle/comparator input cannot cause
  quadratic blowup or stack growth.
- **memcmp/strcmp are NOT constant-time** (no libc's are); comparing
  secrets needs a dedicated constant-time comparison. explicit_bzero is
  the erasure API: volatile stores plus a compiler fence, so the wipe
  survives dead-store elimination.
- **strncpy's zero-fill is semantics, not hardening**; strlcpy/strlcat
  are provided (as in musl) for bounded copies that always terminate.
- **Environment model.** setenv-owned strings are tracked and freed on
  replacement; caller strings (putenv, kernel envp) are never freed; the
  env array is process-lifetime (musl's model). getenv takes no lock
  (POSIX). rand/random/drand48 are musl's non-cryptographic generators;
  keys come from the Randomness engine, never from these.

## Signals and process surface

- sigaction converts between musl's 128-byte sigset struct and the
  kernel's 8-byte one; only signals 1-64 exist. The x86_64 restorer is
  our own rt_sigreturn trampoline (SA_RESTORER), aarch64/riscv64 use
  the kernel's.
- getpwnam reads /etc/passwd with a bounded buffer (64 KiB cap, 1 KiB
  line cap); malformed lines are skipped, never parsed partially. No
  NSS, no dlopen, ever (musl's position).
- glob/fnmatch: no recursion deeper than the pattern's segment count
  (capped at 64), star backtracking is restart-at-last-star with a
  documented O(text x pattern) worst case; brackets follow POSIX (no
  backslash escapes inside).
- mkstemp names come from getrandom, 100 attempts, O_EXCL.

## crypt(): no DES, no MD5-crypt

- crypt/crypt_r support sha256crypt ($5$), sha512crypt ($6$) and bcrypt
  ($2a$/$2b$/$2x$/$2y$) only. DES, BSDi extended DES and MD5-crypt ($1$)
  are deliberately absent: all three are brute-forceable at commodity
  cost and keeping the implementations would be pure attack surface.
  Requests for them return musl's "*" failure token (never NULL, never a
  hash), which cannot compare equal to any stored hash.
- musl's DoS caps are kept bit-for-bit: keys > 256 bytes are rejected
  (the sha-crypt engines are O(klen^2)), sha-crypt rounds are clamped to
  [1000, 9999999] with malformed rounds= strings rejected rather than
  absorbed into the salt, bcrypt cost is bounded at two digits by the
  setting grammar. Salt bytes '\n' and ':' (the /etc/shadow field
  separators) are rejected.
- Hash *verification* (comparing a computed hash against a stored one)
  is the caller's job; `steelc_cstd::crypt::consttime_eq` is the
  in-tree constant-time comparison used by our tests, so no branchy
  memcmp lands in a verification path by accident.
- The setting-string parsers are fuzzed (`crypt_setting` target), and
  musl's runtime known-answer self-tests run after every real hash
  (miscompile guard + scrubs the real key's state from the stack).

## mqueue and SysV IPC edges

- mq_open/mq_unlink validate names at the libc edge exactly like musl
  validates shm names: leading slashes stripped, then no '/', not "."
  or "..", <= NAME_MAX bytes (EINVAL/ENAMETOOLONG without a syscall).
- mq_notify SIGEV_THREAD runs the callback on an rt-spawned thread with
  all signals blocked (musl's model); the kernel's 32-byte cookie is
  checked for the NOTIFY_WOKENUP tag before the callback runs, so a
  removed/superseded registration never fires user code.
- grantpt is a no-op: on Linux devpts the kernel creates the slave node
  with the mounter's gid/mode; there is no setuid pt_chown helper in
  libsteelc (musl's position).
- mkstemp names come from the kernel-rooted CSPRNG (rt::random), 100
  attempts, O_EXCL.
