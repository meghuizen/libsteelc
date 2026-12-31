# Remaining subsystems: structure chosen, informed by peers (2026-12)

Sources: vendor/relibc (MIT), vendor/c-ward + vendor/origin (MIT
option), musl (MIT, the ABI oracle). Per subsystem: how peers shape
it, and the structure we commit to inside our cabi/cstd/rt/sys layers.
General peer lessons that hold everywhere: relibc's platform/pal split
confirms our sys seam; c-scape's module-per-family mirrors our cstd
layout; c-scape's todo.rs (a growing stub graveyard) is the
anti-pattern our abi coverage ratchet replaces.

## Time zones (TZ, localtime beyond UTC)
- Peers: c-gull outsources to the tz-rs crate (a dependency we won't
  take); relibc hand-rolls ~970 lines; musl parses TZif v2/v3 directly
  with a tiny cursor.
- Ours (DONE): cstd/src/tz.rs TZif v1/v2/v3 parser (bounded cursor
  over the mmap'd file, 1 MiB cap, every count/index validated; footer
  TZ string) + POSIX TZ grammar as a second parser; fuzz targets
  tzif_parse and tz_posix (same day, seeded from real zoneinfo). The
  parsed zone sits in one static arena behind a seqlock like the DNS
  cache; tzset() republishes atomically; localtime_r/mktime/strftime
  %Z/%z follow musl semantics (differential-tested against the host
  libc; pre-1970 POSIX-rule DST is a known glibc divergence we decide
  musl's way). TZ/TZDIR setuid scrub stays on the getenv phase-2
  track; secure mode is enforced at use time like musl meanwhile.

## Locale
- Peers: relibc ships ~200 lines (C/POSIX only); musl pins C.UTF-8
  semantics with per-category stub tables; glibc's loadable locales are
  the size/attack-surface outlier nobody copies.
- Ours (DELIVERED): C + C.UTF-8 only, locale_t = pointer to one of two
  static immutable tables; newlocale/uselocale/duplocale work over
  those (uselocale via a TCB slot, errno's model); *_l variants
  delegate to the non-l kernels. No dynamic locale loading, documented
  in SECURITY.md as a deliberate boundary.

## iconv
- musl packs legacy charsets into bit-compressed const tables; CVE-2025-
  26519 (OOB in EUC-KR) is already recorded in distro-patch-lessons.
- Ours (DELIVERED): cstd/src/iconv.rs with UTF-8/16/32/UCS-2 + Latin-1
  + ASCII + wchar_t always built; legacy CJK/8-bit tables behind cargo
  feature `iconv-legacy` (size rule, TODO phase 2). Slice-safe,
  bounds-checked, fuzz target fuzz/iconv_conv.rs, the CVE's fail-closed
  outcome pinned in the unit tests.

## Wide stdio (fwide, wprintf family)
- Peers duplicate the formatter (separate vfwprintf). We won't: sfmt
  already generified its input side (ByteSrc); mirror that on the sink
  side (ByteSink/WideSink) so wprintf reuses the one formatter core,
  like wcstol reused the strto core. DELIVERED: fmt::Sink::payload +
  stdio/src/wide.rs sinks; the wscanf family is TODO phase W2 (same
  move on scan::Source).

## mqueue + SysV IPC (shm/sem/msg) — DELIVERED
- Pure syscall delegation everywhere (relibc and musl agree); the only
  logic is mq notification (SIGEV_THREAD spawns a thread — route it
  through rt::thread, not a private clone). sys wrappers + cabi, no
  cstd logic. ftok() is the one pure function.
- Shipped: sys mq_*/shm*/sem*/msg* wrappers (per-arch numbers; IPC_64=0
  on all tier A arches so ctl cmds pass through), cabi/mqueue.rs +
  cabi/sysvipc.rs, thread::mqnotify (musl's netlink-cookie model on
  rt::thread), shm-style name validation at the mq edge. Tests:
  cabi/tests/ipc.rs (hosted + qemu; qemu-user lacks mq_notify → skip)
  and libc-test ipc_msg/ipc_sem/ipc_shm.

## pty/termios remainder — DELIVERED
- Thin ioctl layer (openpty/posix_openpt/grantpt/unlockpt/ptsname_r);
  musl's grantpt is a no-op on devpts — ours too, documented. Lives
  next to the existing tcgetattr/tcsetattr in cabi/posix.rs.
- Shipped: the above + ptsname/forkpty/login_tty and the termios field
  helpers (cfmakeraw, cf{get,set}{i,o}speed, tcflush/tcdrain/
  tcsendbreak/tcflow/tcgetsid). Tests: cabi/tests/pty.rs (echo through
  the master/slave pair, hosted + qemu).

## crypt() — DELIVERED
- musl ships des/md5/blowfish/sha256/sha512. We deliberately drop DES
  and MD5 (SECURITY.md entry), keep sha256/sha512 ($5$/$6$) and bcrypt
  ($2a$/$2b$/$2x$/$2y$) with constant-time comparison; yescrypt noted
  as opt-in feature candidate. cstd module, no_std, test vectors from
  the published suites.
- Shipped: cstd/src/crypt/ (sha2 cores + one generic sha-crypt engine +
  bcrypt port incl. musl's runtime self-tests), cabi crypt/crypt_r
  (crypt_data used as a char buffer, musl-exact), "*" failure token,
  consttime_eq for in-tree verification, crypt_setting fuzz target.
  Vectors: Drepper sha-crypt + OpenWall bcrypt suites.

## POSIX AIO
- musl's thread-per-op AIO is the known-bad shape; relibc stubs it.
  Ours: aio over io_uring (the modern kernel path) with a runtime
  probe — containers often seccomp io_uring away, so fall back to a
  bounded rt thread-pool. The probe result is decided once and sealed.
  This is a differentiator worth a design doc before building.

## dlopen cabi layer, PT_INTERP, TLS modules
- steelc-ld core is merged; relibc's ld_so (linker.rs/tcb.rs) stays
  the reference for TLS module ids, static-block placement per arch
  and dtv growth; our rt TCB already reserves the dl fields. PT_INTERP
  (being the program interpreter) reuses the same object graph — keep
  loader state in one crate so phase 2 is additive.

## fenv + long double
- Pure per-arch asm/intrinsics (musl model); x86_64 f80 via x87
  save/restore, aarch64/riscv64 f128 via soft-float kernels. Blocks
  libc-test src/math; schedule with libm phase 2.

## NSS/nscd (project end, decided earlier)
- dlopen-based module loading behind the off-by-default `nss-modules`
  feature + runtime opt-in; nscd socket bridge default-on for distro
  compat. Depends on the TLS-module phase above.
