# Runtime design (rt): process, threads, TLS, stacks

How a process and its threads come up, per architecture and hardware size.
The musl ABI is the contract (requirements.md); where musl leaks layout to
compiled programs (TLS variant, thread-pointer conventions, canary slots) we
match byte-for-byte. The allocator (docs/alloc-design.md) is a consumer: its
per-thread heap slot lives in the TCB this document defines.

## Process bring-up (_start -> main)

Order is load-bearing:

1. `_start` (rt/asm, per arch): capture the SysV entry stack — `argc`,
   `argv[]`, NULL, `envp[]`, NULL, auxv pairs — align the stack, clear the
   frame pointer, call the Rust bring-up with the stack pointer.
2. Static-PIE self-relocation (Scrt1): apply our own relative relocs before
   touching any global.
3. Parse auxv. Load-bearing entries: `AT_PHDR/PHENT/PHNUM` (TLS template +
   GNU property notes), `AT_PAGESZ` (THE page size — never assume 4096),
   `AT_HWCAP/AT_HWCAP2` (SIMD dispatch), `AT_SECURE` (setuid hardening),
   `AT_MINSIGSTKSZ` (aarch64 SVE/SME), `AT_SYSINFO_EHDR` (vDSO). `AT_RANDOM`
   is deliberately unused: getrandom(2) is the only entropy source
   (SECURITY.md); the vDSO `getrandom` (Linux 6.11+) is the same source and
   becomes the fast path once the vDSO is parsed.
4. Build the main thread's TCB + static TLS (layout below) and set the
   thread pointer. errno works from here on.
5. Stack-protector guard and pointer-mangling secret from getrandom(2).
6. hwcap probe fills the simdstr dispatch tables; then the RELRO seal —
   dispatch tables and allocator pagemap L1 become read-only
   (mprotect/mseal, alloc-design "sealed metadata").
7. Init arrays, `main`, exit path (atexit/dtors, `exit_group`).

## TLS per architecture

Two layouts exist in the wild; musl's offsets are the contract:

| Arch        | Tier | Bits | Variant | TP register      | TP bias  | TP set by                    |
|-------------|------|------|---------|------------------|----------|------------------------------|
| x86_64      | A    | 64   | II      | %fs base         | 0        | clone(SETTLS) / arch_prctl   |
| aarch64     | A    | 64   | I       | tpidr_el0        | 0        | direct (user-writable)       |
| riscv64     | B    | 64   | I       | tp (x4)          | 0        | direct                       |
| ppc64le     | B    | 64   | I       | r13              | 0x7000   | direct                       |
| s390x       | B    | 64   | II      | a0:a1 pair       | 0        | direct                       |
| loongarch64 | B    | 64   | I       | $tp (r2)         | 0        | direct                       |
| i386        | C    | 32   | II      | %gs via LDT/GDT  | 0        | set_thread_area              |
| arm         | C    | 32   | I       | TPIDRURO         | 0        | kernel helper / ARM_SET_TLS  |
| riscv32/mips/ppc/m68k/or1k... | C | 32 | I | per musl | per musl | per musl                 |

- **Variant II** (x86_64, i386, s390x): TCB at TP, static TLS *below* TP,
  `TP[0]` = self pointer. On x86_64 the canary convention is `%fs:0x28`:
  musl keeps that slot in its pthread struct and so do we.
- **Variant I** (the rest): TCB right below TP, DTV pointer at a fixed
  offset, static TLS *above* TP (plus the ppc/mips 0x7000 bias).
- The pthread struct is musl's, byte-for-byte where observable: self/DTV
  slots, canary slot, the public `pthread_t` = opaque pointer.

## TCB contents (ours, inside musl's opaque region)

self, DTV, tid, **errno**, locale ptr, cancel state/flags, stack base+size
(for pthread_getattr_np), detach state, join futex, TSD array, canary slot
(ABI-fixed offset), robust-list head — plus libsteelc-internal slots:

- **heap shard pointer** for the allocator (alloc-design bootstrap rule:
  written by pthread_create BEFORE the start routine runs; never a trap
  sentinel; the main thread's is set in step 4 of bring-up).
- dispatch-table generation (so --tune builds can skip indirections).

## Thread creation (pthread_create)

One mapping per thread, laid out top-down:

```
[ guard page(s) | stack (grows down) ... | TLS block + TCB | pthread struct ]
   PROT_NONE                                 top of mapping
```

- Defaults are musl's: 128 KiB stack, 8 KiB guard (both attr-overridable;
  rounded to the runtime page size). Guards use `MADV_GUARD_INSTALL`
  (Linux 6.13+: no VMA split, near-free) with mprotect(PROT_NONE) as the
  fallback.
- **clone3 is the primary path** (fallback: legacy clone on ENOSYS), flags
  CLONE_VM|FS|FILES|SIGHAND|THREAD|SYSVSEM|SETTLS|PARENT_SETTID|
  CHILD_CLEARTID; the kernel sets TP (SETTLS) so the child never runs an
  instruction without TLS.
- **Shadow stacks**: where hardware and kernel support them (x86-64 CET
  user shadow stack, aarch64 GCS — Linux 6.13+), each thread gets one via
  clone3/map_shadow_stack; enablement is gated on the GNU property notes,
  matching SECURITY.md's CET/BTI+PAC posture.
- **rseq**: every thread registers a restartable-sequences area at start
  (internal use only; the musl ABI exports nothing). This gives the
  allocator a per-CPU shard key option (see alloc-design, threading).
- CHILD_CLEARTID + futex wake is the join/exit protocol.
- Exit frees the thread's own stack: the `__unmapself` problem — a per-arch
  asm tail (rt/asm) that munmaps the stack and calls exit without touching
  the unmapped region. No Rust frame may be live at that point.
- Allocator hooks: heap-shard slot set before start; on exit the shard's
  heap is abandoned for adoption (alloc-design stage 2), never freed from
  the dying thread's own stack path.

## Stacks and hardware sizes

- **Page size is runtime data** (`AT_PAGESZ`): 4 KiB (x86_64, riscv),
  16 KiB (Apple/Asahi aarch64), 64 KiB (ppc64le and RHEL aarch64). Every
  guard, stack round-up and allocator boundary derives from it. Allocator
  impact (alloc-design): the 64 KiB metadata slab cannot hold a 64 KiB
  guard page — the metadata area becomes round_up(meta, page) + one guard
  page, and the first usable slab index moves accordingly. TODO phase 2:
  parameterize alloc on AT_PAGESZ (it assumes 4 KiB today).
- **Word size**: tier C includes 32-bit arches (i386, arm, riscv32, mips,
  powerpc, m68k, or1k). Nothing may assume 64-bit: abi types come from the
  musl headers per arch; the allocator derives bitmap and pagemap geometry
  from `usize::BITS` and a 32-bit address space collapses the pagemap to
  one level. Layout tests pin every struct per arch (abi/gen).
- **Main thread stack**: kernel-provided; size from RLIMIT_STACK; guard is
  the kernel's. We only record bounds in the TCB.
- **Signal stacks**: MINSIGSTKSZ is per-arch and, on aarch64 with SVE/SME,
  per-machine (`AT_MINSIGSTKSZ`); SIGSTKSZ follows musl.

## fork

fork quiesces the allocator: take every shard lock + the segment-table
lock, fork, release in parent; the child resets locks, owns all shards,
and drains every remote-free bitmap before first use (single-threaded
child). Same path backs pthread_atfork's internal registration.

## Interim until rt exists (stage 2 of the allocator)

The allocator needs a thread identity today, with tests running on the
host's libc. Interim: `sys::thread_ptr()` reads the architecture TP
(x86_64 `%fs:0` self pointer, aarch64 `tpidr_el0`, riscv64 `tp`) and the
allocator hashes it to a heap shard. This is exactly the value the real
TCB will carry, so replacing the hash with the TCB slot is a one-line
change per docs/alloc-design.md; the hash must never become load-bearing
for correctness, only for distribution.

## Phases

- rt phase A — DONE (hosted): auxv parse (from pairs for `_start`, from
  /proc/self/auxv hosted), hwcaps probe, TCB layout (musl head: self@0,
  canary@0x28 on x86_64; layout-asserted) and TCB-based errno. Main-thread
  TCB install needs phase C (`_start`); until then errno is live on
  rt-spawned threads only.
- rt phase B — DONE (core): thread spawn/join/exit per the mapping above —
  clone3 primary, legacy clone fallback (qemu-user/pre-5.3), CLONE_SETTLS,
  CHILD_CLEARTID + SHARED futex wait as the join protocol (the kernel's
  exit wake is shared; a private wait sleeps forever), joiner unmaps,
  detached threads self-unmap via the per-arch `__unmapself` naked asm.
  fork quiesces the allocator (all shard locks across clone; child resets
  locks and drains every remote-free list) and dampens fork-bomb retry
  storms (SECURITY.md). Still TODO in phase B scope: the allocator's
  TP-hash -> TCB-slot switch (only sound once EVERY thread has an rt TCB
  in a take-charge build), shadow stacks. DONE since: atfork handler core
  (prepare LIFO / parent / child, fixed table), MADV_GUARD_INSTALL guards
  with mprotect fallback, best-effort rseq registration (area in the TCB).
- rt phase C — boot core DONE: `_start` (weak symbol, per-arch asm) ->
  `__steelc_start_main` -> entry-stack parse -> auxv -> main-thread TCB +
  TP set (arch_prctl / tpidr_el0 / tp) + rseq -> hwcaps -> init arrays ->
  `main` -> exit path (atexit LIFO incl. during-exit registrations, fini
  arrays reversed, exit_group). Behind the rt `boot` feature; the dist
  staticlib carries it and `cargo xtask dist` gates on a freestanding
  -nostdlib C program booting with NO host libc (tests/smoke/boot.c, exit
  42 via atexit ordering). The pthread ABI surface core is DONE
  (steelc-thread + cabi, interim steelc_ prefix): create/join/detach/exit/
  self/equal + attrs (stack/guard/detachstate), NORMAL mutex (bounded spin
  then 3-state futex), cond (sequence futex), once, TSD with destructors
  via the rt exit hook, atfork. pthread_t = TCB pointer; _t types live
  inside musl's typedef envelopes (sizes compile-time asserted). rt caches
  retired default-geometry thread mappings (glibc stack-cache lesson;
  stack pages MADV_DONTNEED'd so reuse sees kernel-zeroed memory). The
  freestanding boot gate runs 4 threads over a contended mutex with no
  host libc. Since extended with: RECURSIVE/ERRORCHECK mutex types
  (owner tid + depth), timedlock and cond timedwait on absolute deadlines
  via FUTEX_WAIT_BITSET (condattr_setclock: REALTIME/MONOTONIC), rwlock
  (musl's word encoding: reader count / writer marker / waiter bit),
  barrier (generation futex, SERIAL_THREAD), spinlock, broadcast with
  FUTEX_CMP_REQUEUE onto the associated mutex (recorded at wait; waiters
  relock with the contended state so the baton keeps passing; falls back
  to wake-all), a cooperative cancellation subset (cancel/setcancelstate/
  testcancel — kicking a thread out of a blocking syscall needs the
  signal tier, TODO phase D), and the ssp symbols (__stack_chk_guard
  seeded from the TCB canary draw at boot, __stack_chk_fail -> trap; the
  freestanding boot test now compiles with the default stack protector).
  Completed since: robust mutexes on musl's split model — the userspace
  robust walk at pthread_exit is the primary owner-death path (marks
  OWNER_DIED, wakes in the mutex's own futex namespace, runs before a
  detached thread unmaps its TCB) and the kernel robust list
  (set_robust_list per thread, pending slot around acquire/release,
  futex_offset -16) is the backstop for process death with pshared
  mutexes; tid-valued futex word, EOWNERDEAD claim,
  pthread_mutex_consistent, poison to ENOTRECOVERABLE (word 0x7fffffff;
  for PI the waiters field holds the poison, the kernel owns the word);
  robust+recursive and robust+PI combos, with the kernel transferring
  contended PI ownership at death (exit_pi_state_list) — needs our TCB,
  so foreign host-libc threads must not use them. PI type semantics are
  musl-exact: NORMAL relock deadlocks (the kernel's EDEADLK becomes a
  sleep), ERRORCHECK returns EDEADLK, RECURSIVE counts. PRIO_INHERIT via
  FUTEX_LOCK_PI/UNLOCK_PI (pthread_mutexattr_setprotocol; PRIO_PROTECT
  returns ENOTSUP, TODO), timed rwlock (timedrdlock/timedwrlock),
  cleanup handlers (_steelc_pthread_cleanup_push/_pop + header macros;
  run LIFO before TSD destructors on exit and cancellation), vDSO parse
  (__vdso_clock_gettime via DT_HASH walk, syscall fallback; qemu-user
  has no vDSO), static-PIE self-relocation (weak _DYNAMIC + __ehdr_start
  from _start, R_*_RELATIVE applied before any global pointer is read;
  the boot gate builds and runs both -static and -static-pie), RELRO
  re-protection + mseal after bring-up, and the AT_SECURE checkpoint
  (rt::secure(); no env knobs exist by design, SECURITY.md).
  qemu-user caveat: set_robust_list is ENOSYS there, so only the kernel
  backstop (process death with pshared mutexes) is unavailable; the
  userspace exit walk makes thread-exit robust recovery work everywhere.
  Still TODO: PRIO_PROTECT ceilings, EOWNERDEAD propagation out of
  pthread_cond_wait's relock, dlstart handoff for the dynamic linker
  (own milestone).
- Per new arch: follow .claude/skills/add-architecture/SKILL.md — one Lanes
  impl, one sys arch module, one rt asm file, TLS row in the table above.
