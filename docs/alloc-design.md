# Allocator design (steelc-alloc)

The allocator behind the musl malloc ABI. Design target per requirements.md:
faster than musl's mallocng under multi-threaded and churn-heavy loads
(requirement 4) while keeping every SECURITY.md hardening measure on by
default and staying inside the size budget (requirement 3).

Prior art: mimalloc v3 (per-thread heaps, size-class slabs, free-list
multi-sharding with a per-page concurrent free list, eager page purging,
always-2-level pagemap, first-class heaps; v3.7 adds MTE support and seals
allocator metadata after initialization), hardened_malloc and Scudo
(out-of-band state, quarantine, randomized placement), mimalloc-pprof (pprof
heap profiling on mimalloc; also documents mimalloc's TLS init-sentinel bug —
see Bootstrap). mimalloc PR #1212 ("Rustine", an LLM C→Rust translation of
dev3, MIT) is a structural map of mimalloc in Rust — useful to navigate, but
it trails the C source by about a year and its unsafe-heavy translated code
is unreviewed. Earlier exploration in rheo-os `docs/MEMORY.md` §4 settled on
the same shape; its kernel-specific parts (typed memory, grants, background
zeroing) do not apply here — libsteelc sits on plain `mmap`/`madvise` via
sys. All of these are reference only: never copy or vendor allocator code
into this crate.

## Shape

```
thread heap (TLS)          one per thread, no lock on the fast path
  └─ size-class bins       geometric classes, ≤ ~12.5% internal fragmentation
       └─ slabs            runs of equal-sized slots inside a segment
            └─ segment     2 MiB-aligned mmap unit; metadata at its head
```

- **Segments** come from `sys::mmap`, 2 MiB-aligned so pointer → segment is a
  mask. A global two-level pagemap maps segment base → metadata (mimalloc v3
  made this unconditional for security and simplicity); `free` uses it to
  validate ownership of any pointer, including cross-thread ones.
- **Slabs** hold one size class. Small classes (≤ 1 KiB) pack many slots;
  medium classes (≤ 128 KiB) use whole-slab slots; larger allocations get a
  dedicated mmap with guard pages and exact-size accounting.
- **Thread heaps** own segments. A thread allocates only from its own heap:
  no locking, no false sharing. On thread exit the heap is abandoned to a
  global list and adopted by the next thread that needs its size class.
- **Shard key, bench-decided:** per-thread heaps (mimalloc baseline) vs
  per-CPU heaps keyed by the rseq cpu_id rt registers (tcmalloc's modern
  mode: bounded memory with thousands of threads). The structure is the
  same either way; stage 2's interim key is a thread-pointer hash
  (rt-design, interim section), and the key is never load-bearing for
  correctness, only distribution.
- **Slot lookup is O(1):** each slab keeps a one-word summary bitmap (bit =
  "this bitmap word has a free bit"), so find-free-slot is two tzcnt steps,
  never a word scan. The owner-domain fields and the remote-free fields
  live on separate cache lines (128 B apart for aarch64 prefetch pairs) so
  remote frees never false-share with the owner's fast path.
- **Locks park, never spin forever:** heap locks are bounded-spin then
  futex wait (private). A pure spinlock livelocks oversubscribed vcores and
  inverts priority; parking is the December-2026 baseline.

## Cross-thread free (the mimalloc trick)

`free` from a foreign thread never touches the owner's bins: it pushes the
slot onto the slab's atomic remote-free stack (single `xchg`). The owning
thread drains that stack when its local bin runs empty. One atomic on the
remote path, zero atomics on the local path.

## Hardening (on by default, per SECURITY.md)

- **Out-of-band metadata.** All allocator state (slot bitmaps, counts, remote
  stacks) lives in the segment header, never inside or adjacent to user
  slots. No in-band size headers, no free-list pointers in freed memory —
  heap overflows corrupt user data, not allocator state. (The rheo-os
  `libc/src/mem.rs` header-before-pointer scheme is explicitly rejected.)
- **Allocation state is a bitmap.** `free` checks: pointer inside a known
  segment, on a slot boundary, slot marked live — anything else aborts
  (invalid-free / double-free). Abort, never unwind (no panic across the C
  boundary).
- **Randomized placement.** Allocation picks a random set bit from the slab's
  free bitmap, not the lowest; slab base offsets inside segments are
  randomized from `getrandom(2)` seed material.
- **Quarantine.** Freed slots enter a per-shard FIFO ring before becoming
  allocatable again, breaking immediate use-after-free reuse. The ring is
  double-bounded: 128 entries, and a 256 KiB byte budget
  (`RING_BYTES_MAX`) so large-class entries evict older ones early —
  without the byte bound the ring could pin 128 x 16 KiB = 2 MiB of
  freed-but-committed storage per shard (the main RSS ratchet in the
  cross-libc bench). Small classes never reach the byte cap, so their
  reuse delay stays the full 128 entries.
- **Zero-on-free** for small classes — bounded by `ZERO_MAX` (1 KiB) on
  every free path, owner and cross-shard alike; classes above it are
  zeroed by calloc at allocation and re-zeroed by the kernel on slab
  decommit. The bound is the documented policy (SECURITY.md "small
  classes") and is load-bearing for performance: zeroing whole 4-16 KiB
  classes on free made malloc_free(4096) 3x slower than the policy path
  (69 -> 23 ns/op) without adding coverage beyond what calloc and
  decommit already guarantee. Large allocations are decommitted instead;
  the kernel re-zeroes on next touch.
- **Sealed metadata.** The segment radix table and other long-lived allocator
  state are write-protected after initialization (`mprotect`, and `mseal`
  where the kernel has it) — mimalloc v3.7 does the same. Fits the existing
  RELRO/BIND_NOW posture.
- **MTE (aarch64), hardware-assisted tier.** Where CPU and kernel support the
  memory tagging extension, tag small slots with randomized tags (neighbours
  always differ), retag on free — linear overflows, use-after-free and
  double-free fault in hardware. Runtime-detected, untagged otherwise
  (mimalloc's `MI_MTE=PREFER` model); larger blocks keep guard pages since
  tagging cost is linear in size. Complements BTI+PAC already required by
  SECURITY.md. TODO phase 3.

Performance modes (quarantine off, zero-on-free off, bump-pointer slot
picking) are a single opt-in switch, documented in SECURITY.md when added —
never the default.

## Memory return (requirement 3: small containers)

- Fully free slabs beyond a small per-heap watermark are decommitted with
  `MADV_DONTNEED` — not `MADV_FREE`, whose pages can return with stale data
  and would break the free-memory-is-zero invariant on rebind.
- The parked-huge cache keeps its pages committed (that is its point:
  decommit would turn reuse into page faults), so it is byte-budgeted per
  shard (`HUGE_CACHE_BYTES` = 256 KiB, one max-size region) rather than
  slot-counted — 4 slots x 256 KiB would retain 1 MiB per shard.
- Fully free segments after hysteresis: first into a small **segment cache**
  (decommitted with `MADV_DONTNEED`: VA kept, kernel re-zeroes on next
  touch, so the free-memory-is-zero invariant survives reuse and mmap/munmap
  churn disappears from the segment path), then `munmap`.
- Guard pages prefer `MADV_GUARD_INSTALL` (Linux 6.13+) over
  mprotect(PROT_NONE): same fault, no VMA split, so per-slab guards become
  affordable as a hardening tier.
- Huge pages are **not** a default commit quantum (unlike the rheo-os sketch;
  RSS predictability in small containers wins). THP is an explicit opt-in,
  implemented as `MADV_COLLAPSE` on segment bodies (deliberate, per-range)
  rather than a process-wide THP mode. TODO phase 3.

## Bootstrap and process lifecycle

- **Before TLS:** a static bootstrap arena serves allocations made during rt
  bring-up; the main thread switches to its TLS heap once rt has TLS up.
  Bootstrap memory is never returned.
- **No trap sentinels.** The per-thread heap slot is never a const/poisoned
  sentinel pointer: a not-yet-initialized thread reads a valid static heap
  that routes to the bootstrap arena (lesson from mimalloc's TLS
  init-sentinel bug, where early-thread allocation wrote through a read-only
  sentinel and crashed). Unlike a drop-in allocator, we own thread bring-up:
  rt initializes the thread's heap slot inside `pthread_create` before the
  start routine runs, eliminating the race by construction.
- **fork:** rt's fork path quiesces the allocator's global locks (segment
  table, abandoned list) around the syscall; the child owns all heaps and
  resets remote-free stacks. Behavior must match musl's observable
  malloc-after-fork semantics.
- **OOM:** `malloc` returns null with `errno = ENOMEM`; internal
  inconsistency aborts.

## ABI surface and phases

Exported via cabi (delegation only): `malloc`, `free`, `calloc`, `realloc`,
`reallocarray`, `aligned_alloc`, `posix_memalign`, `memalign`, `valloc`,
`malloc_usable_size` — layouts and behavior per the musl oracle.

- **Phase 1:** segments, slabs, bitmaps, bootstrap arena; `malloc` / `free` /
  `calloc` / `realloc` / `malloc_usable_size`; invalid-free abort and
  zero-on-free; single-threaded.
- **Phase 2:** per-thread heaps, remote-free stacks, abandonment/adoption,
  fork quiescence; instruction-count benches against musl.
- **Phase 3:** alignment family, quarantine + placement randomization,
  decommit policy tuning, performance opt-in mode, THP opt-in.

## Heap profiling (tier 2, opt-in)

pprof-format heap snapshots, the tcmalloc/jemalloc convention (mimalloc-pprof
brought the same to mimalloc; mimalloc v3.6 itself now ships profiling hooks
and always-on per-size-bin statistics) — valuable for long-running services
and absent from musl. Constraints:

- **Zero cost when off.** Compiled in its own sections so `--gc-sections`
  drops it from static binaries that don't reference it; runtime activation
  via environment variable; disabled paths add no branches to the fast path
  beyond one predictable sampling check.
- **Sampled, not exact:** sampling keeps overhead bounded; backtraces need
  frame pointers, which libsteelc builds with anyway (CET/PAC-compatible).
- **Tier 2 feature** per requirements.md: never at the cost of the musl ABI
  or the size budget. TODO phase 4: export surface (env + signal or
  `/proc/self`-style dump path) to be designed then.

## Testing and gates

- **Model test:** property tests drive random alloc/realloc/free sequences
  against a shadow map (host std harness), asserting no overlap, alignment,
  usable-size and zeroing invariants — same pattern as simdstr's SWAR
  reference.
- **Fuzzing:** an allocator-sequence fuzz target in fuzz/ from phase 1.
- **Hardening regression:** double-free, invalid-free, foreign-pointer free
  must abort — asserted in tests and `scripts/check-hardening.sh`.
- **Conformance:** musl libc-test malloc suites; abi layout tests for the
  exported symbols.
- **Performance:** instruction-count gates per requirement 4; size budget in
  `bench/size-budget.txt` holds — the allocator is a major contributor to
  the +10% cap, so no dependencies and gc-sections-friendly single-impl code.

## Crate rules

`no_std`, zero dependencies. Unsafe is confined to a small slot/pointer
module with safe wrappers; bin/policy logic is safe Rust (architecture.md
rule: unsafe only at the edges). alloc imports only rt (TLS hooks) and sys
(mmap/madvise/munmap), per the layer diagram.
