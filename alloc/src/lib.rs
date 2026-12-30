//! Allocator: size classes + per-thread caches (mimalloc design) for
//! throughput; hardening on by default (out-of-band metadata, double-free
//! abort, randomization, quarantine; zero-on-free for small classes).
//! Design: docs/alloc-design.md.
//!
//! Invariant relied on throughout: **free memory is zero** — fresh mappings
//! come zeroed from the kernel, zero-on-free keeps slots zeroed, huge
//! regions are unmapped whole. `calloc` is therefore overflow-check +
//! `malloc`.
//!
//! Stage 2: sharded heaps keyed by the architecture thread pointer
//! (interim per docs/rt-design.md), lock-free cross-shard frees via
//! per-slab remote bitmaps + dirty lists, futex-parked locks. TODO rt
//! phase B: key the shard from the TCB slot (or rseq cpu_id), heap
//! abandonment on thread exit, fork quiescence, errno on OOM. TODO phase
//! 3: quarantine, randomized placement, decommit watermarks, sealed
//! metadata, runtime page size.
#![no_std]

mod classes;
mod heap;
mod pagemap;
mod segment;

pub use classes::{MIN_ALIGN, SMALL_MAX};

/// C `malloc`: 16-aligned, zero-initialized by the free-memory invariant;
/// null on OOM. `malloc(0)` returns a unique pointer (musl behavior).
pub fn malloc(size: usize) -> *mut u8 {
    heap::alloc(size)
}

/// C `free`. Validates the pointer against the pagemap and the slab state;
/// a pointer we never handed out, an interior pointer or a double free
/// aborts the process (SECURITY.md).
pub fn free(p: *mut u8) {
    heap::free(p);
}

/// C `calloc`: overflow-checked `n * size`; memory is zero by invariant.
pub fn calloc(n: usize, size: usize) -> *mut u8 {
    let Some(total) = n.checked_mul(size) else {
        return core::ptr::null_mut(); // TODO phase 2: errno = ENOMEM
    };
    let p = heap::alloc(total);
    debug_assert!(
        p.is_null()
            // SAFETY: fresh allocation of at least `total` bytes.
            || unsafe { core::slice::from_raw_parts(p, total).iter().all(|&b| b == 0) },
        "free-memory-is-zero invariant broken"
    );
    p
}

/// C `realloc` with musl semantics: `realloc(NULL, n)` allocates,
/// `realloc(p, 0)` keeps a minimal live allocation, failure leaves the
/// original untouched and returns null.
pub fn realloc(p: *mut u8, size: usize) -> *mut u8 {
    heap::realloc(p, size)
}

/// `malloc_usable_size`: the full size of the class or huge region backing
/// `p`; 0 for null. Aborts on a pointer that is not ours.
pub fn malloc_usable_size(p: *const u8) -> usize {
    heap::usable_size(p)
}
