//! Allocator: size classes + per-thread caches (mimalloc design) for
//! throughput; hardening on by default (out-of-band metadata, double-free
//! abort, randomization, quarantine; zero-on-free for small classes).
//! Design: docs/alloc-design.md.
//!
//! Invariant (hardened mode): free memory of classes up to ZERO_MAX is
//! zero — zero-on-free keeps those slots zeroed; fresh mappings and
//! decommit (MADV_DONTNEED) re-zero everything. `calloc` up to ZERO_MAX is
//! therefore just an overflow-checked `malloc`; above it (larger classes
//! skip zero-on-free, parked huge regions keep their pages) calloc zeroes
//! at allocation, as it does everywhere under the `insecure-perf` opt-in
//! (SECURITY.md).
//!
//! Stage 3: alignment family, quarantine, randomized placement, slab
//! decommit + per-shard segment cache, sealed pagemap tables. TODO rt
//! phase B: TCB shard key, heap abandonment, fork quiescence, errno. TODO
//! phase 3 follow-ups: MADV_GUARD_INSTALL, MTE tier, runtime page size.
#![no_std]

mod classes;
mod heap;
mod pagemap;
mod segment;

pub use classes::{MIN_ALIGN, SMALL_MAX, ZERO_MAX};
pub use heap::{fork_child, fork_parent, fork_prepare};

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

/// C `calloc`: overflow-checked `n * size`; memory is zero by invariant
/// (hardened) or zeroed here (`insecure-perf`).
pub fn calloc(n: usize, size: usize) -> *mut u8 {
    let Some(total) = n.checked_mul(size) else {
        return core::ptr::null_mut(); // TODO rt: errno = ENOMEM
    };
    let p = heap::alloc(total);
    // Classes above ZERO_MAX skip zero-on-free, recycled huge regions keep
    // their pages, and insecure-perf skips zeroing everywhere: zero here
    // in all those cases.
    let maybe_stale = total > ZERO_MAX || cfg!(feature = "insecure-perf");
    if maybe_stale && !p.is_null() {
        // SAFETY: fresh allocation of at least `total` bytes.
        unsafe { core::ptr::write_bytes(p, 0, total) };
    }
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

/// `reallocarray`: overflow-checked `realloc(p, n * size)` (musl/POSIX).
pub fn reallocarray(p: *mut u8, n: usize, size: usize) -> *mut u8 {
    match n.checked_mul(size) {
        Some(total) => heap::realloc(p, total),
        None => core::ptr::null_mut(), // TODO rt: errno = ENOMEM
    }
}

/// C11 `aligned_alloc` / legacy `memalign`: `align` must be a power of
/// two. Null on invalid alignment or OOM.
pub fn aligned_alloc(align: usize, size: usize) -> *mut u8 {
    heap::alloc_aligned(align, size)
}

/// POSIX `posix_memalign`: returns `(0, ptr)` on success or an errno value
/// (EINVAL 22, ENOMEM 12) with a null pointer; never touches errno itself.
pub fn posix_memalign(align: usize, size: usize) -> (i32, *mut u8) {
    if !align.is_power_of_two() || !align.is_multiple_of(core::mem::size_of::<usize>()) {
        return (22, core::ptr::null_mut()); // EINVAL
    }
    let p = heap::alloc_aligned(align, size);
    if p.is_null() {
        (12, core::ptr::null_mut()) // ENOMEM
    } else {
        (0, p)
    }
}

/// `valloc`: page-aligned allocation (musl keeps it; page size per
/// docs/rt-design.md is 4 KiB until rt provides AT_PAGESZ).
pub fn valloc(size: usize) -> *mut u8 {
    heap::alloc_aligned(4096, size)
}

/// `malloc_usable_size`: the full size of the class or huge region backing
/// `p`; 0 for null. Aborts on a pointer that is not ours.
pub fn malloc_usable_size(p: *const u8) -> usize {
    heap::usable_size(p)
}
