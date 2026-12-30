//! Stage-3 behavior: alignment family, quarantine delay, randomized
//! placement, slab decommit/rebind and the segment cache.

use steelc_alloc::{
    aligned_alloc, calloc, free, malloc, malloc_usable_size, posix_memalign, realloc, reallocarray,
    valloc, SMALL_MAX,
};

#[test]
fn aligned_alloc_contract() {
    for &align in &[16usize, 32, 64, 256, 4096, 16384, 65536, 1 << 20] {
        for &size in &[1usize, 24, align / 2 + 1, align, align + 1, 100_000] {
            let p = aligned_alloc(align, size);
            assert!(!p.is_null(), "align {align} size {size}");
            assert_eq!(p as usize % align, 0, "align {align} size {size}");
            assert!(malloc_usable_size(p) >= size);
            unsafe {
                p.write(0xAA);
                p.add(size - 1).write(0xBB);
            }
            free(p);
        }
    }
    // Not a power of two -> null.
    assert!(aligned_alloc(24, 100).is_null());
    assert!(aligned_alloc(0, 100).is_null());
}

#[test]
fn posix_memalign_contract() {
    let (code, p) = posix_memalign(64, 1000);
    assert_eq!(code, 0);
    assert_eq!(p as usize % 64, 0);
    free(p);
    // EINVAL: not a power of two / not a multiple of sizeof(void*).
    assert_eq!(posix_memalign(3, 8).0, 22);
    assert_eq!(posix_memalign(4, 8).0, 22);
}

#[test]
fn valloc_and_reallocarray() {
    let p = valloc(100);
    assert!(!p.is_null());
    assert_eq!(p as usize % 4096, 0);
    free(p);

    assert!(reallocarray(core::ptr::null_mut(), usize::MAX, 2).is_null());
    let p = reallocarray(core::ptr::null_mut(), 100, 10);
    assert!(!p.is_null());
    assert!(malloc_usable_size(p) >= 1000);
    unsafe { std::ptr::write_bytes(p, 0x11, 1000) };
    let q = reallocarray(p, 300, 10);
    assert!(!q.is_null());
    let data = unsafe { std::slice::from_raw_parts(q, 1000) };
    assert!(data.iter().all(|&b| b == 0x11));
    free(q);
}

/// Quarantine: a freed slot must not be handed back immediately (FIFO ring
/// of 128 per shard, so well under 128 iterations never see reuse).
#[test]
#[cfg_attr(feature = "insecure-perf", ignore = "quarantine disabled by feature")]
fn quarantine_delays_reuse() {
    let mut recent = std::collections::VecDeque::new();
    for _ in 0..64 {
        let p = malloc(48) as usize;
        assert!(!recent.contains(&p), "quarantined slot reused immediately");
        recent.push_back(p);
        if recent.len() > 8 {
            recent.pop_front();
        }
        free(p as *mut u8);
    }
}

/// Randomized placement: two batches over a fresh class must not come out
/// in an identical address sequence (probability ~0 with random slots).
#[test]
#[cfg_attr(
    feature = "insecure-perf",
    ignore = "randomization disabled by feature"
)]
fn placement_is_randomized() {
    // Use an odd size with a dedicated class to get fresh slabs.
    let batch = || -> Vec<usize> {
        let v: Vec<usize> = (0..64).map(|_| malloc(3100) as usize).collect();
        v
    };
    let a = batch();
    let b = batch();
    let a_sorted_eq_order = a.windows(2).all(|w| w[0] < w[1]);
    for &p in a.iter().chain(b.iter()) {
        assert!(p != 0);
        free(p as *mut u8);
    }
    // Sequential (non-randomized) placement would hand out strictly
    // ascending addresses within a fresh slab.
    assert!(!a_sorted_eq_order, "allocation order looks sequential");
    assert_ne!(a, b, "two fresh batches came out identical");
}

/// Decommit/rebind: fill slabs in one class, free everything (drains the
/// quarantine by churning), then allocate a different class — recycled
/// slabs must come back zeroed (MADV_DONTNEED semantics).
#[test]
fn unbind_rebind_rezeroes() {
    let mut ptrs = Vec::new();
    for _ in 0..2000 {
        let p = malloc(512);
        assert!(!p.is_null());
        unsafe { std::ptr::write_bytes(p, 0xDD, 512) };
        ptrs.push(p);
    }
    for p in ptrs {
        free(p);
    }
    // Churn a different size through the quarantine so earlier slots fully
    // release and slabs unbind.
    for _ in 0..300 {
        let p = malloc(640);
        free(p);
    }
    // Rebind into another class: every byte must be zero.
    for _ in 0..500 {
        let p = calloc(1, 896);
        assert!(!p.is_null());
        let data = unsafe { std::slice::from_raw_parts(p, 896) };
        assert!(data.iter().all(|&b| b == 0), "stale data after rebind");
        free(p);
    }
}

/// Huge alignment path: data lands aligned and the tail guard still traps
/// is covered by hardening tests; here: content + usable size + free.
#[test]
fn huge_aligned_roundtrip() {
    let size = SMALL_MAX * 2 + 123;
    let p = aligned_alloc(1 << 20, size);
    assert!(!p.is_null());
    assert_eq!(p as usize % (1 << 20), 0);
    assert!(malloc_usable_size(p) >= size);
    unsafe {
        std::ptr::write_bytes(p, 0x3C, size);
        assert_eq!(p.add(size - 1).read(), 0x3C);
    }
    // realloc off the huge path keeps contents.
    let q = realloc(p, 100);
    assert!(!q.is_null());
    let data = unsafe { std::slice::from_raw_parts(q, 100) };
    assert!(data.iter().all(|&b| b == 0x3C));
    free(q);
}
