//! Model-based property harness (docs/alloc-design.md, Testing and gates):
//! drives random alloc/realloc/free sequences and checks every invariant
//! against a shadow map.

use std::collections::BTreeMap;
use steelc_alloc::{
    calloc, free, malloc, malloc_usable_size, realloc, MIN_ALIGN, SMALL_MAX, ZERO_MAX,
};

/// Shadow of every live allocation: base -> (size, fill byte).
/// Asserts the core invariants the allocator must uphold.
#[derive(Default)]
struct ShadowMap {
    live: BTreeMap<usize, (usize, u8)>,
}

impl ShadowMap {
    /// Record an allocation; asserts no overlap with any live block and
    /// minimum alignment.
    fn on_alloc(&mut self, base: usize, size: usize, align: usize, fill: u8) {
        assert!(size > 0);
        assert_eq!(base % align, 0, "base {base:#x} not {align}-aligned");
        if let Some((&prev, &(psize, _))) = self.live.range(..=base).next_back() {
            assert!(prev + psize <= base, "overlap with block at {prev:#x}");
        }
        if let Some((&next, _)) = self.live.range(base + 1..).next() {
            assert!(base + size <= next, "overlap with block at {next:#x}");
        }
        self.live.insert(base, (size, fill));
    }

    /// Record a free; asserts the block was live.
    fn on_free(&mut self, base: usize) -> (usize, u8) {
        self.live.remove(&base).expect("free of non-live block")
    }

    fn len(&self) -> usize {
        self.live.len()
    }
}

/// Deterministic xorshift for reproducible sequences; no dependencies.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

/// Self-test of the harness against a trivially correct allocator
/// (`Vec<u8>` boxes), so the shadow map's own checks are trusted before
/// phase 1 points them at steelc-alloc.
#[test]
fn shadow_map_self_test() {
    let mut shadow = ShadowMap::default();
    let mut rng = Rng(0x5EED);
    let mut blocks: Vec<(Box<[u8]>, usize)> = Vec::new();

    for step in 0..10_000 {
        let alloc = blocks.is_empty() || rng.next() % 100 < 60;
        if alloc {
            let size = (rng.next() % 1024 + 1) as usize;
            let fill = (step & 0xFF) as u8;
            let b = vec![fill; size].into_boxed_slice();
            let base = b.as_ptr() as usize;
            shadow.on_alloc(base, size, 1, fill);
            blocks.push((b, base));
        } else {
            let i = (rng.next() as usize) % blocks.len();
            let (b, base) = blocks.swap_remove(i);
            let (size, fill) = shadow.on_free(base);
            assert_eq!(b.len(), size);
            assert!(b.iter().all(|&x| x == fill), "block contents corrupted");
        }
    }
    assert_eq!(shadow.len(), blocks.len());
}

/// The real subject: random malloc/realloc/free against the shadow map.
/// Checks alignment, non-overlap, content integrity under churn, usable
/// size, and the free-memory-is-zero invariant.
#[test]
fn allocator_vs_shadow_map() {
    let mut shadow = ShadowMap::default();
    let mut rng = Rng(0xC0FFEE);
    let mut blocks: Vec<(usize, usize)> = Vec::new(); // (base, size)

    for step in 0..50_000u64 {
        let roll = rng.next() % 100;
        if blocks.is_empty() || roll < 50 {
            // Mostly small sizes, some crossing into the huge path.
            let size = match rng.next() % 10 {
                0 => (rng.next() % (4 * SMALL_MAX as u64) + 1) as usize,
                _ => (rng.next() % 2048 + 1) as usize,
            };
            let p = malloc(size);
            assert!(!p.is_null());
            let usable = malloc_usable_size(p);
            assert!(usable >= size);
            let fill = (step % 251 + 1) as u8;
            unsafe {
                if cfg!(not(feature = "insecure-perf")) && usable <= ZERO_MAX {
                    assert!(
                        std::slice::from_raw_parts(p, usable)
                            .iter()
                            .all(|&b| b == 0),
                        "fresh allocation not zero"
                    );
                }
                std::ptr::write_bytes(p, fill, size);
            }
            shadow.on_alloc(p as usize, size, MIN_ALIGN, fill);
            blocks.push((p as usize, size));
        } else if roll < 85 {
            let i = (rng.next() as usize) % blocks.len();
            let (base, size) = blocks.swap_remove(i);
            let (ssize, fill) = shadow.on_free(base);
            assert_eq!(size, ssize);
            let data = unsafe { std::slice::from_raw_parts(base as *const u8, size) };
            assert!(data.iter().all(|&b| b == fill), "contents corrupted");
            free(base as *mut u8);
        } else {
            let i = (rng.next() as usize) % blocks.len();
            let (base, size) = blocks.swap_remove(i);
            let (_, fill) = shadow.on_free(base);
            let new_size = (rng.next() % 4096 + 1) as usize;
            let q = realloc(base as *mut u8, new_size);
            assert!(!q.is_null());
            let kept = size.min(new_size);
            let data = unsafe { std::slice::from_raw_parts(q as *const u8, kept) };
            assert!(data.iter().all(|&b| b == fill), "realloc lost contents");
            unsafe { std::ptr::write_bytes(q, fill, new_size) };
            shadow.on_alloc(q as usize, new_size, MIN_ALIGN, fill);
            blocks.push((q as usize, new_size));
        }
    }
    for (base, _) in blocks {
        shadow.on_free(base);
        free(base as *mut u8);
    }
}

#[test]
fn calloc_overflow_and_zeroing() {
    assert!(calloc(usize::MAX, 2).is_null());
    let p = calloc(16, 32);
    assert!(!p.is_null());
    unsafe {
        assert!(std::slice::from_raw_parts(p, 512).iter().all(|&b| b == 0));
    }
    free(p);
}

#[test]
fn malloc_zero_is_unique_non_null() {
    let a = malloc(0);
    let b = malloc(0);
    assert!(
        !a.is_null() && !b.is_null() && a != b,
        "musl: malloc(0) unique"
    );
    free(a);
    free(b);
}

#[test]
fn realloc_contracts() {
    // realloc(NULL, n) == malloc(n)
    let p = realloc(std::ptr::null_mut(), 100);
    assert!(!p.is_null());
    // in-place when the class fits
    let same = realloc(p, malloc_usable_size(p));
    assert_eq!(p, same);
    // realloc(p, 0) stays a live minimal allocation (musl)
    let q = realloc(same, 0);
    assert!(!q.is_null());
    free(q);
}

#[test]
fn huge_path_roundtrip() {
    let size = SMALL_MAX * 3;
    let p = malloc(size);
    assert!(!p.is_null());
    let usable = malloc_usable_size(p);
    assert!(usable >= size && usable % 4096 == 0);
    unsafe {
        std::ptr::write_bytes(p, 0xAB, size);
        assert_eq!(p.add(size - 1).read(), 0xAB);
    }
    free(p);
}

#[test]
#[should_panic(expected = "free of non-live block")]
fn shadow_map_catches_double_free() {
    let mut shadow = ShadowMap::default();
    shadow.on_alloc(0x1000, 16, 1, 0);
    shadow.on_free(0x1000);
    shadow.on_free(0x1000);
}

#[test]
#[should_panic(expected = "overlap")]
fn shadow_map_catches_overlap() {
    let mut shadow = ShadowMap::default();
    shadow.on_alloc(0x1000, 32, 1, 0);
    shadow.on_alloc(0x1010, 16, 1, 0);
}
