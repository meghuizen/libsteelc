//! Model-based property harness (docs/alloc-design.md, Testing and gates):
//! drives random alloc/realloc/free sequences and checks every invariant
//! against a shadow map. TODO phase 1: wire `Heap` in and replace the
//! self-test below with the real subject.

use std::collections::BTreeMap;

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
