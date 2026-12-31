//! Size classes: 16-byte steps up to 128, then eight classes per doubling
//! (max ~12.5% internal fragmentation), up to `SMALL_MAX` served from slabs.
//! Everything here is safe, const-friendly integer math.

/// Every class size is a multiple of this; malloc's alignment guarantee.
pub const MIN_ALIGN: usize = 16;
/// Largest size served from a slab; above this the huge (dedicated-mmap)
/// path takes over.
pub const SMALL_MAX: usize = 16 * 1024;
/// Zero-on-free applies to classes up to this size (SECURITY.md: small
/// classes by default; full zeroing is the opt-out story, larger classes
/// are zeroed by calloc at allocation instead).
pub const ZERO_MAX: usize = 1024;
/// Number of size classes.
pub const NUM_CLASSES: usize = 64;

/// Class index -> block size in bytes.
pub const fn class_to_size(class: usize) -> usize {
    if class < 8 {
        (class + 1) * 16
    } else {
        // Eight classes per doubling: 144,160,...,256; 288,...; up to 16384.
        let group = (class - 8) / 8; // doubling group above 128
        let step = (class - 8) % 8;
        let base = 128 << group;
        base + (base / 8) * (step + 1)
    }
}

/// Request size -> smallest class whose size fits it.
/// Caller guarantees `1 <= size <= SMALL_MAX`.
pub fn size_to_class(size: usize) -> usize {
    debug_assert!((1..=SMALL_MAX).contains(&size));
    if size <= 128 {
        size.div_ceil(16) - 1
    } else {
        let s = size - 1;
        let msb = usize::BITS as usize - 1 - s.leading_zeros() as usize;
        let eighth = (s >> (msb - 3)) & 7; // position within the doubling
        8 + (msb - 7) * 8 + eighth
    }
}

/// Fixed-point reciprocals: exact `floor(n / class_size)` for n < 2^16 via
/// one multiply and shift (the free path validates slots without a divide).
const RECIP: [u64; NUM_CLASSES] = {
    let mut t = [0u64; NUM_CLASSES];
    let mut c = 0;
    while c < NUM_CLASSES {
        t[c] = (1u64 << 48) / class_to_size(c) as u64 + 1;
        c += 1;
    }
    t
};

/// Slots per 64 KiB slab, per class.
const BLOCKS: [u16; NUM_CLASSES] = {
    let mut t = [0u16; NUM_CLASSES];
    let mut c = 0;
    while c < NUM_CLASSES {
        t[c] = ((1usize << 16) / class_to_size(c)) as u16;
        c += 1;
    }
    t
};

/// Resolve a byte offset within a slab to its slot index; `None` when the
/// offset is an interior pointer or lands in the slab's tail remainder.
#[inline]
pub fn slot_of(class: usize, in_slab: usize) -> Option<u32> {
    let slot = (in_slab as u64 * RECIP[class]) >> 48;
    if slot as usize * class_to_size(class) == in_slab && slot < u64::from(BLOCKS[class]) {
        Some(slot as u32)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classes_are_monotonic_aligned_and_tight() {
        let mut prev = 0;
        for c in 0..NUM_CLASSES {
            let s = class_to_size(c);
            assert!(s > prev, "class {c} not monotonic");
            assert_eq!(s % MIN_ALIGN, 0, "class {c} not 16-aligned");
            prev = s;
        }
        assert_eq!(class_to_size(NUM_CLASSES - 1), SMALL_MAX);
    }

    #[test]
    fn slot_of_matches_division() {
        for class in 0..NUM_CLASSES {
            let size = class_to_size(class);
            let blocks = (1usize << 16) / size;
            for in_slab in (0..1usize << 16).step_by(8) {
                let expect = if in_slab % size == 0 && in_slab / size < blocks {
                    Some((in_slab / size) as u32)
                } else {
                    None
                };
                assert_eq!(
                    slot_of(class, in_slab),
                    expect,
                    "class {class} off {in_slab}"
                );
            }
            // Exact slot starts and their neighbours.
            for slot in 0..blocks {
                assert_eq!(slot_of(class, slot * size), Some(slot as u32));
                assert_eq!(slot_of(class, slot * size + 1), None);
            }
        }
    }

    #[test]
    fn size_to_class_fits_and_wastes_little() {
        for size in 1..=SMALL_MAX {
            let c = size_to_class(size);
            let s = class_to_size(c);
            assert!(s >= size, "size {size}: class {c} ({s}) too small");
            assert!(
                c == 0 || class_to_size(c - 1) < size,
                "size {size}: class {c} not minimal"
            );
            if size > 128 {
                // <= 12.5% waste plus rounding to the class grid.
                assert!(
                    s - size <= size / 8 + MIN_ALIGN,
                    "size {size} wastes {}",
                    s - size
                );
            }
        }
    }
}
