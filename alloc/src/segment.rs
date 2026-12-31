//! Regions and their out-of-band metadata. A region is a 2 MiB-aligned
//! mapping owning its pagemap keys. Slabbed segments carry 31 slabs of
//! 64 KiB plus a metadata slab; huge regions carry one allocation. All
//! metadata lives at the region head, separated from user data by a
//! PROT_NONE guard page: an overflow out of user data faults before it can
//! reach allocator state or the next region's data.
//!
//! Concurrency domains per slab (docs/alloc-design.md):
//! - **owner domain** (`Slots`, behind the owning shard's lock): free
//!   bitmap + summary word, quarantine bitmap, bin link, used count.
//! - **remote domain** (`RemoteBlock`, lock-free, own cache line): the
//!   remote-free bitmap any thread may set, a pending counter deciding
//!   dirty-list enqueue, and the dirty-list link.
//!
//! TODO phase 2 (rt): page size from AT_PAGESZ instead of the 4 KiB const
//! (docs/rt-design.md, stacks and hardware sizes).

use crate::classes::{class_to_size, MIN_ALIGN, NUM_CLASSES};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use steelc_sys as sys;

/// Region/segment size and alignment: 2 MiB.
pub const SEGMENT_SIZE: usize = 1 << 21;
/// Slab size: 64 KiB, 32 per segment; slab 0 holds the metadata.
pub const SLAB_SIZE: usize = 1 << 16;
/// Slabs per segment, including the metadata slab.
pub const SLABS: usize = SEGMENT_SIZE / SLAB_SIZE;
/// Page size (TODO phase 2: AT_PAGESZ).
pub const PAGE: usize = 4096;

/// `class` value marking a slab that currently serves no class.
pub const CLASS_NONE: u32 = u32::MAX;
/// Region kinds (`Region::kind`).
pub const KIND_SLABBED: u32 = 1;
/// Dedicated-mmap allocation above `SMALL_MAX`.
pub const KIND_HUGE: u32 = 2;
/// A huge region parked in a shard's cache (data decommitted).
pub const KIND_HUGE_CACHED: u32 = 3;
/// `dirty_next` value meaning "not queued on any dirty list".
pub const NOT_QUEUED: usize = usize::MAX;

/// Bitmap words per slab: 64 KiB / 16 B minimum blocks = 4096 bits.
const BITMAP_WORDS: usize = SLAB_SIZE / MIN_ALIGN / 64;

/// Owner-domain slot state. Bit set in `bitmap` = slot free; bit set in
/// `summary` = that bitmap word has a free bit (find = two tzcnt steps).
/// Bit set in `quarantine` = slot freed but held back from reuse
/// (SECURITY.md quarantine; zeroed on entry, released FIFO by the shard).
pub struct Slots {
    bitmap: [u64; BITMAP_WORDS],
    quarantine: [u64; BITMAP_WORDS],
    /// Bit per bitmap word that has a free bit; `summary == 0` means no
    /// free slot (the heap's bin invariant keys off this).
    pub summary: u64,
    /// Intrusive link for heap bins / the free-slab list.
    pub next: *mut SlabMeta,
    /// Allocated slot count; quarantined slots still count as used.
    pub used: u32,
    /// Slots currently in quarantine.
    pub quarantined: u32,
}

/// Remote-domain fields, on their own cache line so remote frees never
/// false-share with the owner's fast path.
#[repr(C, align(128))]
struct RemoteBlock {
    bits: [AtomicU64; BITMAP_WORDS],
    pending: AtomicU32,
    dirty_next: AtomicUsize,
}

/// Out-of-band state of one slab.
#[repr(C)]
pub struct SlabMeta {
    slots: UnsafeCell<Slots>,
    /// Size class served, or `CLASS_NONE`. Written at bind/unbind (owner
    /// lock), read lock-free by free paths.
    pub class: AtomicU32,
    /// Owning shard id, same write/read discipline as `class`.
    pub owner: AtomicU32,
    /// This slab's index within its segment; set once at segment creation.
    index: u32,
    remote: RemoteBlock,
}

/// Region header, always at the 2 MiB-aligned base.
#[repr(C)]
pub struct Region {
    /// `KIND_SLABBED`, `KIND_HUGE` or `KIND_HUGE_CACHED`. Atomic so the
    /// huge free/recycle transition can double-free-check with a CAS.
    pub kind: AtomicU32,
    /// Slabbed: slabs currently bound to a class (owner lock; atomic only
    /// to avoid an UnsafeCell here).
    pub active: AtomicU32,
    /// Huge only: usable size of the single allocation.
    pub huge_usable: usize,
    /// Huge only: total mapped length (for munmap).
    pub huge_map_len: usize,
    /// Huge only: offset of user data from the region base.
    pub huge_data_off: usize,
    /// Slabbed only: slab metadata, entry 0 unused (metadata slab).
    pub slabs: [SlabMeta; SLABS],
}

const _: () = assert!(core::mem::size_of::<Region>() <= SLAB_SIZE - PAGE);
const _: () = assert!(BITMAP_WORDS <= 64); // summary is one word

/// Default offset of huge user data from the region base: header page +
/// guard page. Larger alignments move it (`Region::huge_data_off`).
pub const HUGE_DATA_OFFSET: usize = 2 * PAGE;

impl Slots {
    /// Take a free slot — the lowest, or a random one when `rng` is given
    /// (randomized placement, SECURITY.md). `None` when full.
    pub fn take_slot(&mut self, rng: Option<&mut u64>) -> Option<u32> {
        if self.summary == 0 {
            return None;
        }
        let (w, bit) = match rng {
            None => {
                let w = self.summary.trailing_zeros() as usize;
                (w, self.bitmap[w].trailing_zeros())
            }
            Some(r) => {
                // Uniform-enough pick without a divide: Lemire multiply-shift
                // range reduction of 32 random bits onto [0, popcount).
                let x = xorshift(r);
                let n = ((x & 0xFFFF_FFFF) * u64::from(self.summary.count_ones())) >> 32;
                let w = nth_set_bit(self.summary, n) as usize;
                let word = self.bitmap[w];
                let n = ((x >> 32) * u64::from(word.count_ones())) >> 32;
                (w, nth_set_bit(word, n))
            }
        };
        let word = self.bitmap[w];
        let rest = word & !(1 << bit);
        self.bitmap[w] = rest;
        if rest == 0 {
            self.summary &= !(1 << w);
        }
        self.used += 1;
        Some(w as u32 * 64 + bit)
    }

    /// Return `slot` to the free bitmap; aborts on double free.
    pub fn release_slot(&mut self, slot: u32) {
        let (w, bit) = (slot as usize / 64, slot % 64);
        if self.bitmap[w] & (1 << bit) != 0 {
            sys::trap(); // double free
        }
        self.bitmap[w] |= 1 << bit;
        self.summary |= 1 << w;
        self.used -= 1;
    }

    /// Move `slot` into quarantine; aborts when it is already free or
    /// already quarantined (double free).
    pub fn quarantine_insert(&mut self, slot: u32) {
        let (w, bit) = (slot as usize / 64, slot % 64);
        if (self.bitmap[w] | self.quarantine[w]) & (1 << bit) != 0 {
            sys::trap(); // double free (free or quarantined)
        }
        self.quarantine[w] |= 1 << bit;
        self.quarantined += 1;
    }

    /// Release `slot` from quarantine into the free bitmap.
    pub fn quarantine_release(&mut self, slot: u32) {
        let (w, bit) = (slot as usize / 64, slot % 64);
        debug_assert!(self.quarantine[w] & (1 << bit) != 0);
        self.quarantine[w] &= !(1 << bit);
        self.quarantined -= 1;
        self.release_slot(slot);
    }
}

/// xorshift64 step (randomized placement; distribution-only).
fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

/// Index of the `n`-th (0-based) set bit of `word` (`n` < popcount).
/// On x86_64 with BMI2 (detected once via cpuid) this is a single PDEP;
/// elsewhere a 6-step binary search over halves.
#[inline]
fn nth_set_bit(word: u64, n: u64) -> u32 {
    #[cfg(target_arch = "x86_64")]
    {
        use core::sync::atomic::AtomicU8;
        static HAS_BMI2: AtomicU8 = AtomicU8::new(0); // 0 unknown, 1 yes, 2 no
        let state = HAS_BMI2.load(Ordering::Relaxed);
        let has = if state == 0 {
            let yes = (core::arch::x86_64::__cpuid_count(7, 0).ebx >> 8) & 1 == 1;
            HAS_BMI2.store(if yes { 1 } else { 2 }, Ordering::Relaxed);
            yes
        } else {
            state == 1
        };
        if has {
            // SAFETY: BMI2 presence was just verified via cpuid.
            return unsafe { nth_set_bit_pdep(word, n) };
        }
    }
    nth_set_bit_generic(word, n)
}

/// PDEP deposits the single bit `1 << n` into the n-th set position.
#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "bmi2")]
fn nth_set_bit_pdep(word: u64, n: u64) -> u32 {
    // Deposits the single bit `1 << n` into the n-th set position of `word`.
    core::arch::x86_64::_pdep_u64(1u64 << n, word).trailing_zeros()
}

fn nth_set_bit_generic(mut word: u64, mut n: u64) -> u32 {
    let mut r = 0u32;
    let mut shift = 32u32;
    while shift > 0 {
        let low = word & ((1u64 << shift) - 1);
        let c = u64::from(low.count_ones());
        if n >= c {
            n -= c;
            word >>= shift;
            r += shift;
        } else {
            word = low;
        }
        shift /= 2;
    }
    r
}

impl SlabMeta {
    /// Owner-domain state.
    ///
    /// # Safety
    /// The caller holds the owning shard's lock.
    #[allow(clippy::mut_from_ref)]
    pub unsafe fn slots(&self) -> &mut Slots {
        // SAFETY: the shard lock serializes all owner-domain access.
        unsafe { &mut *self.slots.get() }
    }

    /// The region this slab belongs to.
    pub fn region(&self) -> *mut Region {
        (self as *const _ as usize & !(SEGMENT_SIZE - 1)) as *mut Region
    }

    /// Base address of this slab's storage.
    pub fn slab_base(&self) -> usize {
        self.region() as usize + self.index as usize * SLAB_SIZE
    }

    /// Bind this (unused) slab to `class` for `owner`, marking every slot
    /// free. Owner lock held; no pointer into the slab has escaped yet.
    pub fn bind(&self, class: usize, owner: u32) {
        debug_assert!(class < NUM_CLASSES);
        debug_assert!(self.remote.pending.load(Ordering::Relaxed) == 0);
        self.class.store(class as u32, Ordering::Relaxed);
        self.owner.store(owner, Ordering::Relaxed);
        let blocks = SLAB_SIZE / class_to_size(class);
        // SAFETY: lock held (bind is an owner-domain operation).
        let slots = unsafe { self.slots() };
        slots.used = 0;
        slots.quarantined = 0;
        slots.summary = 0;
        slots.quarantine = [0; BITMAP_WORDS];
        for (w, word) in slots.bitmap.iter_mut().enumerate() {
            let lo = w * 64;
            *word = if lo + 64 <= blocks {
                u64::MAX
            } else if lo < blocks {
                (1u64 << (blocks - lo)) - 1
            } else {
                0
            };
            if *word != 0 {
                slots.summary |= 1 << w;
            }
        }
        // SAFETY: region header is live; owner lock covers `active`.
        unsafe { (*self.region()).active.fetch_add(1, Ordering::Relaxed) };
    }

    /// Unbind a fully free slab (owner lock held): decommit its storage
    /// (MADV_DONTNEED, so the kernel hands back zeroed pages — the
    /// free-memory-is-zero invariant survives) and mark it unused.
    /// Returns the region's remaining bound-slab count.
    pub fn unbind(&self) -> u32 {
        // SAFETY: lock held.
        let slots = unsafe { self.slots() };
        debug_assert!(slots.used == 0 && slots.quarantined == 0);
        debug_assert!(self.remote.pending.load(Ordering::Relaxed) == 0);
        debug_assert!(self.remote.dirty_next.load(Ordering::Relaxed) == NOT_QUEUED);
        self.class.store(CLASS_NONE, Ordering::Relaxed);
        // SAFETY: decommitting our own fully free slab storage.
        unsafe {
            sys::madvise(
                self.slab_base() as *mut u8,
                SLAB_SIZE,
                sys::mman::MADV_DONTNEED,
            )
        };
        // SAFETY: region header is live; owner lock covers `active`.
        unsafe { (*self.region()).active.fetch_sub(1, Ordering::Relaxed) - 1 }
    }

    /// Record a cross-shard free of `slot` (lock-free; the block must
    /// already be zeroed by the caller). Aborts on a remote double free.
    /// Returns true when this slab must be enqueued on the owner's dirty
    /// list (pending went 0 -> 1).
    pub fn remote_free(&self, slot: u32) -> bool {
        let (w, bit) = (slot as usize / 64, slot % 64);
        let prev = self.remote.bits[w].fetch_or(1 << bit, Ordering::Release);
        if prev & (1 << bit) != 0 {
            sys::trap(); // remote double free
        }
        self.remote.pending.fetch_add(1, Ordering::AcqRel) == 0
    }

    /// Dirty-list link for the owner shard's Treiber stack.
    pub fn dirty_next(&self) -> &AtomicUsize {
        &self.remote.dirty_next
    }

    /// Reconcile remote frees into the owner bitmap (owner lock held).
    /// Resets the dirty link first so a concurrent new remote free can
    /// re-enqueue safely. Aborts when a remotely freed slot was already
    /// free or quarantined locally (cross-domain double free). Returns
    /// freed slot count.
    pub fn drain_remote(&self) -> u32 {
        self.remote.dirty_next.store(NOT_QUEUED, Ordering::Release);
        self.remote.pending.swap(0, Ordering::Acquire);
        // SAFETY: lock held (drain is an owner-domain operation).
        let slots = unsafe { self.slots() };
        let mut freed = 0;
        for (w, remote_word) in self.remote.bits.iter().enumerate() {
            let bits = remote_word.swap(0, Ordering::Acquire);
            if bits == 0 {
                continue;
            }
            if (slots.bitmap[w] | slots.quarantine[w]) & bits != 0 {
                sys::trap(); // slot freed both locally and remotely
            }
            slots.bitmap[w] |= bits;
            slots.summary |= 1 << w;
            freed += bits.count_ones();
        }
        slots.used -= freed;
        freed
    }
}

/// Map a fresh zeroed 2 MiB-aligned region of `len` bytes (rounded up to
/// whole pages) using the over-map-and-trim trick. Returns 0 on failure.
fn map_aligned(len: usize) -> usize {
    let len = (len + PAGE - 1) & !(PAGE - 1);
    let over = len + SEGMENT_SIZE;
    // SAFETY: fresh anonymous mapping; we trim with munmap below.
    let raw = unsafe {
        sys::mmap(
            core::ptr::null_mut(),
            over,
            sys::mman::PROT_READ | sys::mman::PROT_WRITE,
            sys::mman::MAP_PRIVATE | sys::mman::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if raw <= 0 {
        return 0;
    }
    let raw = raw as usize;
    let base = (raw + SEGMENT_SIZE - 1) & !(SEGMENT_SIZE - 1);
    // SAFETY: trimming unused head/tail of the mapping we just created.
    unsafe {
        if base > raw {
            sys::munmap(raw as *mut u8, base - raw);
        }
        let tail = raw + over - (base + len);
        if tail > 0 {
            sys::munmap((base + len) as *mut u8, tail);
        }
    }
    base
}

/// Make a PROT_NONE guard of one page at `addr`. Aborts on failure: a
/// missing guard silently weakens hardening. TODO phase 3 follow-up:
/// prefer MADV_GUARD_INSTALL (Linux 6.13+) and fall back to mprotect.
fn guard(addr: usize) {
    // SAFETY: `addr` is a page we own and deliberately seal off.
    if unsafe { sys::mprotect(addr as *mut u8, PAGE, sys::mman::PROT_NONE) } != 0 {
        sys::trap();
    }
}

/// Create a slabbed segment: header, guard page, pagemap keys. Returns the
/// region, or null when the kernel refuses memory.
pub fn new_slabbed() -> *mut Region {
    let base = map_aligned(SEGMENT_SIZE);
    if base == 0 {
        return core::ptr::null_mut();
    }
    let region = base as *mut Region;
    // SAFETY: fresh zeroed mapping, large enough per the const assert; no
    // other thread can reach it before pagemap registration below.
    unsafe {
        (*region).kind = AtomicU32::new(KIND_SLABBED);
        for i in 0..SLABS {
            let s = &mut (*region).slabs[i];
            s.class = AtomicU32::new(CLASS_NONE);
            s.index = i as u32;
            s.remote.dirty_next = AtomicUsize::new(NOT_QUEUED);
        }
    }
    guard(base + SLAB_SIZE - PAGE);
    crate::pagemap::register(base, SEGMENT_SIZE, base);
    region
}

/// Allocate `size` bytes as a dedicated huge region, with user data aligned
/// to `align` (a power of two up to SEGMENT_SIZE; pass MIN_ALIGN when the
/// caller has no requirement). Returns the user pointer or null.
pub fn huge_alloc(size: usize, align: usize) -> *mut u8 {
    if align > SEGMENT_SIZE {
        return core::ptr::null_mut(); // TODO phase 4: over-aligned huge
    }
    let (usable, data_off) = huge_geometry(size, align);
    let Some(map_len) = data_off
        .checked_add(usable)
        .and_then(|l| l.checked_add(PAGE))
    else {
        return core::ptr::null_mut();
    };
    let base = map_aligned(map_len);
    if base == 0 {
        return core::ptr::null_mut();
    }
    let region = base as *mut Region;
    // SAFETY: fresh zeroed mapping; header fits the first page.
    unsafe {
        (*region).kind = AtomicU32::new(KIND_HUGE);
        (*region).huge_usable = usable;
        (*region).huge_map_len = map_len;
        (*region).huge_data_off = data_off;
    }
    guard(base + data_off - PAGE); // between header and data
    guard(base + data_off + usable); // after data
    crate::pagemap::register(base, map_len, base);
    (base + data_off) as *mut u8
}

/// Page-rounded usable size and data offset for a huge request.
pub fn huge_geometry(size: usize, align: usize) -> (usize, usize) {
    let usable = (size + PAGE - 1) & !(PAGE - 1);
    let data_off = if align > HUGE_DATA_OFFSET {
        align // base is SEGMENT_SIZE-aligned, so base+align is align-aligned
    } else {
        HUGE_DATA_OFFSET
    };
    (usable, data_off)
}

/// Unmap a huge region entirely (cache miss or eviction path).
pub fn huge_unmap(region: *mut Region) {
    let base = region as usize;
    // SAFETY: region fields were set at creation; unmapping our own region.
    unsafe {
        let map_len = (*region).huge_map_len;
        crate::pagemap::unregister(base, map_len);
        sys::munmap(base as *mut u8, map_len);
    }
}

/// Largest huge region a shard cache may park (RSS bound; bigger regions
/// unmap immediately).
pub const HUGE_CACHE_MAX: usize = 256 * 1024;

/// A parked huge region keeps its pages committed (that is the point: a
/// decommit would just turn reuse into page faults). Recycled memory may
/// therefore hold the previous allocation's bytes — calloc zeroes above
/// ZERO_MAX, and the stale-reuse window matches the >ZERO_MAX class policy
/// (SECURITY.md). The kind was already moved to `KIND_HUGE_CACHED` by the
/// caller's CAS; nothing else to do.
pub fn huge_park(_region: *mut Region) {}

/// Take a parked huge region back into service; returns the user pointer.
pub fn huge_recycle(region: *mut Region) -> *mut u8 {
    // SAFETY: region header is live; cache owner hands it over.
    unsafe {
        (*region).kind.store(KIND_HUGE, Ordering::Release);
        (region as usize + (*region).huge_data_off) as *mut u8
    }
}

#[cfg(test)]
mod tests {
    use super::{nth_set_bit, nth_set_bit_generic};

    #[test]
    fn nth_set_bit_paths_agree() {
        let mut x = 0x9E37_79B9_7F4A_7C15u64;
        for _ in 0..10_000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let word = x | 1; // never empty
            for n in 0..u64::from(word.count_ones()) {
                assert_eq!(
                    nth_set_bit(word, n),
                    nth_set_bit_generic(word, n),
                    "{word:#x} {n}"
                );
            }
        }
        assert_eq!(nth_set_bit(u64::MAX, 63), 63);
        assert_eq!(nth_set_bit(1 << 40, 0), 40);
    }
}
