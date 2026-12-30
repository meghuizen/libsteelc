//! Regions and their out-of-band metadata. A region is a 2 MiB-aligned
//! mapping owning its pagemap keys. Slabbed segments carry 31 slabs of
//! 64 KiB plus a metadata slab; huge regions carry one allocation. All
//! metadata lives at the region head, separated from user data by a
//! PROT_NONE guard page: an overflow out of user data faults before it can
//! reach allocator state or the next region's data.

use crate::classes::{class_to_size, NUM_CLASSES};
use steelc_sys as sys;

/// Region/segment size and alignment: 2 MiB.
pub const SEGMENT_SIZE: usize = 1 << 21;
/// Slab size: 64 KiB, 32 per segment; slab 0 holds the metadata.
pub const SLAB_SIZE: usize = 1 << 16;
/// Slabs per segment, including the metadata slab.
pub const SLABS: usize = SEGMENT_SIZE / SLAB_SIZE;
const PAGE: usize = 4096;

/// `class` value marking a slab that currently serves no class.
pub const CLASS_NONE: u32 = u32::MAX;
/// Region kinds (`Region::kind`).
pub const KIND_SLABBED: u32 = 1;
/// Dedicated-mmap allocation above `SMALL_MAX`.
pub const KIND_HUGE: u32 = 2;

/// Bitmap words per slab: 64 KiB / 16 B minimum blocks = 4096 bits.
const BITMAP_WORDS: usize = SLAB_SIZE / crate::classes::MIN_ALIGN / 64;

/// Out-of-band state of one slab. Bit set in `bitmap` = slot free.
#[repr(C)]
pub struct SlabMeta {
    bitmap: [u64; BITMAP_WORDS],
    /// Intrusive link for heap bins / the free-slab list (heap lock).
    pub next: *mut SlabMeta,
    /// Reserved for stage 2: remote-free stack head (docs/alloc-design.md).
    _remote: usize,
    /// Allocated slot count.
    pub used: u32,
    /// Size class served, or `CLASS_NONE`.
    pub class: u32,
    /// This slab's index within its segment (1..SLABS).
    index: u32,
    /// First bitmap word that may contain a free bit.
    hint: u32,
}

/// Region header, always at the 2 MiB-aligned base.
#[repr(C)]
pub struct Region {
    /// `KIND_SLABBED` or `KIND_HUGE`.
    pub kind: u32,
    _pad: u32,
    /// Huge only: usable (page-rounded) size of the single allocation.
    pub huge_usable: usize,
    /// Huge only: total mapped length (for munmap).
    pub huge_map_len: usize,
    /// Slabbed only: slab metadata, entry 0 unused (metadata slab).
    pub slabs: [SlabMeta; SLABS],
}

const _: () = assert!(core::mem::size_of::<Region>() <= SLAB_SIZE - PAGE);

/// Offset of huge user data from the region base: header page(s) + guard.
pub const HUGE_DATA_OFFSET: usize = 2 * PAGE;

impl SlabMeta {
    /// Slot count for this slab's class.
    pub fn blocks(&self) -> u32 {
        (SLAB_SIZE / class_to_size(self.class as usize)) as u32
    }

    /// Base address of this slab's storage.
    pub fn slab_base(&self) -> usize {
        let seg = self as *const _ as usize & !(SEGMENT_SIZE - 1);
        seg + self.index as usize * SLAB_SIZE
    }

    /// Bind this (unused) slab to `class`, marking every slot free.
    pub fn bind(&mut self, class: usize) {
        debug_assert!(self.class == CLASS_NONE && self.used == 0 && class < NUM_CLASSES);
        self.class = class as u32;
        self.used = 0;
        self.hint = 0;
        let blocks = self.blocks() as usize;
        for (w, word) in self.bitmap.iter_mut().enumerate() {
            let lo = w * 64;
            *word = if lo + 64 <= blocks {
                u64::MAX
            } else if lo < blocks {
                (1u64 << (blocks - lo)) - 1
            } else {
                0
            };
        }
    }

    /// Take the lowest free slot; `None` when full.
    pub fn take_slot(&mut self) -> Option<u32> {
        let words = self.bitmap.len();
        let mut w = self.hint as usize;
        while w < words {
            let word = self.bitmap[w];
            if word != 0 {
                let bit = word.trailing_zeros();
                self.bitmap[w] = word & (word - 1);
                self.hint = w as u32;
                self.used += 1;
                return Some(w as u32 * 64 + bit);
            }
            w += 1;
        }
        None
    }

    /// Return `slot`; aborts on double free.
    pub fn release_slot(&mut self, slot: u32) {
        let (w, bit) = (slot as usize / 64, slot % 64);
        if self.bitmap[w] & (1 << bit) != 0 {
            sys::trap(); // double free
        }
        self.bitmap[w] |= 1 << bit;
        self.used -= 1;
        if (w as u32) < self.hint {
            self.hint = w as u32;
        }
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
/// missing guard silently weakens hardening.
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
    // SAFETY: fresh zeroed mapping, large enough per the const assert.
    unsafe {
        (*region).kind = KIND_SLABBED;
        for i in 0..SLABS {
            let s = &mut (*region).slabs[i];
            s.class = CLASS_NONE;
            s.index = i as u32;
        }
    }
    guard(base + SLAB_SIZE - PAGE);
    crate::pagemap::register(base, SEGMENT_SIZE, base);
    region
}

/// Allocate `size` bytes as a dedicated huge region. Returns the user
/// pointer or null.
pub fn huge_alloc(size: usize) -> *mut u8 {
    let usable = (size + PAGE - 1) & !(PAGE - 1);
    let Some(map_len) = HUGE_DATA_OFFSET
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
        (*region).kind = KIND_HUGE;
        (*region).huge_usable = usable;
        (*region).huge_map_len = map_len;
    }
    guard(base + PAGE); // between header and data
    guard(base + HUGE_DATA_OFFSET + usable); // after data
    crate::pagemap::register(base, map_len, base);
    (base + HUGE_DATA_OFFSET) as *mut u8
}

/// Free a huge region; `p` must be the exact user pointer. Aborts otherwise.
pub fn huge_free(region: *mut Region, p: *mut u8) {
    let base = region as usize;
    if p as usize != base + HUGE_DATA_OFFSET {
        sys::trap(); // interior or forged pointer
    }
    // SAFETY: region fields were set at creation; unmapping our own region.
    unsafe {
        let map_len = (*region).huge_map_len;
        crate::pagemap::unregister(base, map_len);
        sys::munmap(base as *mut u8, map_len);
    }
}
