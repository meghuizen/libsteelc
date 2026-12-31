//! Rust `#[global_allocator]` over the steelc allocator, so no_std
//! steelc crates can use `alloc::vec::Vec` and friends. Exactly one
//! binary-wide definition: depend on this crate from the crate that
//! needs `alloc`, never define another global allocator next to it.
#![no_std]

use core::alloc::{GlobalAlloc, Layout};

/// The steelc malloc as Rust's global allocator.
pub struct SteelcAlloc;

// SAFETY: steelc malloc/aligned_alloc return blocks valid for the
// requested size, 16-byte aligned (larger alignments via aligned_alloc);
// free accepts exactly those blocks.
unsafe impl GlobalAlloc for SteelcAlloc {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        if layout.align() <= 16 {
            steelc_alloc::malloc(layout.size())
        } else {
            steelc_alloc::aligned_alloc(layout.align(), layout.size())
        }
    }
    unsafe fn dealloc(&self, ptr: *mut u8, _layout: Layout) {
        steelc_alloc::free(ptr);
    }
    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        if layout.align() <= 16 {
            steelc_alloc::calloc(1, layout.size())
        } else {
            let p = steelc_alloc::aligned_alloc(layout.align(), layout.size());
            if !p.is_null() {
                // SAFETY: p is valid for layout.size() bytes.
                unsafe { core::ptr::write_bytes(p, 0, layout.size()) };
            }
            p
        }
    }
    unsafe fn realloc(&self, ptr: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        if layout.align() <= 16 {
            steelc_alloc::realloc(ptr, new_size)
        } else {
            let p = steelc_alloc::aligned_alloc(layout.align(), new_size);
            if !p.is_null() {
                let n = layout.size().min(new_size);
                // SAFETY: both blocks valid for n bytes, non-overlapping.
                unsafe { core::ptr::copy_nonoverlapping(ptr, p, n) };
                steelc_alloc::free(ptr);
            }
            p
        }
    }
}

#[global_allocator]
static GLOBAL: SteelcAlloc = SteelcAlloc;
