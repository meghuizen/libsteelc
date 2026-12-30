//! The heap: size-class bins of slabs with free slots, behind one global
//! spinlock. Stage 1 of docs/alloc-design.md — per-thread heaps and
//! remote-free stacks arrive in stage 2; the data layout already reserves
//! their fields.

use crate::classes::{class_to_size, size_to_class, NUM_CLASSES, SMALL_MAX};
use crate::pagemap;
use crate::segment::{
    self, Region, SlabMeta, CLASS_NONE, KIND_HUGE, KIND_SLABBED, SEGMENT_SIZE, SLAB_SIZE,
};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering};
use steelc_sys as sys;

struct Lock(AtomicU32);

impl Lock {
    fn lock(&self) {
        while self.0.swap(1, Ordering::Acquire) != 0 {
            core::hint::spin_loop();
        }
    }
    fn unlock(&self) {
        self.0.store(0, Ordering::Release);
    }
}

struct Heap {
    /// Per class: slabs that still have a free slot (intrusive `next`).
    bins: [*mut SlabMeta; NUM_CLASSES],
    /// Slabs not bound to any class yet.
    free_slabs: *mut SlabMeta,
}

struct HeapCell {
    lock: Lock,
    heap: UnsafeCell<Heap>,
}

// SAFETY: `heap` is only touched while `lock` is held.
unsafe impl Sync for HeapCell {}

static HEAP: HeapCell = HeapCell {
    lock: Lock(AtomicU32::new(0)),
    heap: UnsafeCell::new(Heap {
        bins: [core::ptr::null_mut(); NUM_CLASSES],
        free_slabs: core::ptr::null_mut(),
    }),
};

/// Run `f` with the heap locked.
fn locked<R>(f: impl FnOnce(&mut Heap) -> R) -> R {
    HEAP.lock.lock();
    // SAFETY: the spinlock serializes all access to the heap.
    let r = f(unsafe { &mut *HEAP.heap.get() });
    HEAP.lock.unlock();
    r
}

/// Allocate `size` bytes (16-aligned, zeroed by the free-memory invariant:
/// every free slot is zero). Returns null only when the kernel is out of
/// memory.
pub fn alloc(size: usize) -> *mut u8 {
    let size = if size == 0 { 1 } else { size };
    if size > SMALL_MAX {
        return segment::huge_alloc(size);
    }
    let class = size_to_class(size);
    let slot_addr = locked(|heap| {
        let mut slab = heap.bins[class];
        if slab.is_null() {
            slab = take_unbound_slab(heap);
            if slab.is_null() {
                return 0;
            }
            // SAFETY: slab metadata is owned by the heap under the lock.
            unsafe {
                (*slab).bind(class);
                (*slab).next = core::ptr::null_mut();
            }
            heap.bins[class] = slab;
        }
        // SAFETY: slabs in a bin are live and have a free slot.
        unsafe {
            let meta = &mut *slab;
            let Some(slot) = meta.take_slot() else {
                sys::trap(); // a full slab must never sit in a bin
            };
            if meta.used == meta.blocks() {
                heap.bins[class] = meta.next;
                meta.next = core::ptr::null_mut();
            }
            meta.slab_base() + slot as usize * class_to_size(class)
        }
    });
    slot_addr as *mut u8
}

/// A slab not bound to a class, from the free list or a new segment.
/// Null when out of memory. Heap lock held.
fn take_unbound_slab(heap: &mut Heap) -> *mut SlabMeta {
    if heap.free_slabs.is_null() {
        let region = segment::new_slabbed();
        if region.is_null() {
            return core::ptr::null_mut();
        }
        // Chain slabs 1..SLABS (0 is the metadata slab) onto the free list.
        // SAFETY: fresh region, lock held.
        unsafe {
            for i in 1..segment::SLABS {
                let s = &mut (*region).slabs[i];
                s.next = heap.free_slabs;
                heap.free_slabs = s;
            }
        }
    }
    let slab = heap.free_slabs;
    // SAFETY: non-null head of the free list, lock held.
    unsafe {
        heap.free_slabs = (*slab).next;
        (*slab).next = core::ptr::null_mut();
    }
    slab
}

/// Free `p`. Validates everything it can and aborts the process on any
/// inconsistency (forged pointer, interior pointer, double free).
pub fn free(p: *mut u8) {
    if p.is_null() {
        return;
    }
    let addr = p as usize;
    let header = pagemap::lookup(addr);
    if header == 0 {
        sys::trap(); // never ours
    }
    let region = header as *mut Region;
    // SAFETY: the pagemap only holds regions this allocator created.
    match unsafe { (*region).kind } {
        KIND_HUGE => segment::huge_free(region, p),
        KIND_SLABBED => free_small(region, addr),
        _ => sys::trap(),
    }
}

fn free_small(region: *mut Region, addr: usize) {
    let base = region as usize;
    let offset = addr - base;
    let index = offset / SLAB_SIZE;
    if index == 0 {
        sys::trap(); // inside the metadata slab
    }
    locked(|heap| {
        // SAFETY: slab metadata is owned by the heap under the lock.
        unsafe {
            let meta = &mut (*region).slabs[index];
            if meta.class == CLASS_NONE {
                sys::trap(); // unbound slab
            }
            let size = class_to_size(meta.class as usize);
            let in_slab = offset % SLAB_SIZE;
            if !in_slab.is_multiple_of(size) {
                sys::trap(); // interior pointer
            }
            let slot = (in_slab / size) as u32;
            if slot >= meta.blocks() {
                sys::trap(); // tail remainder of the slab
            }
            let was_full = meta.used == meta.blocks();
            meta.release_slot(slot); // traps on double free, before any write
                                     // Zero-on-free (SECURITY.md): also what keeps every free slot
                                     // zero, which calloc and fresh allocations rely on.
            core::ptr::write_bytes(addr as *mut u8, 0, size);
            if was_full {
                meta.next = heap.bins[meta.class as usize];
                heap.bins[meta.class as usize] = meta;
            }
        }
    });
}

/// Usable size of the live allocation at `p` (0 for null). Aborts on a
/// pointer that is not ours.
pub fn usable_size(p: *const u8) -> usize {
    if p.is_null() {
        return 0;
    }
    let header = pagemap::lookup(p as usize);
    if header == 0 {
        sys::trap();
    }
    let region = header as *const Region;
    // SAFETY: pagemap entries are live regions.
    unsafe {
        match (*region).kind {
            KIND_HUGE => (*region).huge_usable,
            KIND_SLABBED => {
                let index = (p as usize - region as usize) / SLAB_SIZE;
                if index == 0 || (*region).slabs[index].class == CLASS_NONE {
                    sys::trap();
                }
                class_to_size((*region).slabs[index].class as usize)
            }
            _ => sys::trap(),
        }
    }
}

/// Realloc per the musl contract: null -> malloc, size 0 -> minimal live
/// allocation, in-place when the class already fits, else move + copy.
pub fn realloc(p: *mut u8, size: usize) -> *mut u8 {
    if p.is_null() {
        return alloc(size);
    }
    let size = if size == 0 { 1 } else { size };
    let old_usable = usable_size(p);
    let keep = if size <= SMALL_MAX && old_usable <= SMALL_MAX {
        size_to_class(size) == size_to_class(old_usable)
    } else {
        size <= old_usable && size + SEGMENT_SIZE / 4 > old_usable
    };
    if keep {
        return p;
    }
    let q = alloc(size);
    if q.is_null() {
        return core::ptr::null_mut(); // original stays valid (musl)
    }
    let n = if size < old_usable { size } else { old_usable };
    // SAFETY: distinct live allocations, `n` bytes valid in both.
    unsafe { core::ptr::copy_nonoverlapping(p, q, n) };
    free(p);
    q
}

const _: () = assert!(SEGMENT_SIZE.is_multiple_of(SLAB_SIZE));
