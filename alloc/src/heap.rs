//! Sharded heaps (stage 2 of docs/alloc-design.md). Each shard owns
//! segments, bins and a dirty list; a thread maps to a shard by hashing the
//! architecture thread pointer (interim key per docs/rt-design.md — rt's
//! TCB slot replaces the hash in rt phase B; per-CPU rseq keying is the
//! bench-decided alternative). A free from the owning shard takes that
//! shard's lock; a cross-shard free is lock-free via the slab's remote
//! bitmap plus a Treiber dirty list the owner drains on its alloc path.
//! Locks are bounded-spin then futex-park.

use crate::classes::{class_to_size, size_to_class, NUM_CLASSES, SMALL_MAX};
use crate::pagemap;
use crate::segment::{
    self, Region, SlabMeta, CLASS_NONE, KIND_HUGE, KIND_SLABBED, NOT_QUEUED, SEGMENT_SIZE,
    SLAB_SIZE,
};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use steelc_sys as sys;

/// Shard count: power of two; enough that thread-pointer hashing rarely
/// collides on common core counts.
const SHARDS: usize = 64;

/// Bounded-spin futex mutex (0 free, 1 locked, 2 locked with waiters).
struct Lock(AtomicU32);

impl Lock {
    fn lock(&self) {
        if self
            .0
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return;
        }
        for _ in 0..64 {
            core::hint::spin_loop();
            if self
                .0
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
        }
        while self.0.swap(2, Ordering::Acquire) != 0 {
            sys::futex_wait(&self.0, 2);
        }
    }

    fn unlock(&self) {
        if self.0.swap(0, Ordering::Release) == 2 {
            sys::futex_wake(&self.0, 1);
        }
    }
}

struct Heap {
    /// Per class: slabs that still have a free slot (intrusive `next`).
    bins: [*mut SlabMeta; NUM_CLASSES],
    /// Slabs of this shard's segments not bound to any class yet.
    free_slabs: *mut SlabMeta,
}

struct Shard {
    lock: Lock,
    heap: UnsafeCell<Heap>,
    /// Treiber stack of slabs with pending remote frees (lock-free push by
    /// remote freers, pop-all by the owner under its lock).
    dirty: AtomicUsize,
}

// SAFETY: `heap` is only touched while `lock` is held; `dirty` is atomic.
unsafe impl Sync for Shard {}

#[allow(clippy::declare_interior_mutable_const)]
const SHARD_INIT: Shard = Shard {
    lock: Lock(AtomicU32::new(0)),
    heap: UnsafeCell::new(Heap {
        bins: [core::ptr::null_mut(); NUM_CLASSES],
        free_slabs: core::ptr::null_mut(),
    }),
    dirty: AtomicUsize::new(0),
};

static SHARDS_TBL: [Shard; SHARDS] = [SHARD_INIT; SHARDS];

/// This thread's shard index: Fibonacci hash of the architecture thread
/// pointer. Distribution-only — correctness never depends on the key.
fn my_shard() -> usize {
    (sys::thread_ptr().wrapping_mul(0x9E37_79B9_7F4A_7C15) >> 57) as usize & (SHARDS - 1)
}

/// Run `f` with shard `s` locked.
fn locked<R>(s: usize, f: impl FnOnce(&Shard, &mut Heap) -> R) -> R {
    let shard = &SHARDS_TBL[s];
    shard.lock.lock();
    // SAFETY: the shard lock serializes all access to its heap.
    let r = f(shard, unsafe { &mut *shard.heap.get() });
    shard.lock.unlock();
    r
}

/// Pop the whole dirty list and reconcile every slab on it (lock held).
fn drain_dirty(shard: &Shard, heap: &mut Heap) {
    let mut cursor = shard.dirty.swap(0, Ordering::Acquire);
    while cursor != 0 {
        let slab = cursor as *mut SlabMeta;
        // SAFETY: dirty entries are live slabs of this shard; lock held.
        unsafe {
            cursor = (*slab).dirty_next().load(Ordering::Acquire);
            let blocks = (*slab).blocks();
            let was_full = (*slab).slots().used == blocks;
            let freed = (*slab).drain_remote();
            if freed > 0 && was_full {
                let class = (*slab).class.load(Ordering::Relaxed) as usize;
                (*slab).slots().next = heap.bins[class];
                heap.bins[class] = slab;
            }
        }
    }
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
    let me = my_shard();
    let slot_addr = locked(me, |shard, heap| {
        if shard.dirty.load(Ordering::Relaxed) != 0 {
            drain_dirty(shard, heap);
        }
        let mut slab = heap.bins[class];
        if slab.is_null() {
            slab = take_unbound_slab(heap);
            if slab.is_null() {
                return 0;
            }
            // SAFETY: slab belongs to this shard; lock held.
            unsafe {
                (*slab).bind(class, me as u32);
                (*slab).slots().next = core::ptr::null_mut();
            }
            heap.bins[class] = slab;
        }
        // SAFETY: slabs in a bin are live, bound and have a free slot.
        unsafe {
            let meta = &*slab;
            let slots = meta.slots();
            let Some(slot) = slots.take_slot() else {
                sys::trap(); // a full slab must never sit in a bin
            };
            if slots.used == meta.blocks() {
                heap.bins[class] = slots.next;
                slots.next = core::ptr::null_mut();
            }
            meta.slab_base() + slot as usize * class_to_size(class)
        }
    });
    slot_addr as *mut u8
}

/// A slab not bound to a class, from the shard's free list or a new
/// segment. Null when out of memory. Shard lock held.
fn take_unbound_slab(heap: &mut Heap) -> *mut SlabMeta {
    if heap.free_slabs.is_null() {
        let region = segment::new_slabbed();
        if region.is_null() {
            return core::ptr::null_mut();
        }
        // Chain slabs 1..SLABS (0 is the metadata slab) onto the free list.
        // SAFETY: fresh region owned by this shard; lock held.
        unsafe {
            for i in 1..segment::SLABS {
                let s = &(*region).slabs[i];
                s.slots().next = heap.free_slabs;
                heap.free_slabs = s as *const _ as *mut SlabMeta;
            }
        }
    }
    let slab = heap.free_slabs;
    // SAFETY: non-null head of this shard's free list; lock held.
    unsafe {
        heap.free_slabs = (*slab).slots().next;
        (*slab).slots().next = core::ptr::null_mut();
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

/// Validate a small free and return (slab, slot, class size).
fn validate_small(region: *mut Region, addr: usize) -> (*const SlabMeta, u32, usize) {
    let base = region as usize;
    let offset = addr - base;
    let index = offset / SLAB_SIZE;
    if index == 0 {
        sys::trap(); // inside the metadata slab
    }
    // SAFETY: index in 1..SLABS by construction (offset < SEGMENT_SIZE).
    let meta = unsafe { &(*region).slabs[index] as *const SlabMeta };
    // SAFETY: meta points into the live region header.
    let class = unsafe { (*meta).class.load(Ordering::Relaxed) };
    if class == CLASS_NONE {
        sys::trap(); // unbound slab
    }
    let size = class_to_size(class as usize);
    let in_slab = offset % SLAB_SIZE;
    if !in_slab.is_multiple_of(size) {
        sys::trap(); // interior pointer
    }
    let slot = (in_slab / size) as u32;
    if slot >= (SLAB_SIZE / size) as u32 {
        sys::trap(); // tail remainder of the slab
    }
    (meta, slot, size)
}

fn free_small(region: *mut Region, addr: usize) {
    let (meta, slot, size) = validate_small(region, addr);
    // SAFETY: validated above; owner is stable after bind.
    let owner = unsafe { (*meta).owner.load(Ordering::Relaxed) } as usize;
    if owner == my_shard() {
        locked(owner, |_, heap| {
            // SAFETY: owner shard lock held.
            unsafe {
                let slots = (*meta).slots();
                let was_full = slots.used == (*meta).blocks();
                slots.release_slot(slot); // traps on double free
                                          // Zero-on-free (SECURITY.md); keeps free memory zero.
                core::ptr::write_bytes(addr as *mut u8, 0, size);
                if was_full {
                    let class = (*meta).class.load(Ordering::Relaxed) as usize;
                    slots.next = heap.bins[class];
                    heap.bins[class] = meta as *mut SlabMeta;
                }
            }
        });
    } else {
        // Cross-shard: zero first (the slot is unreachable until the owner
        // drains), then publish the free lock-free.
        // SAFETY: the slot was live and is ours to wipe until published.
        unsafe { core::ptr::write_bytes(addr as *mut u8, 0, size) };
        // SAFETY: meta is a live slab header.
        if unsafe { (*meta).remote_free(slot) } {
            enqueue_dirty(owner, meta);
        }
    }
}

/// Push `slab` onto its owner's dirty list (lock-free).
fn enqueue_dirty(owner: usize, slab: *const SlabMeta) {
    let head = &SHARDS_TBL[owner].dirty;
    // SAFETY: slab is live; only the unique 0->1 pending freer pushes.
    let link = unsafe { (*slab).dirty_next() };
    debug_assert!(link.load(Ordering::Relaxed) == NOT_QUEUED);
    let mut cur = head.load(Ordering::Relaxed);
    loop {
        link.store(cur, Ordering::Relaxed);
        match head.compare_exchange_weak(cur, slab as usize, Ordering::Release, Ordering::Relaxed) {
            Ok(_) => return,
            Err(now) => cur = now,
        }
    }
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
                if index == 0 {
                    sys::trap();
                }
                let class = (*region).slabs[index].class.load(Ordering::Relaxed);
                if class == CLASS_NONE {
                    sys::trap();
                }
                class_to_size(class as usize)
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
const _: () = assert!(SHARDS.is_power_of_two());
