//! Sharded heaps (stages 2+3 of docs/alloc-design.md). Each shard owns
//! segments, bins, a quarantine ring and a dirty list; a thread maps to a
//! shard by hashing the architecture thread pointer (interim key per
//! docs/rt-design.md). A free from the owning shard takes that shard's
//! lock; a cross-shard free is lock-free via the slab's remote bitmap plus
//! a Treiber dirty list the owner drains on its alloc path. Locks are
//! bounded-spin then futex-park.
//!
//! Bin invariant: a slab is linked in its class bin exactly when its free
//! bitmap has a set bit (`summary != 0`). Quarantined slots are not free.
//!
//! The `insecure-perf` feature (SECURITY.md opt-in) disables quarantine,
//! zero-on-free and randomized placement; calloc then zeroes at allocation.

use crate::classes::{
    class_to_size, size_to_class, slot_of, MIN_ALIGN, NUM_CLASSES, SMALL_MAX, ZERO_MAX,
};
use crate::pagemap;
use crate::segment::{
    self, Region, SlabMeta, CLASS_NONE, KIND_HUGE, KIND_HUGE_CACHED, KIND_SLABBED, NOT_QUEUED,
    SEGMENT_SIZE, SLAB_SIZE,
};
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use steelc_sys as sys;

/// Shard count: power of two; enough that thread-pointer hashing rarely
/// collides on common core counts.
const SHARDS: usize = 64;
/// Quarantine ring entries per shard (FIFO delay before slot reuse).
const RING: usize = 128;
/// Byte budget of a shard's quarantine: large-class slots evict older
/// entries early so the ring never pins more than this much storage
/// (RING * 16 KiB would be 2 MiB). Small classes never reach the cap, so
/// their reuse delay stays the full RING entries (SECURITY.md).
const RING_BYTES_MAX: usize = 256 * 1024;
/// Byte budget of a shard's parked-huge cache: geometry hits stay cheap
/// for one max-size region without retaining 4 of them (RSS bound).
const HUGE_CACHE_BYTES: usize = segment::HUGE_CACHE_MAX;

/// Hardening switches (SECURITY.md: on by default, perf mode opt-in).
const HARDENED: bool = !cfg!(feature = "insecure-perf");

/// Bounded-spin futex mutex (0 free, 1 locked, 2 locked with waiters).
struct Lock(AtomicU32);

impl Lock {
    /// Force-unlock in the fork child: the owner may not exist there.
    fn reset(&self) {
        self.0.store(0, Ordering::Release);
    }

    #[inline]
    fn lock(&self) {
        if self
            .0
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return;
        }
        self.lock_slow();
    }

    #[cold]
    fn lock_slow(&self) {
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

/// One quarantine ring entry: a freed slot waiting out its delay.
#[derive(Clone, Copy)]
struct QEntry {
    slab: *mut SlabMeta,
    slot: u32,
}

struct Heap {
    /// Per class: slabs with a free slot (intrusive `next`; bin invariant).
    bins: [*mut SlabMeta; NUM_CLASSES],
    /// Slabs of this shard's segments not bound to any class.
    free_slabs: *mut SlabMeta,
    /// One retired-but-kept segment (storage decommitted) to damp
    /// mmap/munmap churn.
    cached_region: *mut Region,
    /// Parked huge regions (data decommitted), reused on exact geometry
    /// match to keep repeated large temporaries off the mmap path.
    huge_cache: [*mut Region; 4],
    /// FIFO quarantine of freed slots (hardened mode).
    ring: [QEntry; RING],
    ring_pos: usize,
    /// Bytes currently held by `ring` entries (RING_BYTES_MAX budget).
    ring_bytes: usize,
    /// Bytes currently parked in `huge_cache` (HUGE_CACHE_BYTES budget).
    huge_cached_bytes: usize,
    /// Randomized-placement state; seeded from getrandom on first use.
    rng: u64,
    /// Release-event counter: unbinding is rate-limited to one slab per 64
    /// releases so churny workloads do not thrash madvise/page faults.
    release_tick: u32,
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
        cached_region: core::ptr::null_mut(),
        huge_cache: [core::ptr::null_mut(); 4],
        ring: [QEntry {
            slab: core::ptr::null_mut(),
            slot: 0,
        }; RING],
        ring_pos: 0,
        ring_bytes: 0,
        huge_cached_bytes: 0,
        rng: 0,
        release_tick: 0,
    }),
    dirty: AtomicUsize::new(0),
};

static SHARDS_TBL: [Shard; SHARDS] = [SHARD_INIT; SHARDS];

/// Best-effort read prefetch (performance only; never correctness).
#[inline]
fn prefetch(p: *const u8) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: prefetch never faults.
    unsafe {
        core::arch::x86_64::_mm_prefetch::<{ core::arch::x86_64::_MM_HINT_T0 }>(p.cast())
    };
    #[cfg(not(target_arch = "x86_64"))]
    let _ = p;
}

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

/// Placement rng for this heap (hardened mode), seeded lazily.
fn placement_rng(heap: &mut Heap) -> Option<&mut u64> {
    if !HARDENED {
        return None;
    }
    while heap.rng == 0 {
        let mut seed = [0u8; 8];
        if sys::getrandom(&mut seed, 0) != 8 {
            sys::trap(); // SECURITY.md: no fallback entropy
        }
        heap.rng = u64::from_ne_bytes(seed);
    }
    Some(&mut heap.rng)
}

/// Bookkeeping after slots became free on `slab` (lock held): link it into
/// its bin when it just gained its first free slot, and unbind it when it
/// is fully free and the bin has another slab.
fn after_release(heap: &mut Heap, slab: *mut SlabMeta, was_unlinked: bool) {
    // SAFETY: lock held; slab is live and bound.
    unsafe {
        let class = (*slab).class.load(Ordering::Relaxed) as usize;
        let slots = (*slab).slots();
        if was_unlinked && slots.summary != 0 {
            slots.next = heap.bins[class];
            heap.bins[class] = slab;
        }
        heap.release_tick = heap.release_tick.wrapping_add(1);
        if slots.used == 0
            && slots.quarantined == 0
            && heap.release_tick.is_multiple_of(64)
            && (heap.bins[class] != slab || !slots.next.is_null())
            && (*slab).dirty_next().load(Ordering::Relaxed) == NOT_QUEUED
        {
            unlink_from_bin(heap, class, slab);
            let remaining = (*slab).unbind();
            slots.next = heap.free_slabs;
            heap.free_slabs = slab;
            if remaining == 0 {
                retire_segment(heap, (*slab).region());
            }
        }
    }
}

/// Release one evicted quarantine entry back to its slab (lock held):
/// byte accounting, quarantine release, bin/unbind bookkeeping.
fn ring_release(heap: &mut Heap, evict: QEntry) {
    // SAFETY: lock held; ring entries are live bound slabs of this shard.
    unsafe {
        let class = (*evict.slab).class.load(Ordering::Relaxed) as usize;
        heap.ring_bytes -= class_to_size(class);
        let was_unlinked = (*evict.slab).slots().summary == 0;
        (*evict.slab).slots().quarantine_release(evict.slot);
        after_release(heap, evict.slab, was_unlinked);
    }
}

/// Remove `slab` from its bin list (lock held; it must be linked).
fn unlink_from_bin(heap: &mut Heap, class: usize, slab: *mut SlabMeta) {
    // SAFETY: lock held; bin lists are owner-domain state.
    unsafe {
        if heap.bins[class] == slab {
            heap.bins[class] = (*slab).slots().next;
            return;
        }
        let mut cur = heap.bins[class];
        while !cur.is_null() {
            let next = (*cur).slots().next;
            if next == slab {
                (*cur).slots().next = (*slab).slots().next;
                return;
            }
            cur = next;
        }
        sys::trap(); // bin invariant broken
    }
}

/// A segment went fully unbound: pull its slabs off the free list, then
/// cache it (first) or unmap it. Lock held.
fn retire_segment(heap: &mut Heap, region: *mut Region) {
    // SAFETY: lock held; all of region's slabs sit on this shard's lists.
    unsafe {
        let mut kept = core::ptr::null_mut();
        let mut cur = heap.free_slabs;
        while !cur.is_null() {
            let next = (*cur).slots().next;
            if (*cur).region() != region {
                (*cur).slots().next = kept;
                kept = cur;
            }
            cur = next;
        }
        heap.free_slabs = kept;
        if heap.cached_region.is_null() {
            heap.cached_region = region; // storage is already decommitted
        } else {
            pagemap::unregister(region as usize, SEGMENT_SIZE);
            sys::munmap(region as *mut u8, SEGMENT_SIZE);
        }
    }
}

/// Pop the whole dirty list and reconcile every slab on it (lock held).
fn drain_dirty(shard: &Shard, heap: &mut Heap) {
    let mut cursor = shard.dirty.swap(0, Ordering::Acquire);
    while cursor != 0 {
        let slab = cursor as *mut SlabMeta;
        // SAFETY: dirty entries are live slabs of this shard; lock held.
        unsafe {
            cursor = (*slab).dirty_next().load(Ordering::Acquire);
            if (*slab).class.load(Ordering::Relaxed) == CLASS_NONE {
                sys::trap(); // remote free raced an unbind: double free
            }
            let was_unlinked = (*slab).slots().summary == 0;
            if (*slab).drain_remote() > 0 {
                after_release(heap, slab, was_unlinked);
            }
        }
    }
}

/// Allocate `size` bytes in `class` from shard `me`. Lock held inside.
fn alloc_class(class: usize, me: usize) -> *mut u8 {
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
            let rng = placement_rng(heap);
            let slots = meta.slots();
            let Some(slot) = slots.take_slot(rng) else {
                sys::trap(); // bin invariant broken
            };
            if slots.summary == 0 {
                heap.bins[class] = slots.next;
                slots.next = core::ptr::null_mut();
            }
            meta.slab_base() + slot as usize * class_to_size(class)
        }
    });
    slot_addr as *mut u8
}

/// Allocate `size` bytes (16-aligned; zeroed by the free-memory invariant
/// in hardened mode). Returns null only when the kernel is out of memory.
pub fn alloc(size: usize) -> *mut u8 {
    let size = if size == 0 { 1 } else { size };
    if size > SMALL_MAX {
        return huge_get(size, MIN_ALIGN);
    }
    alloc_class(size_to_class(size), my_shard())
}

/// Huge allocation through this shard's cache: reuse a parked region of
/// the exact geometry, else mmap a fresh one.
fn huge_get(size: usize, align: usize) -> *mut u8 {
    let (usable, data_off) = segment::huge_geometry(size, align);
    let cached = locked(my_shard(), |_, heap| {
        for slot in &mut heap.huge_cache {
            let region = *slot;
            if region.is_null() {
                continue;
            }
            // SAFETY: parked regions are live; fields stable while parked.
            let hit =
                unsafe { (*region).huge_usable == usable && (*region).huge_data_off == data_off };
            if hit {
                *slot = core::ptr::null_mut();
                // SAFETY: parked region's fields are stable.
                heap.huge_cached_bytes -= unsafe { (*region).huge_map_len };
                return region;
            }
        }
        core::ptr::null_mut()
    });
    if cached.is_null() {
        segment::huge_alloc(size, align)
    } else {
        segment::huge_recycle(cached)
    }
}

/// Aligned allocation: `align` must be a power of two; served from a
/// power-of-two size class (slab bases are 64 KiB-aligned) or the huge
/// path. Null on invalid alignment or OOM.
pub fn alloc_aligned(align: usize, size: usize) -> *mut u8 {
    if !align.is_power_of_two() {
        return core::ptr::null_mut(); // EINVAL (TODO rt: errno)
    }
    if align <= MIN_ALIGN {
        return alloc(size);
    }
    let size = if size == 0 { 1 } else { size };
    if size <= SMALL_MAX && align <= SMALL_MAX {
        let need = size.next_power_of_two().max(align);
        if need <= SMALL_MAX {
            // Power-of-two class sizes exist for every doubling; every slot
            // of such a class is size-aligned within the 64 KiB slab.
            return alloc_class(size_to_class(need), my_shard());
        }
    }
    huge_get(size, align)
}

/// A slab not bound to a class, from the shard's free list, the cached
/// segment, or a new segment. Null when out of memory. Shard lock held.
fn take_unbound_slab(heap: &mut Heap) -> *mut SlabMeta {
    if heap.free_slabs.is_null() {
        let region = if !heap.cached_region.is_null() {
            core::mem::replace(&mut heap.cached_region, core::ptr::null_mut())
        } else {
            let fresh = segment::new_slabbed();
            if fresh.is_null() {
                return core::ptr::null_mut();
            }
            fresh
        };
        // Chain slabs 1..SLABS (0 is the metadata slab) onto the free list.
        // SAFETY: region owned by this shard; lock held.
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
    match unsafe { (*region).kind.load(Ordering::Acquire) } {
        KIND_HUGE => free_huge(region, p),
        KIND_SLABBED => free_small(region, addr),
        _ => sys::trap(), // KIND_HUGE_CACHED here = double free
    }
}

fn free_huge(region: *mut Region, p: *mut u8) {
    // SAFETY: region fields are stable while the region is live.
    unsafe {
        if p as usize != region as usize + (*region).huge_data_off {
            sys::trap(); // interior or forged pointer
        }
        // The CAS is the double-free gate: exactly one freer wins.
        if (*region)
            .kind
            .compare_exchange(
                KIND_HUGE,
                KIND_HUGE_CACHED,
                Ordering::AcqRel,
                Ordering::Acquire,
            )
            .is_err()
        {
            sys::trap(); // double free (already parked or being freed)
        }
    }
    segment::huge_park(region);
    // SAFETY: region header is live.
    let map_len = unsafe { (*region).huge_map_len };
    // Parked regions keep their pages committed (that is the cache's
    // point), so the per-shard byte budget is the RSS bound.
    let parked = map_len <= segment::HUGE_CACHE_MAX
        && locked(my_shard(), |_, heap| {
            if heap.huge_cached_bytes + map_len > HUGE_CACHE_BYTES {
                return false;
            }
            for slot in &mut heap.huge_cache {
                if slot.is_null() {
                    *slot = region;
                    heap.huge_cached_bytes += map_len;
                    return true;
                }
            }
            false
        });
    if !parked {
        segment::huge_unmap(region);
    }
}

/// Validate a small free and return (slab, slot, class size).
fn validate_small(region: *mut Region, addr: usize) -> (*mut SlabMeta, u32, usize) {
    let base = region as usize;
    let offset = addr - base;
    let index = offset / SLAB_SIZE;
    if index == 0 {
        sys::trap(); // inside the metadata slab
    }
    // SAFETY: index in 1..SLABS by construction (offset < SEGMENT_SIZE).
    let meta = unsafe { &(*region).slabs[index] as *const SlabMeta as *mut SlabMeta };
    // SAFETY: meta points into the live region header.
    let class = unsafe { (*meta).class.load(Ordering::Relaxed) };
    if class == CLASS_NONE {
        sys::trap(); // unbound slab
    }
    let size = class_to_size(class as usize);
    let Some(slot) = slot_of(class as usize, offset % SLAB_SIZE) else {
        sys::trap(); // interior pointer or tail remainder
    };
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
                if HARDENED {
                    // The next free will release ring[ring_pos+1]'s slab:
                    // start pulling its (usually cold) metadata now.
                    let upcoming = heap.ring[(heap.ring_pos + 1) % RING].slab;
                    if !upcoming.is_null() {
                        prefetch(upcoming as *const u8);
                    }
                    slots.quarantine_insert(slot); // traps on double free
                                                   // Zero-on-free for small classes (SECURITY.md); keeps
                                                   // free memory of classes up to ZERO_MAX zero. Larger
                                                   // classes skip it, like the cross-shard path: calloc
                                                   // zeroes them at allocation (lib.rs invariant).
                    if size <= ZERO_MAX {
                        core::ptr::write_bytes(addr as *mut u8, 0, size);
                    }
                    // Byte budget first (RING_BYTES_MAX): a large-class
                    // insert evicts enough older entries that the ring
                    // never pins more storage than the budget. Small
                    // classes stay under it, keeping the full RING delay.
                    let mut over = 0;
                    while heap.ring_bytes + size > RING_BYTES_MAX && over < RING {
                        over += 1;
                        let evict = heap.ring[heap.ring_pos];
                        heap.ring[heap.ring_pos] = QEntry {
                            slab: core::ptr::null_mut(),
                            slot: 0,
                        };
                        heap.ring_pos = (heap.ring_pos + 1) % RING;
                        if !evict.slab.is_null() {
                            ring_release(heap, evict);
                        }
                    }
                    let evict = heap.ring[heap.ring_pos];
                    heap.ring[heap.ring_pos] = QEntry { slab: meta, slot };
                    heap.ring_pos = (heap.ring_pos + 1) % RING;
                    heap.ring_bytes += size;
                    if !evict.slab.is_null() {
                        ring_release(heap, evict);
                    }
                } else {
                    let was_unlinked = slots.summary == 0;
                    slots.release_slot(slot); // traps on double free
                    after_release(heap, meta, was_unlinked);
                }
            }
        });
    } else {
        // Cross-shard: zero first (small classes; the slot is unreachable
        // until the owner drains), then publish the free lock-free.
        if HARDENED && size <= ZERO_MAX {
            // SAFETY: the slot was live and is ours to wipe until published.
            unsafe { core::ptr::write_bytes(addr as *mut u8, 0, size) };
        }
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
        match (*region).kind.load(Ordering::Acquire) {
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

/// Pre-fork quiescence: hold every shard lock across the clone so no lock
/// state is duplicated mid-critical-section (docs/rt-design.md, fork).
pub fn fork_prepare() {
    for shard in SHARDS_TBL.iter() {
        shard.lock.lock();
    }
}

/// Post-fork, parent side: release what fork_prepare took.
pub fn fork_parent() {
    for shard in SHARDS_TBL.iter() {
        shard.lock.unlock();
    }
}

/// Post-fork, child side: the child is single-threaded and owns every
/// shard. Reset the locks (their holders do not exist here) and drain all
/// pending remote frees, since the threads that would have drained them
/// are gone.
pub fn fork_child() {
    for shard in SHARDS_TBL.iter() {
        shard.lock.reset();
    }
    for s in 0..SHARDS {
        locked(s, drain_dirty);
    }
}
