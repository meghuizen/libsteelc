//! Two-level pagemap: 2 MiB-granular address -> region header. The free-path
//! oracle: a pointer that does not resolve here was never ours, and freeing
//! it aborts. Mimalloc v3 made this map unconditional "for security and
//! simplicity"; same here.

use core::sync::atomic::{AtomicUsize, Ordering};

/// log2 of the region granularity (2 MiB).
pub const REGION_SHIFT: usize = 21;
/// 48-bit user address space, keyed per 2 MiB: 27 key bits.
const KEY_BITS: usize = 27;
/// Top-level: 13 bits -> 8192 entries (static, 64 KiB of BSS).
const L1_BITS: usize = 13;
const L1_LEN: usize = 1 << L1_BITS;
/// Second level: 14 bits -> 16384 entries (128 KiB, mapped on demand).
const L2_BITS: usize = KEY_BITS - L1_BITS;
const L2_LEN: usize = 1 << L2_BITS;

static L1: [AtomicUsize; L1_LEN] = [const { AtomicUsize::new(0) }; L1_LEN];

fn split(addr: usize) -> (usize, usize) {
    let key = addr >> REGION_SHIFT;
    (key >> L2_BITS & (L1_LEN - 1), key & (L2_LEN - 1))
}

/// Look up the region header owning `addr`, or null.
pub fn lookup(addr: usize) -> usize {
    let (i1, i2) = split(addr);
    let l2 = L1[i1].load(Ordering::Acquire);
    if l2 == 0 {
        return 0;
    }
    // SAFETY: a non-zero L1 entry is always a live L2 table we mapped.
    unsafe { (*(l2 as *const [AtomicUsize; L2_LEN]))[i2].load(Ordering::Acquire) }
}

/// Register `header` for every 2 MiB key covered by `[base, base+len)`.
/// Called under the heap lock. Aborts the process if the kernel cannot map
/// a 128 KiB L2 table (allocator metadata must never silently degrade).
pub fn register(base: usize, len: usize, header: usize) {
    let mut addr = base;
    while addr < base + len {
        let (i1, i2) = split(addr);
        let mut l2 = L1[i1].load(Ordering::Acquire);
        if l2 == 0 {
            l2 = new_l2_table();
            L1[i1].store(l2, Ordering::Release);
        }
        // SAFETY: l2 points to a live L2 table.
        unsafe { (*(l2 as *const [AtomicUsize; L2_LEN]))[i2].store(header, Ordering::Release) };
        addr += 1 << REGION_SHIFT;
    }
}

/// Remove the keys of `[base, base+len)`. Called under the heap lock.
pub fn unregister(base: usize, len: usize) {
    register(base, len, 0);
}

fn new_l2_table() -> usize {
    use steelc_sys as sys;
    let len = L2_LEN * core::mem::size_of::<AtomicUsize>();
    // SAFETY: fresh anonymous mapping, zero-initialized by the kernel.
    let ret = unsafe {
        sys::mmap(
            core::ptr::null_mut(),
            len,
            sys::mman::PROT_READ | sys::mman::PROT_WRITE,
            sys::mman::MAP_PRIVATE | sys::mman::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if ret <= 0 {
        sys::trap();
    }
    ret as usize
}
