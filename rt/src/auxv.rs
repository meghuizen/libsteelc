//! Auxiliary vector: the kernel's facts about this process. Phase A parses
//! it once and serves the load-bearing entries. In the freestanding world
//! `_start` hands us the stack pointer (TODO phase C); hosted (tests, the
//! interim period next to a host libc) we read /proc/self/auxv, which is
//! the same pairs.
//!
//! AT_RANDOM is deliberately ignored: getrandom(2) is the only entropy
//! source (SECURITY.md).

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use steelc_sys as sys;

/// auxv keys (elf.h AT_*).
mod at {
    pub const PHDR: usize = 3;
    pub const PHENT: usize = 4;
    pub const PHNUM: usize = 5;
    pub const PAGESZ: usize = 6;
    pub const HWCAP: usize = 16;
    pub const SECURE: usize = 23;
    pub const HWCAP2: usize = 26;
    pub const SYSINFO_EHDR: usize = 33;
    pub const MINSIGSTKSZ: usize = 51;
}

/// Parsed auxv entries this libc relies on.
#[derive(Clone, Copy, Debug)]
pub struct Auxv {
    /// AT_PAGESZ — THE page size; never assume 4096 (docs/rt-design.md).
    pub page_size: usize,
    /// AT_HWCAP.
    pub hwcap: usize,
    /// AT_HWCAP2.
    pub hwcap2: usize,
    /// AT_SECURE != 0: setuid-ish execution, hardening may not relax.
    pub secure: bool,
    /// AT_PHDR / AT_PHENT / AT_PHNUM (TLS template, GNU property notes).
    pub phdr: usize,
    /// ELF program-header entry size.
    pub phent: usize,
    /// ELF program-header count.
    pub phnum: usize,
    /// AT_SYSINFO_EHDR — the vDSO, 0 when absent.
    pub vdso: usize,
    /// AT_MINSIGSTKSZ (aarch64 SVE/SME can exceed the static constant).
    pub minsigstksz: usize,
}

static STATE: AtomicU32 = AtomicU32::new(0); // 0 empty, 1 filling, 2 ready
static PAGE_SIZE: AtomicUsize = AtomicUsize::new(0);
static HWCAP: AtomicUsize = AtomicUsize::new(0);
static HWCAP2: AtomicUsize = AtomicUsize::new(0);
static SECURE: AtomicUsize = AtomicUsize::new(0);
static PHDR: AtomicUsize = AtomicUsize::new(0);
static PHENT: AtomicUsize = AtomicUsize::new(0);
static PHNUM: AtomicUsize = AtomicUsize::new(0);
static VDSO: AtomicUsize = AtomicUsize::new(0);
static MINSIGSTKSZ: AtomicUsize = AtomicUsize::new(0);

fn store(key: usize, val: usize) {
    match key {
        at::PAGESZ => PAGE_SIZE.store(val, Ordering::Relaxed),
        at::HWCAP => HWCAP.store(val, Ordering::Relaxed),
        at::HWCAP2 => HWCAP2.store(val, Ordering::Relaxed),
        at::SECURE => SECURE.store(val, Ordering::Relaxed),
        at::PHDR => PHDR.store(val, Ordering::Relaxed),
        at::PHENT => PHENT.store(val, Ordering::Relaxed),
        at::PHNUM => PHNUM.store(val, Ordering::Relaxed),
        at::SYSINFO_EHDR => VDSO.store(val, Ordering::Relaxed),
        at::MINSIGSTKSZ => MINSIGSTKSZ.store(val, Ordering::Relaxed),
        _ => {}
    }
}

/// Parse `(key, value)` pairs terminated by AT_NULL, as found above envp on
/// the entry stack. Called by `_start`'s bring-up (TODO phase C) before any
/// other libc facility.
///
/// # Safety
/// `pairs` must point at a valid auxv array terminated by an AT_NULL key.
pub unsafe fn init_from_pairs(mut pairs: *const usize) {
    // SAFETY: caller guarantees the AT_NULL-terminated array.
    unsafe {
        while *pairs != 0 {
            store(*pairs, *pairs.add(1));
            pairs = pairs.add(2);
        }
    }
    STATE.store(2, Ordering::Release);
}

/// Hosted fallback: read /proc/self/auxv (identical pairs). Only used while
/// a host libc owns process start; harmless if the file is missing (keys
/// stay 0, page_size falls back to 4096).
fn init_hosted() {
    if STATE
        .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        // Another thread is filling or done: spin briefly until ready.
        while STATE.load(Ordering::Acquire) != 2 {
            core::hint::spin_loop();
        }
        return;
    }
    // SAFETY: NUL-terminated literal.
    let fd = unsafe { sys::open_ro(c"/proc/self/auxv".as_ptr().cast()) };
    if fd >= 0 {
        let mut buf = [0usize; 2 * 64];
        // SAFETY: usize array viewed as bytes for read(2).
        let bytes = unsafe {
            core::slice::from_raw_parts_mut(buf.as_mut_ptr().cast::<u8>(), size_of_val(&buf))
        };
        let n = sys::read(fd, bytes);
        sys::close(fd);
        if n > 0 {
            let pairs = n as usize / (2 * size_of::<usize>());
            for i in 0..pairs {
                if buf[2 * i] == 0 {
                    break;
                }
                store(buf[2 * i], buf[2 * i + 1]);
            }
        }
    }
    STATE.store(2, Ordering::Release);
}

/// The parsed auxv; initializes from /proc on first call when `_start` has
/// not provided it (hosted operation).
pub fn get() -> Auxv {
    if STATE.load(Ordering::Acquire) != 2 {
        init_hosted();
    }
    let page = PAGE_SIZE.load(Ordering::Relaxed);
    Auxv {
        page_size: if page == 0 { 4096 } else { page },
        hwcap: HWCAP.load(Ordering::Relaxed),
        hwcap2: HWCAP2.load(Ordering::Relaxed),
        secure: SECURE.load(Ordering::Relaxed) != 0,
        phdr: PHDR.load(Ordering::Relaxed),
        phent: PHENT.load(Ordering::Relaxed),
        phnum: PHNUM.load(Ordering::Relaxed),
        vdso: VDSO.load(Ordering::Relaxed),
        minsigstksz: MINSIGSTKSZ.load(Ordering::Relaxed),
    }
}

/// AT_PAGESZ, the runtime page size.
pub fn page_size() -> usize {
    get().page_size
}
