//! Raw syscalls. The only crate with syscall asm. No errno translation here:
//! raw return values (negative = -errno); the components above translate.
#![no_std]

/// Per-architecture syscall primitives and numbers.
/// TODO phase 2: remaining tier B/C architectures (ppc64le, s390x, ...).
pub mod arch {
    #[cfg(target_arch = "aarch64")]
    mod aarch64;
    #[cfg(target_arch = "aarch64")]
    pub use aarch64::*;

    #[cfg(target_arch = "riscv64")]
    mod riscv64;
    #[cfg(target_arch = "riscv64")]
    pub use riscv64::*;

    #[cfg(target_arch = "x86_64")]
    mod x86_64;
    #[cfg(target_arch = "x86_64")]
    pub use x86_64::*;
}

/// mmap/mprotect/madvise constants (Linux UAPI; identical on tier A arches).
pub mod mman {
    /// No access.
    pub const PROT_NONE: usize = 0;
    /// Readable.
    pub const PROT_READ: usize = 1;
    /// Writable.
    pub const PROT_WRITE: usize = 2;
    /// Private copy-on-write mapping.
    pub const MAP_PRIVATE: usize = 0x02;
    /// Place the mapping exactly at the given address.
    pub const MAP_FIXED: usize = 0x10;
    /// Not backed by a file.
    pub const MAP_ANONYMOUS: usize = 0x20;
    /// Do not reserve swap space.
    pub const MAP_NORESERVE: usize = 0x4000;
    /// Pages may be dropped; reads return zeroes afterwards.
    pub const MADV_DONTNEED: usize = 4;
    /// Lazy free: pages dropped under pressure, cleared on next write.
    pub const MADV_FREE: usize = 8;
}

pub use arch::{thread_ptr, trap};

/// futex(2) operations (private: never shared across processes).
pub mod futex {
    /// FUTEX_WAIT (0) | FUTEX_PRIVATE_FLAG (128)
    pub const WAIT_PRIVATE: usize = 128;
    /// FUTEX_WAKE | FUTEX_PRIVATE_FLAG
    pub const WAKE_PRIVATE: usize = 1 | 128;
}

/// futex(2) FUTEX_WAIT_PRIVATE: sleep while `*addr == expected`, no timeout.
/// Returns 0 or -errno (-EAGAIN when the value already changed).
pub fn futex_wait(addr: &core::sync::atomic::AtomicU32, expected: u32) -> isize {
    // SAFETY: addr is a live, aligned u32; null timeout blocks indefinitely.
    unsafe {
        arch::syscall6(
            arch::nr::FUTEX,
            addr as *const _ as usize,
            futex::WAIT_PRIVATE,
            expected as usize,
            0,
            0,
            0,
        )
    }
}

/// futex(2) FUTEX_WAKE_PRIVATE: wake up to `n` waiters. Returns woken count
/// or -errno.
pub fn futex_wake(addr: &core::sync::atomic::AtomicU32, n: u32) -> isize {
    // SAFETY: addr is a live, aligned u32.
    unsafe {
        arch::syscall6(
            arch::nr::FUTEX,
            addr as *const _ as usize,
            futex::WAKE_PRIVATE,
            n as usize,
            0,
            0,
            0,
        )
    }
}

/// Raw mseal(2): seal a mapping against munmap/mprotect/mremap (Linux
/// 6.10+). Returns 0 or -errno (-ENOSYS on older kernels; callers treat
/// sealing as best-effort hardening).
///
/// # Safety
/// Sealing is irreversible for the life of the mapping; the caller must
/// never need to unmap or re-protect the range.
#[inline]
pub unsafe fn mseal(addr: *mut u8, len: usize) -> isize {
    unsafe { arch::syscall3(arch::nr::MSEAL, addr as usize, len, 0) }
}

/// Raw mmap(2). Returns the address or -errno.
///
/// # Safety
/// Mapping over live memory (`MAP_FIXED`) invalidates whatever was there;
/// the caller owns the addressing decisions.
#[inline]
pub unsafe fn mmap(
    addr: *mut u8,
    len: usize,
    prot: usize,
    flags: usize,
    fd: isize,
    off: usize,
) -> isize {
    unsafe {
        arch::syscall6(
            arch::nr::MMAP,
            addr as usize,
            len,
            prot,
            flags,
            fd as usize,
            off,
        )
    }
}

/// Raw munmap(2). Returns 0 or -errno.
///
/// # Safety
/// `addr..addr+len` must not be referenced after this call.
#[inline]
pub unsafe fn munmap(addr: *mut u8, len: usize) -> isize {
    unsafe { arch::syscall2(arch::nr::MUNMAP, addr as usize, len) }
}

/// Raw mprotect(2). Returns 0 or -errno.
///
/// # Safety
/// Removing PROT_WRITE/PROT_READ from pages others still use is the
/// caller's responsibility.
#[inline]
pub unsafe fn mprotect(addr: *mut u8, len: usize, prot: usize) -> isize {
    unsafe { arch::syscall3(arch::nr::MPROTECT, addr as usize, len, prot) }
}

/// Raw madvise(2). Returns 0 or -errno.
///
/// # Safety
/// `MADV_DONTNEED`/`MADV_FREE` discard page contents; the caller must not
/// rely on the data afterwards.
#[inline]
pub unsafe fn madvise(addr: *mut u8, len: usize, advice: usize) -> isize {
    unsafe { arch::syscall3(arch::nr::MADVISE, addr as usize, len, advice) }
}

/// Raw getrandom(2) into `buf`. Returns bytes written or -errno. The only
/// entropy source in the entire libc (SECURITY.md).
#[inline]
pub fn getrandom(buf: &mut [u8], flags: usize) -> isize {
    // SAFETY: the kernel writes at most `buf.len()` bytes into `buf`.
    unsafe {
        arch::syscall3(
            arch::nr::GETRANDOM,
            buf.as_mut_ptr() as usize,
            buf.len(),
            flags,
        )
    }
}
