//! Raw syscalls. The only crate with syscall asm. No errno translation here:
//! raw return values (negative = -errno); the components above translate.
#![no_std]

/// Per-architecture syscall primitives and numbers.
/// TODO phase 2: tier B/C architectures (riscv64, ppc64le, s390x, ...).
pub mod arch {
    #[cfg(target_arch = "aarch64")]
    mod aarch64;
    #[cfg(target_arch = "aarch64")]
    pub use aarch64::*;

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

pub use arch::trap;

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
