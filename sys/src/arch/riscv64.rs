//! riscv64 syscall ABI: nr in a7, args in a0..a5, return in a0 (`ecall`).

/// Syscall numbers (asm-generic/unistd.h, same table as aarch64).
pub mod nr {
    /// munmap(2)
    pub const MUNMAP: usize = 215;
    /// mmap(2)
    pub const MMAP: usize = 222;
    /// mprotect(2)
    pub const MPROTECT: usize = 226;
    /// madvise(2)
    pub const MADVISE: usize = 233;
    /// getrandom(2)
    pub const GETRANDOM: usize = 278;
    /// mseal(2), Linux 6.10+
    pub const MSEAL: usize = 462;
    /// openat(2)
    pub const OPENAT: usize = 56;
    /// read(2)
    pub const READ: usize = 63;
    /// close(2)
    pub const CLOSE: usize = 57;
    /// wait4(2)
    pub const WAIT4: usize = 260;
    /// getpid(2)
    pub const GETPID: usize = 172;
    /// unlinkat(2)
    pub const UNLINKAT: usize = 35;
    /// set_tid_address(2)
    pub const SET_TID_ADDRESS: usize = 96;
    /// clone(2)
    pub const CLONE: usize = 220;
    /// exit(2)
    pub const EXIT: usize = 93;
    /// gettid(2)
    pub const GETTID: usize = 178;
    /// tgkill(2)
    pub const TGKILL: usize = 131;
    /// nanosleep(2)
    pub const NANOSLEEP: usize = 101;
    /// prlimit64(2)
    pub const PRLIMIT64: usize = 261;
    /// rseq(2)
    pub const RSEQ: usize = 293;
    /// exit_group(2)
    pub const EXIT_GROUP: usize = 94;
    /// write(2)
    pub const WRITE: usize = 64;
    /// clock_gettime(2)
    pub const CLOCK_GETTIME: usize = 113;
    /// set_robust_list(2)
    pub const SET_ROBUST_LIST: usize = 99;
    /// writev(2)
    pub const WRITEV: usize = 66;
    /// readv(2)
    pub const READV: usize = 65;
    /// ioctl(2)
    pub const IOCTL: usize = 29;
    /// pipe2(2)
    pub const PIPE2: usize = 59;
    /// lseek(2)
    pub const LSEEK: usize = 62;
    /// futex(2)
    pub const FUTEX: usize = 98;
}

/// Set the thread pointer (`tp`/x4) for the CURRENT thread. Returns 0
/// (signature matches the x86_64 syscall variant).
///
/// # Safety
/// Repoints all TLS access: only runtime bring-up may call it.
#[inline]
pub unsafe fn set_thread_ptr(tp: usize) -> isize {
    // SAFETY: tp is a plain register on riscv; caller owns the TLS story.
    unsafe {
        core::arch::asm!("mv tp, {0}", in(reg) tp, options(nostack, nomem, preserves_flags));
    }
    0
}

/// Immediate process-fatal trap (SIGILL): the hardening abort primitive.
#[inline]
pub fn trap() -> ! {
    unsafe { core::arch::asm!("unimp", options(noreturn, nomem, nostack)) }
}

/// The architecture thread pointer (`tp`/x4). Used by the allocator as its
/// interim shard key (docs/rt-design.md).
#[inline]
pub fn thread_ptr() -> usize {
    let tp;
    // SAFETY: reading the tp register has no side effects.
    unsafe {
        core::arch::asm!("mv {0}, tp", out(reg) tp, options(nostack, nomem, preserves_flags));
    }
    tp
}

/// Two-argument raw syscall.
///
/// # Safety
/// The caller upholds the contract of the specific syscall.
#[inline]
pub unsafe fn syscall2(nr: usize, a0: usize, a1: usize) -> isize {
    let ret;
    unsafe {
        core::arch::asm!(
            "ecall",
            inlateout("a0") a0 => ret,
            in("a1") a1,
            in("a7") nr,
            options(nostack),
        );
    }
    ret
}

/// Three-argument raw syscall.
///
/// # Safety
/// The caller upholds the contract of the specific syscall.
#[inline]
pub unsafe fn syscall3(nr: usize, a0: usize, a1: usize, a2: usize) -> isize {
    let ret;
    unsafe {
        core::arch::asm!(
            "ecall",
            inlateout("a0") a0 => ret,
            in("a1") a1,
            in("a2") a2,
            in("a7") nr,
            options(nostack),
        );
    }
    ret
}

/// Six-argument raw syscall.
///
/// # Safety
/// The caller upholds the contract of the specific syscall.
#[inline]
pub unsafe fn syscall6(
    nr: usize,
    a0: usize,
    a1: usize,
    a2: usize,
    a3: usize,
    a4: usize,
    a5: usize,
) -> isize {
    let ret;
    unsafe {
        core::arch::asm!(
            "ecall",
            inlateout("a0") a0 => ret,
            in("a1") a1,
            in("a2") a2,
            in("a3") a3,
            in("a4") a4,
            in("a5") a5,
            in("a7") nr,
            options(nostack),
        );
    }
    ret
}
