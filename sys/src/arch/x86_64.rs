//! x86-64 syscall ABI: nr in rax, args in rdi/rsi/rdx/r10/r8/r9, return in
//! rax; the kernel clobbers rcx and r11.

/// Syscall numbers (asm/unistd_64.h).
pub mod nr {
    /// mmap(2)
    pub const MMAP: usize = 9;
    /// mprotect(2)
    pub const MPROTECT: usize = 10;
    /// munmap(2)
    pub const MUNMAP: usize = 11;
    /// madvise(2)
    pub const MADVISE: usize = 28;
    /// getrandom(2)
    pub const GETRANDOM: usize = 318;
    /// mseal(2), Linux 6.10+
    pub const MSEAL: usize = 462;
    /// openat(2)
    pub const OPENAT: usize = 257;
    /// read(2)
    pub const READ: usize = 0;
    /// close(2)
    pub const CLOSE: usize = 3;
    /// wait4(2)
    pub const WAIT4: usize = 61;
    /// getpid(2)
    pub const GETPID: usize = 39;
    /// unlinkat(2)
    pub const UNLINKAT: usize = 263;
    /// set_tid_address(2)
    pub const SET_TID_ADDRESS: usize = 218;
    /// clone(2)
    pub const CLONE: usize = 56;
    /// exit(2)
    pub const EXIT: usize = 60;
    /// gettid(2)
    pub const GETTID: usize = 186;
    /// tgkill(2)
    pub const TGKILL: usize = 234;
    /// nanosleep(2)
    pub const NANOSLEEP: usize = 35;
    /// prlimit64(2)
    pub const PRLIMIT64: usize = 302;
    /// rseq(2)
    pub const RSEQ: usize = 334;
    /// exit_group(2)
    pub const EXIT_GROUP: usize = 231;
    /// write(2)
    pub const WRITE: usize = 1;
    /// arch_prctl(2) (x86_64 only)
    pub const ARCH_PRCTL: usize = 158;
    /// clock_gettime(2)
    pub const CLOCK_GETTIME: usize = 228;
    /// set_robust_list(2)
    pub const SET_ROBUST_LIST: usize = 273;
    /// writev(2)
    pub const WRITEV: usize = 20;
    /// readv(2)
    pub const READV: usize = 19;
    /// ioctl(2)
    pub const IOCTL: usize = 16;
    /// pipe2(2)
    pub const PIPE2: usize = 293;
    /// lseek(2)
    pub const LSEEK: usize = 8;
    /// futex(2)
    pub const FUTEX: usize = 202;
}

/// The architecture thread pointer's user-visible identity: on x86-64 the
/// TCB self-pointer at `%fs:0` (an ABI constant under musl, glibc and our
/// own rt). Used by the allocator as its interim shard key (docs/rt-design).
#[inline]
pub fn thread_ptr() -> usize {
    let tp;
    // SAFETY: %fs:0 holds the TCB self-pointer on every x86-64 Linux libc.
    unsafe {
        core::arch::asm!("mov {0}, fs:[0]", out(reg) tp, options(nostack, readonly, preserves_flags));
    }
    tp
}

/// Set the thread pointer (fs base) for the CURRENT thread via
/// arch_prctl(ARCH_SET_FS). Returns 0 or -errno.
///
/// # Safety
/// Repoints all `%fs`-relative access, including any host libc's TLS:
/// only the runtime bring-up of a thread this runtime owns may call it.
#[inline]
pub unsafe fn set_thread_ptr(tp: usize) -> isize {
    const ARCH_SET_FS: usize = 0x1002;
    // SAFETY: caller owns the thread's TLS story.
    unsafe { syscall2(nr::ARCH_PRCTL, ARCH_SET_FS, tp) }
}

/// Immediate process-fatal trap (SIGILL): the hardening abort primitive.
/// No unwinding, no handlers consulted by us, no return.
#[inline]
pub fn trap() -> ! {
    unsafe { core::arch::asm!("ud2", options(noreturn, nomem, nostack)) }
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
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a0,
            in("rsi") a1,
            lateout("rcx") _,
            lateout("r11") _,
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
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            lateout("rcx") _,
            lateout("r11") _,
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
            "syscall",
            inlateout("rax") nr => ret,
            in("rdi") a0,
            in("rsi") a1,
            in("rdx") a2,
            in("r10") a3,
            in("r8") a4,
            in("r9") a5,
            lateout("rcx") _,
            lateout("r11") _,
            options(nostack),
        );
    }
    ret
}
