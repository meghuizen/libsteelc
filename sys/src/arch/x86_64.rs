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
