//! aarch64 syscall ABI: nr in x8, args in x0..x5, return in x0 (`svc 0`).

/// Syscall numbers (asm-generic/unistd.h).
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
    /// newfstatat(2)
    pub const NEWFSTATAT: usize = 79;
    /// dup3(2)
    pub const DUP3: usize = 24;
    /// fcntl(2)
    pub const FCNTL: usize = 25;
    /// ppoll(2)
    pub const PPOLL: usize = 73;
    /// renameat2(2)
    pub const RENAMEAT2: usize = 276;
    /// execve(2)
    pub const EXECVE: usize = 221;
    /// chdir(2)
    pub const CHDIR: usize = 49;
    /// fchdir(2)
    pub const FCHDIR: usize = 50;
    /// chroot(2)
    pub const CHROOT: usize = 51;
    /// getcwd(2)
    pub const GETCWD: usize = 17;
    /// socket(2)
    pub const SOCKET: usize = 198;
    /// bind(2)
    pub const BIND: usize = 200;
    /// listen(2)
    pub const LISTEN: usize = 201;
    /// sendto(2)
    pub const SENDTO: usize = 206;
    /// rt_sigaction(2)
    pub const RT_SIGACTION: usize = 134;
    /// rt_sigprocmask(2)
    pub const RT_SIGPROCMASK: usize = 135;
    /// rt_sigsuspend(2)
    pub const RT_SIGSUSPEND: usize = 133;
    /// getdents64(2)
    pub const GETDENTS64: usize = 61;
    /// umask(2)
    pub const UMASK: usize = 166;
    /// gettimeofday(2)
    pub const GETTIMEOFDAY: usize = 169;
    /// settimeofday(2)
    pub const SETTIMEOFDAY: usize = 170;
    /// times(2)
    pub const TIMES: usize = 153;
    /// getuid(2)
    pub const GETUID: usize = 174;
    /// geteuid(2)
    pub const GETEUID: usize = 175;
    /// getgid(2)
    pub const GETGID: usize = 176;
    /// getegid(2)
    pub const GETEGID: usize = 177;
    /// getppid(2)
    pub const GETPPID: usize = 173;
    /// setuid(2)
    pub const SETUID: usize = 146;
    /// setgid(2)
    pub const SETGID: usize = 144;
    /// setresuid(2)
    pub const SETRESUID: usize = 147;
    /// setresgid(2)
    pub const SETRESGID: usize = 149;
    /// readlinkat(2)
    pub const READLINKAT: usize = 78;
    /// sched_getaffinity(2)
    pub const SCHED_GETAFFINITY: usize = 123;
    /// connect(2)
    pub const CONNECT: usize = 203;
    /// accept(2)
    pub const ACCEPT: usize = 202;
    /// accept4(2)
    pub const ACCEPT4: usize = 242;
    /// recvfrom(2)
    pub const RECVFROM: usize = 207;
    /// sendmsg(2)
    pub const SENDMSG: usize = 211;
    /// recvmsg(2)
    pub const RECVMSG: usize = 212;
    /// sendmmsg(2)
    pub const SENDMMSG: usize = 269;
    /// recvmmsg(2)
    pub const RECVMMSG: usize = 243;
    /// setsockopt(2)
    pub const SETSOCKOPT: usize = 208;
    /// getsockopt(2)
    pub const GETSOCKOPT: usize = 209;
    /// shutdown(2)
    pub const SHUTDOWN: usize = 210;
    /// getsockname(2)
    pub const GETSOCKNAME: usize = 204;
    /// getpeername(2)
    pub const GETPEERNAME: usize = 205;
    /// socketpair(2)
    pub const SOCKETPAIR: usize = 199;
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
    /// kill(2)
    pub const KILL: usize = 129;
    /// uname(2)
    pub const UNAME: usize = 160;
    /// setpgid(2)
    pub const SETPGID: usize = 154;
    /// getpgid(2)
    pub const GETPGID: usize = 155;
    /// setsid(2)
    pub const SETSID: usize = 157;
    /// getsid(2)
    pub const GETSID: usize = 156;
    /// getgroups(2)
    pub const GETGROUPS: usize = 158;
    /// setgroups(2)
    pub const SETGROUPS: usize = 159;
    /// rt_sigpending(2)
    pub const RT_SIGPENDING: usize = 136;
    /// rt_sigtimedwait(2)
    pub const RT_SIGTIMEDWAIT: usize = 137;
    /// rt_sigqueueinfo(2)
    pub const RT_SIGQUEUEINFO: usize = 138;
    /// sigaltstack(2)
    pub const SIGALTSTACK: usize = 132;
    /// getitimer(2)
    pub const GETITIMER: usize = 102;
    /// setitimer(2)
    pub const SETITIMER: usize = 103;
    /// getpriority(2)
    pub const GETPRIORITY: usize = 141;
    /// setpriority(2)
    pub const SETPRIORITY: usize = 140;
    /// getrusage(2)
    pub const GETRUSAGE: usize = 165;
    /// waitid(2)
    pub const WAITID: usize = 95;
    /// execveat(2)
    pub const EXECVEAT: usize = 281;
    /// dup(2)
    pub const DUP: usize = 23;
    /// clock_nanosleep(2)
    pub const CLOCK_NANOSLEEP: usize = 115;
}

/// The architecture thread pointer (`tpidr_el0`). Used by the allocator as
/// its interim shard key (docs/rt-design.md).
#[inline]
pub fn thread_ptr() -> usize {
    let tp;
    // SAFETY: reading the user thread-ID register has no side effects.
    unsafe {
        core::arch::asm!("mrs {0}, tpidr_el0", out(reg) tp, options(nostack, nomem, preserves_flags));
    }
    tp
}

/// Set the thread pointer (`tpidr_el0`, user-writable) for the CURRENT
/// thread. Returns 0 (signature matches the x86_64 syscall variant).
///
/// # Safety
/// Repoints all TLS access: only runtime bring-up may call it.
#[inline]
pub unsafe fn set_thread_ptr(tp: usize) -> isize {
    // SAFETY: the register is user-writable; caller owns the TLS story.
    unsafe {
        core::arch::asm!("msr tpidr_el0, {0}", in(reg) tp, options(nostack, nomem, preserves_flags));
    }
    0
}

/// Immediate process-fatal trap (SIGTRAP/SIGILL): the hardening abort
/// primitive. No unwinding, no handlers consulted by us, no return.
#[inline]
pub fn trap() -> ! {
    unsafe { core::arch::asm!("brk #0x1", options(noreturn, nomem, nostack)) }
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
            "svc 0",
            inlateout("x0") a0 => ret,
            in("x1") a1,
            in("x8") nr,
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
            "svc 0",
            inlateout("x0") a0 => ret,
            in("x1") a1,
            in("x2") a2,
            in("x8") nr,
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
            "svc 0",
            inlateout("x0") a0 => ret,
            in("x1") a1,
            in("x2") a2,
            in("x3") a3,
            in("x4") a4,
            in("x5") a5,
            in("x8") nr,
            options(nostack),
        );
    }
    ret
}
