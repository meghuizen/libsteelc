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
    /// newfstatat(2)
    pub const NEWFSTATAT: usize = 262;
    /// dup3(2)
    pub const DUP3: usize = 292;
    /// fcntl(2)
    pub const FCNTL: usize = 72;
    /// ppoll(2)
    pub const PPOLL: usize = 271;
    /// renameat2(2)
    pub const RENAMEAT2: usize = 316;
    /// execve(2)
    pub const EXECVE: usize = 59;
    /// chdir(2)
    pub const CHDIR: usize = 80;
    /// fchdir(2)
    pub const FCHDIR: usize = 81;
    /// chroot(2)
    pub const CHROOT: usize = 161;
    /// getcwd(2)
    pub const GETCWD: usize = 79;
    /// socket(2)
    pub const SOCKET: usize = 41;
    /// bind(2)
    pub const BIND: usize = 49;
    /// listen(2)
    pub const LISTEN: usize = 50;
    /// sendto(2)
    pub const SENDTO: usize = 44;
    /// rt_sigaction(2)
    pub const RT_SIGACTION: usize = 13;
    /// rt_sigprocmask(2)
    pub const RT_SIGPROCMASK: usize = 14;
    /// rt_sigsuspend(2)
    pub const RT_SIGSUSPEND: usize = 130;
    /// getdents64(2)
    pub const GETDENTS64: usize = 217;
    /// umask(2)
    pub const UMASK: usize = 95;
    /// gettimeofday(2)
    pub const GETTIMEOFDAY: usize = 96;
    /// settimeofday(2)
    pub const SETTIMEOFDAY: usize = 164;
    /// times(2)
    pub const TIMES: usize = 100;
    /// getuid(2)
    pub const GETUID: usize = 102;
    /// geteuid(2)
    pub const GETEUID: usize = 107;
    /// getgid(2)
    pub const GETGID: usize = 104;
    /// getegid(2)
    pub const GETEGID: usize = 108;
    /// getppid(2)
    pub const GETPPID: usize = 110;
    /// setuid(2)
    pub const SETUID: usize = 105;
    /// setgid(2)
    pub const SETGID: usize = 106;
    /// setresuid(2)
    pub const SETRESUID: usize = 117;
    /// setresgid(2)
    pub const SETRESGID: usize = 119;
    /// readlinkat(2)
    pub const READLINKAT: usize = 267;
    /// sched_getaffinity(2)
    pub const SCHED_GETAFFINITY: usize = 204;
    /// connect(2)
    pub const CONNECT: usize = 42;
    /// accept(2)
    pub const ACCEPT: usize = 43;
    /// accept4(2)
    pub const ACCEPT4: usize = 288;
    /// recvfrom(2)
    pub const RECVFROM: usize = 45;
    /// sendmsg(2)
    pub const SENDMSG: usize = 46;
    /// recvmsg(2)
    pub const RECVMSG: usize = 47;
    /// sendmmsg(2)
    pub const SENDMMSG: usize = 307;
    /// recvmmsg(2)
    pub const RECVMMSG: usize = 299;
    /// setsockopt(2)
    pub const SETSOCKOPT: usize = 54;
    /// getsockopt(2)
    pub const GETSOCKOPT: usize = 55;
    /// shutdown(2)
    pub const SHUTDOWN: usize = 48;
    /// getsockname(2)
    pub const GETSOCKNAME: usize = 51;
    /// getpeername(2)
    pub const GETPEERNAME: usize = 52;
    /// socketpair(2)
    pub const SOCKETPAIR: usize = 53;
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
    /// kill(2)
    pub const KILL: usize = 62;
    /// uname(2)
    pub const UNAME: usize = 63;
    /// setpgid(2)
    pub const SETPGID: usize = 109;
    /// getpgid(2)
    pub const GETPGID: usize = 121;
    /// setsid(2)
    pub const SETSID: usize = 112;
    /// getsid(2)
    pub const GETSID: usize = 124;
    /// getgroups(2)
    pub const GETGROUPS: usize = 115;
    /// setgroups(2)
    pub const SETGROUPS: usize = 116;
    /// rt_sigpending(2)
    pub const RT_SIGPENDING: usize = 127;
    /// rt_sigtimedwait(2)
    pub const RT_SIGTIMEDWAIT: usize = 128;
    /// rt_sigqueueinfo(2)
    pub const RT_SIGQUEUEINFO: usize = 129;
    /// sigaltstack(2)
    pub const SIGALTSTACK: usize = 131;
    /// getitimer(2)
    pub const GETITIMER: usize = 36;
    /// setitimer(2)
    pub const SETITIMER: usize = 38;
    /// getpriority(2)
    pub const GETPRIORITY: usize = 140;
    /// setpriority(2)
    pub const SETPRIORITY: usize = 141;
    /// getrusage(2)
    pub const GETRUSAGE: usize = 98;
    /// waitid(2)
    pub const WAITID: usize = 247;
    /// execveat(2)
    pub const EXECVEAT: usize = 322;
    /// dup(2)
    pub const DUP: usize = 32;
    /// clock_nanosleep(2)
    pub const CLOCK_NANOSLEEP: usize = 230;
    /// pread64(2)
    pub const PREAD64: usize = 17;
    /// pwrite64(2)
    pub const PWRITE64: usize = 18;
    /// preadv(2)
    pub const PREADV: usize = 295;
    /// pwritev(2)
    pub const PWRITEV: usize = 296;
    /// preadv2(2)
    pub const PREADV2: usize = 327;
    /// pwritev2(2)
    pub const PWRITEV2: usize = 328;
    /// copy_file_range(2)
    pub const COPY_FILE_RANGE: usize = 326;
    /// sendfile(2)
    pub const SENDFILE: usize = 40;
    /// splice(2)
    pub const SPLICE: usize = 275;
    /// tee(2)
    pub const TEE: usize = 276;
    /// vmsplice(2)
    pub const VMSPLICE: usize = 278;
    /// fadvise64(2)
    pub const FADVISE64: usize = 221;
    /// fallocate(2)
    pub const FALLOCATE: usize = 285;
    /// ftruncate(2)
    pub const FTRUNCATE: usize = 77;
    /// truncate(2)
    pub const TRUNCATE: usize = 76;
    /// faccessat(2)
    pub const FACCESSAT: usize = 269;
    /// faccessat2(2), Linux 5.8+
    pub const FACCESSAT2: usize = 439;
    /// mkdirat(2)
    pub const MKDIRAT: usize = 258;
    /// linkat(2)
    pub const LINKAT: usize = 265;
    /// symlinkat(2)
    pub const SYMLINKAT: usize = 266;
    /// fchmod(2)
    pub const FCHMOD: usize = 91;
    /// fchmodat(2)
    pub const FCHMODAT: usize = 268;
    /// fchmodat2(2), Linux 6.6+
    pub const FCHMODAT2: usize = 452;
    /// fchown(2)
    pub const FCHOWN: usize = 93;
    /// fchownat(2)
    pub const FCHOWNAT: usize = 260;
    /// utimensat(2)
    pub const UTIMENSAT: usize = 280;
    /// mknodat(2)
    pub const MKNODAT: usize = 259;
    /// statfs(2)
    pub const STATFS: usize = 137;
    /// fstatfs(2)
    pub const FSTATFS: usize = 138;
    /// sync(2)
    pub const SYNC: usize = 162;
    /// fsync(2)
    pub const FSYNC: usize = 74;
    /// fdatasync(2)
    pub const FDATASYNC: usize = 75;
    /// syncfs(2)
    pub const SYNCFS: usize = 306;
    /// flock(2)
    pub const FLOCK: usize = 73;
    /// epoll_create1(2)
    pub const EPOLL_CREATE1: usize = 291;
    /// epoll_ctl(2)
    pub const EPOLL_CTL: usize = 233;
    /// epoll_pwait(2)
    pub const EPOLL_PWAIT: usize = 281;
    /// eventfd2(2)
    pub const EVENTFD2: usize = 290;
    /// timerfd_create(2)
    pub const TIMERFD_CREATE: usize = 283;
    /// timerfd_settime(2)
    pub const TIMERFD_SETTIME: usize = 286;
    /// timerfd_gettime(2)
    pub const TIMERFD_GETTIME: usize = 287;
    /// signalfd4(2)
    pub const SIGNALFD4: usize = 289;
    /// inotify_init1(2)
    pub const INOTIFY_INIT1: usize = 294;
    /// inotify_add_watch(2)
    pub const INOTIFY_ADD_WATCH: usize = 254;
    /// inotify_rm_watch(2)
    pub const INOTIFY_RM_WATCH: usize = 255;
    /// pselect6(2)
    pub const PSELECT6: usize = 270;
    /// mremap(2)
    pub const MREMAP: usize = 25;
    /// msync(2)
    pub const MSYNC: usize = 26;
    /// mlock(2)
    pub const MLOCK: usize = 149;
    /// munlock(2)
    pub const MUNLOCK: usize = 150;
    /// mlockall(2)
    pub const MLOCKALL: usize = 151;
    /// munlockall(2)
    pub const MUNLOCKALL: usize = 152;
    /// mincore(2)
    pub const MINCORE: usize = 27;
    /// memfd_create(2)
    pub const MEMFD_CREATE: usize = 319;
    /// mq_open(2)
    pub const MQ_OPEN: usize = 240;
    /// mq_unlink(2)
    pub const MQ_UNLINK: usize = 241;
    /// mq_timedsend(2)
    pub const MQ_TIMEDSEND: usize = 242;
    /// mq_timedreceive(2)
    pub const MQ_TIMEDRECEIVE: usize = 243;
    /// mq_notify(2)
    pub const MQ_NOTIFY: usize = 244;
    /// mq_getsetattr(2)
    pub const MQ_GETSETATTR: usize = 245;
    /// shmget(2)
    pub const SHMGET: usize = 29;
    /// shmat(2)
    pub const SHMAT: usize = 30;
    /// shmctl(2)
    pub const SHMCTL: usize = 31;
    /// shmdt(2)
    pub const SHMDT: usize = 67;
    /// semget(2)
    pub const SEMGET: usize = 64;
    /// semop(2)
    pub const SEMOP: usize = 65;
    /// semctl(2)
    pub const SEMCTL: usize = 66;
    /// semtimedop(2)
    pub const SEMTIMEDOP: usize = 220;
    /// msgget(2)
    pub const MSGGET: usize = 68;
    /// msgsnd(2)
    pub const MSGSND: usize = 69;
    /// msgrcv(2)
    pub const MSGRCV: usize = 70;
    /// msgctl(2)
    pub const MSGCTL: usize = 71;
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
