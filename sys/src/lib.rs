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
    /// Executable (never combined with PROT_WRITE anywhere in libsteelc).
    pub const PROT_EXEC: usize = 4;
    /// Writes are visible to other mappers (fork-shared memory).
    pub const MAP_SHARED: usize = 0x01;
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
    /// Install guard markers: access faults, no VMA split (Linux 6.13+).
    pub const MADV_GUARD_INSTALL: usize = 102;
    /// Zero these pages in the child of every fork (Linux 4.14+): CSPRNG
    /// state pages carry it so a child never continues the parent's
    /// stream (SECURITY.md, Randomness).
    pub const MADV_WIPEONFORK: usize = 18;
}

pub use arch::{thread_ptr, trap};

/// futex(2) operations (private by default; the plain-numbered ops are
/// the process-shared forms for PTHREAD_PROCESS_SHARED objects).
pub mod futex {
    /// FUTEX_PRIVATE_FLAG.
    pub const PRIVATE: usize = 128;
    /// FUTEX_WAIT (0) | FUTEX_PRIVATE_FLAG (128)
    pub const WAIT_PRIVATE: usize = 128;
    /// FUTEX_WAKE (shared form, for process-shared words).
    pub const WAKE: usize = 1;
    /// FUTEX_WAKE | FUTEX_PRIVATE_FLAG
    pub const WAKE_PRIVATE: usize = 1 | 128;
    /// FUTEX_CMP_REQUEUE (4) | FUTEX_PRIVATE_FLAG
    pub const CMP_REQUEUE_PRIVATE: usize = 4 | 128;
    /// FUTEX_WAIT_BITSET (9) | FUTEX_PRIVATE_FLAG
    pub const WAIT_BITSET_PRIVATE: usize = 9 | 128;
    /// FUTEX_CLOCK_REALTIME: the bitset-wait timeout is absolute realtime
    /// (without it, absolute CLOCK_MONOTONIC).
    pub const CLOCK_REALTIME: usize = 256;
    /// Match-any bitset for FUTEX_WAIT_BITSET.
    pub const BITSET_ANY: usize = 0xffff_ffff;
    /// FUTEX_LOCK_PI (6) | FUTEX_PRIVATE_FLAG.
    pub const LOCK_PI_PRIVATE: usize = 6 | 128;
    /// FUTEX_UNLOCK_PI (7) | FUTEX_PRIVATE_FLAG.
    pub const UNLOCK_PI_PRIVATE: usize = 7 | 128;
    /// FUTEX_TRYLOCK_PI (8) | FUTEX_PRIVATE_FLAG.
    pub const TRYLOCK_PI_PRIVATE: usize = 8 | 128;
    /// Kernel-set in a robust/PI futex word: the owner died.
    pub const OWNER_DIED: u32 = 0x4000_0000;
    /// Kernel/user-set: waiters exist on a tid-valued futex word.
    pub const WAITERS: u32 = 0x8000_0000;
    /// The tid bits of a robust/PI futex word.
    pub const TID_MASK: u32 = 0x3fff_ffff;
}

/// futex(2) FUTEX_WAIT (shared): for words the KERNEL wakes — the
/// CHILD_CLEARTID join protocol wakes shared, so a private wait would
/// never match. Everything process-internal uses `futex_wait`.
pub fn futex_wait_shared(addr: &core::sync::atomic::AtomicU32, expected: u32) -> isize {
    // SAFETY: addr is a live, aligned u32; null timeout blocks indefinitely.
    unsafe {
        arch::syscall6(
            arch::nr::FUTEX,
            addr as *const _ as usize,
            0, // FUTEX_WAIT, shared
            expected as usize,
            0,
            0,
            0,
        )
    }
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
/// or -errno. `n` is clamped to i32::MAX: the kernel takes a signed count
/// and rejects negatives with EINVAL (waking nobody).
pub fn futex_wake(addr: &core::sync::atomic::AtomicU32, n: u32) -> isize {
    // SAFETY: addr is a live, aligned u32.
    unsafe {
        arch::syscall6(
            arch::nr::FUTEX,
            addr as *const _ as usize,
            futex::WAKE_PRIVATE,
            n.min(i32::MAX as u32) as usize,
            0,
            0,
            0,
        )
    }
}

/// futex(2) FUTEX_WAKE (shared): like `futex_wake` but reaches waiters in
/// other processes — for PTHREAD_PROCESS_SHARED mutexes/semaphores whose
/// word lives in shared memory.
pub fn futex_wake_shared(addr: &core::sync::atomic::AtomicU32, n: u32) -> isize {
    // SAFETY: addr is a live, aligned u32.
    unsafe {
        arch::syscall6(
            arch::nr::FUTEX,
            addr as *const _ as usize,
            futex::WAKE,
            n.min(i32::MAX as u32) as usize,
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

/// AT_FDCWD for openat(2): resolve relative paths against the CWD.
pub const AT_FDCWD: isize = -100;

/// Raw openat(2), flags O_RDONLY|O_CLOEXEC. Returns fd or -errno.
///
/// # Safety
/// `path` must be a NUL-terminated string.
pub unsafe fn open_ro(path: *const u8) -> isize {
    const O_CLOEXEC: usize = 0o2000000;
    unsafe {
        arch::syscall6(
            arch::nr::OPENAT,
            AT_FDCWD as usize,
            path as usize,
            O_CLOEXEC,
            0,
            0,
            0,
        )
    }
}

/// Raw pread64(2): read at an absolute offset without moving the file
/// position. Returns bytes read or -errno.
pub fn pread_buf(fd: isize, buf: &mut [u8], off: u64) -> isize {
    // SAFETY: the kernel writes at most `buf.len()` bytes into `buf`.
    unsafe {
        arch::syscall6(
            arch::nr::PREAD64,
            fd as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
            off as usize,
            0,
            0,
        )
    }
}

/// Raw read(2) into `buf`. Returns bytes read or -errno.
pub fn read(fd: isize, buf: &mut [u8]) -> isize {
    // SAFETY: the kernel writes at most `buf.len()` bytes into `buf`.
    unsafe {
        arch::syscall3(
            arch::nr::READ,
            fd as usize,
            buf.as_mut_ptr() as usize,
            buf.len(),
        )
    }
}

/// Raw close(2). Returns 0 or -errno.
pub fn close(fd: isize) -> isize {
    // SAFETY: closing a file descriptor has no memory effects.
    unsafe { arch::syscall3(arch::nr::CLOSE, fd as usize, 0, 0) }
}

/// Raw wait4(2) without rusage. Returns pid or -errno.
pub fn wait4(pid: isize, status: &mut i32, options: usize) -> isize {
    // SAFETY: the kernel writes one i32 into `status`.
    unsafe {
        arch::syscall6(
            arch::nr::WAIT4,
            pid as usize,
            status as *mut i32 as usize,
            options,
            0,
            0,
            0,
        )
    }
}

/// fork(2), spelled as clone(SIGCHLD) so it exists on every architecture.
/// Returns child pid in the parent, 0 in the child, or -errno. Callers that
/// hold allocator state use `steelc_rt::fork` (quiescence) instead.
pub fn fork_raw() -> isize {
    const SIGCHLD: usize = 17;
    // SAFETY: clone with a null stack duplicates the caller, fork semantics.
    unsafe { arch::syscall6(arch::nr::CLONE, SIGCHLD, 0, 0, 0, 0, 0) }
}

/// exit(2) for the current thread (the process exits with its last thread).
pub fn exit(code: i32) -> ! {
    // SAFETY: exit takes no pointers.
    unsafe { arch::syscall3(arch::nr::EXIT, code as usize, 0, 0) };
    trap() // unreachable
}

/// gettid(2).
pub fn gettid() -> u32 {
    // SAFETY: gettid takes no arguments.
    (unsafe { arch::syscall3(arch::nr::GETTID, 0, 0, 0) }) as u32
}

/// Raw nanosleep(2) for `ns` nanoseconds (no EINTR retry; callers that
/// need exact sleeps handle -EINTR themselves).
pub fn nanosleep(ns: u64) -> isize {
    let ts = [(ns / 1_000_000_000) as usize, (ns % 1_000_000_000) as usize];
    // SAFETY: ts is a valid timespec for the duration of the call.
    unsafe { arch::syscall3(arch::nr::NANOSLEEP, ts.as_ptr() as usize, 0, 0) }
}

/// Raw prlimit64(2) on the calling process. `new` as (soft, hard), `old`
/// receives the previous limit when non-null. Returns 0 or -errno.
pub fn prlimit64(resource: usize, new: Option<&[u64; 2]>, old: Option<&mut [u64; 2]>) -> isize {
    let newp = new.map_or(0, |r| r as *const _ as usize);
    let oldp = old.map_or(0, |r| r as *mut _ as usize);
    // SAFETY: pointers are valid rlimit64 structs or null.
    unsafe { arch::syscall6(arch::nr::PRLIMIT64, 0, resource, newp, oldp, 0, 0) }
}

/// RLIMIT_NPROC: max processes for the real user id.
pub const RLIMIT_NPROC: usize = 6;

/// Replace (or with 0: disarm) the kernel's CHILD_CLEARTID address for
/// the calling thread. A detached thread MUST disarm it before unmapping
/// its own stack: the kernel's exit-time write would otherwise land in
/// whatever mapping reuses that address.
pub fn set_tid_address(addr: usize) -> isize {
    // SAFETY: the kernel only stores the address; 0 disarms.
    unsafe { arch::syscall3(arch::nr::SET_TID_ADDRESS, addr, 0, 0) }
}

/// tgkill(2) SIGABRT to the calling thread (abort's raise). If a
/// handler catches and returns, the caller must still not continue.
pub fn raise_sigabrt() {
    let pid = getpid() as usize;
    // SAFETY: no pointers.
    let tid = unsafe { arch::syscall3(arch::nr::GETTID, 0, 0, 0) } as usize;
    // SAFETY: no pointers; signal 6 = SIGABRT.
    unsafe { arch::syscall3(arch::nr::TGKILL, pid, tid, 6) };
}

/// unlink(2) via unlinkat(AT_FDCWD). Returns 0 or -errno.
///
/// # Safety
/// `path` is NUL-terminated.
pub unsafe fn unlink(path: *const u8) -> isize {
    const AT_FDCWD: usize = (-100isize) as usize;
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::UNLINKAT, AT_FDCWD, path as usize, 0) }
}

/// fstatat(2)/newfstatat: the modern stat family primitive.
///
/// # Safety
/// `path` NUL-terminated (or empty with AT_EMPTY_PATH); `buf` is a
/// kernel `struct stat` (128+ bytes, arch layout == musl layout).
pub unsafe fn fstatat(fd: i32, path: *const u8, buf: *mut u8, flags: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::NEWFSTATAT,
            fd as usize,
            path as usize,
            buf as usize,
            flags as usize,
            0,
            0,
        )
    }
}

/// dup3(2).
pub fn dup3(old: i32, new: i32, flags: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::DUP3, old as usize, new as usize, flags as usize) }
}

/// fcntl(2) raw.
pub fn fcntl(fd: i32, cmd: i32, arg: usize) -> isize {
    // SAFETY: arg interpretation is the kernel's per cmd; caller contract.
    unsafe { arch::syscall3(arch::nr::FCNTL, fd as usize, cmd as usize, arg) }
}

/// ppoll(2) without sigmask (poll(2) semantics; NULL ts = infinite).
///
/// # Safety
/// `fds` valid for `n` pollfd entries; `ts` NULL or a valid timespec.
pub unsafe fn ppoll(fds: *mut u8, n: usize, ts: *const u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall6(arch::nr::PPOLL, fds as usize, n, ts as usize, 0, 8, 0) }
}

/// ppoll(2) with a signal mask (sigsetsize 8; NULL mask = plain poll
/// semantics, NULL ts = infinite).
///
/// # Safety
/// `fds` valid for `n` pollfd entries; `ts` NULL or a valid timespec
/// the kernel may write back; `sigs` NULL or an 8-byte sigset.
pub unsafe fn ppoll_mask(fds: *mut u8, n: usize, ts: *mut u8, sigs: *const u64) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::PPOLL,
            fds as usize,
            n,
            ts as usize,
            sigs as usize,
            8,
            0,
        )
    }
}

/// renameat2(2) with AT_FDCWD on both sides.
///
/// # Safety
/// Both paths NUL-terminated.
pub unsafe fn rename(old: *const u8, new: *const u8) -> isize {
    const AT_FDCWD: usize = (-100isize) as usize;
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::RENAMEAT2,
            AT_FDCWD,
            old as usize,
            AT_FDCWD,
            new as usize,
            0,
            0,
        )
    }
}

/// execve(2). Returns only on failure (-errno).
///
/// # Safety
/// C contract of execve.
pub unsafe fn execve(path: *const u8, argv: *const *const u8, envp: *const *const u8) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall3(
            arch::nr::EXECVE,
            path as usize,
            argv as usize,
            envp as usize,
        )
    }
}

/// chdir(2).
///
/// # Safety
/// `path` NUL-terminated.
pub unsafe fn chdir(path: *const u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::CHDIR, path as usize, 0, 0) }
}

/// fchdir(2).
pub fn fchdir(fd: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::FCHDIR, fd as usize, 0, 0) }
}

/// chroot(2).
///
/// # Safety
/// `path` NUL-terminated.
pub unsafe fn chroot(path: *const u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::CHROOT, path as usize, 0, 0) }
}

/// getcwd(2).
///
/// # Safety
/// `buf` valid for `n` bytes.
pub unsafe fn getcwd(buf: *mut u8, n: usize) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::GETCWD, buf as usize, n, 0) }
}

/// socket(2).
pub fn socket(domain: i32, ty: i32, proto: i32) -> isize {
    // SAFETY: no pointers.
    unsafe {
        arch::syscall3(
            arch::nr::SOCKET,
            domain as usize,
            ty as usize,
            proto as usize,
        )
    }
}

/// bind(2).
///
/// # Safety
/// `addr` valid for `len` bytes.
pub unsafe fn bind(fd: i32, addr: *const u8, len: usize) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::BIND, fd as usize, addr as usize, len) }
}

/// listen(2).
pub fn listen(fd: i32, backlog: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::LISTEN, fd as usize, backlog as usize, 0) }
}

/// sendto(2).
///
/// # Safety
/// `buf` valid for `len`; `addr` NULL or valid for `alen`.
pub unsafe fn sendto(
    fd: i32,
    buf: *const u8,
    len: usize,
    flags: i32,
    addr: *const u8,
    alen: usize,
) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::SENDTO,
            fd as usize,
            buf as usize,
            len,
            flags as usize,
            addr as usize,
            alen,
        )
    }
}

/// Netlink socket constants and the NETLINK_ROUTE socket helper used by
/// the interface enumeration in steelc-net (getifaddrs/if_nameindex).
pub mod netlink {
    /// AF_NETLINK.
    pub const AF_NETLINK: i32 = 16;
    /// NETLINK_ROUTE protocol (rtnetlink).
    pub const NETLINK_ROUTE: i32 = 0;
    /// SOCK_RAW.
    pub const SOCK_RAW: i32 = 3;
    /// SOCK_CLOEXEC.
    pub const SOCK_CLOEXEC: i32 = 0x80000;
    /// MSG_DONTWAIT: dump replies are queued synchronously; a blocking
    /// read on a misbehaving socket would hang forever (musl's choice).
    pub const MSG_DONTWAIT: i32 = 0x40;
    /// MSG_PEEK.
    pub const MSG_PEEK: i32 = 2;
    /// MSG_TRUNC: return the real datagram length even when the buffer
    /// is smaller (sizing probe).
    pub const MSG_TRUNC: i32 = 0x20;

    /// Open a NETLINK_ROUTE socket, bound with nl_pid 0 (the kernel
    /// assigns the port id) and no multicast groups. Returns the fd or
    /// -errno.
    pub fn route_socket() -> isize {
        let fd = super::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE);
        if fd < 0 {
            return fd;
        }
        // struct sockaddr_nl: nl_family u16, pad u16, nl_pid u32,
        // nl_groups u32 — 12 bytes, all but the family zero.
        let mut snl = [0u8; 12];
        snl[0..2].copy_from_slice(&(AF_NETLINK as u16).to_ne_bytes());
        // SAFETY: snl is a valid sockaddr_nl of 12 bytes.
        let r = unsafe { super::bind(fd as i32, snl.as_ptr(), snl.len()) };
        if r < 0 {
            super::close(fd);
            return r;
        }
        fd
    }
}

/// rt_sigaction(2); sigsetsize fixed at 8 (Linux sigset).
///
/// # Safety
/// `act`/`old` NULL or valid kernel sigaction structs.
pub unsafe fn rt_sigaction(sig: i32, act: *const u8, old: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::RT_SIGACTION,
            sig as usize,
            act as usize,
            old as usize,
            8,
            0,
            0,
        )
    }
}

/// rt_sigprocmask(2); sigsetsize 8.
///
/// # Safety
/// `set`/`old` NULL or valid 8-byte sigsets.
pub unsafe fn rt_sigprocmask(how: i32, set: *const u64, old: *mut u64) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::RT_SIGPROCMASK,
            how as usize,
            set as usize,
            old as usize,
            8,
            0,
            0,
        )
    }
}

/// rt_sigsuspend(2); sigsetsize 8.
///
/// # Safety
/// `mask` is a valid 8-byte sigset.
pub unsafe fn rt_sigsuspend(mask: *const u64) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::RT_SIGSUSPEND, mask as usize, 8, 0) }
}

/// getdents64(2).
///
/// # Safety
/// `buf` valid for `n` writable bytes.
pub unsafe fn getdents64(fd: i32, buf: *mut u8, n: usize) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::GETDENTS64, fd as usize, buf as usize, n) }
}

/// umask(2).
pub fn umask(mask: u32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::UMASK, mask as usize, 0, 0) }
}

/// gettimeofday(2).
///
/// # Safety
/// `tv` NULL or valid timeval; tz ignored (NULL).
pub unsafe fn gettimeofday(tv: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::GETTIMEOFDAY, tv as usize, 0, 0) }
}

/// settimeofday(2).
///
/// # Safety
/// `tv` NULL or valid timeval.
pub unsafe fn settimeofday(tv: *const u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::SETTIMEOFDAY, tv as usize, 0, 0) }
}

/// times(2).
///
/// # Safety
/// `buf` NULL or a valid struct tms.
pub unsafe fn times(buf: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::TIMES, buf as usize, 0, 0) }
}

/// ioctl(2) raw.
///
/// # Safety
/// `arg` per the request's contract.
pub unsafe fn ioctl(fd: i32, req: usize, arg: usize) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::IOCTL, fd as usize, req, arg) }
}

/// readlinkat(2) with AT_FDCWD.
///
/// # Safety
/// `path` NUL-terminated; `buf` valid for `n` bytes.
pub unsafe fn readlink(path: *const u8, buf: *mut u8, n: usize) -> isize {
    const AT_FDCWD: usize = (-100isize) as usize;
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::READLINKAT,
            AT_FDCWD,
            path as usize,
            buf as usize,
            n,
            0,
            0,
        )
    }
}

/// Identity getters (never fail).
pub fn getuid() -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::GETUID, 0, 0, 0) }
}
/// geteuid(2).
pub fn geteuid() -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::GETEUID, 0, 0, 0) }
}
/// getgid(2).
pub fn getgid() -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::GETGID, 0, 0, 0) }
}
/// getegid(2).
pub fn getegid() -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::GETEGID, 0, 0, 0) }
}
/// getppid(2).
pub fn getppid() -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::GETPPID, 0, 0, 0) }
}
/// setuid(2).
pub fn setuid(uid: u32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::SETUID, uid as usize, 0, 0) }
}
/// setgid(2).
pub fn setgid(gid: u32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::SETGID, gid as usize, 0, 0) }
}
/// seteuid via setresuid(-1, euid, -1) (musl).
pub fn seteuid(euid: u32) -> isize {
    let m1 = usize::MAX;
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::SETRESUID, m1, euid as usize, m1) }
}
/// setegid via setresgid(-1, egid, -1) (musl).
pub fn setegid(egid: u32) -> isize {
    let m1 = usize::MAX;
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::SETRESGID, m1, egid as usize, m1) }
}

/// sched_getaffinity(2): CPU count helper; returns the kernel mask size
/// result or -errno.
///
/// # Safety
/// `mask` valid for `size` bytes.
pub unsafe fn sched_getaffinity(pid: i32, size: usize, mask: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall3(
            arch::nr::SCHED_GETAFFINITY,
            pid as usize,
            size,
            mask as usize,
        )
    }
}

/// tgkill(2) to the calling thread (raise). Returns 0 or -errno.
pub fn tgkill_self(sig: i32) -> isize {
    let pid = getpid();
    let tid = gettid();
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::TGKILL, pid as usize, tid as usize, sig as usize) }
}

/// connect(2).
///
/// # Safety
/// `addr` valid for `len` bytes.
pub unsafe fn connect(fd: i32, addr: *const u8, len: usize) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::CONNECT, fd as usize, addr as usize, len) }
}

/// accept4(2) (flags 0 == accept).
///
/// # Safety
/// `addr`/`alen` NULL or valid (alen is in/out).
pub unsafe fn accept4(fd: i32, addr: *mut u8, alen: *mut u32, flags: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::ACCEPT4,
            fd as usize,
            addr as usize,
            alen as usize,
            flags as usize,
            0,
            0,
        )
    }
}

/// recvfrom(2).
///
/// # Safety
/// `buf` valid for `len`; `addr`/`alen` NULL or valid.
pub unsafe fn recvfrom(
    fd: i32,
    buf: *mut u8,
    len: usize,
    flags: i32,
    addr: *mut u8,
    alen: *mut u32,
) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::RECVFROM,
            fd as usize,
            buf as usize,
            len,
            flags as usize,
            addr as usize,
            alen as usize,
        )
    }
}

/// sendmsg(2)/recvmsg(2)/sendmmsg(2)/recvmmsg(2): raw passthrough.
///
/// # Safety
/// `msg` is a valid msghdr (mmsghdr array for the mm variants).
pub unsafe fn sendmsg(fd: i32, msg: *const u8, flags: i32) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::SENDMSG, fd as usize, msg as usize, flags as usize) }
}

/// recvmsg(2).
///
/// # Safety
/// As sendmsg.
pub unsafe fn recvmsg(fd: i32, msg: *mut u8, flags: i32) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::RECVMSG, fd as usize, msg as usize, flags as usize) }
}

/// sendmmsg(2).
///
/// # Safety
/// `msgs` valid for `n` mmsghdr entries.
pub unsafe fn sendmmsg(fd: i32, msgs: *mut u8, n: u32, flags: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::SENDMMSG,
            fd as usize,
            msgs as usize,
            n as usize,
            flags as usize,
            0,
            0,
        )
    }
}

/// recvmmsg(2) (timeout NULL or a valid timespec).
///
/// # Safety
/// `msgs` valid for `n` mmsghdr entries.
pub unsafe fn recvmmsg(fd: i32, msgs: *mut u8, n: u32, flags: i32, timeout: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::RECVMMSG,
            fd as usize,
            msgs as usize,
            n as usize,
            flags as usize,
            timeout as usize,
            0,
        )
    }
}

/// setsockopt(2).
///
/// # Safety
/// `val` valid for `len`.
pub unsafe fn setsockopt(fd: i32, level: i32, opt: i32, val: *const u8, len: u32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::SETSOCKOPT,
            fd as usize,
            level as usize,
            opt as usize,
            val as usize,
            len as usize,
            0,
        )
    }
}

/// getsockopt(2).
///
/// # Safety
/// `val`/`len` valid (len in/out).
pub unsafe fn getsockopt(fd: i32, level: i32, opt: i32, val: *mut u8, len: *mut u32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::GETSOCKOPT,
            fd as usize,
            level as usize,
            opt as usize,
            val as usize,
            len as usize,
            0,
        )
    }
}

/// shutdown(2).
pub fn shutdown(fd: i32, how: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::SHUTDOWN, fd as usize, how as usize, 0) }
}

/// getsockname(2).
///
/// # Safety
/// `addr`/`alen` valid (alen in/out).
pub unsafe fn getsockname(fd: i32, addr: *mut u8, alen: *mut u32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall3(
            arch::nr::GETSOCKNAME,
            fd as usize,
            addr as usize,
            alen as usize,
        )
    }
}

/// getpeername(2).
///
/// # Safety
/// As getsockname.
pub unsafe fn getpeername(fd: i32, addr: *mut u8, alen: *mut u32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall3(
            arch::nr::GETPEERNAME,
            fd as usize,
            addr as usize,
            alen as usize,
        )
    }
}

/// socketpair(2).
///
/// # Safety
/// `fds` valid for two i32s.
pub unsafe fn socketpair(domain: i32, ty: i32, proto: i32, fds: *mut i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::SOCKETPAIR,
            domain as usize,
            ty as usize,
            proto as usize,
            fds as usize,
            0,
            0,
        )
    }
}

/// getpid(2).
pub fn getpid() -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::GETPID, 0, 0, 0) }
}

/// exit_group(2): terminate every thread in the process.
pub fn exit_group(code: i32) -> ! {
    // SAFETY: exit_group takes no pointers.
    unsafe { arch::syscall3(arch::nr::EXIT_GROUP, code as usize, 0, 0) };
    trap() // unreachable
}

/// Raw write(2). Returns bytes written or -errno.
pub fn write(fd: isize, buf: &[u8]) -> isize {
    // SAFETY: the kernel reads at most `buf.len()` bytes from `buf`.
    unsafe {
        arch::syscall3(
            arch::nr::WRITE,
            fd as usize,
            buf.as_ptr() as usize,
            buf.len(),
        )
    }
}

/// rseq(2) registration signature (matches glibc/musl's choice so debug
/// tooling recognizes it).
pub const RSEQ_SIG: usize = 0x53053053;

/// Register a restartable-sequences area for the current thread; 32 bytes,
/// 32-aligned. Best-effort: -EBUSY (already registered, e.g. by a host
/// libc) and -ENOSYS are expected and fine.
///
/// # Safety
/// `area` must stay valid and 32-byte aligned for the thread's lifetime.
pub unsafe fn rseq_register(area: *mut u8, len: u32) -> isize {
    // SAFETY: caller guarantees the area's validity and alignment.
    unsafe {
        arch::syscall6(
            arch::nr::RSEQ,
            area as usize,
            len as usize,
            0,
            RSEQ_SIG,
            0,
            0,
        )
    }
}

/// Unregister the thread's rseq area (RSEQ_FLAG_UNREGISTER). A thread
/// that unmaps its own TCB MUST do this first: the kernel touches the
/// registered area on every return-to-user, and a fault there is a
/// forced SIGSEGV.
///
/// # Safety
/// `area`/`len` must match the registration.
pub unsafe fn rseq_unregister(area: *mut u8, len: u32) -> isize {
    // SAFETY: caller passes the registered area.
    unsafe {
        arch::syscall6(
            arch::nr::RSEQ,
            area as usize,
            len as usize,
            1, // RSEQ_FLAG_UNREGISTER
            RSEQ_SIG,
            0,
            0,
        )
    }
}

/// CLOCK_REALTIME id.
pub const CLOCK_REALTIME: usize = 0;
/// CLOCK_MONOTONIC id.
pub const CLOCK_MONOTONIC: usize = 1;

/// clock_gettime(2) into a caller-provided timespec. Returns 0 or -errno.
///
/// # Safety
/// `ts` points at timespec storage (two words).
pub unsafe fn clock_gettime(clock: usize, ts: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::CLOCK_GETTIME, clock, ts as usize, 0) }
}

/// nanosleep(2) with the full C contract: on -EINTR the kernel wrote the
/// remaining time into `rem` (when non-null). Returns 0 or -errno.
///
/// # Safety
/// `req` is a valid timespec; `rem` is null or timespec storage.
pub unsafe fn nanosleep_ts(req: *const u8, rem: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::NANOSLEEP, req as usize, rem as usize, 0) }
}

/// clock_gettime(2); returns nanoseconds since the clock's epoch, or a
/// negative errno.
pub fn clock_gettime_ns(clock: usize) -> i64 {
    let mut ts = [0usize; 2];
    // SAFETY: the kernel writes one timespec.
    let r = unsafe { arch::syscall3(arch::nr::CLOCK_GETTIME, clock, ts.as_mut_ptr() as usize, 0) };
    if r < 0 {
        return r as i64;
    }
    ts[0] as i64 * 1_000_000_000 + ts[1] as i64
}

/// futex(2) FUTEX_WAIT_BITSET_PRIVATE with an ABSOLUTE timeout in
/// nanoseconds on CLOCK_REALTIME (realtime = true) or CLOCK_MONOTONIC.
/// Returns 0 or -errno (-ETIMEDOUT, -EAGAIN when the value changed).
pub fn futex_wait_abstime(
    addr: &core::sync::atomic::AtomicU32,
    expected: u32,
    abs_ns: i64,
    realtime: bool,
) -> isize {
    futex_wait_abstime_op(addr, expected, abs_ns, realtime, true)
}

/// `futex_wait_abstime` without FUTEX_PRIVATE_FLAG: for
/// PTHREAD_PROCESS_SHARED words, where the waker may be another process.
pub fn futex_wait_abstime_shared(
    addr: &core::sync::atomic::AtomicU32,
    expected: u32,
    abs_ns: i64,
    realtime: bool,
) -> isize {
    futex_wait_abstime_op(addr, expected, abs_ns, realtime, false)
}

fn futex_wait_abstime_op(
    addr: &core::sync::atomic::AtomicU32,
    expected: u32,
    abs_ns: i64,
    realtime: bool,
    private: bool,
) -> isize {
    let ts = [
        (abs_ns / 1_000_000_000) as usize,
        (abs_ns % 1_000_000_000) as usize,
    ];
    let mut op = if private {
        futex::WAIT_BITSET_PRIVATE
    } else {
        futex::WAIT_BITSET_PRIVATE & !futex::PRIVATE
    };
    if realtime {
        op |= futex::CLOCK_REALTIME;
    }
    // SAFETY: addr is a live, aligned u32; ts lives across the call.
    unsafe {
        arch::syscall6(
            arch::nr::FUTEX,
            addr as *const _ as usize,
            op,
            expected as usize,
            ts.as_ptr() as usize,
            0,
            futex::BITSET_ANY,
        )
    }
}

/// futex(2) FUTEX_CMP_REQUEUE_PRIVATE: wake `wake` waiters of `addr`,
/// requeue up to `requeue` more onto `addr2`, all only when `*addr` still
/// equals `expected`. Returns woken+requeued or -errno (-EAGAIN on a
/// value mismatch).
pub fn futex_requeue(
    addr: &core::sync::atomic::AtomicU32,
    wake: u32,
    requeue: u32,
    addr2: &core::sync::atomic::AtomicU32,
    expected: u32,
) -> isize {
    // SAFETY: both words are live, aligned u32s.
    unsafe {
        arch::syscall6(
            arch::nr::FUTEX,
            addr as *const _ as usize,
            futex::CMP_REQUEUE_PRIVATE,
            // Both counts are signed kernel-side; negatives mean EINVAL.
            wake.min(i32::MAX as u32) as usize,
            requeue.min(i32::MAX as u32) as usize,
            addr2 as *const _ as usize,
            expected as usize,
        )
    }
}

/// set_robust_list(2): hand the kernel this thread's robust-mutex list
/// head (3 words: list, futex_offset, list_op_pending). On thread death
/// the kernel walks it, sets OWNER_DIED in each held futex word and wakes
/// one waiter.
///
/// # Safety
/// `head` must stay valid for the thread's lifetime.
pub unsafe fn set_robust_list(head: *mut usize) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::SET_ROBUST_LIST, head as usize, 3 * 8, 0) }
}

/// futex(2) FUTEX_LOCK_PI: kernel-arbitrated priority-inheriting lock,
/// optionally bounded by an absolute CLOCK_REALTIME deadline in ns.
/// `shared` drops FUTEX_PRIVATE_FLAG for PTHREAD_PROCESS_SHARED words.
/// Returns 0 (word now holds our tid, possibly with flag bits) or -errno.
pub fn futex_lock_pi(
    addr: &core::sync::atomic::AtomicU32,
    abs_ns: Option<i64>,
    shared: bool,
) -> isize {
    let ts = abs_ns.map(|ns| [(ns / 1_000_000_000) as usize, (ns % 1_000_000_000) as usize]);
    let op = futex::LOCK_PI_PRIVATE & !if shared { futex::PRIVATE } else { 0 };
    // SAFETY: addr is a live, aligned u32; ts (when given) outlives the call.
    unsafe {
        arch::syscall6(
            arch::nr::FUTEX,
            addr as *const _ as usize,
            op,
            0,
            ts.as_ref().map_or(0, |t| t.as_ptr() as usize),
            0,
            0,
        )
    }
}

/// futex(2) FUTEX_TRYLOCK_PI: like lock_pi but never blocks (-EAGAIN when
/// held). Handles owner-died handoff, unlike a bare CAS.
pub fn futex_trylock_pi(addr: &core::sync::atomic::AtomicU32, shared: bool) -> isize {
    let op = futex::TRYLOCK_PI_PRIVATE & !if shared { futex::PRIVATE } else { 0 };
    // SAFETY: addr is a live, aligned u32.
    unsafe { arch::syscall6(arch::nr::FUTEX, addr as *const _ as usize, op, 0, 0, 0, 0) }
}

/// futex(2) FUTEX_UNLOCK_PI: release a PI lock the fast path could not
/// (waiters present). Returns 0 or -errno.
pub fn futex_unlock_pi(addr: &core::sync::atomic::AtomicU32, shared: bool) -> isize {
    let op = futex::UNLOCK_PI_PRIVATE & !if shared { futex::PRIVATE } else { 0 };
    // SAFETY: addr is a live, aligned u32.
    unsafe { arch::syscall6(arch::nr::FUTEX, addr as *const _ as usize, op, 0, 0, 0, 0) }
}

/// kill(2). Returns 0 or -errno.
pub fn kill(pid: i32, sig: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall2(arch::nr::KILL, pid as isize as usize, sig as usize) }
}

/// setpgid(2).
pub fn setpgid(pid: i32, pgid: i32) -> isize {
    // SAFETY: no pointers.
    unsafe {
        arch::syscall2(
            arch::nr::SETPGID,
            pid as isize as usize,
            pgid as isize as usize,
        )
    }
}

/// getpgid(2).
pub fn getpgid(pid: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall2(arch::nr::GETPGID, pid as isize as usize, 0) }
}

/// setsid(2).
pub fn setsid() -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall2(arch::nr::SETSID, 0, 0) }
}

/// getsid(2).
pub fn getsid(pid: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall2(arch::nr::GETSID, pid as isize as usize, 0) }
}

/// getgroups(2).
///
/// # Safety
/// `list` valid for `count` gid_t (u32) entries (ignored when count 0).
pub unsafe fn getgroups(count: i32, list: *mut u32) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall2(arch::nr::GETGROUPS, count as usize, list as usize) }
}

/// setgroups(2).
///
/// # Safety
/// `list` valid for `count` gid_t entries.
pub unsafe fn setgroups(count: usize, list: *const u32) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall2(arch::nr::SETGROUPS, count, list as usize) }
}

/// uname(2). The kernel writes a struct new_utsname (6 x 65 bytes).
///
/// # Safety
/// `buf` valid for 390 writable bytes.
pub unsafe fn uname(buf: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall2(arch::nr::UNAME, buf as usize, 0) }
}

/// rt_sigpending(2); sigsetsize 8.
///
/// # Safety
/// `set` valid for 8 writable bytes.
pub unsafe fn rt_sigpending(set: *mut u64) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall2(arch::nr::RT_SIGPENDING, set as usize, 8) }
}

/// rt_sigtimedwait(2); sigsetsize 8. `si` NULL or a 128-byte siginfo_t;
/// `ts` NULL (block) or a valid timespec. Returns signo or -errno.
///
/// # Safety
/// Caller contract above.
pub unsafe fn rt_sigtimedwait(mask: *const u64, si: *mut u8, ts: *const u8) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::RT_SIGTIMEDWAIT,
            mask as usize,
            si as usize,
            ts as usize,
            8,
            0,
            0,
        )
    }
}

/// rt_sigqueueinfo(2).
///
/// # Safety
/// `si` is a valid 128-byte siginfo_t with si_code <= 0 (kernel rule for
/// user-originated queueing).
pub unsafe fn rt_sigqueueinfo(pid: i32, sig: i32, si: *const u8) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall3(
            arch::nr::RT_SIGQUEUEINFO,
            pid as isize as usize,
            sig as usize,
            si as usize,
        )
    }
}

/// sigaltstack(2).
///
/// # Safety
/// `ss`/`old` NULL or valid stack_t.
pub unsafe fn sigaltstack(ss: *const u8, old: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall2(arch::nr::SIGALTSTACK, ss as usize, old as usize) }
}

/// getitimer(2).
///
/// # Safety
/// `old` a valid struct itimerval (4 longs on 64-bit).
pub unsafe fn getitimer(which: i32, old: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall2(arch::nr::GETITIMER, which as usize, old as usize) }
}

/// setitimer(2).
///
/// # Safety
/// `new` a valid struct itimerval; `old` NULL or one.
pub unsafe fn setitimer(which: i32, new: *const u8, old: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall3(
            arch::nr::SETITIMER,
            which as usize,
            new as usize,
            old as usize,
        )
    }
}

/// getpriority(2): raw kernel value (40 - unice), caller rebias.
pub fn getpriority(which: i32, who: u32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall2(arch::nr::GETPRIORITY, which as usize, who as usize) }
}

/// setpriority(2).
pub fn setpriority(which: i32, who: u32, prio: i32) -> isize {
    // SAFETY: no pointers.
    unsafe {
        arch::syscall3(
            arch::nr::SETPRIORITY,
            which as usize,
            who as usize,
            prio as isize as usize,
        )
    }
}

/// getrusage(2) (64-bit arches: kernel layout == musl layout).
///
/// # Safety
/// `buf` a valid struct rusage (144 bytes).
pub unsafe fn getrusage(who: i32, buf: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall2(arch::nr::GETRUSAGE, who as isize as usize, buf as usize) }
}

/// waitid(2); rusage argument NULL.
///
/// # Safety
/// `info` NULL or a 128-byte siginfo_t.
pub unsafe fn waitid(idtype: i32, id: u32, info: *mut u8, options: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::WAITID,
            idtype as usize,
            id as usize,
            info as usize,
            options as usize,
            0,
            0,
        )
    }
}

/// wait4(2) with rusage.
///
/// # Safety
/// `status` NULL or valid int; `rusage` NULL or a valid struct rusage.
pub unsafe fn wait4_rusage(pid: isize, status: *mut i32, options: usize, rusage: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::WAIT4,
            pid as usize,
            status as usize,
            options,
            rusage as usize,
            0,
            0,
        )
    }
}

/// execveat(2). Returns only on failure (-errno).
///
/// # Safety
/// C contract of execveat.
pub unsafe fn execveat(
    fd: i32,
    path: *const u8,
    argv: *const *const u8,
    envp: *const *const u8,
    flags: i32,
) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::EXECVEAT,
            fd as isize as usize,
            path as usize,
            argv as usize,
            envp as usize,
            flags as usize,
            0,
        )
    }
}

/// dup(2).
pub fn dup(fd: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall2(arch::nr::DUP, fd as usize, 0) }
}

/// clock_nanosleep(2). Returns 0 or -errno (-EINTR with `rem` updated for
/// relative sleeps).
///
/// # Safety
/// `req` a valid timespec; `rem` NULL or timespec storage.
pub unsafe fn clock_nanosleep(clock: i32, flags: i32, req: *const u8, rem: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::CLOCK_NANOSLEEP,
            clock as usize,
            flags as usize,
            req as usize,
            rem as usize,
            0,
            0,
        )
    }
}

/// An iovec as writev/readv want it.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct IoVec {
    /// Start of the segment.
    pub base: *const u8,
    /// Length of the segment.
    pub len: usize,
}

/// writev(2). Returns bytes written or -errno.
///
/// # Safety
/// Every iovec must describe readable memory of its length.
pub unsafe fn writev(fd: i32, iov: &[IoVec]) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall3(
            arch::nr::WRITEV,
            fd as usize,
            iov.as_ptr() as usize,
            iov.len(),
        )
    }
}

/// readv(2). Returns bytes read or -errno.
///
/// # Safety
/// Every iovec must describe writable memory of its length.
pub unsafe fn readv(fd: i32, iov: &[IoVec]) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall3(
            arch::nr::READV,
            fd as usize,
            iov.as_ptr() as usize,
            iov.len(),
        )
    }
}

/// TIOCGWINSZ probe: true when `fd` is a terminal (the musl trick — a
/// winsize ioctl succeeds only on ttys and writes nothing secret).
pub fn is_tty(fd: i32) -> bool {
    let mut wsz = [0u16; 4];
    // SAFETY: TIOCGWINSZ (0x5413 on all our arches) writes 8 bytes.
    unsafe {
        arch::syscall3(
            arch::nr::IOCTL,
            fd as usize,
            0x5413,
            wsz.as_mut_ptr() as usize,
        ) == 0
    }
}

/// pipe2(2) with O_CLOEXEC; extra_flags may add O_NONBLOCK (0o4000).
/// Returns (read_fd, write_fd) or the -errno of the call.
pub fn pipe2(extra_flags: usize) -> Result<(i32, i32), isize> {
    let mut fds = [0i32; 2];
    // SAFETY: the kernel fills two ints.
    let r = unsafe {
        arch::syscall3(
            arch::nr::PIPE2,
            fds.as_mut_ptr() as usize,
            0o2000000 | extra_flags,
            0,
        )
    };
    if r == 0 {
        Ok((fds[0], fds[1]))
    } else {
        Err(r)
    }
}

/// pipe2(2) with caller-controlled flags (no implied O_CLOEXEC):
/// POSIX pipe() needs inheritable fds. Returns 0 or -errno.
///
/// # Safety
/// `fds` valid for two i32s.
pub unsafe fn pipe2_raw(fds: *mut i32, flags: usize) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::PIPE2, fds as usize, flags, 0) }
}

/// lseek(2). whence: 0 SET, 1 CUR, 2 END. Returns offset or -errno.
pub fn lseek(fd: i32, off: i64, whence: i32) -> i64 {
    // SAFETY: pure fd operation.
    unsafe { arch::syscall3(arch::nr::LSEEK, fd as usize, off as usize, whence as usize) as i64 }
}

/// openat(2) at AT_FDCWD with explicit flags and create mode. Returns fd
/// or -errno.
///
/// # Safety
/// `path` is NUL-terminated.
pub unsafe fn open_at(path: *const u8, flags: usize, mode: usize) -> i32 {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::OPENAT,
            -100isize as usize,
            path as usize,
            flags,
            mode,
            0,
            0,
        ) as i32
    }
}

// ---------------------------------------------------------------------------
// Filesystem / fd / event breadth (modern-first: *at syscalls are the
// primitive on every arch; the classic names are layered above in cabi).
// All raw: negative return = -errno, translation happens above.
// ---------------------------------------------------------------------------

/// openat(2) with an explicit directory fd. Returns fd or -errno.
///
/// # Safety
/// `path` NUL-terminated.
pub unsafe fn openat(dirfd: i32, path: *const u8, flags: usize, mode: usize) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::OPENAT,
            dirfd as isize as usize,
            path as usize,
            flags,
            mode,
            0,
            0,
        )
    }
}

/// pread64(2). Returns bytes read or -errno.
///
/// # Safety
/// `buf` valid for `n` writable bytes.
pub unsafe fn pread(fd: i32, buf: *mut u8, n: usize, off: i64) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::PREAD64,
            fd as usize,
            buf as usize,
            n,
            off as usize,
            0,
            0,
        )
    }
}

/// pwrite64(2). Returns bytes written or -errno.
///
/// # Safety
/// `buf` valid for `n` readable bytes.
pub unsafe fn pwrite(fd: i32, buf: *const u8, n: usize, off: i64) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::PWRITE64,
            fd as usize,
            buf as usize,
            n,
            off as usize,
            0,
            0,
        )
    }
}

/// preadv(2)/pwritev(2)/preadv2(2)/pwritev2(2): the positional vector
/// I/O family. The kernel takes the offset split in two registers
/// (low, high) on every arch, musl's convention.
///
/// # Safety
/// Every iovec must describe memory of its stated length (writable for
/// the read forms).
pub unsafe fn preadv(fd: i32, iov: *const IoVec, cnt: usize, off: i64) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::PREADV,
            fd as usize,
            iov as usize,
            cnt,
            off as usize & 0xffff_ffff,
            (off as u64 >> 32) as usize,
            0,
        )
    }
}

/// pwritev(2).
///
/// # Safety
/// As preadv (readable segments).
pub unsafe fn pwritev(fd: i32, iov: *const IoVec, cnt: usize, off: i64) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::PWRITEV,
            fd as usize,
            iov as usize,
            cnt,
            off as usize & 0xffff_ffff,
            (off as u64 >> 32) as usize,
            0,
        )
    }
}

/// preadv2(2) with RWF_* flags (off == -1: current file position).
///
/// # Safety
/// As preadv.
pub unsafe fn preadv2(fd: i32, iov: *const IoVec, cnt: usize, off: i64, flags: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::PREADV2,
            fd as usize,
            iov as usize,
            cnt,
            off as usize & 0xffff_ffff,
            (off as u64 >> 32) as usize,
            flags as usize,
        )
    }
}

/// pwritev2(2) with RWF_* flags (off == -1: current file position).
///
/// # Safety
/// As pwritev.
pub unsafe fn pwritev2(fd: i32, iov: *const IoVec, cnt: usize, off: i64, flags: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::PWRITEV2,
            fd as usize,
            iov as usize,
            cnt,
            off as usize & 0xffff_ffff,
            (off as u64 >> 32) as usize,
            flags as usize,
        )
    }
}

/// copy_file_range(2).
///
/// # Safety
/// Offset pointers NULL or valid i64 cells.
pub unsafe fn copy_file_range(
    fd_in: i32,
    off_in: *mut i64,
    fd_out: i32,
    off_out: *mut i64,
    len: usize,
    flags: u32,
) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::COPY_FILE_RANGE,
            fd_in as usize,
            off_in as usize,
            fd_out as usize,
            off_out as usize,
            len,
            flags as usize,
        )
    }
}

/// sendfile(2).
///
/// # Safety
/// `ofs` NULL or a valid i64 cell.
pub unsafe fn sendfile(out_fd: i32, in_fd: i32, ofs: *mut i64, count: usize) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::SENDFILE,
            out_fd as usize,
            in_fd as usize,
            ofs as usize,
            count,
            0,
            0,
        )
    }
}

/// splice(2).
///
/// # Safety
/// Offset pointers NULL or valid i64 cells.
pub unsafe fn splice(
    fd_in: i32,
    off_in: *mut i64,
    fd_out: i32,
    off_out: *mut i64,
    len: usize,
    flags: u32,
) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::SPLICE,
            fd_in as usize,
            off_in as usize,
            fd_out as usize,
            off_out as usize,
            len,
            flags as usize,
        )
    }
}

/// tee(2).
pub fn tee(fd_in: i32, fd_out: i32, len: usize, flags: u32) -> isize {
    // SAFETY: no pointers.
    unsafe {
        arch::syscall6(
            arch::nr::TEE,
            fd_in as usize,
            fd_out as usize,
            len,
            flags as usize,
            0,
            0,
        )
    }
}

/// vmsplice(2).
///
/// # Safety
/// Every iovec must describe readable memory of its length.
pub unsafe fn vmsplice(fd: i32, iov: *const IoVec, cnt: usize, flags: u32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::VMSPLICE,
            fd as usize,
            iov as usize,
            cnt,
            flags as usize,
            0,
            0,
        )
    }
}

/// fadvise64(2). Argument order is (fd, off, len, advice) on all three
/// of our arches (only arm/ppc swap it).
pub fn fadvise(fd: i32, off: i64, len: i64, advice: i32) -> isize {
    // SAFETY: no pointers.
    unsafe {
        arch::syscall6(
            arch::nr::FADVISE64,
            fd as usize,
            off as usize,
            len as usize,
            advice as usize,
            0,
            0,
        )
    }
}

/// fallocate(2).
pub fn fallocate(fd: i32, mode: i32, off: i64, len: i64) -> isize {
    // SAFETY: no pointers.
    unsafe {
        arch::syscall6(
            arch::nr::FALLOCATE,
            fd as usize,
            mode as usize,
            off as usize,
            len as usize,
            0,
            0,
        )
    }
}

/// ftruncate(2).
pub fn ftruncate(fd: i32, len: i64) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::FTRUNCATE, fd as usize, len as usize, 0) }
}

/// truncate(2).
///
/// # Safety
/// `path` NUL-terminated.
pub unsafe fn truncate(path: *const u8, len: i64) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::TRUNCATE, path as usize, len as usize, 0) }
}

/// faccessat(2): the flagless kernel primitive.
///
/// # Safety
/// `path` NUL-terminated.
pub unsafe fn faccessat(dirfd: i32, path: *const u8, amode: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall3(
            arch::nr::FACCESSAT,
            dirfd as isize as usize,
            path as usize,
            amode as usize,
        )
    }
}

/// faccessat2(2) (flags: AT_EACCESS/AT_SYMLINK_NOFOLLOW; Linux 5.8+).
///
/// # Safety
/// `path` NUL-terminated.
pub unsafe fn faccessat2(dirfd: i32, path: *const u8, amode: i32, flags: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::FACCESSAT2,
            dirfd as isize as usize,
            path as usize,
            amode as usize,
            flags as usize,
            0,
            0,
        )
    }
}

/// mkdirat(2).
///
/// # Safety
/// `path` NUL-terminated.
pub unsafe fn mkdirat(dirfd: i32, path: *const u8, mode: u32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall3(
            arch::nr::MKDIRAT,
            dirfd as isize as usize,
            path as usize,
            mode as usize,
        )
    }
}

/// unlinkat(2) (flags: AT_REMOVEDIR for rmdir semantics).
///
/// # Safety
/// `path` NUL-terminated.
pub unsafe fn unlinkat(dirfd: i32, path: *const u8, flags: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall3(
            arch::nr::UNLINKAT,
            dirfd as isize as usize,
            path as usize,
            flags as usize,
        )
    }
}

/// linkat(2).
///
/// # Safety
/// Both paths NUL-terminated.
pub unsafe fn linkat(ofd: i32, old: *const u8, nfd: i32, new: *const u8, flags: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::LINKAT,
            ofd as isize as usize,
            old as usize,
            nfd as isize as usize,
            new as usize,
            flags as usize,
            0,
        )
    }
}

/// symlinkat(2).
///
/// # Safety
/// Both paths NUL-terminated.
pub unsafe fn symlinkat(target: *const u8, dirfd: i32, link: *const u8) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall3(
            arch::nr::SYMLINKAT,
            target as usize,
            dirfd as isize as usize,
            link as usize,
        )
    }
}

/// readlinkat(2) with an explicit directory fd.
///
/// # Safety
/// `path` NUL-terminated; `buf` valid for `n` bytes.
pub unsafe fn readlinkat(dirfd: i32, path: *const u8, buf: *mut u8, n: usize) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::READLINKAT,
            dirfd as isize as usize,
            path as usize,
            buf as usize,
            n,
            0,
            0,
        )
    }
}

/// fchmod(2).
pub fn fchmod(fd: i32, mode: u32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::FCHMOD, fd as usize, mode as usize, 0) }
}

/// fchmodat(2): the flagless kernel primitive.
///
/// # Safety
/// `path` NUL-terminated.
pub unsafe fn fchmodat(dirfd: i32, path: *const u8, mode: u32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall3(
            arch::nr::FCHMODAT,
            dirfd as isize as usize,
            path as usize,
            mode as usize,
        )
    }
}

/// fchmodat2(2) (flags: AT_SYMLINK_NOFOLLOW; Linux 6.6+).
///
/// # Safety
/// `path` NUL-terminated.
pub unsafe fn fchmodat2(dirfd: i32, path: *const u8, mode: u32, flags: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::FCHMODAT2,
            dirfd as isize as usize,
            path as usize,
            mode as usize,
            flags as usize,
            0,
            0,
        )
    }
}

/// fchown(2).
pub fn fchown(fd: i32, uid: u32, gid: u32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::FCHOWN, fd as usize, uid as usize, gid as usize) }
}

/// fchownat(2).
///
/// # Safety
/// `path` NUL-terminated.
pub unsafe fn fchownat(dirfd: i32, path: *const u8, uid: u32, gid: u32, flags: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::FCHOWNAT,
            dirfd as isize as usize,
            path as usize,
            uid as usize,
            gid as usize,
            flags as usize,
            0,
        )
    }
}

/// utimensat(2). `times` NULL means both-now.
///
/// # Safety
/// `path` NULL (futimens form) or NUL-terminated; `times` NULL or two
/// timespecs.
pub unsafe fn utimensat(dirfd: i32, path: *const u8, times: *const u8, flags: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::UTIMENSAT,
            dirfd as isize as usize,
            path as usize,
            times as usize,
            flags as usize,
            0,
            0,
        )
    }
}

/// mknodat(2).
///
/// # Safety
/// `path` NUL-terminated.
pub unsafe fn mknodat(dirfd: i32, path: *const u8, mode: u32, dev: u64) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::MKNODAT,
            dirfd as isize as usize,
            path as usize,
            mode as usize,
            dev as usize,
            0,
            0,
        )
    }
}

/// statfs(2).
///
/// # Safety
/// `path` NUL-terminated; `buf` a valid struct statfs (120 bytes on
/// our 64-bit arches, musl layout == kernel layout).
pub unsafe fn statfs(path: *const u8, buf: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::STATFS, path as usize, buf as usize, 0) }
}

/// fstatfs(2).
///
/// # Safety
/// `buf` a valid struct statfs.
pub unsafe fn fstatfs(fd: i32, buf: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::FSTATFS, fd as usize, buf as usize, 0) }
}

/// sync(2).
pub fn sync() {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::SYNC, 0, 0, 0) };
}

/// fsync(2).
pub fn fsync(fd: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::FSYNC, fd as usize, 0, 0) }
}

/// fdatasync(2).
pub fn fdatasync(fd: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::FDATASYNC, fd as usize, 0, 0) }
}

/// syncfs(2).
pub fn syncfs(fd: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::SYNCFS, fd as usize, 0, 0) }
}

/// flock(2).
pub fn flock(fd: i32, op: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::FLOCK, fd as usize, op as usize, 0) }
}

/// epoll_create1(2).
pub fn epoll_create1(flags: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::EPOLL_CREATE1, flags as usize, 0, 0) }
}

/// epoll_ctl(2).
///
/// # Safety
/// `ev` NULL (EPOLL_CTL_DEL) or a valid struct epoll_event.
pub unsafe fn epoll_ctl(epfd: i32, op: i32, fd: i32, ev: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::EPOLL_CTL,
            epfd as usize,
            op as usize,
            fd as usize,
            ev as usize,
            0,
            0,
        )
    }
}

/// epoll_pwait(2); sigsetsize fixed at 8. `sigs` NULL = epoll_wait.
///
/// # Safety
/// `ev` valid for `cnt` epoll_event entries; `sigs` NULL or an 8-byte
/// sigset.
pub unsafe fn epoll_pwait(
    epfd: i32,
    ev: *mut u8,
    cnt: i32,
    timeout: i32,
    sigs: *const u64,
) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::EPOLL_PWAIT,
            epfd as usize,
            ev as usize,
            cnt as usize,
            timeout as isize as usize,
            sigs as usize,
            8,
        )
    }
}

/// eventfd2(2).
pub fn eventfd2(count: u32, flags: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::EVENTFD2, count as usize, flags as usize, 0) }
}

/// timerfd_create(2).
pub fn timerfd_create(clockid: i32, flags: i32) -> isize {
    // SAFETY: no pointers.
    unsafe {
        arch::syscall3(
            arch::nr::TIMERFD_CREATE,
            clockid as usize,
            flags as usize,
            0,
        )
    }
}

/// timerfd_settime(2).
///
/// # Safety
/// `new` a valid struct itimerspec; `old` NULL or itimerspec storage.
pub unsafe fn timerfd_settime(fd: i32, flags: i32, new: *const u8, old: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::TIMERFD_SETTIME,
            fd as usize,
            flags as usize,
            new as usize,
            old as usize,
            0,
            0,
        )
    }
}

/// timerfd_gettime(2).
///
/// # Safety
/// `cur` is itimerspec storage.
pub unsafe fn timerfd_gettime(fd: i32, cur: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::TIMERFD_GETTIME, fd as usize, cur as usize, 0) }
}

/// signalfd4(2); sigsetsize fixed at 8.
///
/// # Safety
/// `sigs` a valid 8-byte sigset.
pub unsafe fn signalfd4(fd: i32, sigs: *const u64, flags: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::SIGNALFD4,
            fd as isize as usize,
            sigs as usize,
            8,
            flags as usize,
            0,
            0,
        )
    }
}

/// inotify_init1(2).
pub fn inotify_init1(flags: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::INOTIFY_INIT1, flags as usize, 0, 0) }
}

/// inotify_add_watch(2).
///
/// # Safety
/// `path` NUL-terminated.
pub unsafe fn inotify_add_watch(fd: i32, path: *const u8, mask: u32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall3(
            arch::nr::INOTIFY_ADD_WATCH,
            fd as usize,
            path as usize,
            mask as usize,
        )
    }
}

/// inotify_rm_watch(2).
pub fn inotify_rm_watch(fd: i32, wd: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::INOTIFY_RM_WATCH, fd as usize, wd as usize, 0) }
}

/// pselect6(2). `ts` NULL = block; `sigs` NULL = keep the mask. The
/// kernel's 6th argument is a (sigset*, size) pair, musl-style.
///
/// # Safety
/// fd_set pointers NULL or valid for `n` bits (caller bounds `n`);
/// `ts` NULL or a timespec the kernel may write back.
pub unsafe fn pselect6(
    n: i32,
    rfds: *mut u8,
    wfds: *mut u8,
    efds: *mut u8,
    ts: *mut u8,
    sigs: *const u64,
) -> isize {
    let data = [sigs as usize, 8usize];
    // SAFETY: caller contract; `data` outlives the call.
    unsafe {
        arch::syscall6(
            arch::nr::PSELECT6,
            n as usize,
            rfds as usize,
            wfds as usize,
            efds as usize,
            ts as usize,
            data.as_ptr() as usize,
        )
    }
}

/// mremap(2).
///
/// # Safety
/// mremap contract; `new_addr` only read with MREMAP_FIXED.
pub unsafe fn mremap(
    old: *mut u8,
    old_len: usize,
    new_len: usize,
    flags: i32,
    new_addr: *mut u8,
) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::MREMAP,
            old as usize,
            old_len,
            new_len,
            flags as usize,
            new_addr as usize,
            0,
        )
    }
}

/// msync(2).
///
/// # Safety
/// `addr..addr+len` a live mapping.
pub unsafe fn msync(addr: *mut u8, len: usize, flags: i32) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::MSYNC, addr as usize, len, flags as usize) }
}

/// mlock(2).
///
/// # Safety
/// `addr..addr+len` addressable.
pub unsafe fn mlock(addr: *const u8, len: usize) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::MLOCK, addr as usize, len, 0) }
}

/// munlock(2).
///
/// # Safety
/// As mlock.
pub unsafe fn munlock(addr: *const u8, len: usize) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::MUNLOCK, addr as usize, len, 0) }
}

/// mlockall(2).
pub fn mlockall(flags: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::MLOCKALL, flags as usize, 0, 0) }
}

/// munlockall(2).
pub fn munlockall() -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::MUNLOCKALL, 0, 0, 0) }
}

/// mincore(2).
///
/// # Safety
/// `vec` valid for ceil(len/page) bytes.
pub unsafe fn mincore(addr: *mut u8, len: usize, vec: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::MINCORE, addr as usize, len, vec as usize) }
}

/// memfd_create(2).
///
/// # Safety
/// `name` NUL-terminated.
pub unsafe fn memfd_create(name: *const u8, flags: u32) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::MEMFD_CREATE, name as usize, flags as usize, 0) }
}

// ---- POSIX message queues (mq_* syscalls; numbers differ per arch) ----

/// mq_open(2). `name` is the kernel name (no leading '/').
///
/// # Safety
/// `name` NUL-terminated; `attr` NULL or a valid struct mq_attr.
pub unsafe fn mq_open(name: *const u8, flags: i32, mode: u32, attr: *const u8) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::MQ_OPEN,
            name as usize,
            flags as usize,
            mode as usize,
            attr as usize,
            0,
            0,
        )
    }
}

/// mq_unlink(2). `name` is the kernel name (no leading '/').
///
/// # Safety
/// `name` NUL-terminated.
pub unsafe fn mq_unlink(name: *const u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::MQ_UNLINK, name as usize, 0, 0) }
}

/// mq_timedsend(2). NULL `at` blocks without a deadline.
///
/// # Safety
/// `msg` valid for `len`; `at` NULL or a valid timespec.
pub unsafe fn mq_timedsend(
    mqd: i32,
    msg: *const u8,
    len: usize,
    prio: u32,
    at: *const u8,
) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::MQ_TIMEDSEND,
            mqd as usize,
            msg as usize,
            len,
            prio as usize,
            at as usize,
            0,
        )
    }
}

/// mq_timedreceive(2). NULL `at` blocks without a deadline.
///
/// # Safety
/// `msg` valid for `len`; `prio` NULL or valid u32; `at` NULL or a
/// valid timespec.
pub unsafe fn mq_timedreceive(
    mqd: i32,
    msg: *mut u8,
    len: usize,
    prio: *mut u32,
    at: *const u8,
) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::MQ_TIMEDRECEIVE,
            mqd as usize,
            msg as usize,
            len,
            prio as usize,
            at as usize,
            0,
        )
    }
}

/// mq_notify(2).
///
/// # Safety
/// `sev` NULL (removes the registration) or a valid struct sigevent.
pub unsafe fn mq_notify(mqd: i32, sev: *const u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::MQ_NOTIFY, mqd as usize, sev as usize, 0) }
}

/// mq_getsetattr(2).
///
/// # Safety
/// `new` NULL or a valid struct mq_attr; `old` NULL or a valid struct
/// mq_attr the kernel writes.
pub unsafe fn mq_getsetattr(mqd: i32, new: *const u8, old: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall3(
            arch::nr::MQ_GETSETATTR,
            mqd as usize,
            new as usize,
            old as usize,
        )
    }
}

// ---- SysV IPC (direct syscalls on all tier A arches; IPC_64 == 0 on
// x86_64/aarch64/riscv64, so ctl cmds pass through untouched) ----

/// shmget(2).
pub fn shmget(key: i32, size: usize, flag: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::SHMGET, key as usize, size, flag as usize) }
}

/// shmat(2) raw: returns the mapped address or -errno in the error window.
///
/// # Safety
/// `addr` NULL or a valid attach address per the shmat contract.
pub unsafe fn shmat(id: i32, addr: *const u8, flag: i32) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::SHMAT, id as usize, addr as usize, flag as usize) }
}

/// shmdt(2).
///
/// # Safety
/// `addr` a previous shmat return value.
pub unsafe fn shmdt(addr: *const u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::SHMDT, addr as usize, 0, 0) }
}

/// shmctl(2).
///
/// # Safety
/// `buf` NULL or a valid struct shmid_ds per cmd.
pub unsafe fn shmctl(id: i32, cmd: i32, buf: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::SHMCTL, id as usize, cmd as usize, buf as usize) }
}

/// semget(2).
pub fn semget(key: i32, n: i32, flag: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::SEMGET, key as usize, n as usize, flag as usize) }
}

/// semop(2).
///
/// # Safety
/// `ops` valid for `n` struct sembuf entries.
pub unsafe fn semop(id: i32, ops: *mut u8, n: usize) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::SEMOP, id as usize, ops as usize, n) }
}

/// semtimedop(2). NULL `ts` blocks without a deadline.
///
/// # Safety
/// `ops` valid for `n` struct sembuf entries; `ts` NULL or a valid
/// timespec.
pub unsafe fn semtimedop(id: i32, ops: *mut u8, n: usize, ts: *const u8) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::SEMTIMEDOP,
            id as usize,
            ops as usize,
            n,
            ts as usize,
            0,
            0,
        )
    }
}

/// semctl(2). `arg` is the union semun slot passed through raw
/// (register-compatible, as in musl's variadic shim).
///
/// # Safety
/// `arg` per the cmd's contract.
pub unsafe fn semctl(id: i32, num: i32, cmd: i32, arg: usize) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::SEMCTL,
            id as usize,
            num as usize,
            cmd as usize,
            arg,
            0,
            0,
        )
    }
}

/// msgget(2).
pub fn msgget(key: i32, flag: i32) -> isize {
    // SAFETY: no pointers.
    unsafe { arch::syscall3(arch::nr::MSGGET, key as usize, flag as usize, 0) }
}

/// msgsnd(2).
///
/// # Safety
/// `msg` a valid msgbuf of `len` payload bytes.
pub unsafe fn msgsnd(q: i32, msg: *const u8, len: usize, flag: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::MSGSND,
            q as usize,
            msg as usize,
            len,
            flag as usize,
            0,
            0,
        )
    }
}

/// msgrcv(2).
///
/// # Safety
/// `msg` a valid msgbuf with room for `len` payload bytes.
pub unsafe fn msgrcv(q: i32, msg: *mut u8, len: usize, ty: isize, flag: i32) -> isize {
    // SAFETY: caller contract.
    unsafe {
        arch::syscall6(
            arch::nr::MSGRCV,
            q as usize,
            msg as usize,
            len,
            ty as usize,
            flag as usize,
            0,
        )
    }
}

/// msgctl(2).
///
/// # Safety
/// `buf` NULL or a valid struct msqid_ds per cmd.
pub unsafe fn msgctl(q: i32, cmd: i32, buf: *mut u8) -> isize {
    // SAFETY: caller contract.
    unsafe { arch::syscall3(arch::nr::MSGCTL, q as usize, cmd as usize, buf as usize) }
}
