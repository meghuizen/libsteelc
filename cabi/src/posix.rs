//! POSIX process/fs/socket/terminal wrappers: pure delegation to sys
//! with errno mapping. struct stat, struct tms, struct rlimit, struct
//! termios and struct pollfd pass through untouched: on x86_64,
//! aarch64 and riscv64 the musl layouts equal the kernel layouts.

use crate::errno::err;
use core::ffi::{c_char, c_int, c_long, c_void};

#[inline]
fn ret(r: isize) -> c_int {
    if r < 0 {
        steelc_rt::errno::set(-(r as i32));
        -1
    } else {
        r as c_int
    }
}

#[inline]
fn ret_long(r: isize) -> c_long {
    if r < 0 {
        steelc_rt::errno::set(-(r as i32));
        -1
    } else {
        r as c_long
    }
}

const AT_FDCWD: c_int = -100;
const AT_SYMLINK_NOFOLLOW: c_int = 0x100;
const AT_EMPTY_PATH: c_int = 0x1000;

/// stat(2).
///
/// # Safety
/// `path` NUL-terminated; `buf` a valid struct stat.
#[no_mangle]
pub unsafe extern "C" fn steelc_stat(path: *const u8, buf: *mut u8) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::fstatat(AT_FDCWD, path, buf, 0) })
}

/// lstat(2).
///
/// # Safety
/// As stat.
#[no_mangle]
pub unsafe extern "C" fn steelc_lstat(path: *const u8, buf: *mut u8) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::fstatat(AT_FDCWD, path, buf, AT_SYMLINK_NOFOLLOW) })
}

/// fstat(2) via fstatat(AT_EMPTY_PATH).
///
/// # Safety
/// `buf` a valid struct stat.
#[no_mangle]
pub unsafe extern "C" fn steelc_fstat(fd: c_int, buf: *mut u8) -> c_int {
    // SAFETY: empty path + AT_EMPTY_PATH stats the fd itself.
    ret(unsafe { steelc_sys::fstatat(fd, c"".as_ptr().cast(), buf, AT_EMPTY_PATH) })
}

/// fstatat(2).
///
/// # Safety
/// As stat.
#[no_mangle]
pub unsafe extern "C" fn steelc_fstatat(
    fd: c_int,
    path: *const u8,
    buf: *mut u8,
    flags: c_int,
) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::fstatat(fd, path, buf, flags) })
}

/// fcntl(2). Variadic in the ABI; the argument slot is passed through
/// raw (register-compatible on our targets, as in musl's syscall shim).
///
/// # Safety
/// `arg` per the cmd's contract.
#[no_mangle]
pub unsafe extern "C" fn steelc_fcntl(fd: c_int, cmd: c_int, arg: usize) -> c_int {
    ret(steelc_sys::fcntl(fd, cmd, arg))
}

/// ioctl(2). Variadic in the ABI; argument passed through raw.
///
/// # Safety
/// `arg` per the request's contract.
#[no_mangle]
pub unsafe extern "C" fn steelc_ioctl(fd: c_int, req: c_long, arg: usize) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::ioctl(fd, req as usize, arg) })
}

/// dup2(2): dup3 unless old == new (dup3 rejects that; dup2 validates
/// old and returns it, musl's exact dance).
#[no_mangle]
pub extern "C" fn steelc_dup2(old: c_int, new: c_int) -> c_int {
    if old == new {
        const F_GETFD: c_int = 1;
        let r = steelc_sys::fcntl(old, F_GETFD, 0);
        if r < 0 {
            return ret(r);
        }
        return old;
    }
    loop {
        let r = steelc_sys::dup3(old, new, 0);
        if r != -(err::EBUSY as isize) {
            return ret(r);
        }
    }
}

/// pipe(2) via pipe2(flags=0).
///
/// # Safety
/// `fds` valid for 2 ints.
#[no_mangle]
pub unsafe extern "C" fn steelc_pipe(fds: *mut c_int) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::pipe2_raw(fds, 0) })
}

/// umask(2).
#[no_mangle]
pub extern "C" fn steelc_umask(mask: u32) -> u32 {
    steelc_sys::umask(mask) as u32
}

/// chdir(2).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_chdir(path: *const u8) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::chdir(path) })
}

/// fchdir(2).
#[no_mangle]
pub extern "C" fn steelc_fchdir(fd: c_int) -> c_int {
    ret(steelc_sys::fchdir(fd))
}

/// chroot(2).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_chroot(path: *const u8) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::chroot(path) })
}

/// getcwd(3): kernel getcwd into the caller's buffer; NULL buf is the
/// glibc allocation extension, deliberately unsupported (musl too
/// allocates; TODO phase 2).
///
/// # Safety
/// `buf` valid for `n` bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_getcwd(buf: *mut c_char, n: usize) -> *mut c_char {
    if buf.is_null() {
        steelc_rt::errno::set(err::EINVAL);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let r = unsafe { steelc_sys::getcwd(buf.cast(), n) };
    if r < 0 {
        steelc_rt::errno::set(-(r as i32));
        return core::ptr::null_mut();
    }
    buf
}

/// execve(2).
///
/// # Safety
/// C execve contract.
#[no_mangle]
pub unsafe extern "C" fn steelc_execve(
    path: *const u8,
    argv: *const *const u8,
    envp: *const *const u8,
) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::execve(path, argv, envp) })
}

/// vfork(3): implemented as fork (always safe for the POSIX-2008
/// vfork contract; real CLONE_VFORK is a TODO phase 2 perf item).
#[no_mangle]
pub extern "C" fn steelc_vfork() -> i64 {
    // SAFETY: fork has no pointer arguments.
    unsafe { crate::process::steelc_fork() }
}

/// waitpid(2) via wait4.
///
/// # Safety
/// `status` NULL or valid int.
#[no_mangle]
pub unsafe extern "C" fn steelc_waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int {
    let mut dummy = 0i32;
    let st = if status.is_null() {
        &mut dummy
    } else {
        // SAFETY: caller contract.
        unsafe { &mut *status }
    };
    ret(steelc_sys::wait4(pid as isize, st, options as usize))
}

/// rename(2).
///
/// # Safety
/// Both paths NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_rename(old: *const u8, new: *const u8) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::rename(old, new) })
}

/// mkstemp(3): replace trailing XXXXXX with random letters, O_EXCL.
///
/// # Safety
/// `template` is a writable NUL-terminated buffer ending in XXXXXX.
#[no_mangle]
pub unsafe extern "C" fn steelc_mkstemp(template: *mut u8) -> c_int {
    // SAFETY: caller contract; shared engine in fs.rs (getrandom names).
    unsafe { crate::fs::mkostemps_core(template, 0, 0) }
}

/// isatty(3).
#[no_mangle]
pub extern "C" fn steelc_isatty(fd: c_int) -> c_int {
    if steelc_sys::is_tty(fd) {
        1
    } else {
        steelc_rt::errno::set(err::ENOTTY);
        0
    }
}

/// ttyname_r(3): readlink /proc/self/fd/N. Returns an errno value
/// directly (POSIX shape), 0 on success.
///
/// # Safety
/// `buf` valid for `n` bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_ttyname_r(fd: c_int, buf: *mut c_char, n: usize) -> c_int {
    if !steelc_sys::is_tty(fd) {
        return err::ENOTTY;
    }
    let mut path = [0u8; 32];
    let mut p = 0;
    for &b in b"/proc/self/fd/" {
        path[p] = b;
        p += 1;
    }
    let mut v = fd as u32;
    let start = p;
    loop {
        path[p] = b'0' + (v % 10) as u8;
        p += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    path[start..p].reverse();
    // SAFETY: path NUL-terminated (zero-init); buf per contract.
    let r = unsafe { steelc_sys::readlink(path.as_ptr(), buf.cast(), n) };
    if r < 0 {
        return -(r as i32);
    }
    if r as usize >= n {
        return err::ERANGE;
    }
    // SAFETY: r < n.
    unsafe { *buf.add(r as usize) = 0 };
    0
}

/// poll(2) via ppoll.
///
/// # Safety
/// `fds` valid for `n` pollfd entries.
#[no_mangle]
pub unsafe extern "C" fn steelc_poll(fds: *mut u8, n: usize, timeout_ms: c_int) -> c_int {
    let ts = [
        timeout_ms as i64 / 1000,
        (timeout_ms as i64 % 1000) * 1_000_000,
    ];
    let ts_ptr = if timeout_ms < 0 {
        core::ptr::null()
    } else {
        ts.as_ptr().cast::<u8>()
    };
    // SAFETY: caller contract; ts lives across the call.
    ret(unsafe { steelc_sys::ppoll(fds, n, ts_ptr) })
}

/// getrlimit(2) via prlimit64 (struct rlimit is 2 u64, same layout).
///
/// # Safety
/// `rlim` a valid struct rlimit.
#[no_mangle]
pub unsafe extern "C" fn steelc_getrlimit(res: c_int, rlim: *mut u64) -> c_int {
    // SAFETY: rlim is a (soft, hard) pair per contract.
    ret(steelc_sys::prlimit64(
        res as usize,
        None,
        Some(unsafe { &mut *rlim.cast::<[u64; 2]>() }),
    ))
}

/// setrlimit(2) via prlimit64.
///
/// # Safety
/// `rlim` a valid struct rlimit.
#[no_mangle]
pub unsafe extern "C" fn steelc_setrlimit(res: c_int, rlim: *const u64) -> c_int {
    // SAFETY: rlim is a (soft, hard) pair per contract.
    ret(steelc_sys::prlimit64(
        res as usize,
        Some(unsafe { &*rlim.cast::<[u64; 2]>() }),
        None,
    ))
}

/// mmap(2).
///
/// # Safety
/// mmap contract.
#[no_mangle]
pub unsafe extern "C" fn steelc_mmap(
    addr: *mut c_void,
    len: usize,
    prot: c_int,
    flags: c_int,
    fd: c_int,
    off: i64,
) -> *mut c_void {
    // SAFETY: caller contract.
    let r = unsafe {
        steelc_sys::mmap(
            addr.cast(),
            len,
            prot as usize,
            flags as usize,
            fd as isize,
            off as usize,
        )
    };
    if (-4095..0).contains(&r) {
        steelc_rt::errno::set(-(r as i32));
        usize::MAX as *mut c_void
    } else {
        r as *mut c_void
    }
}

/// munmap(2).
///
/// # Safety
/// munmap contract.
#[no_mangle]
pub unsafe extern "C" fn steelc_munmap(addr: *mut c_void, len: usize) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::munmap(addr.cast(), len) })
}

/// socket(2).
#[no_mangle]
pub extern "C" fn steelc_socket(domain: c_int, ty: c_int, proto: c_int) -> c_int {
    ret(steelc_sys::socket(domain, ty, proto))
}

/// bind(2).
///
/// # Safety
/// `addr` valid for `len`.
#[no_mangle]
pub unsafe extern "C" fn steelc_bind(fd: c_int, addr: *const u8, len: u32) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::bind(fd, addr, len as usize) })
}

/// listen(2).
#[no_mangle]
pub extern "C" fn steelc_listen(fd: c_int, backlog: c_int) -> c_int {
    ret(steelc_sys::listen(fd, backlog))
}

/// sendto(2).
///
/// # Safety
/// sendto contract.
#[no_mangle]
pub unsafe extern "C" fn steelc_sendto(
    fd: c_int,
    buf: *const u8,
    len: usize,
    flags: c_int,
    addr: *const u8,
    alen: u32,
) -> isize {
    // SAFETY: caller contract.
    let r = unsafe { steelc_sys::sendto(fd, buf, len, flags, addr, alen as usize) };
    if r < 0 {
        steelc_rt::errno::set(-(r as i32));
        -1
    } else {
        r
    }
}

/// times(2).
///
/// # Safety
/// `buf` NULL or valid struct tms.
#[no_mangle]
pub unsafe extern "C" fn steelc_times(buf: *mut u8) -> c_long {
    // SAFETY: caller contract.
    ret_long(unsafe { steelc_sys::times(buf) })
}

/// Identity getters/setters.
#[no_mangle]
pub extern "C" fn steelc_getuid() -> u32 {
    steelc_sys::getuid() as u32
}
/// geteuid(2).
#[no_mangle]
pub extern "C" fn steelc_geteuid() -> u32 {
    steelc_sys::geteuid() as u32
}
/// getgid(2).
#[no_mangle]
pub extern "C" fn steelc_getgid() -> u32 {
    steelc_sys::getgid() as u32
}
/// getegid(2).
#[no_mangle]
pub extern "C" fn steelc_getegid() -> u32 {
    steelc_sys::getegid() as u32
}
/// getppid(2).
#[no_mangle]
pub extern "C" fn steelc_getppid() -> c_int {
    steelc_sys::getppid() as c_int
}
/// setuid(2).
#[no_mangle]
pub extern "C" fn steelc_setuid(uid: u32) -> c_int {
    ret(steelc_sys::setuid(uid))
}
/// setgid(2).
#[no_mangle]
pub extern "C" fn steelc_setgid(gid: u32) -> c_int {
    ret(steelc_sys::setgid(gid))
}
/// seteuid(2).
#[no_mangle]
pub extern "C" fn steelc_seteuid(euid: u32) -> c_int {
    ret(steelc_sys::seteuid(euid))
}
/// setegid(2).
#[no_mangle]
pub extern "C" fn steelc_setegid(egid: u32) -> c_int {
    ret(steelc_sys::setegid(egid))
}

/// sysconf(3): the subset real programs ask for. Unknown names: EINVAL.
#[no_mangle]
pub extern "C" fn steelc_sysconf(name: c_int) -> c_long {
    const SC_ARG_MAX: c_int = 0;
    const SC_OPEN_MAX: c_int = 4;
    const SC_CLK_TCK: c_int = 2;
    const SC_PAGESIZE: c_int = 30;
    const SC_NPROCESSORS_CONF: c_int = 83;
    const SC_NPROCESSORS_ONLN: c_int = 84;
    match name {
        SC_ARG_MAX => 131_072,
        SC_CLK_TCK => 100,
        SC_PAGESIZE => steelc_rt::auxv::page_size() as c_long,
        SC_OPEN_MAX => {
            let mut rl = [0u64; 2];
            const RLIMIT_NOFILE: c_int = 7;
            let r = steelc_sys::prlimit64(RLIMIT_NOFILE as usize, None, Some(&mut rl));
            if r < 0 {
                1024
            } else {
                rl[0] as c_long
            }
        }
        SC_NPROCESSORS_CONF | SC_NPROCESSORS_ONLN => {
            let mut mask = [0u8; 128];
            // SAFETY: local buffer.
            let r = unsafe { steelc_sys::sched_getaffinity(0, 128, mask.as_mut_ptr()) };
            if r <= 0 {
                1
            } else {
                let bytes = (r as usize).min(128);
                let n: u32 = mask[..bytes].iter().map(|b| b.count_ones()).sum();
                n.max(1) as c_long
            }
        }
        _ => {
            steelc_rt::errno::set(err::EINVAL);
            -1
        }
    }
}

/// tcgetattr(3): ioctl TCGETS (musl's struct termios prefix-matches
/// the kernel's; the kernel writes the fields it owns, as in musl).
///
/// # Safety
/// `tio` a valid struct termios.
#[no_mangle]
pub unsafe extern "C" fn steelc_tcgetattr(fd: c_int, tio: *mut u8) -> c_int {
    const TCGETS: usize = 0x5401;
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::ioctl(fd, TCGETS, tio as usize) })
}

/// tcsetattr(3): TCSANOW/DRAIN/FLUSH map to TCSETS/TCSETSW/TCSETSF.
///
/// # Safety
/// `tio` a valid struct termios.
#[no_mangle]
pub unsafe extern "C" fn steelc_tcsetattr(fd: c_int, act: c_int, tio: *const u8) -> c_int {
    const TCSETS: usize = 0x5402;
    if !(0..=2).contains(&act) {
        steelc_rt::errno::set(err::EINVAL);
        return -1;
    }
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::ioctl(fd, TCSETS + act as usize, tio as usize) })
}

/// gettimeofday(2) (tz argument ignored, as in musl).
///
/// # Safety
/// `tv` NULL or a valid struct timeval.
#[no_mangle]
pub unsafe extern "C" fn steelc_gettimeofday(tv: *mut u8, _tz: *mut c_void) -> c_int {
    if tv.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::gettimeofday(tv) })
}

/// settimeofday(2) (tz must be NULL per modern Linux).
///
/// # Safety
/// `tv` NULL or a valid struct timeval.
#[no_mangle]
pub unsafe extern "C" fn steelc_settimeofday(tv: *const u8, _tz: *const c_void) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::settimeofday(tv) })
}

// ---- pty + termios remainder (musl src/misc/pty.c, openpty.c,
// forkpty.c, login_tty.c and src/termios, MIT): a thin ioctl layer. ----

const TCFLSH: usize = 0x540B;
const TCSBRK: usize = 0x5409;
const TCXONC: usize = 0x540A;
const TIOCSPTLCK: usize = 0x4004_5431;
const TIOCGPTN: usize = 0x8004_5430;
const TIOCGSID: usize = 0x5429;
const TIOCSCTTY: usize = 0x540E;
const TIOCSWINSZ: usize = 0x5414;

/// struct termios, musl layout (shared by x86_64/aarch64/riscv64 and the
/// kernel's TCGETS view for the fields the kernel owns).
#[repr(C)]
pub struct Termios {
    /// Input modes.
    pub c_iflag: u32,
    /// Output modes.
    pub c_oflag: u32,
    /// Control modes (CBAUD lives here).
    pub c_cflag: u32,
    /// Local modes.
    pub c_lflag: u32,
    /// Line discipline.
    pub c_line: u8,
    /// Control characters (NCCS = 32).
    pub c_cc: [u8; 32],
    /// musl's __c_ispeed (not kernel-owned via TCGETS).
    pub c_ispeed: u32,
    /// musl's __c_ospeed.
    pub c_ospeed: u32,
}
const _: () = assert!(size_of::<Termios>() == 60);

/// posix_openpt(3): open /dev/ptmx; ENOSPC folds to EAGAIN (musl).
#[no_mangle]
pub extern "C" fn steelc_posix_openpt(flags: c_int) -> c_int {
    const ENOSPC: isize = 28;
    const EAGAIN: isize = 11;
    // SAFETY: static NUL-terminated path.
    let mut r =
        unsafe { steelc_sys::openat(AT_FDCWD, c"/dev/ptmx".as_ptr().cast(), flags as usize, 0) };
    if r == -ENOSPC {
        r = -EAGAIN;
    }
    ret(r)
}

/// grantpt(3): a no-op on Linux devpts — the slave is created with the
/// right owner/mode by the kernel at unlockpt/open time (musl's grantpt
/// is the same empty function; there is no pt_chown helper here).
#[no_mangle]
pub extern "C" fn steelc_grantpt(_fd: c_int) -> c_int {
    0
}

/// unlockpt(3): ioctl TIOCSPTLCK with 0.
#[no_mangle]
pub extern "C" fn steelc_unlockpt(fd: c_int) -> c_int {
    let unlock: c_int = 0;
    // SAFETY: local int argument.
    ret(unsafe { steelc_sys::ioctl(fd, TIOCSPTLCK, &raw const unlock as usize) })
}

/// Format "/dev/pts/N" into `out`; returns the byte length (no NUL).
fn pts_path(out: &mut [u8; 24], n: u32) -> usize {
    let mut p = 0;
    for &b in b"/dev/pts/" {
        out[p] = b;
        p += 1;
    }
    let start = p;
    let mut v = n;
    loop {
        out[p] = b'0' + (v % 10) as u8;
        p += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    out[start..p].reverse();
    p
}

/// ptsname_r(3): TIOCGPTN -> "/dev/pts/N", bounds-checked. Returns an
/// errno value directly (0 on success), musl's __ptsname_r shape.
///
/// # Safety
/// `buf` NULL (reports ERANGE) or valid for `len` bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_ptsname_r(fd: c_int, buf: *mut c_char, len: usize) -> c_int {
    let len = if buf.is_null() { 0 } else { len };
    let mut pty: c_int = 0;
    // SAFETY: local int out-parameter.
    let r = unsafe { steelc_sys::ioctl(fd, TIOCGPTN, &raw mut pty as usize) };
    if r < 0 {
        return -(r as i32);
    }
    let mut tmp = [0u8; 24];
    let n = pts_path(&mut tmp, pty as u32);
    if n + 1 > len {
        return err::ERANGE;
    }
    // SAFETY: n+1 <= len bytes of caller buffer.
    unsafe {
        core::ptr::copy_nonoverlapping(tmp.as_ptr(), buf.cast(), n);
        *buf.add(n) = 0;
    }
    0
}

/// ptsname(3): ptsname_r over the libc-internal static buffer (POSIX
/// allows the shared buffer; _r is the thread-safe form).
#[no_mangle]
pub extern "C" fn steelc_ptsname(fd: c_int) -> *mut c_char {
    static mut PTSBUF: [u8; 24] = [0; 24];
    let buf = &raw mut PTSBUF;
    // SAFETY: the static is only touched through this non-reentrant API.
    let e = unsafe { steelc_ptsname_r(fd, buf.cast(), 24) };
    if e != 0 {
        steelc_rt::errno::set(e);
        return core::ptr::null_mut();
    }
    buf.cast()
}

/// openpty(3): open master, unlock, open the slave, apply tio/ws (musl).
///
/// # Safety
/// `pm`/`ps` valid ints; `name` NULL or a buffer of >= 20 bytes (the
/// historic BSD contract); `tio`/`ws` NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn steelc_openpty(
    pm: *mut c_int,
    ps: *mut c_int,
    name: *mut c_char,
    tio: *const Termios,
    ws: *const u8,
) -> c_int {
    const O_RDWR: usize = 0o2;
    const O_NOCTTY: usize = 0o400;
    const TCSANOW: c_int = 0;
    // SAFETY: static NUL-terminated path.
    let m =
        unsafe { steelc_sys::openat(AT_FDCWD, c"/dev/ptmx".as_ptr().cast(), O_RDWR | O_NOCTTY, 0) };
    if m < 0 {
        return ret(m);
    }
    let unlock: c_int = 0;
    let mut n: c_int = 0;
    // SAFETY: local int arguments.
    let bad = unsafe {
        steelc_sys::ioctl(m as i32, TIOCSPTLCK, &raw const unlock as usize) < 0
            || steelc_sys::ioctl(m as i32, TIOCGPTN, &raw mut n as usize) < 0
    };
    let mut tmp = [0u8; 24];
    let plen = pts_path(&mut tmp, n as u32);
    let s = if bad {
        -1
    } else {
        // SAFETY: tmp is NUL-terminated (zero-init past plen).
        let s = unsafe { steelc_sys::openat(AT_FDCWD, tmp.as_ptr(), O_RDWR | O_NOCTTY, 0) };
        if s < 0 {
            steelc_rt::errno::set(-(s as i32));
        }
        s
    };
    if bad || s < 0 {
        steelc_sys::close(m);
        return -1;
    }
    if !name.is_null() {
        // SAFETY: caller contract (>= 20-byte buffer, path fits).
        unsafe {
            core::ptr::copy_nonoverlapping(tmp.as_ptr(), name.cast(), plen);
            *name.add(plen) = 0;
        }
    }
    if !tio.is_null() {
        // SAFETY: caller contract.
        unsafe { steelc_tcsetattr(s as c_int, TCSANOW, tio.cast()) };
    }
    if !ws.is_null() {
        // SAFETY: caller contract (valid struct winsize).
        unsafe { steelc_sys::ioctl(s as i32, TIOCSWINSZ, ws as usize) };
    }
    // SAFETY: caller contract.
    unsafe {
        *pm = m as c_int;
        *ps = s as c_int;
    }
    0
}

/// login_tty(3): new session, controlling tty, stdio on the tty (musl).
#[no_mangle]
pub extern "C" fn steelc_login_tty(fd: c_int) -> c_int {
    steelc_sys::setsid();
    // SAFETY: NULL argument per the TIOCSCTTY contract.
    let r = unsafe { steelc_sys::ioctl(fd, TIOCSCTTY, 0) };
    if r < 0 {
        return ret(r);
    }
    steelc_dup2(fd, 0);
    steelc_dup2(fd, 1);
    steelc_dup2(fd, 2);
    if fd > 2 {
        steelc_sys::close(fd as isize);
    }
    0
}

/// forkpty(3): openpty + fork + login_tty in the child, with musl's
/// close-on-error pipe dance so a failed login_tty reports through the
/// parent's errno instead of a half-dead child.
///
/// # Safety
/// As openpty; fork contract.
#[no_mangle]
pub unsafe extern "C" fn steelc_forkpty(
    pm: *mut c_int,
    name: *mut c_char,
    tio: *const Termios,
    ws: *const u8,
) -> i64 {
    const SIG_BLOCK: i32 = 0;
    const SIG_SETMASK: i32 = 2;
    const O_CLOEXEC: usize = 0o2000000;
    let mut m: c_int = 0;
    let mut s: c_int = 0;
    // SAFETY: caller contract.
    if unsafe { steelc_openpty(&raw mut m, &raw mut s, name, tio, ws) } < 0 {
        return -1;
    }

    let allset: u64 = !0;
    let mut oldset: u64 = 0;
    // SAFETY: local sigsets.
    unsafe { steelc_sys::rt_sigprocmask(SIG_BLOCK, &allset, &mut oldset) };

    let mut p = [0i32; 2];
    let mut pid: i64 = -1;
    // SAFETY: local fd pair.
    if unsafe { steelc_sys::pipe2_raw(p.as_mut_ptr(), O_CLOEXEC) } == 0 {
        // SAFETY: fork contract (runs atfork handlers like fork(3)).
        pid = unsafe { crate::process::steelc_fork() };
        if pid == 0 {
            // Child.
            steelc_sys::close(m as isize);
            steelc_sys::close(p[0] as isize);
            if steelc_login_tty(s) != 0 {
                let e = steelc_rt::errno::get().to_ne_bytes();
                steelc_sys::write(p[1] as isize, &e);
                steelc_sys::exit_group(127);
            }
            steelc_sys::close(p[1] as isize);
            // SAFETY: restore the pre-fork mask in the child.
            unsafe { steelc_sys::rt_sigprocmask(SIG_SETMASK, &oldset, core::ptr::null_mut()) };
            return 0;
        }
        // Parent.
        steelc_sys::close(s as isize);
        steelc_sys::close(p[1] as isize);
        let mut ecb = [0u8; 4];
        if pid > 0 && steelc_sys::read(p[0] as isize, &mut ecb) > 0 {
            let mut status = 0;
            steelc_sys::wait4(pid as isize, &mut status, 0);
            pid = -1;
            steelc_rt::errno::set(i32::from_ne_bytes(ecb));
        }
        steelc_sys::close(p[0] as isize);
    } else {
        steelc_sys::close(s as isize);
    }

    if pid > 0 {
        // SAFETY: caller contract.
        unsafe { *pm = m };
    } else {
        steelc_sys::close(m as isize);
    }
    // SAFETY: restore the caller's mask.
    unsafe { steelc_sys::rt_sigprocmask(SIG_SETMASK, &oldset, core::ptr::null_mut()) };
    pid
}

// termios field helpers (musl src/termios, MIT).

const CBAUD: u32 = 0o10017;

/// cfmakeraw(3).
///
/// # Safety
/// `t` a valid struct termios.
#[no_mangle]
pub unsafe extern "C" fn steelc_cfmakeraw(t: *mut Termios) {
    const IGNBRK: u32 = 0o1;
    const BRKINT: u32 = 0o2;
    const PARMRK: u32 = 0o10;
    const ISTRIP: u32 = 0o40;
    const INLCR: u32 = 0o100;
    const IGNCR: u32 = 0o200;
    const ICRNL: u32 = 0o400;
    const IXON: u32 = 0o2000;
    const OPOST: u32 = 0o1;
    const ISIG: u32 = 0o1;
    const ICANON: u32 = 0o2;
    const ECHO: u32 = 0o10;
    const ECHONL: u32 = 0o100;
    const IEXTEN: u32 = 0o100000;
    const CSIZE: u32 = 0o60;
    const PARENB: u32 = 0o400;
    const CS8: u32 = 0o60;
    const VTIME: usize = 5;
    const VMIN: usize = 6;
    // SAFETY: caller contract.
    let t = unsafe { &mut *t };
    t.c_iflag &= !(IGNBRK | BRKINT | PARMRK | ISTRIP | INLCR | IGNCR | ICRNL | IXON);
    t.c_oflag &= !OPOST;
    t.c_lflag &= !(ECHO | ECHONL | ICANON | ISIG | IEXTEN);
    t.c_cflag &= !(CSIZE | PARENB);
    t.c_cflag |= CS8;
    t.c_cc[VMIN] = 1;
    t.c_cc[VTIME] = 0;
}

/// cfsetospeed(3): the speed is a Bxxx flag value inside CBAUD.
///
/// # Safety
/// `t` a valid struct termios.
#[no_mangle]
pub unsafe extern "C" fn steelc_cfsetospeed(t: *mut Termios, speed: u32) -> c_int {
    if speed & !CBAUD != 0 {
        steelc_rt::errno::set(err::EINVAL);
        return -1;
    }
    // SAFETY: caller contract.
    let t = unsafe { &mut *t };
    t.c_cflag &= !CBAUD;
    t.c_cflag |= speed;
    0
}

/// cfsetispeed(3): 0 keeps the output speed (musl).
///
/// # Safety
/// `t` a valid struct termios.
#[no_mangle]
pub unsafe extern "C" fn steelc_cfsetispeed(t: *mut Termios, speed: u32) -> c_int {
    if speed == 0 {
        0
    } else {
        // SAFETY: caller contract.
        unsafe { steelc_cfsetospeed(t, speed) }
    }
}

/// cfgetospeed(3).
///
/// # Safety
/// `t` a valid struct termios.
#[no_mangle]
pub unsafe extern "C" fn steelc_cfgetospeed(t: *const Termios) -> u32 {
    // SAFETY: caller contract.
    unsafe { (*t).c_cflag & CBAUD }
}

/// cfgetispeed(3): same as the output speed (musl).
///
/// # Safety
/// `t` a valid struct termios.
#[no_mangle]
pub unsafe extern "C" fn steelc_cfgetispeed(t: *const Termios) -> u32 {
    // SAFETY: caller contract.
    unsafe { steelc_cfgetospeed(t) }
}

/// tcflush(3): ioctl TCFLSH.
#[no_mangle]
pub extern "C" fn steelc_tcflush(fd: c_int, queue: c_int) -> c_int {
    // SAFETY: integer argument.
    ret(unsafe { steelc_sys::ioctl(fd, TCFLSH, queue as usize) })
}

/// tcdrain(3): ioctl TCSBRK with 1.
#[no_mangle]
pub extern "C" fn steelc_tcdrain(fd: c_int) -> c_int {
    // SAFETY: integer argument.
    ret(unsafe { steelc_sys::ioctl(fd, TCSBRK, 1) })
}

/// tcsendbreak(3): ioctl TCSBRK with 0 (a nonzero duration is
/// implementation-defined and ignored, as in musl).
#[no_mangle]
pub extern "C" fn steelc_tcsendbreak(fd: c_int, _dur: c_int) -> c_int {
    // SAFETY: integer argument.
    ret(unsafe { steelc_sys::ioctl(fd, TCSBRK, 0) })
}

/// tcflow(3): ioctl TCXONC.
#[no_mangle]
pub extern "C" fn steelc_tcflow(fd: c_int, action: c_int) -> c_int {
    // SAFETY: integer argument.
    ret(unsafe { steelc_sys::ioctl(fd, TCXONC, action as usize) })
}

/// tcgetsid(3): ioctl TIOCGSID.
#[no_mangle]
pub extern "C" fn steelc_tcgetsid(fd: c_int) -> c_int {
    let mut sid: c_int = 0;
    // SAFETY: local int out-parameter.
    let r = unsafe { steelc_sys::ioctl(fd, TIOCGSID, &raw mut sid as usize) };
    if r < 0 {
        return ret(r);
    }
    sid
}
