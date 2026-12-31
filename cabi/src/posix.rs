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
    // SAFETY: NUL-terminated per contract.
    let len = unsafe { crate::string::steelc_strlen(template) };
    if len < 6 {
        steelc_rt::errno::set(err::EINVAL);
        return -1;
    }
    // SAFETY: len >= 6, within the buffer.
    let xs = unsafe { core::slice::from_raw_parts_mut(template.add(len - 6), 6) };
    if xs != b"XXXXXX" {
        steelc_rt::errno::set(err::EINVAL);
        return -1;
    }
    const O_RDWR: usize = 2;
    const O_CREAT: usize = 0o100;
    const O_EXCL: usize = 0o200;
    const ALPHA: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    for _ in 0..100 {
        let mut rnd = [0u8; 6];
        steelc_sys::getrandom(&mut rnd, 0);
        for (x, r) in xs.iter_mut().zip(rnd) {
            *x = ALPHA[(r % 62) as usize];
        }
        // SAFETY: template NUL-terminated.
        let fd = unsafe { steelc_sys::open_at(template, O_RDWR | O_CREAT | O_EXCL, 0o600) };
        if fd >= 0 {
            return fd;
        }
        if fd != -(err::EEXIST) {
            steelc_rt::errno::set(-fd);
            return -1;
        }
    }
    steelc_rt::errno::set(err::EEXIST);
    -1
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
