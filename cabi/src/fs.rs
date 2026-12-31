//! Path-based filesystem surface, modern-first: every classic name is
//! layered over its *at primitive (faccessat2/mkdirat/unlinkat/linkat/
//! symlinkat/readlinkat/fchmodat(2)/fchownat/utimensat/mknodat), the
//! musl model. Logic (realpath resolution, shm-grade name handling,
//! temp-name entropy, statvfs conversion) lives in steelc_cstd::fs.

use crate::errno::err;
use core::ffi::{c_char, c_int, c_long};
use steelc_cstd::fs as cfs;

#[inline]
fn ret(r: isize) -> c_int {
    if r < 0 {
        steelc_rt::errno::set(-(r as i32));
        -1
    } else {
        r as c_int
    }
}

const AT_FDCWD: c_int = -100;
const AT_SYMLINK_NOFOLLOW: c_int = 0x100;
const AT_REMOVEDIR: c_int = 0x200;
const AT_EACCESS: c_int = 0x200;

/// access(2) via faccessat(AT_FDCWD).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_access(path: *const u8, amode: c_int) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::faccessat(AT_FDCWD, path, amode) })
}

/// faccessat(2): flagged forms go through faccessat2 (Linux 5.8+,
/// musl's first choice). On -ENOSYS the AT_EACCESS flag is a no-op
/// when real and effective ids already match (then the plain syscall
/// is exact); otherwise ENOSYS is returned — we deliberately skip
/// musl's clone+setuid checker process (documented deviation; only
/// reachable on pre-5.8 kernels).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_faccessat(
    fd: c_int,
    path: *const u8,
    amode: c_int,
    flags: c_int,
) -> c_int {
    if flags != 0 {
        // SAFETY: caller contract.
        let r = unsafe { steelc_sys::faccessat2(fd, path, amode, flags) };
        if r != -(err::ENOSYS as isize) {
            return ret(r);
        }
        if flags & !AT_EACCESS != 0 {
            steelc_rt::errno::set(err::EINVAL);
            return -1;
        }
        if steelc_sys::getuid() != steelc_sys::geteuid()
            || steelc_sys::getgid() != steelc_sys::getegid()
        {
            steelc_rt::errno::set(err::ENOSYS);
            return -1;
        }
    }
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::faccessat(fd, path, amode) })
}

/// mkdir(2) via mkdirat(AT_FDCWD).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_mkdir(path: *const u8, mode: u32) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::mkdirat(AT_FDCWD, path, mode) })
}

/// mkdirat(2).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_mkdirat(fd: c_int, path: *const u8, mode: u32) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::mkdirat(fd, path, mode) })
}

/// rmdir(2) via unlinkat(AT_REMOVEDIR).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_rmdir(path: *const u8) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::unlinkat(AT_FDCWD, path, AT_REMOVEDIR) })
}

/// unlinkat(2).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_unlinkat(fd: c_int, path: *const u8, flags: c_int) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::unlinkat(fd, path, flags) })
}

/// link(2) via linkat (flags 0, musl).
///
/// # Safety
/// Both paths NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_link(old: *const u8, new: *const u8) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::linkat(AT_FDCWD, old, AT_FDCWD, new, 0) })
}

/// linkat(2).
///
/// # Safety
/// Both paths NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_linkat(
    ofd: c_int,
    old: *const u8,
    nfd: c_int,
    new: *const u8,
    flags: c_int,
) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::linkat(ofd, old, nfd, new, flags) })
}

/// symlink(2) via symlinkat.
///
/// # Safety
/// Both paths NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_symlink(target: *const u8, link: *const u8) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::symlinkat(target, AT_FDCWD, link) })
}

/// symlinkat(2).
///
/// # Safety
/// Both paths NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_symlinkat(target: *const u8, fd: c_int, link: *const u8) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::symlinkat(target, fd, link) })
}

/// readlink(2) via readlinkat(AT_FDCWD). No NUL is appended (POSIX).
///
/// # Safety
/// `path` NUL-terminated; `buf` writable for `n` bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_readlink(path: *const u8, buf: *mut c_char, n: usize) -> isize {
    // SAFETY: caller contract.
    crate::errno::set_errno_neg(unsafe {
        steelc_sys::readlinkat(AT_FDCWD, path, buf.cast(), n)
    })
}

/// readlinkat(2).
///
/// # Safety
/// As readlink.
#[no_mangle]
pub unsafe extern "C" fn steelc_readlinkat(
    fd: c_int,
    path: *const u8,
    buf: *mut c_char,
    n: usize,
) -> isize {
    // SAFETY: caller contract.
    crate::errno::set_errno_neg(unsafe { steelc_sys::readlinkat(fd, path, buf.cast(), n) })
}

/// chmod(2) via fchmodat(AT_FDCWD).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_chmod(path: *const u8, mode: u32) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::fchmodat(AT_FDCWD, path, mode) })
}

/// fchmod(2).
#[no_mangle]
pub extern "C" fn steelc_fchmod(fd: c_int, mode: u32) -> c_int {
    ret(steelc_sys::fchmod(fd, mode))
}

/// fchmodat(2): flagged forms via fchmodat2 (Linux 6.6+, musl's first
/// choice). On -ENOSYS: EINVAL for unknown flags, EOPNOTSUPP for
/// AT_SYMLINK_NOFOLLOW — we deliberately skip musl's O_PATH/proc
/// re-stat emulation (documented deviation; only reachable on pre-6.6
/// kernels, and the emulation is inherently racy).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_fchmodat(
    fd: c_int,
    path: *const u8,
    mode: u32,
    flags: c_int,
) -> c_int {
    if flags == 0 {
        // SAFETY: caller contract.
        return ret(unsafe { steelc_sys::fchmodat(fd, path, mode) });
    }
    // SAFETY: caller contract.
    let r = unsafe { steelc_sys::fchmodat2(fd, path, mode, flags) };
    if r != -(err::ENOSYS as isize) {
        return ret(r);
    }
    steelc_rt::errno::set(if flags == AT_SYMLINK_NOFOLLOW {
        err::EOPNOTSUPP
    } else {
        err::EINVAL
    });
    -1
}

/// chown(2) via fchownat(AT_FDCWD, ..., 0).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_chown(path: *const u8, uid: u32, gid: u32) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::fchownat(AT_FDCWD, path, uid, gid, 0) })
}

/// lchown(2) via fchownat(AT_SYMLINK_NOFOLLOW).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_lchown(path: *const u8, uid: u32, gid: u32) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::fchownat(AT_FDCWD, path, uid, gid, AT_SYMLINK_NOFOLLOW) })
}

/// fchown(2).
#[no_mangle]
pub extern "C" fn steelc_fchown(fd: c_int, uid: u32, gid: u32) -> c_int {
    ret(steelc_sys::fchown(fd, uid, gid))
}

/// fchownat(2).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_fchownat(
    fd: c_int,
    path: *const u8,
    uid: u32,
    gid: u32,
    flags: c_int,
) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::fchownat(fd, path, uid, gid, flags) })
}

const UTIME_NOW: c_long = 0x3fffffff;

/// utimensat(2). Both-UTIME_NOW collapses to a NULL times (musl's
/// normalization, fewer kernel-permission edge cases).
///
/// # Safety
/// `path` NUL-terminated; `times` NULL or two timespecs.
#[no_mangle]
pub unsafe extern "C" fn steelc_utimensat(
    fd: c_int,
    path: *const u8,
    times: *const c_long,
    flags: c_int,
) -> c_int {
    let mut t = times;
    if !times.is_null() {
        // SAFETY: two timespecs = four longs per contract.
        let ns = unsafe { (*times.add(1), *times.add(3)) };
        if ns == (UTIME_NOW, UTIME_NOW) {
            t = core::ptr::null();
        }
    }
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::utimensat(fd, path, t.cast(), flags) })
}

/// futimens(3): utimensat with a NULL path on the fd itself.
///
/// # Safety
/// `times` NULL or two timespecs.
#[no_mangle]
pub unsafe extern "C" fn steelc_futimens(fd: c_int, times: *const c_long) -> c_int {
    // SAFETY: caller contract.
    unsafe { steelc_utimensat(fd, core::ptr::null(), times, 0) }
}

/// timeval[2] -> timespec[2] for the utimes family; EINVAL on
/// out-of-range microseconds (musl).
///
/// # Safety
/// `tv` points at two timevals.
unsafe fn tv_to_ts(tv: *const c_long, ts: &mut [c_long; 4]) -> bool {
    for i in 0..2 {
        // SAFETY: caller contract.
        let (s, us) = unsafe { (*tv.add(2 * i), *tv.add(2 * i + 1)) };
        if !(0..1_000_000).contains(&us) {
            return false;
        }
        ts[2 * i] = s;
        ts[2 * i + 1] = us * 1000;
    }
    true
}

/// futimesat(2) (legacy): timeval precision over utimensat.
///
/// # Safety
/// `path` NUL-terminated; `tv` NULL or two timevals.
#[no_mangle]
pub unsafe extern "C" fn steelc_futimesat(fd: c_int, path: *const u8, tv: *const c_long) -> c_int {
    let mut ts = [0 as c_long; 4];
    let tp = if tv.is_null() {
        core::ptr::null()
    } else {
        // SAFETY: caller contract.
        if !unsafe { tv_to_ts(tv, &mut ts) } {
            steelc_rt::errno::set(err::EINVAL);
            return -1;
        }
        ts.as_ptr()
    };
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::utimensat(fd, path, tp.cast(), 0) })
}

/// utimes(2).
///
/// # Safety
/// As futimesat.
#[no_mangle]
pub unsafe extern "C" fn steelc_utimes(path: *const u8, tv: *const c_long) -> c_int {
    // SAFETY: caller contract.
    unsafe { steelc_futimesat(AT_FDCWD, path, tv) }
}

/// lutimes(3): utimes on the symlink itself.
///
/// # Safety
/// As futimesat.
#[no_mangle]
pub unsafe extern "C" fn steelc_lutimes(path: *const u8, tv: *const c_long) -> c_int {
    let mut ts = [0 as c_long; 4];
    let tp = if tv.is_null() {
        core::ptr::null()
    } else {
        // SAFETY: caller contract.
        if !unsafe { tv_to_ts(tv, &mut ts) } {
            steelc_rt::errno::set(err::EINVAL);
            return -1;
        }
        ts.as_ptr()
    };
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::utimensat(AT_FDCWD, path, tp.cast(), AT_SYMLINK_NOFOLLOW) })
}

/// utime(2) (legacy): whole seconds over utimensat.
///
/// # Safety
/// `path` NUL-terminated; `times` NULL or a struct utimbuf (two
/// time_t).
#[no_mangle]
pub unsafe extern "C" fn steelc_utime(path: *const u8, times: *const c_long) -> c_int {
    let mut ts = [0 as c_long; 4];
    let tp = if times.is_null() {
        core::ptr::null()
    } else {
        // SAFETY: caller contract (actime, modtime).
        ts[0] = unsafe { *times };
        // SAFETY: caller contract.
        ts[2] = unsafe { *times.add(1) };
        ts.as_ptr()
    };
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::utimensat(AT_FDCWD, path, tp.cast(), 0) })
}

/// mknod(2) via mknodat(AT_FDCWD).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_mknod(path: *const u8, mode: u32, dev: u64) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::mknodat(AT_FDCWD, path, mode, dev) })
}

/// mknodat(2).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_mknodat(fd: c_int, path: *const u8, mode: u32, dev: u64) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::mknodat(fd, path, mode, dev) })
}

/// realpath(3), musl's modern approach: open O_PATH, read the
/// /proc/self/fd link, verify the result still names the same object
/// (steelc_cstd::fs::realpath_fd). NULL `resolved` allocates.
///
/// # Safety
/// `path` NUL-terminated; `resolved` NULL or PATH_MAX writable bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_realpath(path: *const u8, resolved: *mut c_char) -> *mut c_char {
    if path.is_null() {
        steelc_rt::errno::set(err::EINVAL);
        return core::ptr::null_mut();
    }
    const O_PATH: usize = 0o10000000;
    const O_CLOEXEC: usize = 0o2000000;
    const O_NONBLOCK: usize = 0o4000;
    // SAFETY: caller contract.
    let fd = unsafe { steelc_sys::open_at(path, O_PATH | O_CLOEXEC | O_NONBLOCK, 0) };
    if fd < 0 {
        steelc_rt::errno::set(-fd);
        return core::ptr::null_mut();
    }
    let mut out = [0u8; cfs::PATH_MAX];
    let r = cfs::realpath_fd(fd, &mut out);
    steelc_sys::close(fd as isize);
    let len = match r {
        Ok(l) => l,
        Err(e) => {
            steelc_rt::errno::set(e);
            return core::ptr::null_mut();
        }
    };
    let dst = if resolved.is_null() {
        // SAFETY: allocation of len+1 bytes.
        let p = unsafe { crate::alloc::steelc_malloc(len + 1) };
        if p.is_null() {
            return core::ptr::null_mut(); // errno set by malloc
        }
        p.cast::<c_char>()
    } else {
        resolved
    };
    // SAFETY: dst has at least len+1 writable bytes (PATH_MAX contract
    // for caller buffers, exact allocation otherwise).
    unsafe { core::ptr::copy_nonoverlapping(out.as_ptr(), dst.cast::<u8>(), len + 1) };
    dst
}

/// The shared mkostemps engine: validate the template, randomize the
/// X region from getrandom, open O_EXCL (100 attempts, musl's count).
///
/// # Safety
/// `template` is a writable NUL-terminated buffer.
pub(crate) unsafe fn mkostemps_core(template: *mut u8, suffix_len: c_int, flags: c_int) -> c_int {
    // SAFETY: caller contract.
    let l = unsafe { crate::string::steelc_strlen(template) };
    let sl = suffix_len as usize;
    if suffix_len < 0 || l < 6 || sl > l - 6 {
        steelc_rt::errno::set(err::EINVAL);
        return -1;
    }
    // SAFETY: in-bounds: l-sl-6 >= 0 checked above.
    let xs = unsafe { core::slice::from_raw_parts_mut(template.add(l - sl - 6), 6) };
    if xs != b"XXXXXX" {
        steelc_rt::errno::set(err::EINVAL);
        return -1;
    }
    const O_ACCMODE: c_int = 0o3;
    const O_RDWR: usize = 2;
    const O_CREAT: usize = 0o100;
    const O_EXCL: usize = 0o200;
    let flags = (flags - (flags & O_ACCMODE)) as usize;
    for _ in 0..100 {
        cfs::randname(xs);
        // SAFETY: template stays NUL-terminated.
        let fd = unsafe { steelc_sys::open_at(template, flags | O_RDWR | O_CREAT | O_EXCL, 0o600) };
        if fd >= 0 {
            return fd;
        }
        if fd != -err::EEXIST {
            steelc_rt::errno::set(-fd);
            xs.copy_from_slice(b"XXXXXX");
            return -1;
        }
    }
    xs.copy_from_slice(b"XXXXXX");
    steelc_rt::errno::set(err::EEXIST);
    -1
}

/// mkostemp(3).
///
/// # Safety
/// `template` writable, NUL-terminated, ending in XXXXXX.
#[no_mangle]
pub unsafe extern "C" fn steelc_mkostemp(template: *mut u8, flags: c_int) -> c_int {
    // SAFETY: caller contract.
    unsafe { mkostemps_core(template, 0, flags) }
}

/// mkostemps(3).
///
/// # Safety
/// `template` writable, NUL-terminated, XXXXXX before a suffix_len
/// suffix.
#[no_mangle]
pub unsafe extern "C" fn steelc_mkostemps(
    template: *mut u8,
    suffix_len: c_int,
    flags: c_int,
) -> c_int {
    // SAFETY: caller contract.
    unsafe { mkostemps_core(template, suffix_len, flags) }
}

/// mkstemps(3).
///
/// # Safety
/// As mkostemps.
#[no_mangle]
pub unsafe extern "C" fn steelc_mkstemps(template: *mut u8, suffix_len: c_int) -> c_int {
    // SAFETY: caller contract.
    unsafe { mkostemps_core(template, suffix_len, 0) }
}

/// mkdtemp(3): private directory (0700), names from getrandom.
///
/// # Safety
/// `template` writable, NUL-terminated, ending in XXXXXX.
#[no_mangle]
pub unsafe extern "C" fn steelc_mkdtemp(template: *mut u8) -> *mut c_char {
    // SAFETY: caller contract.
    let l = unsafe { crate::string::steelc_strlen(template) };
    if l < 6 {
        steelc_rt::errno::set(err::EINVAL);
        return core::ptr::null_mut();
    }
    // SAFETY: l >= 6.
    let xs = unsafe { core::slice::from_raw_parts_mut(template.add(l - 6), 6) };
    if xs != b"XXXXXX" {
        steelc_rt::errno::set(err::EINVAL);
        return core::ptr::null_mut();
    }
    for _ in 0..100 {
        cfs::randname(xs);
        // SAFETY: template stays NUL-terminated.
        let r = unsafe { steelc_sys::mkdirat(AT_FDCWD, template, 0o700) };
        if r == 0 {
            return template.cast();
        }
        if r != -(err::EEXIST as isize) {
            steelc_rt::errno::set(-(r as i32));
            xs.copy_from_slice(b"XXXXXX");
            return core::ptr::null_mut();
        }
    }
    xs.copy_from_slice(b"XXXXXX");
    steelc_rt::errno::set(err::EEXIST);
    core::ptr::null_mut()
}

/// statfs(2). The buffer is zeroed first (musl: the kernel may write a
/// shorter struct on foreign ABIs; cheap insurance).
///
/// # Safety
/// `path` NUL-terminated; `buf` a valid struct statfs.
#[no_mangle]
pub unsafe extern "C" fn steelc_statfs(path: *const u8, buf: *mut cfs::StatFs) -> c_int {
    // SAFETY: caller contract.
    unsafe { buf.write(cfs::StatFs::default()) };
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::statfs(path, buf.cast()) })
}

/// fstatfs(2).
///
/// # Safety
/// `buf` a valid struct statfs.
#[no_mangle]
pub unsafe extern "C" fn steelc_fstatfs(fd: c_int, buf: *mut cfs::StatFs) -> c_int {
    // SAFETY: caller contract.
    unsafe { buf.write(cfs::StatFs::default()) };
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::fstatfs(fd, buf.cast()) })
}

/// statvfs(3): statfs + musl's exact field conversion.
///
/// # Safety
/// `path` NUL-terminated; `buf` a valid struct statvfs.
#[no_mangle]
pub unsafe extern "C" fn steelc_statvfs(path: *const u8, buf: *mut cfs::StatVfs) -> c_int {
    let mut k = cfs::StatFs::default();
    // SAFETY: caller contract; k is a full statfs.
    let r = unsafe { steelc_sys::statfs(path, (&mut k as *mut cfs::StatFs).cast()) };
    if r < 0 {
        return ret(r);
    }
    // SAFETY: caller contract.
    unsafe { buf.write(cfs::statvfs_from_statfs(&k)) };
    0
}

/// fstatvfs(3).
///
/// # Safety
/// `buf` a valid struct statvfs.
#[no_mangle]
pub unsafe extern "C" fn steelc_fstatvfs(fd: c_int, buf: *mut cfs::StatVfs) -> c_int {
    let mut k = cfs::StatFs::default();
    // SAFETY: k is a full statfs.
    let r = unsafe { steelc_sys::fstatfs(fd, (&mut k as *mut cfs::StatFs).cast()) };
    if r < 0 {
        return ret(r);
    }
    // SAFETY: caller contract.
    unsafe { buf.write(cfs::statvfs_from_statfs(&k)) };
    0
}
