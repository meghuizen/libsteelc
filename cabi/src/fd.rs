//! fd I/O breadth: positional and vectored reads/writes, in-kernel
//! copies (sendfile/splice/copy_file_range), allocation/truncation,
//! sync and advisory locking. Pure delegation to steelc-sys with errno
//! mapping — no buffering, no copies, no allocation on any path here
//! (the performance contract for raw I/O).

use crate::errno::{err, set_errno_neg};
use core::ffi::{c_int, c_void};
use steelc_sys::IoVec;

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
fn ret_ssize(r: isize) -> isize {
    set_errno_neg(r)
}

/// pread(2) (pread64: off_t is always 64-bit in the musl ABI).
///
/// # Safety
/// `buf` writable for `n` bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_pread(fd: c_int, buf: *mut c_void, n: usize, off: i64) -> isize {
    // SAFETY: caller contract.
    ret_ssize(unsafe { steelc_sys::pread(fd, buf.cast(), n, off) })
}

/// pwrite(2).
///
/// # Safety
/// `buf` readable for `n` bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_pwrite(fd: c_int, buf: *const c_void, n: usize, off: i64) -> isize {
    // SAFETY: caller contract.
    ret_ssize(unsafe { steelc_sys::pwrite(fd, buf.cast(), n, off) })
}

/// readv(2).
///
/// # Safety
/// `iov` valid for `cnt` entries, each describing writable memory.
#[no_mangle]
pub unsafe extern "C" fn steelc_readv(fd: c_int, iov: *const IoVec, cnt: c_int) -> isize {
    if cnt < 0 {
        steelc_rt::errno::set(err::EINVAL);
        return -1;
    }
    // SAFETY: caller contract.
    let v = unsafe { core::slice::from_raw_parts(iov, cnt as usize) };
    // SAFETY: caller contract.
    ret_ssize(unsafe { steelc_sys::readv(fd, v) })
}

/// writev(2).
///
/// # Safety
/// `iov` valid for `cnt` entries, each describing readable memory.
#[no_mangle]
pub unsafe extern "C" fn steelc_writev(fd: c_int, iov: *const IoVec, cnt: c_int) -> isize {
    if cnt < 0 {
        steelc_rt::errno::set(err::EINVAL);
        return -1;
    }
    // SAFETY: caller contract.
    let v = unsafe { core::slice::from_raw_parts(iov, cnt as usize) };
    // SAFETY: caller contract.
    ret_ssize(unsafe { steelc_sys::writev(fd, v) })
}

/// preadv(2).
///
/// # Safety
/// As readv.
#[no_mangle]
pub unsafe extern "C" fn steelc_preadv(
    fd: c_int,
    iov: *const IoVec,
    cnt: c_int,
    off: i64,
) -> isize {
    // SAFETY: caller contract.
    ret_ssize(unsafe { steelc_sys::preadv(fd, iov, cnt as usize, off) })
}

/// pwritev(2).
///
/// # Safety
/// As writev.
#[no_mangle]
pub unsafe extern "C" fn steelc_pwritev(
    fd: c_int,
    iov: *const IoVec,
    cnt: c_int,
    off: i64,
) -> isize {
    // SAFETY: caller contract.
    ret_ssize(unsafe { steelc_sys::pwritev(fd, iov, cnt as usize, off) })
}

/// preadv2(2) with RWF_* flags (off == -1: current position).
///
/// # Safety
/// As readv.
#[no_mangle]
pub unsafe extern "C" fn steelc_preadv2(
    fd: c_int,
    iov: *const IoVec,
    cnt: c_int,
    off: i64,
    flags: c_int,
) -> isize {
    // SAFETY: caller contract.
    ret_ssize(unsafe { steelc_sys::preadv2(fd, iov, cnt as usize, off, flags) })
}

/// pwritev2(2).
///
/// # Safety
/// As writev.
#[no_mangle]
pub unsafe extern "C" fn steelc_pwritev2(
    fd: c_int,
    iov: *const IoVec,
    cnt: c_int,
    off: i64,
    flags: c_int,
) -> isize {
    // SAFETY: caller contract.
    ret_ssize(unsafe { steelc_sys::pwritev2(fd, iov, cnt as usize, off, flags) })
}

/// dup(2).
#[no_mangle]
pub extern "C" fn steelc_dup(fd: c_int) -> c_int {
    ret(steelc_sys::dup(fd))
}

/// dup3(2) (the kernel rejects old == new and bad flags itself).
#[no_mangle]
pub extern "C" fn steelc_dup3(old: c_int, new: c_int, flags: c_int) -> c_int {
    ret(steelc_sys::dup3(old, new, flags))
}

/// copy_file_range(2).
///
/// # Safety
/// Offset pointers NULL or valid off_t cells.
#[no_mangle]
pub unsafe extern "C" fn steelc_copy_file_range(
    fd_in: c_int,
    off_in: *mut i64,
    fd_out: c_int,
    off_out: *mut i64,
    len: usize,
    flags: u32,
) -> isize {
    // SAFETY: caller contract.
    ret_ssize(unsafe { steelc_sys::copy_file_range(fd_in, off_in, fd_out, off_out, len, flags) })
}

/// sendfile(2).
///
/// # Safety
/// `ofs` NULL or a valid off_t cell.
#[no_mangle]
pub unsafe extern "C" fn steelc_sendfile(
    out_fd: c_int,
    in_fd: c_int,
    ofs: *mut i64,
    count: usize,
) -> isize {
    // SAFETY: caller contract.
    ret_ssize(unsafe { steelc_sys::sendfile(out_fd, in_fd, ofs, count) })
}

/// splice(2).
///
/// # Safety
/// Offset pointers NULL or valid off_t cells.
#[no_mangle]
pub unsafe extern "C" fn steelc_splice(
    fd_in: c_int,
    off_in: *mut i64,
    fd_out: c_int,
    off_out: *mut i64,
    len: usize,
    flags: u32,
) -> isize {
    // SAFETY: caller contract.
    ret_ssize(unsafe { steelc_sys::splice(fd_in, off_in, fd_out, off_out, len, flags) })
}

/// tee(2).
#[no_mangle]
pub extern "C" fn steelc_tee(fd_in: c_int, fd_out: c_int, len: usize, flags: u32) -> isize {
    ret_ssize(steelc_sys::tee(fd_in, fd_out, len, flags))
}

/// vmsplice(2).
///
/// # Safety
/// `iov` valid for `cnt` readable segments.
#[no_mangle]
pub unsafe extern "C" fn steelc_vmsplice(
    fd: c_int,
    iov: *const IoVec,
    cnt: usize,
    flags: u32,
) -> isize {
    // SAFETY: caller contract.
    ret_ssize(unsafe { steelc_sys::vmsplice(fd, iov, cnt, flags) })
}

/// posix_fadvise(3): returns the error NUMBER (POSIX shape), 0 on
/// success; errno is not written (musl's contract).
#[no_mangle]
pub extern "C" fn steelc_posix_fadvise(fd: c_int, off: i64, len: i64, advice: c_int) -> c_int {
    -(steelc_sys::fadvise(fd, off, len, advice) as c_int)
}

/// posix_fallocate(3): fallocate(mode 0); returns the error NUMBER
/// (EOPNOTSUPP passes through from filesystems without support, as in
/// musl — no write-emulation fallback, which would break concurrent
/// readers).
#[no_mangle]
pub extern "C" fn steelc_posix_fallocate(fd: c_int, off: i64, len: i64) -> c_int {
    -(steelc_sys::fallocate(fd, 0, off, len) as c_int)
}

/// fallocate(2) (Linux: mode exposed).
#[no_mangle]
pub extern "C" fn steelc_fallocate(fd: c_int, mode: c_int, off: i64, len: i64) -> c_int {
    ret(steelc_sys::fallocate(fd, mode, off, len))
}

/// ftruncate(2).
#[no_mangle]
pub extern "C" fn steelc_ftruncate(fd: c_int, len: i64) -> c_int {
    ret(steelc_sys::ftruncate(fd, len))
}

/// truncate(2).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_truncate(path: *const u8, len: i64) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::truncate(path, len) })
}

/// sync(2) (never fails).
#[no_mangle]
pub extern "C" fn steelc_sync() {
    steelc_sys::sync();
}

/// fsync(2).
#[no_mangle]
pub extern "C" fn steelc_fsync(fd: c_int) -> c_int {
    ret(steelc_sys::fsync(fd))
}

/// fdatasync(2).
#[no_mangle]
pub extern "C" fn steelc_fdatasync(fd: c_int) -> c_int {
    ret(steelc_sys::fdatasync(fd))
}

/// syncfs(2).
#[no_mangle]
pub extern "C" fn steelc_syncfs(fd: c_int) -> c_int {
    ret(steelc_sys::syncfs(fd))
}

/// flock(2).
#[no_mangle]
pub extern "C" fn steelc_flock(fd: c_int, op: c_int) -> c_int {
    ret(steelc_sys::flock(fd, op))
}

/// struct flock, musl/kernel layout on our 64-bit arches.
#[repr(C)]
struct Flock {
    l_type: i16,
    l_whence: i16,
    l_start: i64,
    l_len: i64,
    l_pid: c_int,
}

/// lockf(3) over fcntl record locks (musl's mapping).
#[no_mangle]
pub extern "C" fn steelc_lockf(fd: c_int, op: c_int, size: i64) -> c_int {
    const F_ULOCK: c_int = 0;
    const F_LOCK: c_int = 1;
    const F_TLOCK: c_int = 2;
    const F_TEST: c_int = 3;
    const F_RDLCK: i16 = 0;
    const F_WRLCK: i16 = 1;
    const F_UNLCK: i16 = 2;
    const F_GETLK: c_int = 5;
    const F_SETLK: c_int = 6;
    const F_SETLKW: c_int = 7;
    const SEEK_CUR: i16 = 1;
    let mut l = Flock {
        l_type: F_WRLCK,
        l_whence: SEEK_CUR,
        l_start: 0,
        l_len: size,
        l_pid: 0,
    };
    match op {
        F_TEST => {
            l.l_type = F_RDLCK;
            let r = steelc_sys::fcntl(fd, F_GETLK, &mut l as *mut Flock as usize);
            if r < 0 {
                return ret(r);
            }
            if l.l_type == F_UNLCK || l.l_pid == steelc_sys::getpid() as c_int {
                return 0;
            }
            steelc_rt::errno::set(err::EACCES);
            -1
        }
        F_ULOCK | F_TLOCK => {
            if op == F_ULOCK {
                l.l_type = F_UNLCK;
            }
            ret(steelc_sys::fcntl(
                fd,
                F_SETLK,
                &mut l as *mut Flock as usize,
            ))
        }
        F_LOCK => ret(steelc_sys::fcntl(
            fd,
            F_SETLKW,
            &mut l as *mut Flock as usize,
        )),
        _ => {
            steelc_rt::errno::set(err::EINVAL);
            -1
        }
    }
}
