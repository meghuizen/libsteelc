//! opendir/readdir/closedir: DIR is opaque in the musl ABI, so the
//! layout here is ours. struct dirent passes through: the kernel's
//! linux_dirent64 layout equals musl's struct dirent.

use crate::errno::err;
use core::ffi::{c_int, c_void};

const BUF: usize = 2048;

/// Opaque DIR object (heap-allocated by opendir).
#[repr(C)]
pub struct Dir {
    fd: c_int,
    /// Read cursor in buf.
    pos: usize,
    /// Valid bytes in buf.
    end: usize,
    buf: [u8; BUF],
}

/// opendir(3).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_opendir(path: *const u8) -> *mut Dir {
    const O_RDONLY: usize = 0;
    const O_DIRECTORY: usize = 0o200000;
    const O_CLOEXEC: usize = 0o2000000;
    // SAFETY: caller contract.
    let fd = unsafe { steelc_sys::open_at(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0) };
    if fd < 0 {
        steelc_rt::errno::set(-fd);
        return core::ptr::null_mut();
    }
    let dir = steelc_alloc::malloc(core::mem::size_of::<Dir>()).cast::<Dir>();
    if dir.is_null() {
        steelc_sys::close(fd as isize);
        steelc_rt::errno::set(err::ENOMEM);
        return core::ptr::null_mut();
    }
    // SAFETY: freshly allocated, sized for Dir.
    unsafe {
        (*dir).fd = fd;
        (*dir).pos = 0;
        (*dir).end = 0;
    }
    dir
}

/// fdopendir(3).
#[no_mangle]
pub extern "C" fn steelc_fdopendir(fd: c_int) -> *mut Dir {
    let dir = steelc_alloc::malloc(core::mem::size_of::<Dir>()).cast::<Dir>();
    if dir.is_null() {
        steelc_rt::errno::set(err::ENOMEM);
        return core::ptr::null_mut();
    }
    // SAFETY: freshly allocated.
    unsafe {
        (*dir).fd = fd;
        (*dir).pos = 0;
        (*dir).end = 0;
    }
    dir
}

/// readdir(3): returns a pointer into the DIR's buffer (invalidated by
/// the next readdir on the same DIR, per POSIX), NULL at end/error.
///
/// # Safety
/// `dir` came from opendir and is not used concurrently (readdir is
/// not required to be thread-safe on one DIR).
#[no_mangle]
pub unsafe extern "C" fn steelc_readdir(dir: *mut Dir) -> *mut c_void {
    if dir.is_null() {
        steelc_rt::errno::set(err::EINVAL);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let d = unsafe { &mut *dir };
    if d.pos >= d.end {
        // SAFETY: buf is BUF bytes.
        let n = unsafe { steelc_sys::getdents64(d.fd, d.buf.as_mut_ptr(), BUF) };
        if n <= 0 {
            if n < 0 {
                steelc_rt::errno::set(-(n as i32));
            }
            return core::ptr::null_mut();
        }
        d.pos = 0;
        d.end = n as usize;
    }
    let entry = d.buf[d.pos..].as_mut_ptr();
    // linux_dirent64: u64 ino, i64 off, u16 reclen at offset 16.
    // SAFETY: the kernel wrote a whole entry here.
    let reclen = unsafe { u16::from_ne_bytes([*entry.add(16), *entry.add(17)]) } as usize;
    d.pos += reclen;
    entry.cast()
}

/// closedir(3).
///
/// # Safety
/// `dir` came from opendir and is not used after this call.
#[no_mangle]
pub unsafe extern "C" fn steelc_closedir(dir: *mut Dir) -> c_int {
    if dir.is_null() {
        steelc_rt::errno::set(err::EINVAL);
        return -1;
    }
    // SAFETY: caller contract.
    let fd = unsafe { (*dir).fd };
    let r = steelc_sys::close(fd as isize);
    steelc_alloc::free(dir.cast());
    if r < 0 {
        steelc_rt::errno::set(-(r as i32));
        return -1;
    }
    0
}

/// dirfd(3).
///
/// # Safety
/// `dir` came from opendir.
#[no_mangle]
pub unsafe extern "C" fn steelc_dirfd(dir: *mut Dir) -> c_int {
    // SAFETY: caller contract.
    unsafe { (*dir).fd }
}

/// rewinddir(3).
///
/// # Safety
/// `dir` came from opendir.
#[no_mangle]
pub unsafe extern "C" fn steelc_rewinddir(dir: *mut Dir) {
    // SAFETY: caller contract.
    let d = unsafe { &mut *dir };
    steelc_sys::lseek(d.fd, 0, 0);
    d.pos = 0;
    d.end = 0;
}
