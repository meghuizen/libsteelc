//! unistd.h surface: raw fd I/O. Delegation only (see CLAUDE.md): the
//! syscalls live in steelc-sys; this layer converts the C types and
//! moves the kernel's -errno into errno.

use crate::errno::set_errno_neg;
use core::ffi::{c_int, c_void};

/// write(2).
///
/// # Safety
/// `buf` must be readable for `count` bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_write(fd: c_int, buf: *const c_void, count: usize) -> isize {
    if count == 0 {
        return 0;
    }
    if buf.is_null() {
        steelc_rt::errno::set(crate::errno::err::EINVAL);
        return -1;
    }
    // SAFETY: caller guarantees buf/count.
    let b = unsafe { core::slice::from_raw_parts(buf.cast::<u8>(), count) };
    set_errno_neg(steelc_sys::write(fd as isize, b))
}

/// read(2).
///
/// # Safety
/// `buf` must be writable for `count` bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_read(fd: c_int, buf: *mut c_void, count: usize) -> isize {
    if count == 0 {
        return 0;
    }
    if buf.is_null() {
        steelc_rt::errno::set(crate::errno::err::EINVAL);
        return -1;
    }
    // SAFETY: caller guarantees buf/count.
    let b = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), count) };
    set_errno_neg(steelc_sys::read(fd as isize, b))
}

/// close(2).
#[no_mangle]
pub extern "C" fn steelc_close(fd: c_int) -> c_int {
    set_errno_neg(steelc_sys::close(fd as isize)) as c_int
}

/// lseek(2).
#[no_mangle]
pub extern "C" fn steelc_lseek(fd: c_int, off: i64, whence: c_int) -> i64 {
    let r = steelc_sys::lseek(fd, off, whence);
    if r < 0 {
        steelc_rt::errno::set((-r) as i32);
        return -1;
    }
    r
}

/// getpid(2).
#[no_mangle]
pub extern "C" fn steelc_getpid() -> c_int {
    steelc_sys::getpid() as c_int
}

/// _exit(2): terminate the process without running atexit handlers.
#[no_mangle]
pub extern "C" fn steelc__exit(code: c_int) -> ! {
    steelc_sys::exit_group(code)
}
