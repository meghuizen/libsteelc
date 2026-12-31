//! POSIX message queues: pure delegation to the mq_* syscalls (musl
//! src/mq, MIT). struct mq_attr and struct timespec pass through
//! untouched (musl layout == kernel layout on our arches). The one piece
//! of logic, SIGEV_THREAD notification, lives in thread::mqnotify.
//!
//! Names are validated at the libc edge like musl validates shm names
//! (src/mman/shm_open.c): leading slashes are stripped, the remainder
//! must be non-empty, free of '/', not "." or "..", and at most NAME_MAX
//! bytes. The kernel enforces the same envelope; validating here gives
//! the musl errno (EINVAL/ENAMETOOLONG) without a syscall.

use crate::errno::err;
use core::ffi::{c_char, c_int};

const NAME_MAX: usize = 255;

/// Validate and strip an mq name: returns the pointer past the leading
/// slashes, or an errno value.
///
/// # Safety
/// `name` NUL-terminated.
unsafe fn mq_name(mut name: *const u8) -> Result<*const u8, i32> {
    if name.is_null() {
        return Err(err::EINVAL);
    }
    // SAFETY: caller contract; reads stop at the first non-'/' byte.
    unsafe {
        while *name == b'/' {
            name = name.add(1);
        }
    }
    let mut n = 0usize;
    loop {
        // SAFETY: within the NUL-terminated string (n stops at NUL/cap).
        let b = unsafe { *name.add(n) };
        if b == 0 {
            break;
        }
        if b == b'/' {
            return Err(err::EINVAL);
        }
        n += 1;
        if n > NAME_MAX {
            return Err(err::ENAMETOOLONG);
        }
    }
    // SAFETY: n <= NAME_MAX bytes were read above.
    let dots = (1..=2).contains(&n) && unsafe { *name == b'.' && *name.add(n - 1) == b'.' };
    if n == 0 || dots {
        return Err(err::EINVAL);
    }
    Ok(name)
}

#[inline]
fn ret(r: isize) -> c_int {
    crate::errno::set_errno_neg(r) as c_int
}

/// mq_open(3). Variadic in the ABI; mode/attr slots pass through raw
/// (register-compatible on our targets) and are only read under O_CREAT.
///
/// # Safety
/// `name` NUL-terminated; `attr` NULL or a valid struct mq_attr when
/// O_CREAT is set.
#[no_mangle]
pub unsafe extern "C" fn steelc_mq_open(
    name: *const c_char,
    flags: c_int,
    mode: u32,
    attr: *const u8,
) -> c_int {
    const O_CREAT: c_int = 0o100;
    // SAFETY: caller contract.
    let name = match unsafe { mq_name(name.cast()) } {
        Ok(p) => p,
        Err(e) => {
            steelc_rt::errno::set(e);
            return -1;
        }
    };
    let (mode, attr) = if flags & O_CREAT != 0 {
        (mode, attr)
    } else {
        (0, core::ptr::null())
    };
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::mq_open(name, flags, mode, attr) })
}

/// mq_close(3): close(2) on the descriptor (musl).
#[no_mangle]
pub extern "C" fn steelc_mq_close(mqd: c_int) -> c_int {
    ret(steelc_sys::close(mqd as isize))
}

/// mq_unlink(3). EPERM folds to EACCES (musl).
///
/// # Safety
/// `name` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_mq_unlink(name: *const c_char) -> c_int {
    const EPERM: isize = 1;
    // SAFETY: caller contract.
    let name = match unsafe { mq_name(name.cast()) } {
        Ok(p) => p,
        Err(e) => {
            steelc_rt::errno::set(e);
            return -1;
        }
    };
    // SAFETY: caller contract.
    let mut r = unsafe { steelc_sys::mq_unlink(name) };
    if r == -EPERM {
        r = -(err::EACCES as isize);
    }
    ret(r)
}

/// mq_send(3): mq_timedsend without a deadline.
///
/// # Safety
/// `msg` valid for `len`.
#[no_mangle]
pub unsafe extern "C" fn steelc_mq_send(
    mqd: c_int,
    msg: *const c_char,
    len: usize,
    prio: u32,
) -> c_int {
    // SAFETY: caller contract.
    unsafe { steelc_mq_timedsend(mqd, msg, len, prio, core::ptr::null()) }
}

/// mq_timedsend(3).
///
/// # Safety
/// `msg` valid for `len`; `at` NULL or a valid timespec.
#[no_mangle]
pub unsafe extern "C" fn steelc_mq_timedsend(
    mqd: c_int,
    msg: *const c_char,
    len: usize,
    prio: u32,
    at: *const u8,
) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::mq_timedsend(mqd, msg.cast(), len, prio, at) })
}

/// mq_receive(3): mq_timedreceive without a deadline.
///
/// # Safety
/// `msg` valid for `len`; `prio` NULL or valid u32.
#[no_mangle]
pub unsafe extern "C" fn steelc_mq_receive(
    mqd: c_int,
    msg: *mut c_char,
    len: usize,
    prio: *mut u32,
) -> isize {
    // SAFETY: caller contract.
    unsafe { steelc_mq_timedreceive(mqd, msg, len, prio, core::ptr::null()) }
}

/// mq_timedreceive(3).
///
/// # Safety
/// `msg` valid for `len`; `prio` NULL or valid u32; `at` NULL or a valid
/// timespec.
#[no_mangle]
pub unsafe extern "C" fn steelc_mq_timedreceive(
    mqd: c_int,
    msg: *mut c_char,
    len: usize,
    prio: *mut u32,
    at: *const u8,
) -> isize {
    // SAFETY: caller contract.
    crate::errno::set_errno_neg(unsafe {
        steelc_sys::mq_timedreceive(mqd, msg.cast(), len, prio, at)
    })
}

/// mq_getattr(3): mq_setattr with no new attributes (musl).
///
/// # Safety
/// `attr` a valid struct mq_attr.
#[no_mangle]
pub unsafe extern "C" fn steelc_mq_getattr(mqd: c_int, attr: *mut u8) -> c_int {
    // SAFETY: caller contract.
    unsafe { steelc_mq_setattr(mqd, core::ptr::null(), attr) }
}

/// mq_setattr(3) via mq_getsetattr(2).
///
/// # Safety
/// `new` NULL or a valid struct mq_attr; `old` NULL or a valid struct
/// mq_attr the kernel writes.
#[no_mangle]
pub unsafe extern "C" fn steelc_mq_setattr(mqd: c_int, new: *const u8, old: *mut u8) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::mq_getsetattr(mqd, new, old) })
}

/// mq_notify(3): delegation to thread::mqnotify (SIGEV_THREAD spawns the
/// helper thread there; everything else is the raw syscall).
///
/// # Safety
/// `sev` NULL or a valid struct sigevent.
#[no_mangle]
pub unsafe extern "C" fn steelc_mq_notify(mqd: c_int, sev: *const u8) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_thread::mqnotify::mq_notify(mqd, sev.cast()) })
}
