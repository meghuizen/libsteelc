//! Event and notification fds (the December-2026 Linux core): epoll,
//! eventfd, timerfd, signalfd, inotify, plus select/pselect/ppoll over
//! their modern primitives (pselect6/ppoll — the classic syscalls do
//! not exist on aarch64/riscv64). All conversions on the stack, no
//! allocation anywhere.

use crate::errno::err;
use crate::unistd::{steelc_read, steelc_write};
use core::ffi::{c_int, c_long};

#[inline]
fn ret(r: isize) -> c_int {
    if r < 0 {
        steelc_rt::errno::set(-(r as i32));
        -1
    } else {
        r as c_int
    }
}

/// epoll_create(2): the size is only validated (musl).
#[no_mangle]
pub extern "C" fn steelc_epoll_create(size: c_int) -> c_int {
    if size <= 0 {
        steelc_rt::errno::set(err::EINVAL);
        return -1;
    }
    steelc_epoll_create1(0)
}

/// epoll_create1(2).
#[no_mangle]
pub extern "C" fn steelc_epoll_create1(flags: c_int) -> c_int {
    ret(steelc_sys::epoll_create1(flags))
}

/// epoll_ctl(2).
///
/// # Safety
/// `ev` NULL (DEL) or a valid struct epoll_event.
#[no_mangle]
pub unsafe extern "C" fn steelc_epoll_ctl(epfd: c_int, op: c_int, fd: c_int, ev: *mut u8) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::epoll_ctl(epfd, op, fd, ev) })
}

/// epoll_pwait(2).
///
/// # Safety
/// `ev` valid for `cnt` epoll_event entries; `sigs` NULL or a sigset
/// (the kernel reads its first 8 bytes — signals 1..64 are all Linux
/// has).
#[no_mangle]
pub unsafe extern "C" fn steelc_epoll_pwait(
    epfd: c_int,
    ev: *mut u8,
    cnt: c_int,
    timeout: c_int,
    sigs: *const u64,
) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::epoll_pwait(epfd, ev, cnt, timeout, sigs) })
}

/// epoll_wait(2) = epoll_pwait without a mask.
///
/// # Safety
/// `ev` valid for `cnt` entries.
#[no_mangle]
pub unsafe extern "C" fn steelc_epoll_wait(
    epfd: c_int,
    ev: *mut u8,
    cnt: c_int,
    timeout: c_int,
) -> c_int {
    // SAFETY: caller contract.
    unsafe { steelc_epoll_pwait(epfd, ev, cnt, timeout, core::ptr::null()) }
}

/// eventfd(2) via eventfd2 (the flagless syscall is pre-2.6.27).
#[no_mangle]
pub extern "C" fn steelc_eventfd(count: u32, flags: c_int) -> c_int {
    ret(steelc_sys::eventfd2(count, flags))
}

/// eventfd_read(3): one full 8-byte counter read (an eventfd is an
/// ordinary fd; short reads do not exist for it).
///
/// # Safety
/// `value` a valid u64 cell.
#[no_mangle]
pub unsafe extern "C" fn steelc_eventfd_read(fd: c_int, value: *mut u64) -> c_int {
    // SAFETY: caller contract.
    let r = unsafe { steelc_read(fd, value.cast(), 8) };
    if r == 8 {
        0
    } else {
        -1
    }
}

/// eventfd_write(3).
#[no_mangle]
pub extern "C" fn steelc_eventfd_write(fd: c_int, value: u64) -> c_int {
    let v = value;
    // SAFETY: v lives across the call.
    let r = unsafe { steelc_write(fd, (&v as *const u64).cast(), 8) };
    if r == 8 {
        0
    } else {
        -1
    }
}

/// timerfd_create(2).
#[no_mangle]
pub extern "C" fn steelc_timerfd_create(clockid: c_int, flags: c_int) -> c_int {
    ret(steelc_sys::timerfd_create(clockid, flags))
}

/// timerfd_settime(2).
///
/// # Safety
/// `new` a valid itimerspec; `old` NULL or itimerspec storage.
#[no_mangle]
pub unsafe extern "C" fn steelc_timerfd_settime(
    fd: c_int,
    flags: c_int,
    new: *const u8,
    old: *mut u8,
) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::timerfd_settime(fd, flags, new, old) })
}

/// timerfd_gettime(2).
///
/// # Safety
/// `cur` itimerspec storage.
#[no_mangle]
pub unsafe extern "C" fn steelc_timerfd_gettime(fd: c_int, cur: *mut u8) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::timerfd_gettime(fd, cur) })
}

/// signalfd(2) via signalfd4 (kernel sigset = first 8 bytes of musl's).
///
/// # Safety
/// `sigs` a valid sigset_t.
#[no_mangle]
pub unsafe extern "C" fn steelc_signalfd(fd: c_int, sigs: *const u64, flags: c_int) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::signalfd4(fd, sigs, flags) })
}

/// inotify_init(2).
#[no_mangle]
pub extern "C" fn steelc_inotify_init() -> c_int {
    steelc_inotify_init1(0)
}

/// inotify_init1(2).
#[no_mangle]
pub extern "C" fn steelc_inotify_init1(flags: c_int) -> c_int {
    ret(steelc_sys::inotify_init1(flags))
}

/// inotify_add_watch(2).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_inotify_add_watch(fd: c_int, path: *const u8, mask: u32) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::inotify_add_watch(fd, path, mask) })
}

/// inotify_rm_watch(2).
#[no_mangle]
pub extern "C" fn steelc_inotify_rm_watch(fd: c_int, wd: c_int) -> c_int {
    ret(steelc_sys::inotify_rm_watch(fd, wd))
}

/// FD_SETSIZE: an fd_set is 1024 bits, always.
const FD_SETSIZE: c_int = 1024;

/// pselect(2) via pselect6. Hardening beyond musl: `n` is bounded to
/// FD_SETSIZE, so a confused caller can never make the kernel read or
/// write past a 128-byte fd_set (with fd >= 1024 musl silently lets
/// the kernel overrun the user's buffers). The timeout is copied to
/// the stack — the kernel's write-back of remaining time never touches
/// the caller's struct (musl semantics).
///
/// # Safety
/// fd_set pointers NULL or valid fd_sets; `ts` NULL or a timespec;
/// `mask` NULL or a sigset_t.
#[no_mangle]
pub unsafe extern "C" fn steelc_pselect(
    n: c_int,
    rfds: *mut u8,
    wfds: *mut u8,
    efds: *mut u8,
    ts: *const c_long,
    mask: *const u64,
) -> c_int {
    if !(0..=FD_SETSIZE).contains(&n) {
        steelc_rt::errno::set(err::EINVAL);
        return -1;
    }
    let mut tcopy = [0 as c_long; 2];
    let tp = if ts.is_null() {
        core::ptr::null_mut()
    } else {
        // SAFETY: caller contract.
        tcopy[0] = unsafe { *ts };
        // SAFETY: caller contract.
        tcopy[1] = unsafe { *ts.add(1) };
        tcopy.as_mut_ptr()
    };
    // SAFETY: caller contract; tcopy outlives the call.
    ret(unsafe { steelc_sys::pselect6(n, rfds, wfds, efds, tp.cast(), mask) })
}

/// select(2) via pselect6 (no SYS_select on aarch64/riscv64), with
/// musl's exact timeval normalization (negative components EINVAL,
/// saturation at time_t max) and the same FD_SETSIZE bounds guard as
/// pselect. The caller's timeval is never written back (musl).
///
/// # Safety
/// fd_set pointers NULL or valid fd_sets; `tv` NULL or a timeval.
#[no_mangle]
pub unsafe extern "C" fn steelc_select(
    n: c_int,
    rfds: *mut u8,
    wfds: *mut u8,
    efds: *mut u8,
    tv: *mut c_long,
) -> c_int {
    if !(0..=FD_SETSIZE).contains(&n) {
        steelc_rt::errno::set(err::EINVAL);
        return -1;
    }
    let mut ts = [0 as c_long; 2];
    let tp = if tv.is_null() {
        core::ptr::null_mut()
    } else {
        // SAFETY: caller contract.
        let (mut s, us) = unsafe { (*tv, *tv.add(1)) };
        if s < 0 || us < 0 {
            steelc_rt::errno::set(err::EINVAL);
            return -1;
        }
        if us / 1_000_000 > c_long::MAX - s {
            s = c_long::MAX;
            ts[1] = 999_999_999;
        } else {
            s += us / 1_000_000;
            ts[1] = (us % 1_000_000) * 1000;
        }
        ts[0] = s;
        ts.as_mut_ptr()
    };
    // SAFETY: caller contract; ts outlives the call.
    ret(unsafe { steelc_sys::pselect6(n, rfds, wfds, efds, tp.cast(), core::ptr::null()) })
}

/// ppoll(2). The timeout is copied to the stack so the kernel's
/// write-back never reaches the caller (musl semantics).
///
/// # Safety
/// `fds` valid for `n` pollfd entries; `ts` NULL or a timespec;
/// `mask` NULL or a sigset_t.
#[no_mangle]
pub unsafe extern "C" fn steelc_ppoll(
    fds: *mut u8,
    n: usize,
    ts: *const c_long,
    mask: *const u64,
) -> c_int {
    let mut tcopy = [0 as c_long; 2];
    let tp = if ts.is_null() {
        core::ptr::null_mut()
    } else {
        // SAFETY: caller contract.
        tcopy[0] = unsafe { *ts };
        // SAFETY: caller contract.
        tcopy[1] = unsafe { *ts.add(1) };
        tcopy.as_mut_ptr()
    };
    // SAFETY: caller contract; tcopy outlives the call.
    ret(unsafe { steelc_sys::ppoll_mask(fds, n, tp.cast(), mask) })
}
