//! Cancellation, deliberate subset: pthread_cancel marks the target,
//! pthread_setcancelstate gates it, pthread_testcancel acts on it. A
//! thread blocked in a syscall is NOT kicked out yet — that takes the
//! signal tier (musl's SIGCANCEL + syscall wrappers, TODO phase D with
//! signals); until then cancellation is cooperative at testcancel points.
//! Cleanup handlers (pthread_cleanup_push) are header macros in musl and
//! arrive with the take-charge headers.

use core::sync::atomic::Ordering;
use steelc_rt::tcb::Tcb;

/// PTHREAD_CANCELED.
pub const CANCELED: usize = usize::MAX;

/// cancel_state bits (in Tcb.cancel).
const PENDING: u32 = 1;
const DISABLED: u32 = 2;

/// pthread_cancel: mark the target. Takes effect at its next testcancel.
///
/// # Safety
/// `t` must be a live pthread_t (not yet joined/reaped).
pub unsafe fn cancel(t: usize) -> i32 {
    if t == 0 {
        return crate::ESRCH;
    }
    let tcb = t as *mut Tcb;
    // SAFETY: caller contract; the flag word is atomic.
    unsafe { (*tcb).cancel.fetch_or(PENDING, Ordering::AcqRel) };
    0
}

/// pthread_setcancelstate: 0 = ENABLE, 1 = DISABLE; returns the old state
/// through `old` when given.
///
/// # Safety
/// Calling thread must carry an rt TCB.
pub unsafe fn setcancelstate(state: i32, old: Option<&mut i32>) -> i32 {
    if !(0..=1).contains(&state) {
        return crate::EINVAL;
    }
    // SAFETY: caller contract; only this thread flips its DISABLED bit.
    let word = unsafe { &(*Tcb::current()).cancel };
    let prev = if state == 1 {
        word.fetch_or(DISABLED, Ordering::AcqRel)
    } else {
        word.fetch_and(!DISABLED, Ordering::AcqRel)
    };
    if let Some(o) = old {
        *o = i32::from(prev & DISABLED != 0);
    }
    0
}

/// pthread_testcancel: exit with PTHREAD_CANCELED when a cancel is
/// pending and cancellation is enabled.
///
/// # Safety
/// Calling thread must carry an rt TCB (and be rt-spawned: the exit path
/// is the thread exit path).
pub unsafe fn testcancel() {
    // SAFETY: caller contract.
    let w = unsafe { (*Tcb::current()).cancel.load(Ordering::Acquire) };
    if w & PENDING != 0 && w & DISABLED == 0 {
        steelc_rt::thread::exit_thread(CANCELED);
    }
}
