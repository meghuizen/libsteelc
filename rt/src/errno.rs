//! Per-thread errno, living in the TCB (phase A). musl exposes errno via
//! `__errno_location`; its position inside the pthread struct is not ABI,
//! so this is our layout choice.
//!
//! Valid only on threads whose TP this runtime owns (see `Tcb::current`);
//! the cabi `__errno_location` export arrives with the phase-C bring-up,
//! when the main thread's TCB exists too.

use crate::tcb::Tcb;

/// Set the calling thread's errno.
///
/// # Safety
/// The calling thread's TP must point at an rt TCB.
pub unsafe fn set(e: i32) {
    // SAFETY: caller guarantees an rt TCB; only this thread writes it.
    unsafe { (*Tcb::current()).errno = e };
}

/// Read the calling thread's errno.
///
/// # Safety
/// The calling thread's TP must point at an rt TCB.
pub unsafe fn get() -> i32 {
    // SAFETY: caller guarantees an rt TCB.
    unsafe { (*Tcb::current()).errno }
}
