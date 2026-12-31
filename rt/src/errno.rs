//! Per-thread errno. musl exposes errno via `__errno_location`; its spot
//! inside the pthread struct is not ABI, so the TCB field is our layout
//! choice.
//!
//! Hosted nuance: when libsteelc runs next to a host libc (the smoke
//! tests), threads the host created carry the HOST's TCB — writing at our
//! offsets would corrupt it (the robust-mutex lesson). `location` detects
//! ownership via the TCB magic and falls back to one process-global cell
//! for foreign threads: racy across those threads, but correct for the
//! single-threaded hosted test harness, and never memory-unsafe. In a
//! take-charge build every thread has an rt TCB and the fallback is dead
//! code.

use crate::tcb::Tcb;

/// Fallback errno cell for threads whose TCB is not ours (hosted only).
static FOREIGN_ERRNO: core::sync::atomic::AtomicI32 = core::sync::atomic::AtomicI32::new(0);

/// Address of the calling thread's errno (the __errno_location contract).
pub fn location() -> *mut i32 {
    if Tcb::is_ours() {
        // SAFETY: magic verified: the TP points at an rt TCB.
        unsafe { &raw mut (*Tcb::current()).errno }
    } else {
        FOREIGN_ERRNO.as_ptr()
    }
}

/// Set the calling thread's errno.
pub fn set(e: i32) {
    // SAFETY: location() always returns a valid, thread-owned (or global)
    // cell.
    unsafe { *location() = e };
}

/// Read the calling thread's errno.
pub fn get() -> i32 {
    // SAFETY: as in `set`.
    unsafe { *location() }
}

/// Fallback uselocale cell for threads whose TCB is not ours (hosted
/// only; same model as FOREIGN_ERRNO).
static FOREIGN_LOCALE: core::sync::atomic::AtomicUsize = core::sync::atomic::AtomicUsize::new(0);

/// Address of the calling thread's uselocale(3) cell (0 = the global
/// locale; otherwise an opaque locale_t value owned by cabi's locale
/// layer). Same ownership-detection rules as [`location`].
pub fn locale_cell() -> *mut usize {
    if Tcb::is_ours() {
        // SAFETY: magic verified: the TP points at an rt TCB.
        unsafe { &raw mut (*Tcb::current()).locale }
    } else {
        FOREIGN_LOCALE.as_ptr()
    }
}
