//! pthread_cleanup_push/pop runtime support. The C side is a macro pair
//! that places a node on the caller's stack (see steelc.h); these
//! functions link it into the TCB's LIFO list. Handlers run on
//! pthread_exit and on acted-upon cancellation, before TSD destructors
//! (POSIX ordering).

use steelc_rt::tcb::Tcb;

/// The stack node the C macros allocate (musl calls it struct __ptcb).
#[repr(C)]
pub struct Ptcb {
    /// The handler, run on pop(nonzero) and on thread exit/cancellation.
    pub f: Option<extern "C" fn(*mut u8)>,
    /// The handler's argument.
    pub arg: *mut u8,
    /// Previous node (older push) in the TCB's LIFO list.
    pub prev: usize,
}

/// _pthread_cleanup_push.
///
/// # Safety
/// `cb` is a live stack node owned by the calling (rt) thread and stays
/// in scope until the matching pop.
pub unsafe fn push(cb: *mut Ptcb, f: Option<extern "C" fn(*mut u8)>, arg: *mut u8) {
    // SAFETY: caller contract; the list is thread-local.
    unsafe {
        let tcb = Tcb::current();
        (*cb).f = f;
        (*cb).arg = arg;
        (*cb).prev = (*tcb).cleanup;
        (*tcb).cleanup = cb as usize;
    }
}

/// _pthread_cleanup_pop; runs the handler when `run` is nonzero.
///
/// # Safety
/// `cb` is the node of the matching push on this thread.
pub unsafe fn pop(cb: *mut Ptcb, run: i32) {
    // SAFETY: caller contract.
    unsafe {
        (*Tcb::current()).cleanup = (*cb).prev;
        if run != 0 {
            if let Some(f) = (*cb).f {
                f((*cb).arg);
            }
        }
    }
}

/// Run every still-pushed handler, newest first (thread exit path).
pub(crate) fn run_all() {
    // SAFETY: exit hook runs on the dying thread; nodes are its stack
    // frames, still live because exit was called beneath them.
    unsafe {
        let tcb = Tcb::current();
        let mut p = (*tcb).cleanup as *mut Ptcb;
        (*tcb).cleanup = 0;
        while !p.is_null() {
            if let Some(f) = (*p).f {
                f((*p).arg);
            }
            p = (*p).prev as *mut Ptcb;
        }
    }
}

/// Thread-exit hook: cleanup handlers, TSD destructors, then the robust
/// mutex hand-over walk (musl's pthread_exit order).
pub(crate) fn thread_exit_hook() {
    run_all();
    crate::tsd::run_dtors();
    crate::mutex::robust_exit_walk();
}
