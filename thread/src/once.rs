//! pthread_once: 0 = new, 1 = in progress (waiters park), 2 = done.

use core::sync::atomic::{AtomicU32, Ordering};
use steelc_sys as sys;

const _: () = assert!(size_of::<AtomicU32>() == 4); // musl pthread_once_t = int

/// pthread_once.
pub fn call_once(ctrl: &AtomicU32, init: extern "C" fn()) -> i32 {
    loop {
        match ctrl.load(Ordering::Acquire) {
            2 => return 0,
            1 => {
                sys::futex_wait(ctrl, 1);
            }
            _ => {
                if ctrl
                    .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
                {
                    init();
                    ctrl.store(2, Ordering::Release);
                    sys::futex_wake(ctrl, u32::MAX);
                    return 0;
                }
            }
        }
    }
}
