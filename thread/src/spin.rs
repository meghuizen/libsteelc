//! pthread_spinlock: a bare test-and-test-and-set word. POSIX intends
//! these for short, non-preempted sections; no futex, no fairness — apps
//! that want queueing use a mutex.

use core::sync::atomic::{AtomicU32, Ordering};

const _: () = assert!(size_of::<AtomicU32>() == 4); // musl pthread_spinlock_t = int

/// pthread_spin_lock.
pub fn lock(s: &AtomicU32) -> i32 {
    loop {
        if s.compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return 0;
        }
        while s.load(Ordering::Relaxed) != 0 {
            core::hint::spin_loop();
        }
    }
}

/// pthread_spin_trylock.
pub fn trylock(s: &AtomicU32) -> i32 {
    if s.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
    {
        0
    } else {
        crate::EBUSY
    }
}

/// pthread_spin_unlock.
pub fn unlock(s: &AtomicU32) -> i32 {
    s.store(0, Ordering::Release);
    0
}
