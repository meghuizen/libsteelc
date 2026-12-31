//! pthread_mutex on a 3-state futex word: 0 unlocked, 1 locked, 2 locked
//! with (possible) waiters. Unlock only syscalls in state 2. Lock spins
//! briefly first — the Go/.NET lesson: most critical sections are tens of
//! nanoseconds, and parking costs microseconds.
//!
//! NORMAL semantics (musl's default type). TODO phase C remainder:
//! RECURSIVE/ERRORCHECK (type is stored, honoring it comes with them),
//! timedlock, priority protocols.

use core::sync::atomic::{AtomicU32, Ordering};
use steelc_sys as sys;

/// Our state inside musl's 40-byte pthread_mutex_t envelope.
#[repr(C)]
pub struct Mutex {
    state: AtomicU32,
    /// PTHREAD_MUTEX_NORMAL(0)/RECURSIVE(1)/ERRORCHECK(2), from init.
    typ: u32,
    _reserved: [u32; 8],
}

const _: () = assert!(size_of::<Mutex>() == 40); // musl pthread_mutex_t, 64-bit
const _: () = assert!(align_of::<Mutex>() <= 8);

/// How long to spin before parking: bounded, with a pause hint. 40 is
/// Go's active_spin ballpark; measured as sane for short sections.
const SPINS: u32 = 40;

impl Mutex {
    /// pthread_mutex_init (attrs: only the type is kept today).
    pub fn init(&mut self, typ: u32) {
        self.state = AtomicU32::new(0);
        self.typ = typ;
    }

    /// pthread_mutex_lock.
    pub fn lock(&self) -> i32 {
        if self
            .state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return 0;
        }
        for _ in 0..SPINS {
            core::hint::spin_loop();
            if self.state.load(Ordering::Relaxed) == 0
                && self
                    .state
                    .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                return 0;
            }
        }
        // Park: advertise a waiter, sleep while the word stays 2.
        while self.state.swap(2, Ordering::Acquire) != 0 {
            sys::futex_wait(&self.state, 2);
        }
        0
    }

    /// pthread_mutex_trylock.
    pub fn trylock(&self) -> i32 {
        if self
            .state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            0
        } else {
            crate::EBUSY
        }
    }

    /// pthread_mutex_unlock.
    pub fn unlock(&self) -> i32 {
        if self.state.swap(0, Ordering::Release) == 2 {
            sys::futex_wake(&self.state, 1);
        }
        0
    }

    /// pthread_mutex_destroy: EBUSY when locked (catches real bugs).
    pub fn destroy(&self) -> i32 {
        if self.state.load(Ordering::Acquire) != 0 {
            crate::EBUSY
        } else {
            0
        }
    }
}
