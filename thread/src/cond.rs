//! pthread_cond on a sequence futex: waiters sleep on the sequence word,
//! signal/broadcast bump it and wake. Spurious wakeups are allowed by
//! POSIX and used by this design (a waiter that loses the race relocks
//! and re-checks its predicate, as every correct caller must).
//!
//! TODO phase C remainder: FUTEX_REQUEUE on broadcast (avoid the
//! thundering herd onto the mutex), condattr clocks, timedwait.

use crate::mutex::Mutex;
use core::sync::atomic::{AtomicU32, Ordering};
use steelc_sys as sys;

/// Our state inside musl's 48-byte pthread_cond_t envelope.
#[repr(C)]
pub struct Cond {
    seq: AtomicU32,
    _reserved: [u32; 11],
}

const _: () = assert!(size_of::<Cond>() == 48); // musl pthread_cond_t, 64-bit
const _: () = assert!(align_of::<Cond>() <= 8);

impl Cond {
    /// pthread_cond_init.
    pub fn init(&mut self) {
        self.seq = AtomicU32::new(0);
    }

    /// pthread_cond_wait: atomically-enough release the mutex and sleep;
    /// relock before returning (always 0; mutex errors surface there).
    pub fn wait(&self, m: &Mutex) -> i32 {
        let s = self.seq.load(Ordering::Acquire);
        m.unlock();
        sys::futex_wait(&self.seq, s);
        m.lock();
        0
    }

    /// pthread_cond_signal.
    pub fn signal(&self) -> i32 {
        self.seq.fetch_add(1, Ordering::Release);
        sys::futex_wake(&self.seq, 1);
        0
    }

    /// pthread_cond_broadcast.
    pub fn broadcast(&self) -> i32 {
        self.seq.fetch_add(1, Ordering::Release);
        sys::futex_wake(&self.seq, i32::MAX as u32);
        0
    }
}
