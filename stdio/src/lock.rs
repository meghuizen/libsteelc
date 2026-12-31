//! The per-FILE lock: recursive, owner = the thread pointer register, so
//! taking it costs no syscall and it is sound on any thread (a foreign
//! host-libc thread's TP is still a unique per-thread value). flockfile
//! recursion and plain stdio calls share this one lock.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use steelc_sys as sys;

/// Recursive lock. Sleeping goes through a sequence word: unlock bumps it
/// and wakes one sleeper; a sleeper that read a stale sequence returns
/// immediately (missed wakes are impossible by construction).
#[repr(C)]
pub struct RecLock {
    owner: AtomicUsize,
    /// Recursion depth, owner-serialized.
    count: AtomicU32,
    seq: AtomicU32,
}

const SPINS: u32 = 40;

impl RecLock {
    /// A fresh, unlocked lock.
    pub const fn new() -> Self {
        Self {
            owner: AtomicUsize::new(0),
            count: AtomicU32::new(0),
            seq: AtomicU32::new(0),
        }
    }

    /// Acquire (recursively).
    pub fn lock(&self) {
        let me = sys::arch::thread_ptr();
        if self.owner.load(Ordering::Relaxed) == me {
            self.count.fetch_add(1, Ordering::Relaxed);
            return;
        }
        loop {
            let s = self.seq.load(Ordering::Relaxed);
            if self
                .owner
                .compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return;
            }
            let mut spun = false;
            for _ in 0..SPINS {
                core::hint::spin_loop();
                if self.owner.load(Ordering::Relaxed) == 0 {
                    spun = true;
                    break;
                }
            }
            if !spun {
                sys::futex_wait(&self.seq, s);
            }
        }
    }

    /// Try to acquire without sleeping; true on success (or recursion).
    pub fn try_lock(&self) -> bool {
        let me = sys::arch::thread_ptr();
        if self.owner.load(Ordering::Relaxed) == me {
            self.count.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        self.owner
            .compare_exchange(0, me, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
    }

    /// Release once (recursion-aware).
    pub fn unlock(&self) {
        if self.count.load(Ordering::Relaxed) != 0 {
            self.count.fetch_sub(1, Ordering::Relaxed);
            return;
        }
        self.owner.store(0, Ordering::Release);
        self.seq.fetch_add(1, Ordering::Release);
        sys::futex_wake(&self.seq, 1);
    }

    /// Fork-child reset: the owner (if any) lives in the parent only.
    pub fn reset(&self) {
        self.owner.store(0, Ordering::Relaxed);
        self.count.store(0, Ordering::Relaxed);
    }
}

impl Default for RecLock {
    fn default() -> Self {
        Self::new()
    }
}
