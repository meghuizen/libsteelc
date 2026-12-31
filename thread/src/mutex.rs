//! pthread_mutex on a 3-state futex word: 0 unlocked, 1 locked, 2 locked
//! with (possible) waiters. Unlock only syscalls in state 2. Lock spins
//! briefly first — the Go/.NET lesson: most critical sections are tens of
//! nanoseconds, and parking costs microseconds.
//!
//! Types: NORMAL (default, no owner bookkeeping on the fast path),
//! RECURSIVE (owner tid + depth), ERRORCHECK (EDEADLK/EPERM). timedlock
//! takes an absolute CLOCK_REALTIME deadline (POSIX) via
//! FUTEX_WAIT_BITSET. TODO phase C remainder: priority protocols, robust
//! mutexes.

use core::sync::atomic::{AtomicU32, Ordering};
use steelc_sys as sys;

/// PTHREAD_MUTEX_NORMAL.
pub const NORMAL: u32 = 0;
/// PTHREAD_MUTEX_RECURSIVE.
pub const RECURSIVE: u32 = 1;
/// PTHREAD_MUTEX_ERRORCHECK.
pub const ERRORCHECK: u32 = 2;

const ETIMEDOUT: i32 = 110;

/// Our state inside musl's 40-byte pthread_mutex_t envelope.
#[repr(C)]
pub struct Mutex {
    state: AtomicU32,
    /// NORMAL/RECURSIVE/ERRORCHECK, from init.
    typ: u32,
    /// Owner tid for RECURSIVE/ERRORCHECK (0 = unowned).
    owner: AtomicU32,
    /// Recursion depth (owner-thread-private once owned).
    count: u32,
    _reserved: [u32; 6],
}

const _: () = assert!(size_of::<Mutex>() == 40); // musl pthread_mutex_t, 64-bit
const _: () = assert!(align_of::<Mutex>() <= 8);

/// How long to spin before parking: bounded, with a pause hint. 40 is
/// Go's active_spin ballpark; measured as sane for short sections.
const SPINS: u32 = 40;

impl Mutex {
    /// pthread_mutex_init with a type (mutexattr's settype value).
    pub fn init(&mut self, typ: u32) {
        self.state = AtomicU32::new(0);
        self.typ = typ;
        self.owner = AtomicU32::new(0);
        self.count = 0;
    }

    fn acquire_slow(&self, deadline: Option<i64>) -> i32 {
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
            match deadline {
                None => {
                    sys::futex_wait(&self.state, 2);
                }
                Some(abs_ns) => {
                    if sys::futex_wait_abstime(&self.state, 2, abs_ns, true) == -110 {
                        return ETIMEDOUT;
                    }
                }
            }
        }
        0
    }

    fn lock_inner(&self, deadline: Option<i64>) -> i32 {
        if self.typ == NORMAL {
            if self
                .state
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return 0;
            }
            return self.acquire_slow(deadline);
        }
        let tid = sys::gettid();
        if self.owner.load(Ordering::Relaxed) == tid {
            if self.typ == ERRORCHECK {
                return crate::EDEADLK;
            }
            // RECURSIVE re-entry: owner-private bookkeeping.
            // SAFETY: only the owner touches count while owned.
            let count = unsafe { &mut *(&raw const self.count).cast_mut() };
            let Some(n) = count.checked_add(1) else {
                return crate::EAGAIN;
            };
            *count = n;
            return 0;
        }
        let r = if self
            .state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            0
        } else {
            self.acquire_slow(deadline)
        };
        if r == 0 {
            self.owner.store(tid, Ordering::Relaxed);
            // SAFETY: we just became the owner.
            unsafe { *(&raw const self.count).cast_mut() = 1 };
        }
        r
    }

    /// pthread_mutex_lock.
    pub fn lock(&self) -> i32 {
        self.lock_inner(None)
    }

    /// Acquire assuming contention (cond-wait relock): take the lock with
    /// the WAITERS state so a later unlock keeps waking requeued sleepers.
    pub fn lock_contended(&self) {
        while self.state.swap(2, Ordering::Acquire) != 0 {
            sys::futex_wait(&self.state, 2);
        }
        if self.typ != NORMAL {
            self.owner.store(sys::gettid(), Ordering::Relaxed);
            // SAFETY: we just became the owner.
            unsafe { *(&raw const self.count).cast_mut() = 1 };
        }
    }

    /// pthread_mutex_timedlock: absolute CLOCK_REALTIME deadline in ns.
    pub fn timedlock(&self, abs_ns: i64) -> i32 {
        self.lock_inner(Some(abs_ns))
    }

    /// pthread_mutex_trylock.
    pub fn trylock(&self) -> i32 {
        if self.typ != NORMAL {
            let tid = sys::gettid();
            if self.owner.load(Ordering::Relaxed) == tid {
                if self.typ == ERRORCHECK {
                    return crate::EBUSY;
                }
                // SAFETY: only the owner touches count while owned.
                let count = unsafe { &mut *(&raw const self.count).cast_mut() };
                let Some(n) = count.checked_add(1) else {
                    return crate::EAGAIN;
                };
                *count = n;
                return 0;
            }
        }
        if self
            .state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            if self.typ != NORMAL {
                self.owner.store(sys::gettid(), Ordering::Relaxed);
                // SAFETY: we just became the owner.
                unsafe { *(&raw const self.count).cast_mut() = 1 };
            }
            0
        } else {
            crate::EBUSY
        }
    }

    /// pthread_mutex_unlock.
    pub fn unlock(&self) -> i32 {
        if self.typ != NORMAL {
            if self.owner.load(Ordering::Relaxed) != sys::gettid() {
                return crate::EPERM;
            }
            // SAFETY: only the owner touches count while owned.
            let count = unsafe { &mut *(&raw const self.count).cast_mut() };
            if self.typ == RECURSIVE && *count > 1 {
                *count -= 1;
                return 0;
            }
            *count = 0;
            self.owner.store(0, Ordering::Relaxed);
        }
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

    /// The futex word, for the cond-broadcast requeue target.
    pub(crate) fn futex_word(&self) -> &AtomicU32 {
        &self.state
    }

    /// Mark the mutex as having waiters (requeue landing). Only meaningful
    /// while it is held.
    pub(crate) fn mark_contended(&self) {
        let _ = self
            .state
            .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire);
    }
}
