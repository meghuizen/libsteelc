//! pthread_rwlock on a futex word (musl's encoding): 0 free, 0x7fffffff a
//! writer, otherwise the reader count. A separate waiter flag bit avoids
//! wake syscalls on the uncontended path. Writers are not preferred (like
//! musl: POSIX leaves the policy open; writer starvation is the
//! application's problem to structure around).
//!
//! Timed variants take the POSIX absolute CLOCK_REALTIME deadline.

use core::sync::atomic::{AtomicU32, Ordering};
use steelc_sys as sys;

const WRITER: u32 = 0x7fff_ffff;
/// Bit 31: somebody sleeps on the word.
const WAITING: u32 = 0x8000_0000;

/// Our state inside musl's 56-byte pthread_rwlock_t envelope.
#[repr(C)]
pub struct RwLock {
    state: AtomicU32,
    _reserved: [u32; 13],
}

const _: () = assert!(size_of::<RwLock>() == 56); // musl pthread_rwlock_t, 64-bit
const _: () = assert!(align_of::<RwLock>() <= 8);

/// Sleep on the word; true = deadline passed.
fn wait_word(w: &AtomicU32, expected: u32, deadline: Option<i64>) -> bool {
    match deadline {
        None => {
            sys::futex_wait(w, expected);
            false
        }
        Some(abs_ns) => sys::futex_wait_abstime(w, expected, abs_ns, true) == -110,
    }
}

impl RwLock {
    /// pthread_rwlock_init.
    pub fn init(&mut self) {
        self.state = AtomicU32::new(0);
    }

    /// pthread_rwlock_rdlock.
    pub fn rdlock(&self) -> i32 {
        self.rdlock_inner(None)
    }

    /// pthread_rwlock_timedrdlock (absolute CLOCK_REALTIME ns).
    pub fn timedrdlock(&self, abs_ns: i64) -> i32 {
        self.rdlock_inner(Some(abs_ns))
    }

    fn rdlock_inner(&self, deadline: Option<i64>) -> i32 {
        loop {
            let s = self.state.load(Ordering::Relaxed);
            if s & !WAITING == WRITER {
                // Writer holds it: sleep with the waiter bit advertised.
                if (self
                    .state
                    .compare_exchange(s, s | WAITING, Ordering::Relaxed, Ordering::Relaxed)
                    .is_ok()
                    || s & WAITING != 0)
                    && wait_word(&self.state, s | WAITING, deadline)
                {
                    return crate::ETIMEDOUT;
                }
                continue;
            }
            if s & !WAITING == WRITER - 1 {
                return crate::EAGAIN; // reader count exhausted
            }
            if self
                .state
                .compare_exchange(s, s + 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return 0;
            }
        }
    }

    /// pthread_rwlock_tryrdlock.
    pub fn tryrdlock(&self) -> i32 {
        loop {
            let s = self.state.load(Ordering::Relaxed);
            if s & !WAITING == WRITER {
                return crate::EBUSY;
            }
            if self
                .state
                .compare_exchange(s, s + 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return 0;
            }
        }
    }

    /// pthread_rwlock_wrlock.
    pub fn wrlock(&self) -> i32 {
        self.wrlock_inner(None)
    }

    /// pthread_rwlock_timedwrlock (absolute CLOCK_REALTIME ns).
    pub fn timedwrlock(&self, abs_ns: i64) -> i32 {
        self.wrlock_inner(Some(abs_ns))
    }

    fn wrlock_inner(&self, deadline: Option<i64>) -> i32 {
        loop {
            let s = self.state.load(Ordering::Relaxed);
            if s & !WAITING == 0 {
                if self
                    .state
                    .compare_exchange(
                        s,
                        WRITER | (s & WAITING),
                        Ordering::Acquire,
                        Ordering::Relaxed,
                    )
                    .is_ok()
                {
                    return 0;
                }
                continue;
            }
            if (self
                .state
                .compare_exchange(s, s | WAITING, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
                || s & WAITING != 0)
                && wait_word(&self.state, s | WAITING, deadline)
            {
                return crate::ETIMEDOUT;
            }
        }
    }

    /// pthread_rwlock_trywrlock.
    pub fn trywrlock(&self) -> i32 {
        let s = self.state.load(Ordering::Relaxed);
        if s & !WAITING == 0
            && self
                .state
                .compare_exchange(
                    s,
                    WRITER | (s & WAITING),
                    Ordering::Acquire,
                    Ordering::Relaxed,
                )
                .is_ok()
        {
            0
        } else {
            crate::EBUSY
        }
    }

    /// pthread_rwlock_unlock (reader or writer; POSIX makes misuse UB, we
    /// return EPERM for an unlocked lock).
    pub fn unlock(&self) -> i32 {
        loop {
            let s = self.state.load(Ordering::Relaxed);
            let held = s & !WAITING;
            if held == 0 {
                return crate::EPERM;
            }
            let newv = if held == WRITER {
                0
            } else {
                (s - 1) & !WAITING | (s & WAITING & if held == 1 { 0 } else { WAITING })
            };
            // Writer release or last reader out: clear the waiter bit and
            // wake everyone (readers swarm in, one writer wins — the
            // herd is bounded by the waiter population, and only on the
            // contended transition).
            let release = held == WRITER || held == 1;
            let newv = if release { 0 } else { newv };
            if self
                .state
                .compare_exchange(s, newv, Ordering::Release, Ordering::Relaxed)
                .is_ok()
            {
                if release && s & WAITING != 0 {
                    sys::futex_wake(&self.state, u32::MAX);
                }
                return 0;
            }
        }
    }

    /// pthread_rwlock_destroy.
    pub fn destroy(&self) -> i32 {
        if self.state.load(Ordering::Acquire) & !WAITING != 0 {
            crate::EBUSY
        } else {
            0
        }
    }
}
