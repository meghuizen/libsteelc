//! pthread_cond on a sequence futex: waiters sleep on the sequence word,
//! signal bumps and wakes one, broadcast wakes one and REQUEUES the rest
//! onto the associated mutex's futex (no thundering herd: they wake one
//! at a time as the mutex unlocks). The association is recorded by wait,
//! like musl/glibc do; broadcast only dereferences it while the waiter
//! count is nonzero, and a waiting thread keeps its mutex alive (POSIX).
//! Waiters relock with `lock_contended`, so a mutex holding requeued
//! sleepers keeps its waiter state and every unlock passes the baton.
//! Spurious wakeups are allowed by POSIX and used by this design.
//!
//! The clock for timedwait comes from condattr_setclock (REALTIME
//! default, MONOTONIC supported — the one attr worth having: realtime
//! jumps break naive timeouts).

use crate::mutex::Mutex;
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use steelc_sys as sys;

const ETIMEDOUT: i32 = 110;

/// Our state inside musl's 48-byte pthread_cond_t envelope.
#[repr(C)]
pub struct Cond {
    seq: AtomicU32,
    /// sys::CLOCK_REALTIME (0) or CLOCK_MONOTONIC (1), for timedwait.
    clock: u32,
    /// Threads inside wait/timedwait (between unlock and relock-return).
    waiters: AtomicU32,
    _pad: u32,
    /// The mutex the current waiters associated (last wait wins; POSIX
    /// forbids concurrent waits with different mutexes).
    mutex: AtomicUsize,
    _reserved: [u32; 6],
}

const _: () = assert!(size_of::<Cond>() == 48); // musl pthread_cond_t, 64-bit
const _: () = assert!(align_of::<Cond>() <= 8);

impl Cond {
    /// pthread_cond_init; `clock` per condattr (REALTIME default).
    pub fn init(&mut self, clock: u32) {
        self.seq = AtomicU32::new(0);
        self.clock = clock;
        self.waiters = AtomicU32::new(0);
        self.mutex = AtomicUsize::new(0);
    }

    fn wait_inner(&self, m: &Mutex, deadline: Option<i64>) -> i32 {
        let s = self.seq.load(Ordering::Acquire);
        self.waiters.fetch_add(1, Ordering::AcqRel);
        self.mutex
            .store(m as *const Mutex as usize, Ordering::Release);
        m.unlock();
        let r = match deadline {
            None => sys::futex_wait(&self.seq, s),
            Some(abs_ns) => sys::futex_wait_abstime(&self.seq, s, abs_ns, self.clock == 0),
        };
        // A relock error overrides the wait result (musl: the caller must
        // learn the mutex state — EOWNERDEAD on a robust mutex).
        let lr = m.lock_contended();
        self.waiters.fetch_sub(1, Ordering::AcqRel);
        if lr != 0 {
            lr
        } else if r == -110 {
            ETIMEDOUT
        } else {
            0
        }
    }

    /// pthread_cond_wait: release the mutex and sleep; relock (contended
    /// acquire — see module docs) before returning.
    pub fn wait(&self, m: &Mutex) -> i32 {
        self.wait_inner(m, None)
    }

    /// pthread_cond_timedwait: absolute deadline in ns on this cond's
    /// clock. The mutex is always reacquired, also on timeout (POSIX).
    pub fn timedwait(&self, m: &Mutex, abs_ns: i64) -> i32 {
        self.wait_inner(m, Some(abs_ns))
    }

    /// pthread_cond_signal.
    pub fn signal(&self) -> i32 {
        self.seq.fetch_add(1, Ordering::Release);
        sys::futex_wake(&self.seq, 1);
        0
    }

    /// pthread_cond_broadcast: wake one waiter, requeue the rest onto the
    /// associated mutex. Falls back to wake-all when there is no live
    /// association or the sequence raced.
    pub fn broadcast(&self) -> i32 {
        let s = self.seq.fetch_add(1, Ordering::Release).wrapping_add(1);
        let m = self.mutex.load(Ordering::Acquire) as *const Mutex;
        if self.waiters.load(Ordering::Acquire) != 0 && !m.is_null() {
            // SAFETY: a nonzero waiter count means a thread is inside
            // wait() with this mutex, which keeps it alive (POSIX).
            let m = unsafe { &*m };
            // PI/pshared mutexes are never requeue targets (musl gates on
            // the same bits): FUTEX_UNLOCK_PI wakes no plain sleepers,
            // and our cond futexes are private. Fall through to wake-all.
            if m.requeue_ok() {
                // The requeue landing spot must be marked contended while
                // held, or a later unlock would skip the wake and strand
                // the requeued sleepers.
                m.mark_contended();
                if sys::futex_requeue(&self.seq, 1, u32::MAX, m.futex_word(), s) >= 0 {
                    return 0;
                }
            }
        }
        sys::futex_wake(&self.seq, u32::MAX);
        0
    }
}
