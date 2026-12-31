//! POSIX unnamed semaphores (sem_init family) on a futex, musl's model
//! (headers/musl/src/thread/sem_*.c, MIT): word 0 is the count with bit
//! 31 as the "sleepers may exist" mark, word 1 counts threads inside a
//! wait, word 2 remembers process-shared (musl's priv flag, inverted:
//! 128 = private). post wakes one sleeper while more remain (they re-arm
//! the mark), or everyone when the count says the mark may be stale.
//!
//! Functions return 0 or an errno VALUE; cabi folds that into the C
//! contract (-1 + errno). sem_open/sem_close/sem_unlink (named
//! semaphores) are TODO phase 2.

use core::sync::atomic::{AtomicU32, Ordering};
use steelc_sys as sys;

/// musl's SEM_VALUE_MAX.
pub const SEM_VALUE_MAX: u32 = 0x7fff_ffff;
/// Bit 31 of the count word: sleepers may exist, post must wake.
const MARK: u32 = 0x8000_0000;
/// musl's EOVERFLOW.
const EOVERFLOW: i32 = 75;
/// musl's EINTR.
const EINTR: i32 = 4;

/// Our state inside musl's 32-byte sem_t envelope.
#[repr(C)]
pub struct Sem {
    /// Count | MARK.
    val: AtomicU32,
    /// Threads inside a wait (between enter and leave).
    waiters: AtomicU32,
    /// musl's __val[2]: 128 = process-private, 0 = PTHREAD_PROCESS_SHARED.
    prv: u32,
    _reserved: [u32; 5],
}

const _: () = assert!(size_of::<Sem>() == 32); // musl sem_t, 64-bit
const _: () = assert!(align_of::<Sem>() <= 4);

impl Sem {
    /// sem_init. EINVAL when value exceeds SEM_VALUE_MAX.
    pub fn init(&mut self, pshared: bool, value: u32) -> i32 {
        if value > SEM_VALUE_MAX {
            return crate::EINVAL;
        }
        self.val = AtomicU32::new(value);
        self.waiters = AtomicU32::new(0);
        self.prv = if pshared { 0 } else { 128 };
        0
    }

    fn shared(&self) -> bool {
        self.prv == 0
    }

    /// sem_post. EOVERFLOW at SEM_VALUE_MAX.
    pub fn post(&self) -> i32 {
        loop {
            let val = self.val.load(Ordering::Relaxed);
            let waiters = self.waiters.load(Ordering::Relaxed);
            if val & SEM_VALUE_MAX == SEM_VALUE_MAX {
                return EOVERFLOW;
            }
            let mut new = val + 1;
            if waiters <= 1 {
                // Last known sleeper gets woken below: drop the mark so
                // uncontended posts stop syscalling.
                new &= !MARK;
            }
            if self
                .val
                .compare_exchange(val, new, Ordering::AcqRel, Ordering::Relaxed)
                .is_ok()
            {
                if val & MARK != 0 {
                    let n = if waiters > 1 { 1 } else { u32::MAX };
                    if self.shared() {
                        sys::futex_wake_shared(&self.val, n);
                    } else {
                        sys::futex_wake(&self.val, n);
                    }
                }
                return 0;
            }
        }
    }

    /// sem_trywait. EAGAIN when the count is zero.
    pub fn trywait(&self) -> i32 {
        loop {
            let val = self.val.load(Ordering::Relaxed);
            if val & SEM_VALUE_MAX == 0 {
                return crate::EAGAIN;
            }
            // Decrement keeps the mark: sleepers may still exist.
            if self
                .val
                .compare_exchange(val, val - 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return 0;
            }
        }
    }

    /// sem_wait / sem_timedwait (absolute CLOCK_REALTIME ns, None = wait
    /// forever). ETIMEDOUT past the deadline, EINTR on a handled signal.
    pub fn timedwait(&self, deadline: Option<i64>) -> i32 {
        if self.trywait() == 0 {
            return 0;
        }
        // Brief spin while empty and nobody sleeps (musl does the same):
        // a fast post/wait pair never pays the two futex syscalls.
        for _ in 0..100 {
            if self.val.load(Ordering::Relaxed) & SEM_VALUE_MAX != 0
                || self.waiters.load(Ordering::Relaxed) != 0
            {
                break;
            }
            core::hint::spin_loop();
        }
        while self.trywait() != 0 {
            self.waiters.fetch_add(1, Ordering::AcqRel);
            // Arm the mark on an empty semaphore so post must wake us.
            let _ = self
                .val
                .compare_exchange(0, MARK, Ordering::AcqRel, Ordering::Relaxed);
            let r = match (deadline, self.shared()) {
                (None, false) => sys::futex_wait(&self.val, MARK),
                (None, true) => sys::futex_wait_shared(&self.val, MARK),
                (Some(abs_ns), false) => sys::futex_wait_abstime(&self.val, MARK, abs_ns, true),
                (Some(abs_ns), true) => {
                    sys::futex_wait_abstime_shared(&self.val, MARK, abs_ns, true)
                }
            };
            self.waiters.fetch_sub(1, Ordering::AcqRel);
            if r == -(crate::ETIMEDOUT as isize) {
                return crate::ETIMEDOUT;
            }
            if r == -(EINTR as isize) {
                return EINTR; // musl surfaces the signal, POSIX allows it
            }
        }
        0
    }

    /// sem_getvalue (never fails; waiters read as 0, musl behavior).
    pub fn getvalue(&self) -> i32 {
        (self.val.load(Ordering::Relaxed) & SEM_VALUE_MAX) as i32
    }

    /// sem_destroy (nothing to release; misuse is the caller's crime).
    pub fn destroy(&self) -> i32 {
        0
    }
}
