//! pthread_barrier: arrival counter + generation futex. The last arriver
//! flips the generation and wakes the cohort; one caller (the flipper)
//! gets PTHREAD_BARRIER_SERIAL_THREAD. Reusable across generations.

use core::sync::atomic::{AtomicU32, Ordering};
use steelc_sys as sys;

/// PTHREAD_BARRIER_SERIAL_THREAD (musl: -1).
pub const SERIAL_THREAD: i32 = -1;

/// Our state inside musl's 32-byte pthread_barrier_t envelope.
#[repr(C)]
pub struct Barrier {
    total: u32,
    arrived: AtomicU32,
    gen: AtomicU32,
    _reserved: [u32; 5],
}

const _: () = assert!(size_of::<Barrier>() == 32); // musl pthread_barrier_t, 64-bit
const _: () = assert!(align_of::<Barrier>() <= 8);

impl Barrier {
    /// pthread_barrier_init; EINVAL for count 0.
    pub fn init(&mut self, count: u32) -> i32 {
        if count == 0 {
            return crate::EINVAL;
        }
        self.total = count;
        self.arrived = AtomicU32::new(0);
        self.gen = AtomicU32::new(0);
        0
    }

    /// pthread_barrier_wait.
    pub fn wait(&self) -> i32 {
        let g = self.gen.load(Ordering::Acquire);
        if self.arrived.fetch_add(1, Ordering::AcqRel) + 1 == self.total {
            // Last one in: open the gate for this generation.
            self.arrived.store(0, Ordering::Relaxed);
            self.gen.fetch_add(1, Ordering::Release);
            sys::futex_wake(&self.gen, u32::MAX);
            return SERIAL_THREAD;
        }
        while self.gen.load(Ordering::Acquire) == g {
            sys::futex_wait(&self.gen, g);
        }
        0
    }

    /// pthread_barrier_destroy.
    pub fn destroy(&self) -> i32 {
        if self.arrived.load(Ordering::Acquire) != 0 {
            crate::EBUSY
        } else {
            0
        }
    }
}
