//! Thread-specific data: PTHREAD_KEYS_MAX = 128 fixed slots (musl's
//! constant), values in the TCB, destructors run on every thread exit via
//! the rt exit hook (PTHREAD_DESTRUCTOR_ITERATIONS = 4 rounds).
//!
//! Key table encoding per slot: 0 = unused, 1 = in use without destructor,
//! else = the destructor's address (function pointers are never 0 or 1).

use core::sync::atomic::{AtomicUsize, Ordering};
use steelc_rt::tcb::Tcb;

/// musl's PTHREAD_KEYS_MAX.
pub const KEYS_MAX: usize = 128;
/// musl's PTHREAD_DESTRUCTOR_ITERATIONS.
const DTOR_ROUNDS: usize = 4;

static KEYS: [AtomicUsize; KEYS_MAX] = [const { AtomicUsize::new(0) }; KEYS_MAX];

/// C destructor signature.
pub type Dtor = extern "C" fn(*mut u8);

/// pthread_key_create. Returns the key or Err(EAGAIN) when all slots are
/// taken.
pub fn key_create(dtor: Option<Dtor>) -> Result<u32, i32> {
    let v = dtor.map_or(1, |f| f as usize);
    for (k, slot) in KEYS.iter().enumerate() {
        if slot
            .compare_exchange(0, v, Ordering::AcqRel, Ordering::Acquire)
            .is_ok()
        {
            return Ok(k as u32);
        }
    }
    Err(crate::EAGAIN)
}

/// pthread_key_delete. POSIX: the caller guarantees no thread still uses
/// the key; destructors do not run here.
pub fn key_delete(key: u32) -> i32 {
    let Some(slot) = KEYS.get(key as usize) else {
        return crate::EINVAL;
    };
    slot.store(0, Ordering::Release);
    0
}

/// pthread_getspecific.
///
/// # Safety
/// Caller's thread must carry an rt TCB.
pub unsafe fn get(key: u32) -> *mut u8 {
    if key as usize >= KEYS_MAX {
        return core::ptr::null_mut();
    }
    // SAFETY: rt TCB per contract; only this thread touches its tsd.
    unsafe { (*Tcb::current()).tsd[key as usize] as *mut u8 }
}

/// pthread_setspecific.
///
/// # Safety
/// Caller's thread must carry an rt TCB.
pub unsafe fn set(key: u32, value: *mut u8) -> i32 {
    if key as usize >= KEYS_MAX || KEYS[key as usize].load(Ordering::Acquire) == 0 {
        return crate::EINVAL;
    }
    // SAFETY: rt TCB per contract; only this thread touches its tsd.
    unsafe { (*Tcb::current()).tsd[key as usize] = value as usize };
    0
}

/// Run TSD destructors for the exiting thread (rt exit hook; idempotent —
/// slots are cleared before their destructor runs).
pub fn run_dtors() {
    // SAFETY: the exit hook only runs on rt threads.
    let tcb = unsafe { Tcb::current() };
    for _ in 0..DTOR_ROUNDS {
        let mut any = false;
        for (k, key) in KEYS.iter().enumerate() {
            // SAFETY: only this (exiting) thread touches its tsd.
            let val = unsafe { core::mem::replace(&mut (*tcb).tsd[k], 0) };
            if val == 0 {
                continue;
            }
            let d = key.load(Ordering::Acquire);
            if d > 1 {
                any = true;
                // SAFETY: slots > 1 hold destructor fn addresses.
                unsafe { core::mem::transmute::<usize, Dtor>(d)(val as *mut u8) };
            }
        }
        if !any {
            break;
        }
    }
}
