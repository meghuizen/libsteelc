//! sem_* family: delegation to steelc-thread::sem, no logic. The C
//! contract differs from pthread's: errors come back as -1 with errno
//! set, which `fold` translates. sem_open/close/unlink are TODO phase 2.

use steelc_thread::sem::Sem;
use steelc_thread::EINVAL;

/// -1 + errno for a nonzero errno value, 0 otherwise (the sem_* C
/// convention; translation, not logic).
fn fold(e: i32) -> i32 {
    if e == 0 {
        0
    } else {
        steelc_rt::errno::set(e);
        -1
    }
}

/// # Safety
/// C contract of sem_init: `s` points at sem_t storage.
#[no_mangle]
pub unsafe extern "C" fn steelc_sem_init(s: *mut Sem, pshared: i32, value: u32) -> i32 {
    if s.is_null() {
        return fold(EINVAL);
    }
    // SAFETY: caller provides sem_t storage.
    fold(unsafe { (*s).init(pshared != 0, value) })
}

/// # Safety
/// C contract of sem_destroy (initialized, no waiters).
#[no_mangle]
pub unsafe extern "C" fn steelc_sem_destroy(s: *mut Sem) -> i32 {
    // SAFETY: initialized semaphore per contract.
    fold(unsafe { (*s).destroy() })
}

/// # Safety
/// C contract of sem_post.
#[no_mangle]
pub unsafe extern "C" fn steelc_sem_post(s: *mut Sem) -> i32 {
    // SAFETY: initialized semaphore per contract.
    fold(unsafe { (*s).post() })
}

/// # Safety
/// C contract of sem_wait.
#[no_mangle]
pub unsafe extern "C" fn steelc_sem_wait(s: *mut Sem) -> i32 {
    // SAFETY: initialized semaphore per contract.
    fold(unsafe { (*s).timedwait(None) })
}

/// # Safety
/// C contract of sem_trywait.
#[no_mangle]
pub unsafe extern "C" fn steelc_sem_trywait(s: *mut Sem) -> i32 {
    // SAFETY: initialized semaphore per contract.
    fold(unsafe { (*s).trywait() })
}

/// # Safety
/// C contract of sem_timedwait (absolute CLOCK_REALTIME timespec).
#[no_mangle]
pub unsafe extern "C" fn steelc_sem_timedwait(s: *mut Sem, ts: *const i64) -> i32 {
    if ts.is_null() {
        return fold(EINVAL);
    }
    // SAFETY: a timespec is two words; caller contract.
    let abs_ns = unsafe { *ts * 1_000_000_000 + *ts.add(1) };
    // SAFETY: initialized semaphore per contract.
    fold(unsafe { (*s).timedwait(Some(abs_ns)) })
}

/// # Safety
/// C contract of sem_getvalue.
#[no_mangle]
pub unsafe extern "C" fn steelc_sem_getvalue(s: *mut Sem, out: *mut i32) -> i32 {
    if out.is_null() {
        return fold(EINVAL);
    }
    // SAFETY: initialized semaphore and an out slot per contract.
    unsafe { out.write((*s).getvalue()) };
    0
}
