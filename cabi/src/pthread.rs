//! pthread family: delegation to steelc-thread, no logic (architecture.md).
//! pthread_t = the TCB pointer; the _t structs live inside musl's typedef
//! envelopes (sizes asserted in steelc-thread).

use core::sync::atomic::AtomicU32;
use steelc_thread::cond::Cond;
use steelc_thread::mutex::Mutex;
use steelc_thread::pthread::{self, Attr, CStart};
use steelc_thread::{once, tsd, EINVAL};

/// # Safety
/// C contract of pthread_create.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_create(
    out: *mut usize,
    attr: *const Attr,
    f: CStart,
    arg: *mut u8,
) -> i32 {
    if out.is_null() {
        return EINVAL;
    }
    // SAFETY: caller provides a valid out slot and (optional) attr.
    unsafe { pthread::create(&mut *out, attr.as_ref(), f, arg) }
}

/// # Safety
/// C contract of pthread_join.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_join(t: usize, ret: *mut *mut u8) -> i32 {
    // SAFETY: caller contract (joinable, not yet joined).
    unsafe { pthread::join(t, ret.as_mut()) }
}

/// # Safety
/// C contract of pthread_detach.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_detach(t: usize) -> i32 {
    // SAFETY: caller contract (live, joinable).
    unsafe { pthread::detach(t) }
}

/// # Safety
/// C contract of pthread_exit; never returns.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_exit(ret: *mut u8) -> ! {
    pthread::exit(ret)
}

/// # Safety
/// C contract of pthread_self (rt-owned thread pointer required).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_self() -> usize {
    // SAFETY: caller contract.
    unsafe { pthread::self_() }
}

/// # Safety
/// C contract of pthread_equal (total function, no deref).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_equal(a: usize, b: usize) -> i32 {
    i32::from(a == b)
}

/// # Safety
/// C contract of pthread_attr_init: `attr` points at a pthread_attr_t.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_attr_init(attr: *mut Attr) -> i32 {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: caller provides pthread_attr_t storage.
    unsafe { attr.write(Attr::defaults()) };
    0
}

/// # Safety
/// C contract of pthread_attr_destroy.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_attr_destroy(_attr: *mut Attr) -> i32 {
    0
}

/// # Safety
/// C contract of pthread_attr_setstacksize (EINVAL below 16 KiB, musl's
/// PTHREAD_STACK_MIN ballpark on 64-bit).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_attr_setstacksize(attr: *mut Attr, size: usize) -> i32 {
    if attr.is_null() || size < 16 * 1024 {
        return EINVAL;
    }
    // SAFETY: initialized attr per contract.
    unsafe { (*attr).stack_size = size };
    0
}

/// # Safety
/// C contract of pthread_attr_setguardsize.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_attr_setguardsize(attr: *mut Attr, size: usize) -> i32 {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: initialized attr per contract.
    unsafe { (*attr).guard_size = size };
    0
}

/// # Safety
/// C contract of pthread_attr_setdetachstate (0 joinable, 1 detached).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_attr_setdetachstate(attr: *mut Attr, state: i32) -> i32 {
    if attr.is_null() || !(0..=1).contains(&state) {
        return EINVAL;
    }
    // SAFETY: initialized attr per contract.
    unsafe { (*attr).detach = state as u32 };
    0
}

/// # Safety
/// C contract of pthread_mutex_init (attr ignored: NORMAL; TODO phase C
/// remainder: mutexattr types).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutex_init(m: *mut Mutex, _attr: *const u8) -> i32 {
    if m.is_null() {
        return EINVAL;
    }
    // SAFETY: caller provides pthread_mutex_t storage.
    unsafe { (*m).init(0) };
    0
}

/// # Safety
/// C contract of pthread_mutex_lock.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutex_lock(m: *mut Mutex) -> i32 {
    // SAFETY: initialized mutex per contract.
    unsafe { (*m).lock() }
}

/// # Safety
/// C contract of pthread_mutex_trylock.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutex_trylock(m: *mut Mutex) -> i32 {
    // SAFETY: initialized mutex per contract.
    unsafe { (*m).trylock() }
}

/// # Safety
/// C contract of pthread_mutex_unlock.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutex_unlock(m: *mut Mutex) -> i32 {
    // SAFETY: initialized mutex per contract.
    unsafe { (*m).unlock() }
}

/// # Safety
/// C contract of pthread_mutex_destroy.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutex_destroy(m: *mut Mutex) -> i32 {
    // SAFETY: initialized mutex per contract.
    unsafe { (*m).destroy() }
}

/// # Safety
/// C contract of pthread_cond_init (attr ignored; TODO: clocks).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_cond_init(c: *mut Cond, _attr: *const u8) -> i32 {
    if c.is_null() {
        return EINVAL;
    }
    // SAFETY: caller provides pthread_cond_t storage.
    unsafe { (*c).init() };
    0
}

/// # Safety
/// C contract of pthread_cond_wait.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_cond_wait(c: *mut Cond, m: *mut Mutex) -> i32 {
    // SAFETY: initialized cond + locked mutex per contract.
    unsafe { (*c).wait(&*m) }
}

/// # Safety
/// C contract of pthread_cond_signal.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_cond_signal(c: *mut Cond) -> i32 {
    // SAFETY: initialized cond per contract.
    unsafe { (*c).signal() }
}

/// # Safety
/// C contract of pthread_cond_broadcast.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_cond_broadcast(c: *mut Cond) -> i32 {
    // SAFETY: initialized cond per contract.
    unsafe { (*c).broadcast() }
}

/// # Safety
/// C contract of pthread_cond_destroy.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_cond_destroy(_c: *mut Cond) -> i32 {
    0
}

/// # Safety
/// C contract of pthread_once.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_once(ctrl: *mut AtomicU32, init: extern "C" fn()) -> i32 {
    // SAFETY: caller provides pthread_once_t storage (an int).
    once::call_once(unsafe { &*ctrl }, init)
}

/// # Safety
/// C contract of pthread_key_create.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_key_create(
    key: *mut u32,
    dtor: Option<extern "C" fn(*mut u8)>,
) -> i32 {
    if key.is_null() {
        return EINVAL;
    }
    match tsd::key_create(dtor) {
        // SAFETY: caller provides the key slot.
        Ok(k) => unsafe {
            key.write(k);
            0
        },
        Err(e) => e,
    }
}

/// # Safety
/// C contract of pthread_key_delete.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_key_delete(key: u32) -> i32 {
    tsd::key_delete(key)
}

/// # Safety
/// C contract of pthread_getspecific (rt TCB required).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_getspecific(key: u32) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe { tsd::get(key) }
}

/// # Safety
/// C contract of pthread_setspecific (rt TCB required).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_setspecific(key: u32, value: *mut u8) -> i32 {
    // SAFETY: caller contract.
    unsafe { tsd::set(key, value) }
}

/// # Safety
/// C contract of pthread_atfork.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_atfork(
    prepare: Option<extern "C" fn()>,
    parent: Option<extern "C" fn()>,
    child: Option<extern "C" fn()>,
) -> i32 {
    if steelc_rt::fork::atfork(steelc_rt::fork::AtforkHandlers {
        prepare,
        parent,
        child,
    }) {
        0
    } else {
        steelc_thread::ENOMEM
    }
}
