//! pthread family: delegation to steelc-thread, no logic (architecture.md).
//! pthread_t = the TCB pointer; the _t structs live inside musl's typedef
//! envelopes (sizes asserted in steelc-thread).

use core::sync::atomic::AtomicU32;
use steelc_thread::barrier::Barrier;
use steelc_thread::cond::Cond;
use steelc_thread::mutex::Mutex;
use steelc_thread::pthread::{self, Attr, CStart};
use steelc_thread::rwlock::RwLock;
use steelc_thread::{cancel, cleanup, once, spin, tsd, EINVAL};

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
/// C contract of pthread_attr_getstacksize.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_attr_getstacksize(
    attr: *const Attr,
    size: *mut usize,
) -> i32 {
    if attr.is_null() || size.is_null() {
        return EINVAL;
    }
    // SAFETY: initialized attr and an out slot per contract.
    unsafe { size.write((*attr).effective_stack_size()) };
    0
}

/// # Safety
/// C contract of pthread_attr_getguardsize.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_attr_getguardsize(
    attr: *const Attr,
    size: *mut usize,
) -> i32 {
    if attr.is_null() || size.is_null() {
        return EINVAL;
    }
    // SAFETY: initialized attr and an out slot per contract.
    unsafe { size.write((*attr).effective_guard_size()) };
    0
}

/// # Safety
/// C contract of pthread_attr_getdetachstate.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_attr_getdetachstate(
    attr: *const Attr,
    state: *mut i32,
) -> i32 {
    if attr.is_null() || state.is_null() {
        return EINVAL;
    }
    // SAFETY: initialized attr and an out slot per contract.
    unsafe { state.write((*attr).detach as i32) };
    0
}

/// # Safety
/// C contract of pthread_mutex_init; the mutexattr (an int holding the
/// type + ROBUST/PSHARED/PRIO_INHERIT flag bits) selects the behavior;
/// Mutex::init validates it.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutex_init(m: *mut Mutex, attr: *const u32) -> i32 {
    if m.is_null() {
        return EINVAL;
    }
    // SAFETY: caller provides pthread_mutex_t storage and a valid attr.
    let typ = unsafe { attr.as_ref().map_or(0, |a| *a) };
    // SAFETY: caller provides pthread_mutex_t storage.
    unsafe { (*m).init(typ) }
}

/// # Safety
/// C contract of pthread_mutexattr_init (attr is an int).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutexattr_init(attr: *mut u32) -> i32 {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: caller provides pthread_mutexattr_t storage.
    unsafe { attr.write(0) };
    0
}

/// # Safety
/// C contract of pthread_mutexattr_destroy.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutexattr_destroy(_attr: *mut u32) -> i32 {
    0
}

/// # Safety
/// C contract of pthread_mutexattr_settype (NORMAL/RECURSIVE/ERRORCHECK).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutexattr_settype(attr: *mut u32, typ: i32) -> i32 {
    if attr.is_null() || !(0..=2).contains(&typ) {
        return EINVAL;
    }
    // SAFETY: initialized attr per contract; keep the flag bits.
    unsafe { attr.write(*attr & !3 | typ as u32) };
    0
}

/// # Safety
/// C contract of pthread_mutexattr_gettype.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutexattr_gettype(attr: *const u32, typ: *mut i32) -> i32 {
    if attr.is_null() || typ.is_null() {
        return EINVAL;
    }
    // SAFETY: initialized attr and an out slot per contract.
    unsafe { typ.write((*attr & 3) as i32) };
    0
}

/// # Safety
/// C contract of pthread_mutexattr_setpshared (PTHREAD_PROCESS_PRIVATE 0
/// / PTHREAD_PROCESS_SHARED 1).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutexattr_setpshared(attr: *mut u32, pshared: i32) -> i32 {
    if attr.is_null() || !(0..=1).contains(&pshared) {
        return EINVAL;
    }
    // SAFETY: initialized attr per contract.
    unsafe { attr.write(*attr & !steelc_thread::mutex::PSHARED | (pshared as u32) << 5) };
    0
}

/// # Safety
/// C contract of pthread_mutexattr_setrobust (STALLED 0 / ROBUST 1).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutexattr_setrobust(attr: *mut u32, robust: i32) -> i32 {
    if attr.is_null() || !(0..=1).contains(&robust) {
        return EINVAL;
    }
    // SAFETY: initialized attr per contract.
    unsafe { attr.write(*attr & !steelc_thread::mutex::ROBUST | (robust as u32) << 4) };
    0
}

/// # Safety
/// C contract of pthread_mutexattr_setprotocol (NONE 0 / INHERIT 1;
/// PRIO_PROTECT needs ceilings, TODO — ENOTSUP).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutexattr_setprotocol(attr: *mut u32, proto: i32) -> i32 {
    match proto {
        _ if attr.is_null() => EINVAL,
        0 => {
            // SAFETY: initialized attr per contract.
            unsafe { attr.write(*attr & !steelc_thread::mutex::PRIO_INHERIT) };
            0
        }
        1 => {
            // SAFETY: initialized attr per contract.
            unsafe { attr.write(*attr | steelc_thread::mutex::PRIO_INHERIT) };
            0
        }
        2 => 95, // ENOTSUP
        _ => EINVAL,
    }
}

/// # Safety
/// C contract of pthread_mutexattr_getpshared.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutexattr_getpshared(
    attr: *const u32,
    pshared: *mut i32,
) -> i32 {
    if attr.is_null() || pshared.is_null() {
        return EINVAL;
    }
    // SAFETY: initialized attr and an out slot per contract.
    unsafe { pshared.write(((*attr & steelc_thread::mutex::PSHARED) >> 5) as i32) };
    0
}

/// # Safety
/// C contract of pthread_mutexattr_getrobust.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutexattr_getrobust(
    attr: *const u32,
    robust: *mut i32,
) -> i32 {
    if attr.is_null() || robust.is_null() {
        return EINVAL;
    }
    // SAFETY: initialized attr and an out slot per contract.
    unsafe { robust.write(((*attr & steelc_thread::mutex::ROBUST) >> 4) as i32) };
    0
}

/// # Safety
/// C contract of pthread_mutexattr_getprotocol (PRIO_NONE 0 or
/// PRIO_INHERIT 1; PRIO_PROTECT is never stored — setprotocol rejects it).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutexattr_getprotocol(
    attr: *const u32,
    proto: *mut i32,
) -> i32 {
    if attr.is_null() || proto.is_null() {
        return EINVAL;
    }
    // SAFETY: initialized attr and an out slot per contract.
    unsafe { proto.write(((*attr & steelc_thread::mutex::PRIO_INHERIT) >> 8) as i32) };
    0
}

/// # Safety
/// C contract of pthread_mutex_consistent (robust mutex held in
/// EOWNERDEAD state).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutex_consistent(m: *mut Mutex) -> i32 {
    // SAFETY: initialized mutex per contract.
    unsafe { (*m).consistent() }
}

/// # Safety
/// C contract of pthread_mutex_timedlock (absolute CLOCK_REALTIME
/// timespec).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_mutex_timedlock(m: *mut Mutex, ts: *const i64) -> i32 {
    if ts.is_null() {
        return EINVAL;
    }
    // SAFETY: a timespec is two words; caller contract.
    let abs_ns = unsafe { *ts * 1_000_000_000 + *ts.add(1) };
    // SAFETY: initialized mutex per contract.
    unsafe { (*m).timedlock(abs_ns) }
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
/// C contract of pthread_cond_init; the condattr (an int holding the
/// setclock value: 0 realtime, 1 monotonic) selects the timedwait clock.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_cond_init(c: *mut Cond, attr: *const u32) -> i32 {
    if c.is_null() {
        return EINVAL;
    }
    // SAFETY: caller provides pthread_cond_t storage and a valid attr.
    let clock = unsafe { attr.as_ref().map_or(0, |a| *a) };
    if clock > 1 {
        return EINVAL;
    }
    // SAFETY: caller provides pthread_cond_t storage.
    unsafe { (*c).init(clock) };
    0
}

/// # Safety
/// C contract of pthread_condattr_init (attr is an int).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_condattr_init(attr: *mut u32) -> i32 {
    if attr.is_null() {
        return EINVAL;
    }
    // SAFETY: caller provides pthread_condattr_t storage.
    unsafe { attr.write(0) };
    0
}

/// # Safety
/// C contract of pthread_condattr_destroy.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_condattr_destroy(_attr: *mut u32) -> i32 {
    0
}

/// # Safety
/// C contract of pthread_condattr_setclock (CLOCK_REALTIME 0 or
/// CLOCK_MONOTONIC 1).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_condattr_setclock(attr: *mut u32, clock: i32) -> i32 {
    if attr.is_null() || !(0..=1).contains(&clock) {
        return EINVAL;
    }
    // SAFETY: initialized attr per contract.
    unsafe { attr.write(clock as u32) };
    0
}

/// # Safety
/// C contract of pthread_cond_timedwait (absolute timespec on the cond's
/// clock).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_cond_timedwait(
    c: *mut Cond,
    m: *mut Mutex,
    ts: *const i64,
) -> i32 {
    if ts.is_null() {
        return EINVAL;
    }
    // SAFETY: a timespec is two words; caller contract.
    let abs_ns = unsafe { *ts * 1_000_000_000 + *ts.add(1) };
    // SAFETY: initialized cond + locked mutex per contract.
    unsafe { (*c).timedwait(&*m, abs_ns) }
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

/// # Safety
/// C contract of pthread_rwlock_init (attr unused: no process-shared).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_rwlock_init(rw: *mut RwLock, _attr: *const u8) -> i32 {
    if rw.is_null() {
        return EINVAL;
    }
    // SAFETY: caller provides pthread_rwlock_t storage.
    unsafe { (*rw).init() };
    0
}

/// # Safety
/// C contract of pthread_rwlock_rdlock.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_rwlock_rdlock(rw: *mut RwLock) -> i32 {
    // SAFETY: initialized rwlock per contract.
    unsafe { (*rw).rdlock() }
}

/// # Safety
/// C contract of pthread_rwlock_tryrdlock.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_rwlock_tryrdlock(rw: *mut RwLock) -> i32 {
    // SAFETY: initialized rwlock per contract.
    unsafe { (*rw).tryrdlock() }
}

/// # Safety
/// C contract of pthread_rwlock_wrlock.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_rwlock_wrlock(rw: *mut RwLock) -> i32 {
    // SAFETY: initialized rwlock per contract.
    unsafe { (*rw).wrlock() }
}

/// # Safety
/// C contract of pthread_rwlock_trywrlock.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_rwlock_trywrlock(rw: *mut RwLock) -> i32 {
    // SAFETY: initialized rwlock per contract.
    unsafe { (*rw).trywrlock() }
}

/// # Safety
/// C contract of pthread_rwlock_unlock.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_rwlock_unlock(rw: *mut RwLock) -> i32 {
    // SAFETY: initialized rwlock per contract.
    unsafe { (*rw).unlock() }
}

/// # Safety
/// C contract of pthread_rwlock_destroy.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_rwlock_destroy(rw: *mut RwLock) -> i32 {
    // SAFETY: initialized rwlock per contract.
    unsafe { (*rw).destroy() }
}

/// # Safety
/// C contract of pthread_barrier_init (attr unused: no process-shared).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_barrier_init(
    b: *mut Barrier,
    _attr: *const u8,
    count: u32,
) -> i32 {
    if b.is_null() {
        return EINVAL;
    }
    // SAFETY: caller provides pthread_barrier_t storage.
    unsafe { (*b).init(count) }
}

/// # Safety
/// C contract of pthread_barrier_wait.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_barrier_wait(b: *mut Barrier) -> i32 {
    // SAFETY: initialized barrier per contract.
    unsafe { (*b).wait() }
}

/// # Safety
/// C contract of pthread_barrier_destroy.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_barrier_destroy(b: *mut Barrier) -> i32 {
    // SAFETY: initialized barrier per contract.
    unsafe { (*b).destroy() }
}

/// # Safety
/// C contract of pthread_spin_init (pshared unused).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_spin_init(s: *mut AtomicU32, _pshared: i32) -> i32 {
    if s.is_null() {
        return EINVAL;
    }
    // SAFETY: caller provides pthread_spinlock_t storage (an int).
    unsafe { s.write(AtomicU32::new(0)) };
    0
}

/// # Safety
/// C contract of pthread_spin_lock.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_spin_lock(s: *mut AtomicU32) -> i32 {
    // SAFETY: initialized spinlock per contract.
    spin::lock(unsafe { &*s })
}

/// # Safety
/// C contract of pthread_spin_trylock.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_spin_trylock(s: *mut AtomicU32) -> i32 {
    // SAFETY: initialized spinlock per contract.
    spin::trylock(unsafe { &*s })
}

/// # Safety
/// C contract of pthread_spin_unlock.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_spin_unlock(s: *mut AtomicU32) -> i32 {
    // SAFETY: initialized spinlock per contract.
    spin::unlock(unsafe { &*s })
}

/// # Safety
/// C contract of pthread_spin_destroy.
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_spin_destroy(_s: *mut AtomicU32) -> i32 {
    0
}

/// # Safety
/// C contract of pthread_cancel (cooperative subset; see steelc-thread
/// cancel docs).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_cancel(t: usize) -> i32 {
    // SAFETY: caller contract (live pthread_t).
    unsafe { cancel::cancel(t) }
}

/// # Safety
/// C contract of pthread_setcancelstate (rt TCB required).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_setcancelstate(state: i32, old: *mut i32) -> i32 {
    // SAFETY: caller contract.
    unsafe { cancel::setcancelstate(state, old.as_mut()) }
}

/// # Safety
/// C contract of pthread_testcancel (rt-spawned thread required).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_testcancel() {
    // SAFETY: caller contract.
    unsafe { cancel::testcancel() }
}

/// # Safety
/// C contract of pthread_rwlock_timedrdlock (absolute CLOCK_REALTIME).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_rwlock_timedrdlock(rw: *mut RwLock, ts: *const i64) -> i32 {
    if ts.is_null() {
        return EINVAL;
    }
    // SAFETY: a timespec is two words; initialized rwlock per contract.
    unsafe { (*rw).timedrdlock(*ts * 1_000_000_000 + *ts.add(1)) }
}

/// # Safety
/// C contract of pthread_rwlock_timedwrlock (absolute CLOCK_REALTIME).
#[no_mangle]
pub unsafe extern "C" fn steelc_pthread_rwlock_timedwrlock(rw: *mut RwLock, ts: *const i64) -> i32 {
    if ts.is_null() {
        return EINVAL;
    }
    // SAFETY: a timespec is two words; initialized rwlock per contract.
    unsafe { (*rw).timedwrlock(*ts * 1_000_000_000 + *ts.add(1)) }
}

/// # Safety
/// Runtime half of the pthread_cleanup_push macro: `cb` is the caller's
/// stack node, live until the matching pop.
#[no_mangle]
pub unsafe extern "C" fn _steelc_pthread_cleanup_push(
    cb: *mut cleanup::Ptcb,
    f: Option<extern "C" fn(*mut u8)>,
    arg: *mut u8,
) {
    // SAFETY: caller contract.
    unsafe { cleanup::push(cb, f, arg) }
}

/// # Safety
/// Runtime half of the pthread_cleanup_pop macro: `cb` is the node of the
/// matching push on this thread.
#[no_mangle]
pub unsafe extern "C" fn _steelc_pthread_cleanup_pop(cb: *mut cleanup::Ptcb, run: i32) {
    // SAFETY: caller contract.
    unsafe { cleanup::pop(cb, run) }
}
