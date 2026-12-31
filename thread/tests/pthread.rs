//! pthread-layer tests, hosted: every pthread call that needs a thread
//! identity runs inside steelc-created threads (their TP is ours).

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use steelc_thread::cond::Cond;
use steelc_thread::mutex::Mutex;
use steelc_thread::pthread::{self, Attr};
use steelc_thread::sem::{Sem, SEM_VALUE_MAX};
use steelc_thread::{once, tsd, EAGAIN, EBUSY, EINVAL, ETIMEDOUT};

extern "C" fn returns_arg_plus_one(arg: *mut u8) -> *mut u8 {
    (arg as usize + 1) as *mut u8
}

#[test]
fn create_join_retval() {
    let mut t = 0usize;
    assert_eq!(
        pthread::create(&mut t, None, returns_arg_plus_one, 41 as *mut u8),
        0
    );
    let mut ret: *mut u8 = core::ptr::null_mut();
    assert_eq!(unsafe { pthread::join(t, Some(&mut ret)) }, 0);
    assert_eq!(ret as usize, 42);
}

#[test]
fn create_with_attr_stack() {
    let mut a = Attr::defaults();
    a.stack_size = 1024 * 1024; // non-default geometry skips the cache
    let mut t = 0usize;
    assert_eq!(
        pthread::create(
            &mut t,
            Some(&a),
            returns_arg_plus_one,
            std::ptr::null_mut::<u8>()
        ),
        0
    );
    assert_eq!(unsafe { pthread::join(t, None) }, 0);
}

static MUTEX: Mutex = unsafe { core::mem::transmute([0u8; 40]) };
static SHARED: AtomicUsize = AtomicUsize::new(0);

extern "C" fn incrementer(_: *mut u8) -> *mut u8 {
    for _ in 0..10_000 {
        MUTEX.lock();
        // Non-atomic read-modify-write under the mutex: only mutual
        // exclusion makes the final count exact.
        let v = SHARED.load(Ordering::Relaxed);
        SHARED.store(v + 1, Ordering::Relaxed);
        MUTEX.unlock();
    }
    core::ptr::null_mut()
}

#[test]
fn mutex_mutual_exclusion() {
    let mut ts = [0usize; 4];
    for t in &mut ts {
        assert_eq!(
            pthread::create(t, None, incrementer, core::ptr::null_mut()),
            0
        );
    }
    for t in ts {
        assert_eq!(unsafe { pthread::join(t, None) }, 0);
    }
    assert_eq!(SHARED.load(Ordering::Acquire), 40_000);
    assert_eq!(MUTEX.destroy(), 0);
}

#[test]
fn mutex_trylock_contract() {
    let m: Mutex = unsafe { core::mem::transmute([0u8; 40]) };
    assert_eq!(m.trylock(), 0);
    assert_eq!(m.trylock(), EBUSY);
    assert_eq!(m.destroy(), EBUSY, "destroy of a locked mutex");
    assert_eq!(m.unlock(), 0);
    assert_eq!(m.trylock(), 0);
    m.unlock();
}

static ONCE_CTRL: AtomicU32 = AtomicU32::new(0);
static ONCE_RUNS: AtomicUsize = AtomicUsize::new(0);

extern "C" fn once_init() {
    ONCE_RUNS.fetch_add(1, Ordering::AcqRel);
}

extern "C" fn once_racer(_: *mut u8) -> *mut u8 {
    once::call_once(&ONCE_CTRL, once_init);
    core::ptr::null_mut()
}

#[test]
fn once_runs_once_under_race() {
    let mut ts = [0usize; 8];
    for t in &mut ts {
        assert_eq!(
            pthread::create(t, None, once_racer, core::ptr::null_mut()),
            0
        );
    }
    for t in ts {
        assert_eq!(unsafe { pthread::join(t, None) }, 0);
    }
    assert_eq!(ONCE_RUNS.load(Ordering::Acquire), 1);
}

static DTOR_SUM: AtomicUsize = AtomicUsize::new(0);
static TSD_KEY: AtomicU32 = AtomicU32::new(u32::MAX);

extern "C" fn tsd_dtor(v: *mut u8) {
    DTOR_SUM.fetch_add(v as usize, Ordering::AcqRel);
}

extern "C" fn tsd_user(arg: *mut u8) -> *mut u8 {
    let key = TSD_KEY.load(Ordering::Acquire);
    unsafe {
        assert_eq!(tsd::set(key, arg), 0);
        assert_eq!(tsd::get(key), arg, "getspecific must see setspecific");
    }
    core::ptr::null_mut() // dtor must run on plain return
}

#[test]
fn tsd_destructors_run_on_exit() {
    let key = tsd::key_create(Some(tsd_dtor)).expect("key");
    TSD_KEY.store(key, Ordering::Release);
    let mut ts = [0usize; 3];
    for (i, t) in ts.iter_mut().enumerate() {
        assert_eq!(pthread::create(t, None, tsd_user, (100 + i) as *mut u8), 0);
    }
    for t in ts {
        assert_eq!(unsafe { pthread::join(t, None) }, 0);
    }
    assert_eq!(DTOR_SUM.load(Ordering::Acquire), 100 + 101 + 102);
    assert_eq!(tsd::key_delete(key), 0);
}

static COND: Cond = unsafe { core::mem::transmute([0u8; 48]) };
static CM: Mutex = unsafe { core::mem::transmute([0u8; 40]) };
static READY: AtomicUsize = AtomicUsize::new(0);

extern "C" fn cond_waiter(_: *mut u8) -> *mut u8 {
    CM.lock();
    while READY.load(Ordering::Acquire) == 0 {
        COND.wait(&CM);
    }
    CM.unlock();
    std::ptr::dangling_mut::<u8>()
}

#[test]
fn cond_signal_wakes_waiter() {
    let mut t = 0usize;
    assert_eq!(
        pthread::create(&mut t, None, cond_waiter, core::ptr::null_mut()),
        0
    );
    std::thread::sleep(std::time::Duration::from_millis(30));
    CM.lock();
    READY.store(1, Ordering::Release);
    CM.unlock();
    COND.signal();
    let mut ret: *mut u8 = core::ptr::null_mut();
    assert_eq!(unsafe { pthread::join(t, Some(&mut ret)) }, 0);
    assert_eq!(ret as usize, 1);
}

extern "C" fn exits_early(_: *mut u8) -> *mut u8 {
    pthread::exit(7 as *mut u8) // never returns; retval still arrives
}

#[test]
fn pthread_exit_delivers_retval() {
    let mut t = 0usize;
    assert_eq!(
        pthread::create(&mut t, None, exits_early, core::ptr::null_mut()),
        0
    );
    let mut ret: *mut u8 = core::ptr::null_mut();
    assert_eq!(unsafe { pthread::join(t, Some(&mut ret)) }, 0);
    assert_eq!(ret as usize, 7);
}

extern "C" fn self_checker(expected_nonzero: *mut u8) -> *mut u8 {
    let me = unsafe { pthread::self_() };
    assert_ne!(me, 0);
    let _ = expected_nonzero;
    me as *mut u8
}

#[test]
fn self_matches_create_handle() {
    let mut t = 0usize;
    assert_eq!(
        pthread::create(&mut t, None, self_checker, core::ptr::null_mut()),
        0
    );
    let mut ret: *mut u8 = core::ptr::null_mut();
    assert_eq!(unsafe { pthread::join(t, Some(&mut ret)) }, 0);
    assert_eq!(ret as usize, t, "pthread_self == the create-handle");
}

#[test]
fn detach_then_wait() {
    static DONE: AtomicUsize = AtomicUsize::new(0);
    extern "C" fn flag(_: *mut u8) -> *mut u8 {
        DONE.store(1, Ordering::Release);
        core::ptr::null_mut()
    }
    let mut t = 0usize;
    assert_eq!(
        pthread::create(&mut t, None, flag, core::ptr::null_mut()),
        0
    );
    assert_eq!(unsafe { pthread::detach(t) }, 0);
    while DONE.load(Ordering::Acquire) == 0 {
        std::thread::yield_now();
    }
    std::thread::sleep(std::time::Duration::from_millis(30)); // self-unmap window
}

#[test]
fn create_join_churn_hits_cache() {
    // The retired-mapping cache's happy path: sequential churn reuses one
    // mapping. Correctness check only (fresh TCB, right retval) — the
    // perf claim belongs to the bench.
    for i in 0..200 {
        let mut t = 0usize;
        assert_eq!(
            pthread::create(&mut t, None, returns_arg_plus_one, i as *mut u8),
            0
        );
        let mut ret: *mut u8 = core::ptr::null_mut();
        assert_eq!(unsafe { pthread::join(t, Some(&mut ret)) }, 0);
        assert_eq!(ret as usize, i + 1);
    }
}

#[test]
fn recursive_mutex_depth() {
    use steelc_thread::mutex::RECURSIVE;
    let mut m: Mutex = unsafe { core::mem::transmute([0u8; 40]) };
    m.init(RECURSIVE);
    assert_eq!(m.lock(), 0);
    assert_eq!(m.lock(), 0);
    assert_eq!(m.trylock(), 0);
    assert_eq!(m.unlock(), 0);
    assert_eq!(m.unlock(), 0);
    assert_eq!(m.unlock(), 0);
    assert_eq!(m.destroy(), 0);
}

#[test]
fn errorcheck_mutex_contracts() {
    use steelc_thread::mutex::ERRORCHECK;
    use steelc_thread::{EDEADLK, EPERM};
    let mut m: Mutex = unsafe { core::mem::transmute([0u8; 40]) };
    m.init(ERRORCHECK);
    assert_eq!(m.unlock(), EPERM, "unlock while unowned");
    assert_eq!(m.lock(), 0);
    assert_eq!(m.lock(), EDEADLK, "relock by owner");
    assert_eq!(m.unlock(), 0);
}

#[test]
fn timedlock_times_out() {
    use steelc_thread::ETIMEDOUT;
    static TM: Mutex = unsafe { core::mem::transmute([0u8; 40]) };
    assert_eq!(TM.lock(), 0); // this thread holds it
    extern "C" fn blocked(_: *mut u8) -> *mut u8 {
        let deadline = steelc_sys::clock_gettime_ns(steelc_sys::CLOCK_REALTIME) + 80_000_000;
        let t0 = std::time::Instant::now();
        let r = TM.timedlock(deadline);
        assert_eq!(r, ETIMEDOUT);
        assert!(t0.elapsed().as_millis() >= 60, "returned too early");
        core::ptr::null_mut()
    }
    let mut t = 0usize;
    assert_eq!(
        pthread::create(&mut t, None, blocked, core::ptr::null_mut()),
        0
    );
    assert_eq!(unsafe { pthread::join(t, None) }, 0);
    TM.unlock();
}

#[test]
fn cond_timedwait_times_out() {
    use steelc_thread::ETIMEDOUT;
    let mut c: Cond = unsafe { core::mem::transmute([0u8; 48]) };
    c.init(0); // realtime
    let m: Mutex = unsafe { core::mem::transmute([0u8; 40]) };
    m.lock();
    let deadline = steelc_sys::clock_gettime_ns(steelc_sys::CLOCK_REALTIME) + 60_000_000;
    let t0 = std::time::Instant::now();
    assert_eq!(c.timedwait(&m, deadline), ETIMEDOUT);
    assert!(t0.elapsed().as_millis() >= 40);
    m.unlock(); // timedwait relocked it (POSIX)
}

static RW: steelc_thread::rwlock::RwLock = unsafe { core::mem::transmute([0u8; 56]) };
static RW_READERS: AtomicUsize = AtomicUsize::new(0);
static RW_SUM: AtomicUsize = AtomicUsize::new(0);

extern "C" fn rw_reader(_: *mut u8) -> *mut u8 {
    for _ in 0..2000 {
        RW.rdlock();
        RW_READERS.fetch_add(1, Ordering::AcqRel);
        let v = RW_SUM.load(Ordering::Relaxed);
        assert!(v.is_multiple_of(2), "read a half-written pair");
        RW_READERS.fetch_sub(1, Ordering::AcqRel);
        RW.unlock();
    }
    core::ptr::null_mut()
}

extern "C" fn rw_writer(_: *mut u8) -> *mut u8 {
    for _ in 0..500 {
        RW.wrlock();
        assert_eq!(
            RW_READERS.load(Ordering::Acquire),
            0,
            "reader inside wrlock"
        );
        // Write a torn-looking pair that only the lock keeps atomic.
        let v = RW_SUM.load(Ordering::Relaxed);
        RW_SUM.store(v + 1, Ordering::Relaxed);
        RW_SUM.store(v + 2, Ordering::Relaxed);
        RW.unlock();
    }
    core::ptr::null_mut()
}

#[test]
fn rwlock_readers_and_writers() {
    let mut ts = [0usize; 6];
    for (i, t) in ts.iter_mut().enumerate() {
        let f: extern "C" fn(*mut u8) -> *mut u8 = if i < 4 { rw_reader } else { rw_writer };
        assert_eq!(pthread::create(t, None, f, core::ptr::null_mut()), 0);
    }
    for t in ts {
        assert_eq!(unsafe { pthread::join(t, None) }, 0);
    }
    assert_eq!(RW_SUM.load(Ordering::Acquire), 2000);
    assert_eq!(RW.destroy(), 0);
    assert_eq!(RW.unlock(), steelc_thread::EPERM);
}

static BAR: steelc_thread::barrier::Barrier = unsafe { core::mem::transmute([0u8; 32]) };
static BAR_PHASE: AtomicUsize = AtomicUsize::new(0);
static BAR_SERIALS: AtomicUsize = AtomicUsize::new(0);

extern "C" fn barrier_worker(_: *mut u8) -> *mut u8 {
    for round in 1..=3usize {
        BAR_PHASE.fetch_add(1, Ordering::AcqRel);
        if BAR.wait() == steelc_thread::barrier::SERIAL_THREAD {
            BAR_SERIALS.fetch_add(1, Ordering::AcqRel);
        }
        // Everyone must have arrived for this round before anyone leaves.
        assert!(BAR_PHASE.load(Ordering::Acquire) >= round * 4);
    }
    core::ptr::null_mut()
}

#[test]
fn barrier_releases_cohorts() {
    // SAFETY: static storage; init before threads start.
    unsafe {
        let b = &BAR as *const _ as *mut steelc_thread::barrier::Barrier;
        assert_eq!((*b).init(4), 0);
    }
    let mut ts = [0usize; 4];
    for t in &mut ts {
        assert_eq!(
            pthread::create(t, None, barrier_worker, core::ptr::null_mut()),
            0
        );
    }
    for t in ts {
        assert_eq!(unsafe { pthread::join(t, None) }, 0);
    }
    assert_eq!(
        BAR_SERIALS.load(Ordering::Acquire),
        3,
        "one serial per round"
    );
    assert_eq!(BAR.destroy(), 0);
}

#[test]
fn spinlock_basics() {
    use steelc_thread::spin;
    let s = AtomicU32::new(0);
    assert_eq!(spin::lock(&s), 0);
    assert_eq!(spin::trylock(&s), steelc_thread::EBUSY);
    assert_eq!(spin::unlock(&s), 0);
    assert_eq!(spin::trylock(&s), 0);
    spin::unlock(&s);
}

static BCAST_M: Mutex = unsafe { core::mem::transmute([0u8; 40]) };
static BCAST_C: Cond = unsafe { core::mem::transmute([0u8; 48]) };
static BCAST_GO: AtomicUsize = AtomicUsize::new(0);
static BCAST_WOKE: AtomicUsize = AtomicUsize::new(0);

extern "C" fn bcast_waiter(_: *mut u8) -> *mut u8 {
    BCAST_M.lock();
    while BCAST_GO.load(Ordering::Acquire) == 0 {
        BCAST_C.wait(&BCAST_M);
    }
    BCAST_M.unlock();
    BCAST_WOKE.fetch_add(1, Ordering::AcqRel);
    core::ptr::null_mut()
}

#[test]
fn broadcast_requeue_wakes_all() {
    let mut ts = [0usize; 6];
    for t in &mut ts {
        assert_eq!(
            pthread::create(t, None, bcast_waiter, core::ptr::null_mut()),
            0
        );
    }
    std::thread::sleep(std::time::Duration::from_millis(50)); // let them park
    BCAST_M.lock();
    BCAST_GO.store(1, Ordering::Release);
    BCAST_C.broadcast(); // requeues 5 of 6 onto BCAST_M
    BCAST_M.unlock();
    for t in ts {
        assert_eq!(unsafe { pthread::join(t, None) }, 0);
    }
    assert_eq!(BCAST_WOKE.load(Ordering::Acquire), 6);
}

extern "C" fn cancellee(_: *mut u8) -> *mut u8 {
    loop {
        // Cooperative cancellation point.
        unsafe { steelc_thread::cancel::testcancel() };
        std::thread::yield_now();
    }
}

#[test]
fn cancel_at_testcancel() {
    let mut t = 0usize;
    assert_eq!(
        pthread::create(&mut t, None, cancellee, core::ptr::null_mut()),
        0
    );
    std::thread::sleep(std::time::Duration::from_millis(20));
    assert_eq!(unsafe { steelc_thread::cancel::cancel(t) }, 0);
    let mut ret: *mut u8 = core::ptr::null_mut();
    assert_eq!(unsafe { pthread::join(t, Some(&mut ret)) }, 0);
    assert_eq!(ret as usize, steelc_thread::cancel::CANCELED);
}

use steelc_thread::mutex::{ENOTRECOVERABLE, EOWNERDEAD, PRIO_INHERIT, ROBUST};

/// A small integer smuggled through a retval pointer (stage codes).
fn code(v: usize) -> *mut u8 {
    core::ptr::without_provenance_mut(v)
}

static ROB: Mutex = unsafe { core::mem::transmute([0u8; 40]) };

extern "C" fn rob_dier(_: *mut u8) -> *mut u8 {
    assert_eq!(ROB.lock(), 0);
    pthread::exit(core::ptr::null_mut()) // dies holding it; kernel marks OWNER_DIED
}

// Robust operations need a TCB of ours (the robust-list head lives in
// it), so the verifying side also runs on an rt-spawned thread, never on
// the harness thread, whose TCB belongs to the host libc. Returns a
// failed stage number; 0 = ok, 99 = skip (under qemu-user
// set_robust_list is ENOSYS, the kernel never marks OWNER_DIED, and a
// plain lock would sleep forever — hence trylock).
extern "C" fn rob_claimer(_: *mut u8) -> *mut u8 {
    match ROB.trylock() {
        EOWNERDEAD => {}
        // EBUSY: no kernel walk (qemu-user). EDEADLK: same, plus the
        // kernel reused the dier's tid for this thread.
        steelc_thread::EBUSY | steelc_thread::EDEADLK => return code(99),
        _ => return code(1),
    }
    if ROB.consistent() != 0 {
        return code(2);
    }
    if ROB.unlock() != 0 {
        return code(3);
    }
    if ROB.trylock() != 0 {
        return code(4); // consistent mutex is normal again
    }
    if ROB.unlock() != 0 {
        return code(5);
    }
    core::ptr::null_mut()
}

#[test]
fn robust_mutex_owner_death() {
    unsafe {
        let m = &ROB as *const _ as *mut Mutex;
        assert_eq!((*m).init(ROBUST), 0);
    }
    let mut t = 0usize;
    assert_eq!(
        pthread::create(&mut t, None, rob_dier, core::ptr::null_mut()),
        0
    );
    assert_eq!(unsafe { pthread::join(t, None) }, 0);
    assert_eq!(
        pthread::create(&mut t, None, rob_claimer, core::ptr::null_mut()),
        0
    );
    let mut ret: *mut u8 = core::ptr::null_mut();
    assert_eq!(unsafe { pthread::join(t, Some(&mut ret)) }, 0);
    if ret as usize == 99 {
        eprintln!("skipping: kernel robust-list walk unavailable (qemu-user)");
        return;
    }
    assert_eq!(ret as usize, 0, "robust claim stage failed");
}

static ROB2: Mutex = unsafe { core::mem::transmute([0u8; 40]) };

extern "C" fn rob2_dier(_: *mut u8) -> *mut u8 {
    assert_eq!(ROB2.lock(), 0);
    pthread::exit(core::ptr::null_mut())
}

extern "C" fn rob2_claimer(_: *mut u8) -> *mut u8 {
    match ROB2.trylock() {
        EOWNERDEAD => {}
        // EBUSY: no kernel walk (qemu-user). EDEADLK: same, plus the
        // kernel reused the dier's tid for this thread.
        steelc_thread::EBUSY | steelc_thread::EDEADLK => return code(99),
        _ => return code(1),
    }
    // Unlock WITHOUT consistent(): permanently unrecoverable.
    if ROB2.unlock() != 0 {
        return code(2);
    }
    if ROB2.lock() != ENOTRECOVERABLE {
        return code(3);
    }
    if ROB2.trylock() != ENOTRECOVERABLE {
        return code(4);
    }
    core::ptr::null_mut()
}

#[test]
fn robust_mutex_poisons_without_consistent() {
    unsafe {
        let m = &ROB2 as *const _ as *mut Mutex;
        assert_eq!((*m).init(ROBUST), 0);
    }
    let mut t = 0usize;
    assert_eq!(
        pthread::create(&mut t, None, rob2_dier, core::ptr::null_mut()),
        0
    );
    assert_eq!(unsafe { pthread::join(t, None) }, 0);
    assert_eq!(
        pthread::create(&mut t, None, rob2_claimer, core::ptr::null_mut()),
        0
    );
    let mut ret: *mut u8 = core::ptr::null_mut();
    assert_eq!(unsafe { pthread::join(t, Some(&mut ret)) }, 0);
    if ret as usize == 99 {
        eprintln!("skipping: kernel robust-list walk unavailable (qemu-user)");
        return;
    }
    assert_eq!(ret as usize, 0, "poison stage failed");
}

static PI_M: Mutex = unsafe { core::mem::transmute([0u8; 40]) };
static PI_SUM: AtomicUsize = AtomicUsize::new(0);

extern "C" fn pi_worker(_: *mut u8) -> *mut u8 {
    for _ in 0..5000 {
        assert_eq!(PI_M.lock(), 0);
        let v = PI_SUM.load(Ordering::Relaxed);
        PI_SUM.store(v + 1, Ordering::Relaxed);
        assert_eq!(PI_M.unlock(), 0);
    }
    core::ptr::null_mut()
}

#[test]
fn pi_mutex_mutual_exclusion() {
    unsafe {
        let m = &PI_M as *const _ as *mut Mutex;
        assert_eq!((*m).init(PRIO_INHERIT), 0);
    }
    assert_eq!(PI_M.lock(), 0);
    assert_eq!(PI_M.trylock(), steelc_thread::EBUSY);
    assert_eq!(PI_M.unlock(), 0);
    let mut ts = [0usize; 4];
    for t in &mut ts {
        assert_eq!(
            pthread::create(t, None, pi_worker, core::ptr::null_mut()),
            0
        );
    }
    for t in ts {
        assert_eq!(unsafe { pthread::join(t, None) }, 0);
    }
    assert_eq!(PI_SUM.load(Ordering::Acquire), 20_000);
}

#[test]
fn rwlock_timed_times_out() {
    use steelc_thread::ETIMEDOUT;
    static TRW: steelc_thread::rwlock::RwLock = unsafe { core::mem::transmute([0u8; 56]) };
    assert_eq!(TRW.wrlock(), 0);
    extern "C" fn blocked(_: *mut u8) -> *mut u8 {
        let dl = steelc_sys::clock_gettime_ns(steelc_sys::CLOCK_REALTIME) + 60_000_000;
        assert_eq!(TRW.timedrdlock(dl), ETIMEDOUT);
        let dl = steelc_sys::clock_gettime_ns(steelc_sys::CLOCK_REALTIME) + 60_000_000;
        assert_eq!(TRW.timedwrlock(dl), ETIMEDOUT);
        core::ptr::null_mut()
    }
    let mut t = 0usize;
    assert_eq!(
        pthread::create(&mut t, None, blocked, core::ptr::null_mut()),
        0
    );
    assert_eq!(unsafe { pthread::join(t, None) }, 0);
    assert_eq!(TRW.unlock(), 0);
}

static CLEANUP_TRACE: AtomicUsize = AtomicUsize::new(0);

extern "C" fn push_digit(d: *mut u8) {
    let _ = CLEANUP_TRACE.try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
        Some(v.wrapping_mul(10).wrapping_add(d as usize))
    });
}

extern "C" fn cleanup_exiter(_: *mut u8) -> *mut u8 {
    use steelc_thread::cleanup::{self, Ptcb};
    let mut a = Ptcb {
        f: None,
        arg: core::ptr::null_mut(),
        prev: 0,
    };
    let mut b = Ptcb {
        f: None,
        arg: core::ptr::null_mut(),
        prev: 0,
    };
    let mut c = Ptcb {
        f: None,
        arg: core::ptr::null_mut(),
        prev: 0,
    };
    unsafe {
        cleanup::push(&mut a, Some(push_digit), code(1));
        cleanup::push(&mut b, Some(push_digit), code(2));
        cleanup::push(&mut c, Some(push_digit), code(3));
        cleanup::pop(&mut c, 0); // popped without running
    }
    pthread::exit(core::ptr::null_mut()) // a and b run LIFO: 2 then 1
}

#[test]
fn cleanup_handlers_lifo_on_exit() {
    let mut t = 0usize;
    assert_eq!(
        pthread::create(&mut t, None, cleanup_exiter, core::ptr::null_mut()),
        0
    );
    assert_eq!(unsafe { pthread::join(t, None) }, 0);
    assert_eq!(CLEANUP_TRACE.load(Ordering::Acquire), 21);
}

// --- semaphores -----------------------------------------------------------

static SEM: Sem = unsafe { core::mem::transmute([0u8; 32]) };
static SEM_TAKEN: AtomicUsize = AtomicUsize::new(0);

extern "C" fn sem_taker(_: *mut u8) -> *mut u8 {
    assert_eq!(SEM.timedwait(None), 0);
    SEM_TAKEN.fetch_add(1, Ordering::AcqRel);
    core::ptr::null_mut()
}

#[test]
fn sem_posts_release_exactly_that_many_waiters() {
    // The zeroed envelope is a count-0 semaphore whose prv word says
    // process-shared (musl's encoding) — this test rides the shared
    // futex path on purpose.
    let mut ts = [0usize; 3];
    for t in &mut ts {
        assert_eq!(
            pthread::create(t, None, sem_taker, core::ptr::null_mut()),
            0
        );
    }
    for _ in 0..3 {
        assert_eq!(SEM.post(), 0);
    }
    for t in ts {
        assert_eq!(unsafe { pthread::join(t, None) }, 0);
    }
    assert_eq!(SEM_TAKEN.load(Ordering::Acquire), 3);
    assert_eq!(SEM.getvalue(), 0, "all posts consumed");
    assert_eq!(SEM.destroy(), 0);
}

#[test]
fn sem_single_thread_contract() {
    let mut s: Sem = unsafe { core::mem::transmute([0u8; 32]) };
    assert_eq!(s.init(false, SEM_VALUE_MAX + 1), EINVAL);
    assert_eq!(s.init(false, 1), 0);
    let s = &s;
    assert_eq!(s.trywait(), 0);
    assert_eq!(s.getvalue(), 0);
    assert_eq!(s.trywait(), EAGAIN);
    // A deadline in the past times out instead of blocking.
    assert_eq!(s.timedwait(Some(1)), ETIMEDOUT);
    assert_eq!(s.post(), 0);
    assert_eq!(s.getvalue(), 1);
    assert_eq!(s.timedwait(Some(1)), 0, "nonzero count ignores deadline");
    assert_eq!(s.destroy(), 0);
}

// --- attr getters ---------------------------------------------------------

#[test]
fn attr_getters_resolve_defaults() {
    let mut a = Attr::defaults();
    assert_eq!(a.effective_stack_size(), steelc_rt::thread::DEFAULT_STACK);
    assert_eq!(a.effective_guard_size(), steelc_rt::thread::DEFAULT_GUARD);
    a.stack_size = 1024 * 1024;
    a.guard_size = 0;
    assert_eq!(a.effective_stack_size(), 1024 * 1024);
    assert_eq!(a.effective_guard_size(), 0);
}
