//! pthread-layer tests, hosted: every pthread call that needs a thread
//! identity runs inside steelc-created threads (their TP is ours).

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use steelc_thread::cond::Cond;
use steelc_thread::mutex::Mutex;
use steelc_thread::pthread::{self, Attr};
use steelc_thread::{once, tsd, EBUSY};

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
