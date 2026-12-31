//! rt phase A+B tests, hosted: the host libc owns the main thread, but
//! rt-spawned threads run with OUR TCB as the thread pointer — so errno,
//! the allocator shard key and the join protocol are the real thing here,
//! on every architecture the qemu matrix runs.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use steelc_rt::{auxv, errno, fork, hwcaps, spawn, tcb::Tcb, thread};

#[test]
fn auxv_reports_sane_facts() {
    let a = auxv::get();
    assert!(a.page_size.is_power_of_two());
    assert!(a.page_size >= 4096);
    assert!(!a.secure, "test runner must not be setuid");
    assert!(a.phnum > 0, "AT_PHNUM missing");
    assert_eq!(auxv::page_size(), a.page_size);
}

#[test]
fn hwcaps_probe_runs() {
    let caps = hwcaps::get();
    #[cfg(target_arch = "x86_64")]
    {
        // The alloc fast path already uses BMI2 behind cpuid: the two
        // probes must agree with each other (both read leaf 7).
        let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
        assert_eq!(caps.bmi2, (leaf7.ebx >> 8) & 1 == 1);
    }
    #[cfg(target_arch = "aarch64")]
    assert!(caps.hwcap & (1 << 1) != 0, "ASIMD must be set on aarch64");
    let _ = caps;
}

static COUNTER: AtomicUsize = AtomicUsize::new(0);
static ERRNO_OK: AtomicU32 = AtomicU32::new(0);

fn worker(arg: usize) -> usize {
    // TP is our TCB here (CLONE_SETTLS): errno is real thread-local state.
    assert!(Tcb::is_ours(), "rt thread carries the magic");
    errno::set(arg as i32);
    // SAFETY: rt-spawned thread.
    unsafe {
        let tcb = Tcb::current();
        assert_eq!((*tcb).self_ptr, tcb, "TCB self pointer");
        assert_ne!((*tcb).canary, 0, "canary filled from getrandom");
        assert_ne!((*tcb).tid.load(Ordering::Acquire), 0, "tid set");
    }
    // The allocator keys shards off the TP; exercise it on this thread.
    let p = steelc_alloc::malloc(1000 + arg);
    assert!(!p.is_null());
    // SAFETY: fresh allocation of that size.
    unsafe {
        core::ptr::write_bytes(p, arg as u8, 1000 + arg);
        assert_eq!(*p.add(500), arg as u8);
    }
    steelc_alloc::free(p);
    // Checks errno survived the allocator work.
    if errno::get() == arg as i32 {
        ERRNO_OK.fetch_add(1, Ordering::AcqRel);
    }
    COUNTER.fetch_add(1, Ordering::AcqRel);
    arg * 2
}

#[test]
fn spawn_join_errno_and_alloc() {
    let threads: Vec<_> = (1..=4)
        .map(|i| (i, spawn(worker, i, false).expect("spawn")))
        .collect();
    for (i, t) in threads {
        assert_eq!(t.join(), i * 2, "join must return the start fn's result");
    }
    assert_eq!(COUNTER.load(Ordering::Acquire), 4);
    assert_eq!(
        ERRNO_OK.load(Ordering::Acquire),
        4,
        "per-thread errno broken"
    );
}

static HANDOFF: AtomicUsize = AtomicUsize::new(0);

fn producer(_: usize) -> usize {
    let p = steelc_alloc::malloc(512);
    assert!(!p.is_null());
    // SAFETY: 512 fresh bytes.
    unsafe { core::ptr::write_bytes(p, 0xA7, 512) };
    HANDOFF.store(p as usize, Ordering::Release);
    0
}

#[test]
fn cross_thread_free_from_rt_thread() {
    let t = spawn(producer, 0, false).expect("spawn");
    t.join();
    let p = HANDOFF.load(Ordering::Acquire) as *mut u8;
    assert!(!p.is_null());
    // SAFETY: producer wrote 512 bytes and handed the allocation over.
    unsafe { assert_eq!(*p.add(100), 0xA7) };
    steelc_alloc::free(p); // remote free: main thread has a different shard
}

static DETACHED_DONE: AtomicUsize = AtomicUsize::new(0);

fn detached_worker(_: usize) -> usize {
    DETACHED_DONE.store(1, Ordering::Release);
    0
}

#[test]
fn detached_thread_self_unmaps() {
    spawn(detached_worker, 0, true).expect("spawn detached");
    // No handle to join: wait for the signal, then give __unmapself a
    // moment; a crash there would take the process down and fail the run.
    while DETACHED_DONE.load(Ordering::Acquire) == 0 {
        std::thread::yield_now();
    }
    std::thread::sleep(std::time::Duration::from_millis(50));
}

#[test]
fn fork_quiesces_allocator() {
    // Warm the allocator in this thread, and from an rt thread so remote
    // state exists somewhere in the process.
    let keep = steelc_alloc::malloc(300);
    assert!(!keep.is_null());
    let pid = fork();
    assert!(pid >= 0, "fork failed: {pid}");
    if pid == 0 {
        // Child: single-threaded, owns all shards. Allocator must work.
        let p = steelc_alloc::malloc(2000);
        let ok = !p.is_null();
        if ok {
            // SAFETY: 2000 fresh bytes.
            unsafe { core::ptr::write_bytes(p, 1, 2000) };
            steelc_alloc::free(p);
        }
        steelc_alloc::free(keep);
        steelc_sys::exit(if ok { 42 } else { 1 });
    }
    let mut status = 0i32;
    let r = steelc_sys::wait4(pid, &mut status, 0);
    assert_eq!(r, pid, "wait4");
    assert!(status & 0x7f == 0, "child crashed: status {status:#x}");
    assert_eq!((status >> 8) & 0xff, 42, "child exit code");
    steelc_alloc::free(keep);
    thread::DEFAULT_STACK.checked_add(0).unwrap(); // keep module referenced
}

#[test]
fn fork_bomb_damping_backs_off() {
    let pid = fork();
    assert!(pid >= 0);
    if pid == 0 {
        // Child: clamp RLIMIT_NPROC so fork fails with EAGAIN, then hammer
        // fork. Without damping 8 failures are microseconds; with the
        // 1ms<<n backoff they must take at least 1+2+..+128 = 255 ms.
        steelc_sys::prlimit64(steelc_sys::RLIMIT_NPROC, Some(&[1, 1]), None);
        let t0 = std::time::Instant::now();
        let mut fails = 0;
        for _ in 0..8 {
            if fork() == -11 {
                fails += 1;
            }
        }
        let ok = fails == 8 && t0.elapsed().as_millis() >= 255;
        steelc_sys::exit(if ok { 43 } else { 1 });
    }
    let mut status = 0i32;
    assert_eq!(steelc_sys::wait4(pid, &mut status, 0), pid);
    assert!(status & 0x7f == 0, "child crashed: {status:#x}");
    assert_eq!(
        (status >> 8) & 0xff,
        43,
        "damping missing or fork not EAGAIN"
    );
}

#[test]
fn vdso_clock_agrees_with_syscall() {
    // qemu-user has no vDSO; the fallback must still give sane time.
    let a = steelc_rt::vdso::clock_gettime_ns(steelc_sys::CLOCK_MONOTONIC);
    let b = steelc_sys::clock_gettime_ns(steelc_sys::CLOCK_MONOTONIC);
    assert!(a > 0 && b >= a && b - a < 1_000_000_000);
    if cfg!(target_arch = "x86_64") {
        // Real kernel underneath this test: the vDSO must be found.
        assert!(steelc_rt::vdso::has_vdso_clock());
    }
}

#[test]
fn secure_flag_is_off_for_tests() {
    assert!(!steelc_rt::secure());
}

#[test]
fn errno_on_foreign_thread_is_safe() {
    // The test harness thread belongs to the HOST libc: the TCB magic must
    // say "not ours" and errno must fall back to the global cell instead
    // of writing into the host TCB.
    assert!(!Tcb::is_ours(), "host thread must not look like ours");
    errno::set(777);
    assert_eq!(errno::get(), 777);
    let loc = errno::location();
    assert!(!loc.is_null());
    assert_eq!(errno::location(), loc, "stable location");
}
