//! fork with allocator quiescence (docs/rt-design.md): every heap shard
//! lock is held across the clone so no lock is forked mid-critical-section;
//! the child — single-threaded by definition — resets the locks and drains
//! every remote-free list, adopting all shards.
//!
//! Fork-bomb damping (SECURITY.md): the kernel's RLIMIT_NPROC / cgroup
//! pids.max is THE fork-bomb limit — a libc cannot stop an exponential
//! bomb, because every process in it only forks a few times. What makes a
//! bomb (or a buggy respawn loop) lethal once the limit is hit is the
//! retry storm: millions of fork->EAGAIN iterations per second keeping
//! every core busy. This fork dampens exactly that: consecutive
//! resource-failure results (EAGAIN/ENOMEM) sleep with exponential backoff
//! — 1 ms doubling to 1 s — before returning the error. One failure is
//! ~free; a tight failure loop converges to one syscall per second per
//! process, which keeps the machine responsive and the real limit
//! enforceable. Any success resets the backoff, so a process that merely
//! brushed the limit pays nothing afterwards.
//!
//! pthread_atfork's core lives here (`atfork`); the ABI wrapper with its
//! errno contract is part of the phase-C pthread surface.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use steelc_sys as sys;

/// One pthread_atfork registration.
#[derive(Clone, Copy)]
pub struct AtforkHandlers {
    /// Runs in the parent before fork, LIFO.
    pub prepare: Option<extern "C" fn()>,
    /// Runs in the parent after fork, registration order.
    pub parent: Option<extern "C" fn()>,
    /// Runs in the child after fork, registration order.
    pub child: Option<extern "C" fn()>,
}

const ATFORK_CAP: usize = 32;
static ATFORK_LEN: AtomicUsize = AtomicUsize::new(0);
static ATFORK: [[AtomicUsize; 3]; ATFORK_CAP] = [const {
    [
        AtomicUsize::new(0),
        AtomicUsize::new(0),
        AtomicUsize::new(0),
    ]
}; ATFORK_CAP];

/// Register fork handlers (the pthread_atfork core; the ABI wrapper is
/// phase C's pthread surface). Returns false when the fixed table is full
/// (musl returns ENOMEM there).
pub fn atfork(h: AtforkHandlers) -> bool {
    let i = ATFORK_LEN.fetch_add(1, Ordering::AcqRel);
    if i >= ATFORK_CAP {
        ATFORK_LEN.fetch_sub(1, Ordering::AcqRel);
        return false;
    }
    let f = |o: Option<extern "C" fn()>| o.map_or(0, |f| f as usize);
    ATFORK[i][1].store(f(h.parent), Ordering::Relaxed);
    ATFORK[i][2].store(f(h.child), Ordering::Relaxed);
    // prepare last, Release: a fork racing this registration sees either
    // nothing or a fully-written entry.
    ATFORK[i][0].store(f(h.prepare), Ordering::Release);
    true
}

fn run_atfork(which: usize, reverse: bool) {
    let n = ATFORK_LEN.load(Ordering::Acquire).min(ATFORK_CAP);
    let idx: &mut dyn Iterator<Item = usize> = if reverse {
        &mut (0..n).rev()
    } else {
        &mut (0..n)
    };
    for i in idx {
        let f = ATFORK[i][which].load(Ordering::Acquire);
        if f != 0 {
            // SAFETY: only `atfork` stores here, always a valid fn().
            unsafe { core::mem::transmute::<usize, extern "C" fn()>(f)() };
        }
    }
}

const EAGAIN: isize = -11;
const ENOMEM: isize = -12;

/// Consecutive fork failures caused by resource limits (this process).
static CONSEC_FAILS: AtomicU32 = AtomicU32::new(0);

/// fork(2). Returns the child pid in the parent, 0 in the child, -errno on
/// failure. Resource-limit failures back off exponentially (see module
/// docs) before returning.
pub fn fork() -> isize {
    // POSIX ordering: prepare handlers LIFO, before any internal locks.
    run_atfork(0, true);
    steelc_alloc::fork_prepare();
    // Serialize against posix_spawn's CLOEXEC-pipe window: a fork right
    // between its pipe2 and clone would inherit the pipe ends without
    // ever exec'ing them away (rt::process::SPAWN_LOCK docs).
    crate::process::spawn_lock();
    // CSPRNG pool quiescence: no pool lock may be mid-critical-section in
    // the child (rt::random holds both across the clone).
    crate::random::fork_prepare();
    let pid = sys::fork_raw();
    if pid == 0 {
        crate::process::spawn_lock_reset();
        steelc_alloc::fork_child();
        // The kernel clears a forked task's robust-list registration, so
        // the first robust-mutex use in the child must re-register (musl
        // clears robust_list.off/pending in __post_Fork the same way).
        if crate::tcb::Tcb::is_ours() {
            // SAFETY: is_ours says the TP carries our TCB; the child is
            // single-threaded, nothing races these fields.
            unsafe {
                let tcb = crate::tcb::Tcb::current();
                (*tcb).robust_registered = false;
                (*tcb).robust_head[2] = 0;
            }
        }
        // CSPRNG: release the quiescence locks and bump the fork
        // generation — no pre-fork key serves another byte in the child
        // (rt::random; the WIPEONFORK/DROPPABLE pages are the other half
        // of the guarantee).
        crate::random::fork_child();
        // Fresh process: its own failure history starts clean.
        CONSEC_FAILS.store(0, Ordering::Relaxed);
        run_atfork(2, false);
    } else {
        crate::random::fork_parent();
        crate::process::spawn_unlock();
        steelc_alloc::fork_parent();
        run_atfork(1, false);
    }
    if pid == EAGAIN || pid == ENOMEM {
        let n = CONSEC_FAILS.fetch_add(1, Ordering::Relaxed).min(10);
        // 1 ms << n, capped at 1024 ms.
        sys::nanosleep(1_000_000u64 << n);
    } else if pid >= 0 {
        CONSEC_FAILS.store(0, Ordering::Relaxed);
    }
    pid
}
