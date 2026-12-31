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
//! pthread_atfork's user handlers are phase C; they will wrap this core.

use core::sync::atomic::{AtomicU32, Ordering};
use steelc_sys as sys;

const EAGAIN: isize = -11;
const ENOMEM: isize = -12;

/// Consecutive fork failures caused by resource limits (this process).
static CONSEC_FAILS: AtomicU32 = AtomicU32::new(0);

/// fork(2). Returns the child pid in the parent, 0 in the child, -errno on
/// failure. Resource-limit failures back off exponentially (see module
/// docs) before returning.
pub fn fork() -> isize {
    steelc_alloc::fork_prepare();
    let pid = sys::fork_raw();
    if pid == 0 {
        steelc_alloc::fork_child();
        // Fresh process: its own failure history starts clean.
        CONSEC_FAILS.store(0, Ordering::Relaxed);
    } else {
        steelc_alloc::fork_parent();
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
