//! pthreads on futexes; layouts fit inside the musl typedef envelopes
//! (sizes asserted — the bytes themselves are libc-private, musl does the
//! same). Logic lives here; cabi only delegates.
//!
//! What was taken from how threads are used in practice (Go, .NET, glibc),
//! kept strictly within pthread semantics:
//! - Threads are churned, so creation cost matters: rt caches retired
//!   default-geometry mappings (stack pages dropped, so reuse sees
//!   kernel-zeroed memory) — glibc's stack cache, Go's reuse of Ms.
//! - Locks are usually uncontended or held for nanoseconds: mutex lock
//!   spins briefly (Go/.NET adaptive spin) before parking on the futex,
//!   and the futex word has the classic 3 states so unlock only syscalls
//!   when someone actually sleeps.
//! - Thread identity must be O(1): pthread_t is the TCB pointer.
//!
//! TODO phase C remainder: priority protocols, robust mutexes, timed
//! rwlock, kick-out-of-syscall cancellation (signal tier), cleanup
//! handlers (take-charge headers).
#![no_std]

pub mod barrier;
pub mod cancel;
pub mod cleanup;
pub mod cond;
pub mod mutex;
pub mod once;
pub mod pthread;
pub mod rwlock;
pub mod sem;
pub mod spin;
pub mod tsd;

/// musl's EBUSY.
pub const EBUSY: i32 = 16;
/// musl's EINVAL.
pub const EINVAL: i32 = 22;
/// musl's EAGAIN.
pub const EAGAIN: i32 = 11;
/// musl's ESRCH (no such thread).
pub const ESRCH: i32 = 3;
/// musl's ENOMEM.
pub const ENOMEM: i32 = 12;
/// musl's EPERM.
pub const EPERM: i32 = 1;
/// musl's EDEADLK.
pub const EDEADLK: i32 = 35;
/// musl's ETIMEDOUT.
pub const ETIMEDOUT: i32 = 110;
