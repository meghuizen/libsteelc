//! pthread_mutex on a 3-state futex word: 0 unlocked, 1 locked, 2 locked
//! with (possible) waiters. Unlock only syscalls in state 2. Lock spins
//! briefly first — the Go/.NET lesson: most critical sections are tens of
//! nanoseconds, and parking costs microseconds.
//!
//! Types: NORMAL (default, no owner bookkeeping on the fast path),
//! RECURSIVE (owner tid + depth), ERRORCHECK (EDEADLK/EPERM). timedlock
//! takes an absolute CLOCK_REALTIME deadline (POSIX) via
//! FUTEX_WAIT_BITSET.
//!
//! ROBUST mutexes require the calling thread to carry an rt TCB (the
//! robust-list head lives there) — true for every thread in a libsteelc
//! world, including the boot main thread; only foreign threads (a host
//! libc's) must not use them. They use the kernel robust-list protocol: the futex word
//! holds the owner tid, each thread registers a list head once
//! (set_robust_list), held mutexes are enlisted through the embedded
//! next/prev node, and on thread death the kernel sets OWNER_DIED and
//! wakes a waiter, which claims the lock and gets EOWNERDEAD until
//! pthread_mutex_consistent; an unlock without consistent poisons the
//! mutex (ENOTRECOVERABLE forever, POSIX).
//!
//! PRIO_INHERIT mutexes delegate contention to FUTEX_LOCK_PI/UNLOCK_PI:
//! the kernel owns the queueing and boosts the owner's priority.
//! TODO phase C remainder: PRIO_PROTECT (ceilings), robust+PI combined,
//! robust+recursive.

use core::sync::atomic::{AtomicU32, Ordering};
use steelc_sys as sys;

/// PTHREAD_MUTEX_NORMAL.
pub const NORMAL: u32 = 0;
/// PTHREAD_MUTEX_RECURSIVE.
pub const RECURSIVE: u32 = 1;
/// PTHREAD_MUTEX_ERRORCHECK.
pub const ERRORCHECK: u32 = 2;
/// Robust flag in the init word (our mutexattr encoding, bit 4).
pub const ROBUST: u32 = 1 << 4;
/// Process-shared flag in the init word (bit 5): futex ops drop
/// FUTEX_PRIVATE_FLAG so waiters in other processes are reached.
pub const PSHARED: u32 = 1 << 5;
/// Priority-inheritance flag in the init word (bit 8).
pub const PRIO_INHERIT: u32 = 1 << 8;
/// Runtime flag: EOWNERDEAD handed out, consistent() not yet called.
const INCONSISTENT: u32 = 1 << 9;
/// Poison value for an unrecoverable robust mutex.
const NOTRECOV: u32 = sys::futex::TID_MASK;

const ETIMEDOUT: i32 = 110;
/// musl's EOWNERDEAD.
pub const EOWNERDEAD: i32 = 130;
/// musl's ENOTRECOVERABLE.
pub const ENOTRECOVERABLE: i32 = 131;

/// Our state inside musl's 40-byte pthread_mutex_t envelope.
#[repr(C)]
pub struct Mutex {
    state: AtomicU32,
    /// Type + ROBUST/PRIO_INHERIT/INCONSISTENT flags, from init (the
    /// INCONSISTENT bit mutates under ownership, hence atomic).
    typ: AtomicU32,
    /// Owner tid for RECURSIVE/ERRORCHECK (0 = unowned).
    owner: AtomicU32,
    /// Recursion depth (owner-thread-private once owned).
    count: u32,
    /// Robust-list node (kernel-visible next; futex_offset = -16).
    next: usize,
    /// Our back-link: address of the predecessor's next-slot.
    prev: usize,
    _reserved: [u32; 2],
}

const _: () = assert!(size_of::<Mutex>() == 40); // musl pthread_mutex_t, 64-bit
const _: () = assert!(align_of::<Mutex>() <= 8);

/// How long to spin before parking: bounded, with a pause hint. 40 is
/// Go's active_spin ballpark; measured as sane for short sections.
const SPINS: u32 = 40;

impl Mutex {
    /// pthread_mutex_init with our mutexattr word (type + flags). EINVAL
    /// for an unknown type, unknown flag bits or an unsupported
    /// combination.
    pub fn init(&mut self, typ: u32) -> i32 {
        if typ & 3 > ERRORCHECK || typ & !(3 | ROBUST | PSHARED | PRIO_INHERIT) != 0 {
            return crate::EINVAL;
        }
        if typ & ROBUST != 0 && (typ & 3 == RECURSIVE || typ & PRIO_INHERIT != 0) {
            return crate::EINVAL; // TODO phase 2: robust+recursive, robust+PI
        }
        self.state = AtomicU32::new(0);
        self.typ = AtomicU32::new(typ);
        self.owner = AtomicU32::new(0);
        self.count = 0;
        self.next = 0;
        self.prev = 0;
        0
    }

    /// The type word (flag mutations are owner-serialized).
    fn typw(&self) -> u32 {
        self.typ.load(Ordering::Relaxed)
    }

    /// PTHREAD_PROCESS_SHARED: futex ops must reach other processes.
    fn shared(&self) -> bool {
        self.typw() & PSHARED != 0
    }

    /// Sleep on the state word (private or shared futex per the attr).
    /// Returns true when the deadline passed.
    fn park(&self, expected: u32, deadline: Option<i64>) -> bool {
        match (deadline, self.shared()) {
            (None, false) => {
                sys::futex_wait(&self.state, expected);
                false
            }
            (None, true) => {
                sys::futex_wait_shared(&self.state, expected);
                false
            }
            (Some(abs_ns), false) => {
                sys::futex_wait_abstime(&self.state, expected, abs_ns, true) == -110
            }
            (Some(abs_ns), true) => {
                sys::futex_wait_abstime_shared(&self.state, expected, abs_ns, true) == -110
            }
        }
    }

    /// Wake up to `n` sleepers on the state word (private or shared).
    fn wake(&self, n: u32) {
        if self.shared() {
            sys::futex_wake_shared(&self.state, n);
        } else {
            sys::futex_wake(&self.state, n);
        }
    }

    fn acquire_slow(&self, deadline: Option<i64>) -> i32 {
        for _ in 0..SPINS {
            core::hint::spin_loop();
            if self.state.load(Ordering::Relaxed) == 0
                && self
                    .state
                    .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
            {
                return 0;
            }
        }
        // Park: advertise a waiter, sleep while the word stays 2.
        while self.state.swap(2, Ordering::Acquire) != 0 {
            if self.park(2, deadline) {
                return ETIMEDOUT;
            }
        }
        0
    }

    fn lock_inner(&self, deadline: Option<i64>) -> i32 {
        if self.typw() & ROBUST != 0 {
            return self.lock_robust(deadline, false);
        }
        if self.typw() & PRIO_INHERIT != 0 {
            return self.lock_pi(deadline);
        }
        if self.typw() == NORMAL {
            if self
                .state
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return 0;
            }
            return self.acquire_slow(deadline);
        }
        let tid = sys::gettid();
        if self.owner.load(Ordering::Relaxed) == tid {
            if self.typw() == ERRORCHECK {
                return crate::EDEADLK;
            }
            // RECURSIVE re-entry: owner-private bookkeeping.
            // SAFETY: only the owner touches count while owned.
            let count = unsafe { &mut *(&raw const self.count).cast_mut() };
            let Some(n) = count.checked_add(1) else {
                return crate::EAGAIN;
            };
            *count = n;
            return 0;
        }
        let r = if self
            .state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            0
        } else {
            self.acquire_slow(deadline)
        };
        if r == 0 {
            self.owner.store(tid, Ordering::Relaxed);
            // SAFETY: we just became the owner.
            unsafe { *(&raw const self.count).cast_mut() = 1 };
        }
        r
    }

    /// pthread_mutex_lock.
    pub fn lock(&self) -> i32 {
        self.lock_inner(None)
    }

    /// Acquire assuming contention (cond-wait relock): take the lock with
    /// the WAITERS state so a later unlock keeps waking requeued sleepers.
    pub fn lock_contended(&self) {
        while self.state.swap(2, Ordering::Acquire) != 0 {
            self.park(2, None);
        }
        if self.typw() != NORMAL {
            self.owner.store(sys::gettid(), Ordering::Relaxed);
            // SAFETY: we just became the owner.
            unsafe { *(&raw const self.count).cast_mut() = 1 };
        }
    }

    /// pthread_mutex_timedlock: absolute CLOCK_REALTIME deadline in ns.
    pub fn timedlock(&self, abs_ns: i64) -> i32 {
        self.lock_inner(Some(abs_ns))
    }

    /// pthread_mutex_trylock.
    pub fn trylock(&self) -> i32 {
        if self.typw() & ROBUST != 0 {
            return self.lock_robust(None, true);
        }
        if self.typw() & PRIO_INHERIT != 0 {
            let tid = sys::gettid();
            if self
                .state
                .compare_exchange(0, tid, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                return 0;
            }
            return match sys::futex_trylock_pi(&self.state, self.shared()) {
                0 => 0,
                _ => crate::EBUSY,
            };
        }
        if self.typw() != NORMAL {
            let tid = sys::gettid();
            if self.owner.load(Ordering::Relaxed) == tid {
                if self.typw() == ERRORCHECK {
                    return crate::EBUSY;
                }
                // SAFETY: only the owner touches count while owned.
                let count = unsafe { &mut *(&raw const self.count).cast_mut() };
                let Some(n) = count.checked_add(1) else {
                    return crate::EAGAIN;
                };
                *count = n;
                return 0;
            }
        }
        if self
            .state
            .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            if self.typw() != NORMAL {
                self.owner.store(sys::gettid(), Ordering::Relaxed);
                // SAFETY: we just became the owner.
                unsafe { *(&raw const self.count).cast_mut() = 1 };
            }
            0
        } else {
            crate::EBUSY
        }
    }

    /// pthread_mutex_unlock.
    pub fn unlock(&self) -> i32 {
        if self.typw() & ROBUST != 0 {
            return self.unlock_robust();
        }
        if self.typw() & PRIO_INHERIT != 0 {
            let tid = sys::gettid();
            if self.state.load(Ordering::Relaxed) & sys::futex::TID_MASK != tid {
                return crate::EPERM;
            }
            if self
                .state
                .compare_exchange(tid, 0, Ordering::Release, Ordering::Relaxed)
                .is_err()
            {
                sys::futex_unlock_pi(&self.state, self.shared());
            }
            return 0;
        }
        if self.typw() != NORMAL {
            if self.owner.load(Ordering::Relaxed) != sys::gettid() {
                return crate::EPERM;
            }
            // SAFETY: only the owner touches count while owned.
            let count = unsafe { &mut *(&raw const self.count).cast_mut() };
            if self.typw() == RECURSIVE && *count > 1 {
                *count -= 1;
                return 0;
            }
            *count = 0;
            self.owner.store(0, Ordering::Relaxed);
        }
        if self.state.swap(0, Ordering::Release) == 2 {
            self.wake(1);
        }
        0
    }

    /// pthread_mutex_destroy: EBUSY when locked (catches real bugs).
    pub fn destroy(&self) -> i32 {
        if self.state.load(Ordering::Acquire) != 0 {
            crate::EBUSY
        } else {
            0
        }
    }

    /// The futex word, for the cond-broadcast requeue target.
    pub(crate) fn futex_word(&self) -> &AtomicU32 {
        &self.state
    }

    /// Mark the mutex as having waiters (requeue landing). Only meaningful
    /// while it is held.
    pub(crate) fn mark_contended(&self) {
        let _ = self
            .state
            .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire);
    }

    fn lock_pi(&self, deadline: Option<i64>) -> i32 {
        let tid = sys::gettid();
        let v = self.state.load(Ordering::Relaxed);
        if v & sys::futex::TID_MASK == tid {
            return crate::EDEADLK;
        }
        if self
            .state
            .compare_exchange(0, tid, Ordering::Acquire, Ordering::Relaxed)
            .is_ok()
        {
            return 0;
        }
        match sys::futex_lock_pi(&self.state, deadline, self.shared()) {
            0 => 0,
            -110 => ETIMEDOUT,
            -35 => crate::EDEADLK,
            e => -e as i32,
        }
    }

    /// Robust lock (and trylock). The kernel robust-list dance: announce
    /// the operation in list_op_pending, enlist after acquiring, clear
    /// pending — so a death at any instant leaves a state the kernel
    /// walk recovers.
    fn lock_robust(&self, deadline: Option<i64>, try_only: bool) -> i32 {
        let tid = sys::gettid();
        let head = robust_head();
        // SAFETY: head points into our TCB; node is our own field.
        unsafe { (*head)[2] = &raw const self.next as usize };
        let r = loop {
            let v = self.state.load(Ordering::Relaxed);
            if v & sys::futex::TID_MASK == NOTRECOV {
                break ENOTRECOVERABLE;
            }
            if v & sys::futex::TID_MASK == 0 {
                let new = tid | (v & sys::futex::WAITERS);
                if self
                    .state
                    .compare_exchange(v, new, Ordering::Acquire, Ordering::Relaxed)
                    .is_ok()
                {
                    self.enlist(head);
                    if v & sys::futex::OWNER_DIED != 0 {
                        self.typ.fetch_or(INCONSISTENT, Ordering::Relaxed);
                        break EOWNERDEAD;
                    }
                    break 0;
                }
                continue;
            }
            if v & sys::futex::TID_MASK == tid {
                break crate::EDEADLK;
            }
            if try_only {
                break crate::EBUSY;
            }
            if (self
                .state
                .compare_exchange(
                    v,
                    v | sys::futex::WAITERS,
                    Ordering::Relaxed,
                    Ordering::Relaxed,
                )
                .is_ok()
                || v & sys::futex::WAITERS != 0)
                && self.park(v | sys::futex::WAITERS, deadline)
            {
                break ETIMEDOUT;
            }
        };
        // SAFETY: as above.
        unsafe { (*head)[2] = 0 };
        r
    }

    fn unlock_robust(&self) -> i32 {
        let tid = sys::gettid();
        if self.state.load(Ordering::Relaxed) & sys::futex::TID_MASK != tid {
            return crate::EPERM;
        }
        let head = robust_head();
        // SAFETY: we own the mutex; node fields are ours to edit.
        unsafe {
            (*head)[2] = &raw const self.next as usize;
            self.delist();
        }
        let poisoned = self.typw() & INCONSISTENT != 0;
        let old = if poisoned {
            // Unlock without consistent(): permanently unrecoverable.
            self.state.swap(NOTRECOV, Ordering::Release)
        } else {
            self.state.swap(0, Ordering::Release)
        };
        // SAFETY: as above.
        unsafe { (*head)[2] = 0 };
        if old & sys::futex::WAITERS != 0 || poisoned {
            self.wake(if poisoned { u32::MAX } else { 1 });
        }
        0
    }

    /// pthread_mutex_consistent.
    pub fn consistent(&self) -> i32 {
        if self.typw() & INCONSISTENT == 0
            || self.state.load(Ordering::Relaxed) & sys::futex::TID_MASK != sys::gettid()
        {
            return crate::EINVAL;
        }
        self.typ.fetch_and(!INCONSISTENT, Ordering::Relaxed);
        0
    }

    /// Insert our node right after the head (the kernel walks `next`
    /// starting at head[0]; an empty list has head[0] pointing at itself).
    fn enlist(&self, head: *mut [usize; 3]) {
        let node = &raw const self.next as usize;
        // SAFETY: list mutations happen on the owning thread only; the
        // kernel is a reader that tolerates the pending-announced window.
        unsafe {
            let first = (*head)[0];
            *(&raw const self.next).cast_mut() = first;
            *(&raw const self.prev).cast_mut() = &raw mut (*head)[0] as usize;
            if first != head as usize {
                // first is a node (its own next-field address); its prev
                // slot sits one word after it.
                *((first + 8) as *mut usize) = node;
            }
            (*head)[0] = node;
        }
    }

    /// Unlink our node: predecessor's next-slot gets our next.
    ///
    /// # Safety
    /// Caller owns the mutex (node is enlisted on this thread).
    unsafe fn delist(&self) {
        // SAFETY: caller contract; prev always names a valid slot.
        unsafe {
            let next = self.next;
            *(self.prev as *mut usize) = next;
            let head_slot = robust_head() as usize;
            if next != head_slot {
                *((next + 8) as *mut usize) = self.prev;
            }
        }
    }
}

/// This thread's robust-list head, registered with the kernel on first
/// use. The kernel contract wants head.list self-pointing when empty and
/// futex_offset telling it where the futex word sits relative to a node
/// (our word is 16 bytes before the node).
fn robust_head() -> *mut [usize; 3] {
    // SAFETY: rt threads own their TCB; hosted test threads created by
    // this runtime do too (robust mutexes require that, as pthread does).
    unsafe {
        let tcb = steelc_rt::tcb::Tcb::current();
        let head = &raw mut (*tcb).robust_head;
        if !(*tcb).robust_registered {
            (*head)[0] = head as usize; // empty: self-pointing
            (*head)[1] = -16isize as usize; // futex_offset
            (*head)[2] = 0;
            sys::set_robust_list(head.cast());
            (*tcb).robust_registered = true;
        }
        head
    }
}
