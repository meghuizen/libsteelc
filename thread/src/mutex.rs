//! pthread_mutex, two word protocols (musl's model, reconstructed from
//! musl src/thread/pthread_mutex_*.c — MIT — as the behavioral oracle):
//!
//! - NORMAL (no robust/PI flag): 3-state futex word — 0 unlocked, 1
//!   locked, 2 locked with (possible) waiters. Unlock only syscalls in
//!   state 2. Lock spins briefly first — the Go/.NET lesson: most
//!   critical sections are tens of nanoseconds, parking costs
//!   microseconds.
//! - Everything owner-tracked (RECURSIVE, ERRORCHECK, any ROBUST, any
//!   PRIO_INHERIT): the kernel's tid protocol — the word holds
//!   `tid | OWNER_DIED(bit 30) | WAITERS(bit 31)`. A separate waiter
//!   count backs the wake decision where the swap loses the bit (owner
//!   death, cond requeue), musl's `_m_waiters`.
//!
//! Type semantics (musl-exact): relock by the owner DEADLOCKS a NORMAL
//! mutex (PI included: the kernel's EDEADLK is converted into a sleep),
//! returns EDEADLK for ERRORCHECK, counts for RECURSIVE. Unlock by a
//! non-owner: EPERM for every owner-tracked type. timedlock takes an
//! absolute CLOCK_REALTIME deadline (POSIX) via FUTEX_WAIT_BITSET —
//! FUTEX_LOCK_PI's timeout is absolute CLOCK_REALTIME natively.
//!
//! ROBUST mutexes require the calling thread to carry an rt TCB (the
//! robust-list head lives there) — true for every thread in a libsteelc
//! world; only foreign threads (a host libc's) must not use them.
//! Owner-death delivery is musl's split model:
//! - The USERSPACE walk at pthread_exit (`robust_exit_walk`) is the
//!   primary path: it marks OWNER_DIED and wakes one waiter with the
//!   mutex's own futex namespace (private wakes reach private waiters,
//!   which the kernel's always-shared death wake would miss), and it
//!   runs before a detached thread unmaps its own TCB.
//! - The KERNEL robust list (set_robust_list, registered on first robust
//!   use; list entries via the embedded next node, futex_offset = -16,
//!   the pending slot announcing in-flight acquire/release) is the
//!   backstop: process death with PROCESS_SHARED mutexes, and death
//!   between pending-announce and enlist/delist.
//!
//! The claimant sees OWNER_DIED in the word and gets EOWNERDEAD until
//! pthread_mutex_consistent clears the bit; unlock without consistent
//! poisons the mutex (ENOTRECOVERABLE forever, POSIX).
//!
//! PRIO_INHERIT delegates contention to FUTEX_LOCK_PI/UNLOCK_PI: the
//! kernel owns the queueing and boosts the owner. Robust+PI: the kernel
//! itself transfers ownership on owner death (exit_pi_state_list for a
//! contended word, the robust-list walk otherwise) and sets OWNER_DIED in
//! the word; the poison state cannot live in the kernel-owned word, so an
//! unrecoverable PI mutex is marked by waiters == u32::MAX (musl stores
//! -1 in _m_waiters).
//!
//! TODO phase C remainder: PRIO_PROTECT (ceilings), EOWNERDEAD
//! propagation out of pthread_cond_wait's relock.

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

/// The bits that select lock behavior (musl's `_m_type & 15` analogue):
/// only a mutex with none of them set may use the 3-state fast protocol.
const KIND: u32 = 3 | ROBUST | PRIO_INHERIT;

const TID: u32 = sys::futex::TID_MASK;
const OWNER_DIED: u32 = sys::futex::OWNER_DIED;
const WAITERS: u32 = sys::futex::WAITERS;
/// Poison word of an unrecoverable (non-PI) robust mutex: owner field
/// all-ones plus OWNER_DIED (musl stores 0x7fffffff).
const NOTRECOV: u32 = TID | OWNER_DIED;
/// `count` sentinel: FUTEX_LOCK_PI already made us the owner, the next
/// trylock_owner call only finishes the bookkeeping (musl: _m_count = -1).
const PI_HANDOFF: u32 = u32::MAX;

const EINTR: i32 = 4;
const ETIMEDOUT: i32 = 110;
/// musl's EOWNERDEAD.
pub const EOWNERDEAD: i32 = 130;
/// musl's ENOTRECOVERABLE.
pub const ENOTRECOVERABLE: i32 = 131;

/// Our state inside musl's 40-byte pthread_mutex_t envelope.
#[repr(C)]
pub struct Mutex {
    /// The futex word (3-state, or tid|OWNER_DIED|WAITERS).
    state: AtomicU32,
    /// Type + ROBUST/PSHARED/PRIO_INHERIT flags, written by init only.
    typ: AtomicU32,
    /// Slow-path waiter count (musl's _m_waiters): backs the wake
    /// decision where a swap loses the WAITERS bit. u32::MAX poisons a
    /// PI robust mutex (the kernel owns that state word).
    waiters: AtomicU32,
    /// Recursion depth beyond the first lock (musl's encoding: 0 = held
    /// once); PI_HANDOFF is the kernel-acquired sentinel.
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
    /// for an unknown type or unknown flag bits. Robust+recursive,
    /// robust+errorcheck and robust+PI are all valid combinations (musl
    /// accepts any attr).
    pub fn init(&mut self, typ: u32) -> i32 {
        if typ & 3 > ERRORCHECK || typ & !(3 | ROBUST | PSHARED | PRIO_INHERIT) != 0 {
            return crate::EINVAL;
        }
        self.state = AtomicU32::new(0);
        self.typ = AtomicU32::new(typ);
        self.waiters = AtomicU32::new(0);
        self.count = 0;
        self.next = 0;
        self.prev = 0;
        0
    }

    /// The type word (immutable after init).
    fn typw(&self) -> u32 {
        self.typ.load(Ordering::Relaxed)
    }

    /// PTHREAD_PROCESS_SHARED: futex ops must reach other processes.
    fn shared(&self) -> bool {
        self.typw() & PSHARED != 0
    }

    /// The kernel robust-list node address (&self.next).
    fn node(&self) -> usize {
        &raw const self.next as usize
    }

    /// Recursion count (owner-serialized plain field; see the field doc).
    fn count_get(&self) -> u32 {
        // SAFETY: only the owner reads/writes count while owned.
        unsafe { (&raw const self.count).read() }
    }

    fn count_set(&self, v: u32) {
        // SAFETY: only the owner reads/writes count while owned.
        unsafe { *(&raw const self.count).cast_mut() = v };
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

    /// Fast-protocol contended acquire (NORMAL only).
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

    /// pthread_mutex_trylock.
    pub fn trylock(&self) -> i32 {
        if self.typw() & KIND == NORMAL {
            return if self
                .state
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
            {
                0
            } else {
                crate::EBUSY
            };
        }
        self.trylock_owner()
    }

    /// Owner-tracked trylock (musl __pthread_mutex_trylock_owner): the
    /// single acquisition point for every tid-protocol mutex — the PI
    /// kernel-handoff completion, recursion, EOWNERDEAD claiming and the
    /// robust-list dance all live here.
    fn trylock_owner(&self) -> i32 {
        let typ = self.typw();
        let tid = sys::gettid();
        let mut old = self.state.load(Ordering::Relaxed);
        let own = old & TID;
        if own == tid {
            if typ & PRIO_INHERIT != 0 && self.count_get() == PI_HANDOFF {
                // FUTEX_LOCK_PI made us the owner; finish bookkeeping.
                old &= OWNER_DIED;
                self.count_set(0);
                return self.acquired(old, typ);
            }
            if typ & 3 == RECURSIVE {
                if self.count_get() >= i32::MAX as u32 {
                    return crate::EAGAIN;
                }
                self.count_set(self.count_get() + 1);
                return 0;
            }
        }
        if own == TID {
            return ENOTRECOVERABLE;
        }
        // Acquirable: fully free, or (robust) free with OWNER_DIED set.
        if own != 0 || (old != 0 && typ & ROBUST == 0) {
            return crate::EBUSY;
        }
        if typ & ROBUST != 0 {
            let head = robust_head();
            // SAFETY: head points into our TCB; announce the acquire so
            // the kernel finishes it if we die mid-operation.
            unsafe { (*head)[2] = self.node() };
        }
        let mut new = tid | (old & OWNER_DIED);
        if typ & ROBUST != 0 && self.waiters.load(Ordering::Relaxed) != 0 {
            new |= WAITERS;
        }
        if self
            .state
            .compare_exchange(old, new, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            if typ & ROBUST != 0 {
                // SAFETY: as above.
                unsafe { (*robust_head())[2] = 0 };
            }
            if typ & (ROBUST | PRIO_INHERIT) == ROBUST | PRIO_INHERIT
                && self.waiters.load(Ordering::Relaxed) != 0
            {
                // waiters == MAX: the PI poison marker (see module docs).
                return ENOTRECOVERABLE;
            }
            return crate::EBUSY;
        }
        self.acquired(old, typ)
    }

    /// Post-acquisition tail (musl's `success:` label): PI poison check,
    /// robust enlist, EOWNERDEAD delivery. `old` is the pre-acquire word
    /// masked to OWNER_DIED relevance.
    fn acquired(&self, old: u32, typ: u32) -> i32 {
        if typ & PRIO_INHERIT != 0 && self.waiters.load(Ordering::Relaxed) != 0 {
            // Unrecoverable PI mutex (waiters == MAX): hand the word back.
            sys::futex_unlock_pi(&self.state, self.shared());
            if typ & ROBUST != 0 {
                // SAFETY: head points into our TCB.
                unsafe { (*robust_head())[2] = 0 };
                return ENOTRECOVERABLE;
            }
            return crate::EBUSY;
        }
        if typ & ROBUST != 0 {
            let head = robust_head();
            self.enlist(head);
            // SAFETY: as above; enlisted, the pending announce ends.
            unsafe { (*head)[2] = 0 };
        }
        if old != 0 {
            // OWNER_DIED was set: we inherit a dead owner's mutex.
            self.count_set(0);
            return EOWNERDEAD;
        }
        0
    }

    /// pthread_mutex_lock.
    pub fn lock(&self) -> i32 {
        if self.typw() & KIND == NORMAL
            && self
                .state
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            return 0;
        }
        self.lock_inner(None)
    }

    /// pthread_mutex_timedlock: absolute CLOCK_REALTIME deadline in ns.
    pub fn timedlock(&self, abs_ns: i64) -> i32 {
        if self.typw() & KIND == NORMAL
            && self
                .state
                .compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
                .is_ok()
        {
            return 0;
        }
        self.lock_inner(Some(abs_ns))
    }

    /// The (timed)lock slow path (musl __pthread_mutex_timedlock).
    fn lock_inner(&self, deadline: Option<i64>) -> i32 {
        let typ = self.typw();
        let r = self.trylock();
        if r != crate::EBUSY {
            return r;
        }
        if typ & PRIO_INHERIT != 0 {
            return self.lock_pi(deadline, typ);
        }
        if typ & KIND == NORMAL {
            return self.acquire_slow(deadline);
        }
        // Owner-tracked, non-PI: musl's wait loop on the tid word.
        let tid = sys::gettid();
        for _ in 0..SPINS {
            if self.state.load(Ordering::Relaxed) == 0 {
                break;
            }
            if self.waiters.load(Ordering::Relaxed) != 0 {
                break;
            }
            core::hint::spin_loop();
        }
        loop {
            let r = self.trylock_owner();
            if r != crate::EBUSY {
                return r;
            }
            let v = self.state.load(Ordering::Relaxed);
            let own = v & TID;
            if own == 0 && (v == 0 || typ & ROBUST != 0) {
                continue; // became acquirable; retry
            }
            if typ & 3 == ERRORCHECK && own == tid {
                return crate::EDEADLK;
            }
            // NORMAL relock by the owner reaches this park and deadlocks
            // (musl-exact; POSIX says so for NORMAL).
            self.waiters.fetch_add(1, Ordering::AcqRel);
            let t = v | WAITERS;
            let _ = self
                .state
                .compare_exchange(v, t, Ordering::Relaxed, Ordering::Relaxed);
            let timed_out = self.park(t, deadline);
            self.waiters.fetch_sub(1, Ordering::AcqRel);
            if timed_out {
                return ETIMEDOUT;
            }
        }
    }

    /// The PI slow path (musl pthread_mutex_timedlock_pi): the kernel
    /// queues, boosts and — on owner death of a robust word — transfers
    /// ownership with OWNER_DIED set. FUTEX_LOCK_PI's timeout is an
    /// absolute CLOCK_REALTIME timespec, exactly our deadline form.
    fn lock_pi(&self, deadline: Option<i64>, typ: u32) -> i32 {
        let shared = typ & PSHARED != 0;
        let robust = typ & ROBUST != 0;
        if robust {
            let head = robust_head();
            // SAFETY: head points into our TCB; the kernel's acquire-side
            // window (word owned, not yet enlisted) is announced.
            unsafe { (*head)[2] = self.node() };
        }
        let e = loop {
            let e = -sys::futex_lock_pi(&self.state, deadline, shared) as i32;
            if e != EINTR {
                break e;
            }
        };
        if e != 0 && robust {
            // SAFETY: as above.
            unsafe { (*robust_head())[2] = 0 };
        }
        match e {
            0 => {
                // Spurious success on a NON-robust mutex whose owner died
                // (the kernel transfers those too): treat as the deadlock
                // POSIX allows — poison via waiters and give it back.
                if !robust
                    && (self.state.load(Ordering::Relaxed) & OWNER_DIED != 0
                        || self.waiters.load(Ordering::Relaxed) != 0)
                {
                    self.waiters.store(u32::MAX, Ordering::Relaxed);
                    sys::futex_unlock_pi(&self.state, shared);
                    // fall through to the deadlock sleep
                } else {
                    self.count_set(PI_HANDOFF);
                    return self.trylock_owner();
                }
            }
            ETIMEDOUT => return ETIMEDOUT,
            e if e == crate::EDEADLK => {
                // The kernel detected a relock by the owner.
                if typ & 3 == ERRORCHECK {
                    return crate::EDEADLK;
                }
                // NORMAL/other: deadlock by design (musl sleeps forever).
            }
            _ => {} // e.g. ESRCH (stale tid, not robust): deadlock below
        }
        let parked = AtomicU32::new(0);
        loop {
            match deadline {
                None => {
                    sys::futex_wait(&parked, 0);
                }
                Some(abs_ns) => {
                    if sys::futex_wait_abstime(&parked, 0, abs_ns, true) == -110 {
                        return ETIMEDOUT;
                    }
                }
            }
        }
    }

    /// pthread_mutex_unlock.
    pub fn unlock(&self) -> i32 {
        let typ = self.typw();
        if typ & KIND == NORMAL {
            if self.state.swap(0, Ordering::Release) == 2 {
                self.wake(1);
            }
            return 0;
        }
        // Read the waiter count before giving the word up (musl order).
        let waiters = self.waiters.load(Ordering::Relaxed);
        let old = self.state.load(Ordering::Relaxed);
        if old & TID != sys::gettid() {
            return crate::EPERM;
        }
        if typ & 3 == RECURSIVE && self.count_get() != 0 {
            self.count_set(self.count_get() - 1);
            return 0;
        }
        let mut new = 0u32;
        if typ & ROBUST != 0 {
            if old & OWNER_DIED != 0 {
                // Unlock without consistent(): poison forever.
                new = NOTRECOV;
            }
            let head = robust_head();
            // SAFETY: we own the mutex; announce the release so the
            // kernel finishes it if we die mid-delist.
            unsafe {
                (*head)[2] = self.node();
                self.delist();
            }
        }
        if typ & PRIO_INHERIT != 0 {
            if old & WAITERS != 0
                || self
                    .state
                    .compare_exchange(old, new, Ordering::Release, Ordering::Relaxed)
                    .is_err()
            {
                if new != 0 {
                    // The poison cannot live in the kernel-owned word.
                    self.waiters.store(u32::MAX, Ordering::Relaxed);
                }
                sys::futex_unlock_pi(&self.state, self.shared());
            }
            if typ & ROBUST != 0 {
                // SAFETY: as above.
                unsafe { (*robust_head())[2] = 0 };
            }
            return 0;
        }
        let cont = self.state.swap(new, Ordering::Release);
        if typ & ROBUST != 0 {
            // SAFETY: as above.
            unsafe { (*robust_head())[2] = 0 };
        }
        if waiters != 0 || cont & WAITERS != 0 {
            self.wake(1);
        }
        0
    }

    /// pthread_mutex_destroy. musl returns 0 unconditionally (destroying
    /// a locked mutex is UB the caller owns); it only waits for
    /// vm-quiescence on process-shared ownership-tracking mutexes, a
    /// pending-slot race our pending discipline already covers.
    pub fn destroy(&self) -> i32 {
        0
    }

    /// pthread_mutex_consistent (musl-exact): only the owner of a robust
    /// mutex held in EOWNERDEAD state may clear the OWNER_DIED bit.
    pub fn consistent(&self) -> i32 {
        let old = self.state.load(Ordering::Relaxed);
        let own = old & TID;
        if self.typw() & ROBUST == 0 || own == 0 || old & OWNER_DIED == 0 {
            return crate::EINVAL;
        }
        if own != sys::gettid() {
            return crate::EPERM;
        }
        self.state.fetch_and(!OWNER_DIED, Ordering::Relaxed);
        0
    }

    /// The futex word, for the cond-broadcast requeue target.
    pub(crate) fn futex_word(&self) -> &AtomicU32 {
        &self.state
    }

    /// Whether cond broadcast may requeue sleepers onto this word: not PI
    /// (FUTEX_UNLOCK_PI never wakes plain futex sleepers) and not pshared
    /// (the cond side futexes privately) — musl gates on the same bits.
    pub(crate) fn requeue_ok(&self) -> bool {
        self.typw() & (PRIO_INHERIT | PSHARED) == 0
    }

    /// Mark the mutex as having waiters (requeue landing). Only
    /// meaningful while it is held; a no-op for PI (never a requeue
    /// target).
    pub(crate) fn mark_contended(&self) {
        let typ = self.typw();
        if typ & KIND == NORMAL {
            let _ = self
                .state
                .compare_exchange(1, 2, Ordering::AcqRel, Ordering::Acquire);
        } else if typ & PRIO_INHERIT == 0 {
            let v = self.state.load(Ordering::Relaxed);
            if v & TID != 0 {
                let _ = self.state.compare_exchange(
                    v,
                    v | WAITERS,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                );
            }
        }
    }

    /// Acquire assuming contention (cond-wait relock): take the lock with
    /// the waiter state kept, so a later unlock keeps waking requeued
    /// sleepers (the baton chain; see cond.rs). Returns the lock result
    /// (EOWNERDEAD/ENOTRECOVERABLE can surface on a robust mutex).
    pub(crate) fn lock_contended(&self) -> i32 {
        if self.typw() & KIND == NORMAL {
            while self.state.swap(2, Ordering::Acquire) != 0 {
                self.park(2, None);
            }
            return 0;
        }
        let r = self.lock_inner(None);
        if r == 0 || r == EOWNERDEAD {
            self.mark_contended();
        }
        r
    }

    /// Insert our node right after the head (the kernel walks `next`
    /// starting at head[0]; an empty list has head[0] pointing at itself).
    fn enlist(&self, head: *mut [usize; 3]) {
        let node = self.node();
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

/// The userspace robust walk at thread exit (musl's pthread_exit walk):
/// every still-enlisted mutex is handed over — OWNER_DIED set, one waiter
/// woken in the mutex's own futex namespace. Runs before a detached
/// thread unmaps the TCB the kernel walk would need, and unlike that walk
/// it reaches private waiters (the kernel's death wake is always shared)
/// and works where set_robust_list is unavailable (qemu-user).
pub(crate) fn robust_exit_walk() {
    // SAFETY: runs on a dying rt thread; the head and every enlisted node
    // live until the process lets go of them.
    unsafe {
        let tcb = steelc_rt::tcb::Tcb::current();
        let head = &raw mut (*tcb).robust_head;
        loop {
            let node = (*head)[0];
            if node == 0 || node == head as usize {
                break;
            }
            let m = &*((node - 16) as *const Mutex);
            let waiters = m.waiters.load(Ordering::Relaxed);
            (*head)[2] = node; // pending: the kernel finishes a cut walk
            (*head)[0] = m.next; // pop before the word is released
            let cont = m.state.swap(OWNER_DIED, Ordering::Release);
            (*head)[2] = 0;
            if cont & WAITERS != 0 || waiters != 0 {
                m.wake(1);
            }
        }
    }
}
