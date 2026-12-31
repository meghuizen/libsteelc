//! The thread control block. The head mirrors musl's pthread struct where
//! the ABI leaks it to compiled code (x86_64 variant II: `%fs:0` = self,
//! `%fs:0x28` = stack canary); everything after the head is libsteelc
//! internal. docs/rt-design.md defines the contract.
//!
//! TODO phase C: variant-I TP offsets (aarch64/riscv64 place TLS above TP
//! with the TCB below) once compiled C TLS lands; today TP = &Tcb on all
//! tier-A arches, which is correct for variant II and for our internal use.

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use steelc_sys as sys;

/// Thread start function: receives the opaque argument; its return value
/// becomes the thread's result (pthread_join's *retval).
pub type StartFn = fn(usize) -> usize;

/// detach_state: joinable, the default.
pub const DT_JOINABLE: u32 = 0;
/// detach_state: detached — the thread frees its own mapping on exit.
pub const DT_DETACHED: u32 = 1;
/// detach_state: the thread entered its exit path; detach is too late.
pub const DT_EXITING: u32 = 2;

/// Thread control block: musl-ABI head, libsteelc internals after it. The
/// thread pointer register addresses this struct on rt-owned threads.
#[repr(C)]
pub struct Tcb {
    // --- musl-ABI head; do not reorder (layout test below) ---
    /// Offset 0: self pointer (x86_64 reads the TP through `%fs:0`).
    pub self_ptr: *mut Tcb,
    /// Offset 8: DTV (dynamic TLS; null until phase C).
    pub dtv: *mut usize,
    prev: *mut Tcb,
    next: *mut Tcb,
    sysinfo: usize,
    /// Offset 0x28: stack-protector canary (`%fs:0x28` is compiled-in ABI
    /// on x86_64; filled from getrandom(2)).
    pub canary: usize,
    // --- libsteelc internal ---
    /// Identifies a TCB owned by this runtime (vs. a host libc's TCB when
    /// code runs hosted): `MAGIC` right after the ABI head, early enough
    /// that the read is within any libc's TCB allocation. errno location
    /// and robust-list registration key off it.
    pub magic: u64,
    /// Kernel tid: CHILD_SETTID writes it, CHILD_CLEARTID zeroes it and
    /// wakes joiners at exit. 0 = exited (or not yet started).
    pub tid: AtomicU32,
    /// Per-thread errno (phase A). Only the owning thread touches it.
    pub errno: i32,
    /// Allocator heap shard (alloc-design bootstrap rule: valid before the
    /// start routine runs; the TP-hash remains the interim consumer).
    pub shard: u32,
    /// The thread's whole mapping (guard + stack + TCB), for unmap at join
    /// (joinable) or self-unmap at exit (detached).
    pub map_base: usize,
    /// Length of that mapping.
    pub map_len: usize,
    /// Start routine, consumed by the thread entry.
    pub start: Option<StartFn>,
    /// Opaque argument for `start`.
    pub arg: usize,
    /// `DT_JOINABLE` / `DT_DETACHED` / `DT_EXITING` (pthread_detach races
    /// thread exit; the CAS on this word decides who cleans up).
    pub detach_state: AtomicU32,
    /// The start routine's return value (pthread_join's *retval).
    pub retval: usize,
    /// Intrusive link for the retired-mapping cache (rt::thread).
    pub cache_next: AtomicUsize,
    /// Cancellation word (pthread layer: pending/disabled bits).
    pub cancel: AtomicU32,
    /// Cleanup-handler list head (pthread layer; LIFO of stack nodes).
    pub cleanup: usize,
    /// Kernel robust-mutex list head: {list, futex_offset, pending}. The
    /// list word must point at itself when empty (kernel contract).
    pub robust_head: [usize; 3],
    /// set_robust_list has been called for this thread.
    pub robust_registered: bool,
    /// rseq(2) area (registered best-effort at thread start; internal
    /// only, the musl ABI exports nothing rseq).
    pub rseq: RseqArea,
    /// uselocale(3) state, owned by cabi's locale layer (same per-thread
    /// model as errno: rt only reserves the storage). 0 = the global
    /// locale; otherwise an opaque locale_t pointer value.
    pub locale: usize,
    /// dlerror state, owned by steelc-ld (same per-thread model as errno:
    /// rt only reserves the storage). Nonzero = a message is pending.
    pub dl_err_pending: u32,
    /// dlerror message buffer (NUL-terminated when pending).
    pub dl_err_buf: [u8; 128],
    /// Per-thread ChaCha20 CSPRNG state pointer (rt::random; 0 until
    /// first use, released + wiped at thread exit).
    pub rand_state: usize,
    /// Per-thread vDSO getrandom opaque-state pointer (rt::random; 0
    /// until first use, released at thread exit).
    pub vg_state: usize,
    /// pthread TSD slots (PTHREAD_KEYS_MAX = 128, musl's constant). Only
    /// the owning thread touches them; kept last, it is the big field.
    pub tsd: [usize; 128],
}

/// 32-byte, 32-aligned rseq area (struct rseq, VER0).
#[repr(C, align(32))]
#[derive(Default)]
pub struct RseqArea(pub [u8; 32]);

// The leaked offsets are ABI, not convention.
const _: () = assert!(core::mem::offset_of!(Tcb, self_ptr) == 0);
#[cfg(target_arch = "x86_64")]
const _: () = assert!(core::mem::offset_of!(Tcb, canary) == 0x28);

/// "STEELCRT" — the owned-TCB marker.
pub const MAGIC: u64 = u64::from_le_bytes(*b"STEELCRT");

impl Tcb {
    /// Does the calling thread's TP point at a TCB this runtime owns?
    /// Safe to call on any thread: a foreign libc's TCB is mapped at the
    /// magic offset (it sits right after the ABI head) and simply holds a
    /// different value; a null TP reports false.
    pub fn is_ours() -> bool {
        let tp = sys::arch::thread_ptr() as *const Tcb;
        if tp.is_null() {
            return false;
        }
        // SAFETY: tp points at SOME libc's TCB; the magic offset is within
        // the smallest real-world TCB head, so the read is mapped. Read
        // unaligned: a foreign TCB need not satisfy Tcb's align(32).
        unsafe {
            let p = (tp as *const u8).add(core::mem::offset_of!(Tcb, magic)) as *const u64;
            p.read_unaligned() == MAGIC
        }
    }

    /// Fill in a zeroed TCB in place: self pointer and a fresh canary.
    ///
    /// # Safety
    /// `tcb` must point at writable memory of at least `size_of::<Tcb>()`.
    pub unsafe fn init(tcb: *mut Tcb) {
        let mut canary = [0u8; core::mem::size_of::<usize>()];
        if sys::getrandom(&mut canary, 0) != canary.len() as isize {
            sys::trap(); // no entropy, no thread (SECURITY.md)
        }
        // Terminator canary convention: a NUL byte so string overflows
        // cannot survive a canary copy.
        canary[0] = 0;
        // SAFETY: caller provides a valid, writable TCB.
        unsafe {
            (*tcb).self_ptr = tcb;
            (*tcb).canary = usize::from_ne_bytes(canary);
            (*tcb).magic = MAGIC;
        }
    }

    /// The current thread's TCB.
    ///
    /// # Safety
    /// Only valid on threads whose TP was set by this runtime (rt-spawned
    /// threads; the main thread after phase C bring-up). On a host-libc
    /// thread the TP belongs to that libc.
    pub unsafe fn current() -> *mut Tcb {
        sys::thread_ptr() as *mut Tcb
    }
}

/// Wait until `tid` becomes 0 (CHILD_CLEARTID protocol): the kernel zeroes
/// it and wakes the futex when the thread exits. The kernel's exit-time
/// wake is a SHARED futex wake, so the wait must be shared too (a private
/// wait hashes differently and sleeps forever).
pub fn wait_tid_clear(tid: &AtomicU32) {
    loop {
        let v = tid.load(Ordering::Acquire);
        if v == 0 {
            return;
        }
        sys::futex_wait_shared(tid, v);
    }
}
