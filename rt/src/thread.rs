//! Thread creation/join per docs/rt-design.md: one mapping per thread
//! `[ guard | stack (grows down) | TCB ]`, clone3 primary with legacy clone
//! fallback (qemu-user, pre-5.3 kernels), CLONE_SETTLS so the child never
//! runs an instruction without TLS, CHILD_CLEARTID + futex as the join
//! protocol. Joinable threads are unmapped by the joiner (musl's model);
//! detached threads unmap themselves through the `__unmapself` asm tail.
//!
//! This is the runtime core that pthread_create will delegate to; the
//! pthread ABI surface (attrs, cancellation, TSD) is phase C.
//!
//! TODO phase 2 (rt): MADV_GUARD_INSTALL guards, shadow stacks
//! (clone3/map_shadow_stack), rseq registration.

use crate::arch;
use crate::auxv;
use crate::tcb::{wait_tid_clear, StartFn, Tcb, DT_DETACHED, DT_EXITING, DT_JOINABLE};
use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use steelc_sys as sys;

/// musl's default stack size.
/// TODO phase 2: honor PT_GNU_STACK's size as the default, as musl
/// does since 1.1.21 (docs/distro-patch-lessons.md) — rt already
/// parses program headers at boot.
pub const DEFAULT_STACK: usize = 128 * 1024;
/// musl's default guard size.
pub const DEFAULT_GUARD: usize = 8 * 1024;

// clone flag bits (linux/sched.h).
const CLONE_VM: u64 = 0x100;
const CLONE_FS: u64 = 0x200;
const CLONE_FILES: u64 = 0x400;
const CLONE_SIGHAND: u64 = 0x800;
const CLONE_THREAD: u64 = 0x10000;
const CLONE_SYSVSEM: u64 = 0x40000;
const CLONE_SETTLS: u64 = 0x80000;
const CLONE_PARENT_SETTID: u64 = 0x100000;
const CLONE_CHILD_CLEARTID: u64 = 0x200000;
const CLONE_CHILD_SETTID: u64 = 0x1000000;

const THREAD_FLAGS: u64 = CLONE_VM
    | CLONE_FS
    | CLONE_FILES
    | CLONE_SIGHAND
    | CLONE_THREAD
    | CLONE_SYSVSEM
    | CLONE_SETTLS
    | CLONE_PARENT_SETTID
    | CLONE_CHILD_CLEARTID
    | CLONE_CHILD_SETTID;

/// clone3(2) argument block (linux/sched.h, CLONE_ARGS_SIZE_VER0 = 64).
#[repr(C)]
#[derive(Default)]
struct Clone3Args {
    flags: u64,
    pidfd: u64,
    child_tid: u64,
    parent_tid: u64,
    exit_signal: u64,
    stack: u64,
    stack_size: u64,
    tls: u64,
}

/// A joinable thread. Join it or leak its mapping; there is no Drop (this
/// is runtime machinery, not the std::thread API).
pub struct Thread {
    tcb: *mut Tcb,
}

// The handle is a pointer to a mapping the spawner owns until join.
unsafe impl Send for Thread {}

extern "C" fn thread_entry(tcb_addr: usize) -> ! {
    let tcb = tcb_addr as *mut Tcb;
    // SAFETY: the parent fully initialized the TCB before clone; TP points
    // here (SETTLS), so errno and the allocator shard key work from the
    // first instruction of the start routine.
    let (start, arg) = unsafe { ((*tcb).start, (*tcb).arg) };
    // SAFETY: the rseq area lives in the TCB for the thread's lifetime;
    // EBUSY/ENOSYS are fine (best-effort).
    unsafe { sys::rseq_register((*tcb).rseq.0.as_mut_ptr(), 32) };
    let ret = start.map_or(0, |f| f(arg));
    exit_thread(ret)
}

/// The hook the pthread layer registers to run TSD destructors on every
/// thread exit path (normal return and pthread_exit). Idempotent by
/// contract: destructors clear their slots.
static EXIT_HOOK: AtomicUsize = AtomicUsize::new(0);

/// Register the thread-exit hook (once, by the pthread layer).
pub fn set_exit_hook(f: fn()) {
    EXIT_HOOK.store(f as usize, Ordering::Release);
}

/// Exit the current thread (the tail of `thread_entry`, and the body of
/// pthread_exit): store the result, run the exit hook, resolve the
/// detach race, and either leave the mapping to the joiner or self-unmap.
/// Callable only on rt-spawned threads.
pub fn exit_thread(retval: usize) -> ! {
    // SAFETY: rt threads own their TCB at the thread pointer.
    let tcb = unsafe { Tcb::current() };
    // SAFETY: only this thread writes its retval.
    unsafe { (*tcb).retval = retval };
    let hook = EXIT_HOOK.load(Ordering::Acquire);
    if hook != 0 {
        // SAFETY: set_exit_hook only stores valid fn().
        unsafe { core::mem::transmute::<usize, fn()>(hook)() };
    }
    // Wipe and return this thread's CSPRNG states (key erasure at exit).
    crate::random::thread_exit();
    // SAFETY: TCB is live; the CAS decides who cleans up.
    let prev = unsafe { (*tcb).detach_state.swap(DT_EXITING, Ordering::AcqRel) };
    if prev == DT_DETACHED {
        // Disarm CHILD_CLEARTID first: after the munmap below, the
        // kernel's exit-time tid write would land in whatever mapping
        // reuses this address — a concurrent spawn's fresh TCB, whose
        // zeroed tid then releases its joiner early (use-after-reuse;
        // musl redirects the address the same way).
        sys::set_tid_address(0);
        // And unregister rseq: the registered area lives in this TCB,
        // and the kernel touches it on every return-to-user. With the
        // mapping gone, a preemption between munmap and exit becomes a
        // forced SIGSEGV (observed: SI_KERNEL, si_addr=NULL).
        // SAFETY: same area/len as the registration at thread start.
        unsafe { sys::rseq_unregister((*tcb).rseq.0.as_mut_ptr(), 32) };
        // Same for the robust list: its head lives in this TCB, and the
        // kernel would walk it at exit, after the munmap. The exit hook
        // (pthread layer) already handed every held robust mutex over in
        // userspace, so the list is empty — unregister it (musl does the
        // same before __unmapself).
        // SAFETY: the kernel accepts a null head (clears the registration).
        if unsafe { (*tcb).robust_registered } {
            unsafe { sys::set_robust_list(core::ptr::null_mut()) };
        }
        // SAFETY: our whole stack lies inside the mapping; unmapself exits
        // without touching the stack after the munmap.
        unsafe { arch::unmapself((*tcb).map_base, (*tcb).map_len) };
    }
    // Joinable: leave the mapping to the joiner. The kernel clears tid and
    // wakes the join futex (CHILD_CLEARTID).
    sys::exit(0)
}

/// Spawn with musl's default stack/guard sizes.
pub fn spawn(f: StartFn, arg: usize, detached: bool) -> Result<Thread, i32> {
    spawn_opts(f, arg, detached, DEFAULT_STACK, DEFAULT_GUARD)
}

/// Retired default-geometry mappings for reuse (the glibc/Go lesson:
/// real workloads churn threads, and mmap+guard setup per create is the
/// dominant cost). Stack pages are MADV_DONTNEED'd on retire, so reuse
/// starts from kernel-zeroed pages (hardening posture unchanged) while
/// the VA, the guard and the syscall work are saved.
static CACHE_LOCK: AtomicU32 = AtomicU32::new(0);
static CACHE_HEAD: AtomicUsize = AtomicUsize::new(0);
static CACHE_LEN: AtomicUsize = AtomicUsize::new(0);
const CACHE_MAX: usize = 8;

fn cache_locked<R>(f: impl FnOnce() -> R) -> R {
    while CACHE_LOCK
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    let r = f();
    CACHE_LOCK.store(0, Ordering::Release);
    r
}

/// Take a cached mapping (default geometry only); returns (base, len) or
/// None.
fn cache_pop() -> Option<(usize, usize)> {
    cache_locked(|| {
        let head = CACHE_HEAD.load(Ordering::Relaxed);
        if head == 0 {
            return None;
        }
        let tcb = head as *mut Tcb;
        // SAFETY: cached TCBs are live mappings owned by the cache.
        let next = unsafe { (*tcb).cache_next.load(Ordering::Relaxed) };
        CACHE_HEAD.store(next, Ordering::Relaxed);
        CACHE_LEN.fetch_sub(1, Ordering::Relaxed);
        // SAFETY: fields were valid when retired.
        Some(unsafe { ((*tcb).map_base, (*tcb).map_len) })
    })
}

/// Retire a joined thread's mapping: cache it when it has the default
/// geometry and the cache has room, else unmap.
fn retire(base: usize, len: usize, tcb: *mut Tcb) {
    let page = auxv::page_size();
    let round = |n: usize| n.div_ceil(page) * page;
    let default_len = round(DEFAULT_GUARD) + round(DEFAULT_STACK) + round(size_of::<Tcb>());
    if len == default_len && CACHE_LEN.load(Ordering::Relaxed) < CACHE_MAX {
        let guard = round(DEFAULT_GUARD);
        // Drop the stack pages: reuse refaults kernel-zeroed memory.
        // SAFETY: the thread is gone; the stack range is ours.
        unsafe {
            sys::madvise(
                (base + guard) as *mut u8,
                round(DEFAULT_STACK),
                sys::mman::MADV_DONTNEED,
            );
            // Wipe the TCB (canary, tsd, errno of the dead thread), then
            // restore the mapping geometry: cache_pop reads it back.
            core::ptr::write_bytes(tcb.cast::<u8>(), 0, size_of::<Tcb>());
            (*tcb).map_base = base;
            (*tcb).map_len = len;
        }
        cache_locked(|| {
            // SAFETY: tcb points into the retired mapping we still own.
            unsafe {
                (*tcb)
                    .cache_next
                    .store(CACHE_HEAD.load(Ordering::Relaxed), Ordering::Relaxed);
            }
            CACHE_HEAD.store(tcb as usize, Ordering::Relaxed);
            CACHE_LEN.fetch_add(1, Ordering::Relaxed);
        });
    } else {
        // SAFETY: the thread is gone; the mapping is ours.
        unsafe { sys::munmap(base as *mut u8, len) };
    }
}

/// Spawn a thread running `f(arg)` on a `stack_size` stack with a
/// `guard_size` guard (both rounded to the page size; musl defaults via
/// `spawn`). Returns the handle, or -errno. `detached`: the thread cleans
/// up after itself and must not be joined.
pub fn spawn_opts(
    f: StartFn,
    arg: usize,
    detached: bool,
    stack_size: usize,
    guard_size: usize,
) -> Result<Thread, i32> {
    let page = auxv::page_size();
    let round = |n: usize| n.div_ceil(page) * page;
    let guard = round(guard_size);
    let stack = round(stack_size.max(page));
    let tcb_area = round(size_of::<Tcb>());
    let len = guard + stack + tcb_area;

    let default_len = round(DEFAULT_GUARD) + round(DEFAULT_STACK) + round(size_of::<Tcb>());
    let cached = if len == default_len {
        cache_pop()
    } else {
        None
    };
    let base = if let Some((b, _)) = cached {
        b as isize
    } else {
        // SAFETY: fresh anonymous mapping.
        let b = unsafe {
            sys::mmap(
                core::ptr::null_mut(),
                len,
                sys::mman::PROT_READ | sys::mman::PROT_WRITE,
                sys::mman::MAP_PRIVATE | sys::mman::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if b < 0 {
            return Err(-b as i32);
        }
        // Guard pages: MADV_GUARD_INSTALL (6.13+: faulting markers, no VMA
        // split) with mprotect(PROT_NONE) as the fallback on older kernels
        // and qemu-user. A cached mapping keeps its guard.
        // SAFETY: the low pages of our own fresh mapping become the guard.
        unsafe {
            if sys::madvise(b as *mut u8, guard, sys::mman::MADV_GUARD_INSTALL) < 0 {
                sys::mprotect(b as *mut u8, guard, sys::mman::PROT_NONE);
            }
        }
        b
    };
    let base = base as usize;

    let tcb = (base + guard + stack) as *mut Tcb;
    // SAFETY: tcb_area bytes of zeroed (fresh or wiped-on-retire),
    // writable mapping.
    unsafe {
        Tcb::init(tcb);
        (*tcb).map_base = base;
        (*tcb).map_len = len;
        (*tcb).start = Some(f);
        (*tcb).arg = arg;
        (*tcb).detach_state.store(
            if detached { DT_DETACHED } else { DT_JOINABLE },
            Ordering::Relaxed,
        );
    }
    // Child stack: directly below the TCB, 16-aligned.
    let stack_top = (base + guard + stack) & !15;

    // SAFETY: tid is inside the mapping; the kernel writes/clears it.
    let tid_addr = unsafe { &raw const (*tcb).tid } as usize;
    let args = Clone3Args {
        flags: THREAD_FLAGS,
        child_tid: tid_addr as u64,
        parent_tid: tid_addr as u64,
        stack: (base + guard) as u64,
        stack_size: (stack_top - (base + guard)) as u64,
        tls: tcb as u64,
        ..Clone3Args::default()
    };
    // SAFETY: args live across the call; thread_entry never returns.
    let mut ret = unsafe {
        arch::clone3(
            (&raw const args).cast(),
            size_of::<Clone3Args>(),
            thread_entry,
            tcb as usize,
        )
    };
    if ret == -38 {
        // ENOSYS: qemu-user or an old kernel. Legacy clone, same protocol.
        // SAFETY: same mapping contract; the stub writes f/arg to the stack.
        ret = unsafe {
            arch::clone_legacy(
                THREAD_FLAGS as usize,
                stack_top,
                tid_addr,
                tid_addr,
                tcb as usize,
                thread_entry,
                tcb as usize,
            )
        };
    }
    if ret < 0 {
        // SAFETY: nothing ran in the mapping.
        unsafe { sys::munmap(base as *mut u8, len) };
        return Err(-ret as i32);
    }
    Ok(Thread { tcb })
}

impl Thread {
    /// The spawned thread's kernel tid (0 once it has exited).
    pub fn tid(&self) -> u32 {
        // SAFETY: the TCB lives until join unmaps it.
        unsafe { (*self.tcb).tid.load(Ordering::Acquire) }
    }

    /// The raw TCB pointer: this is what pthread_t carries.
    pub fn into_raw(self) -> *mut Tcb {
        self.tcb
    }

    /// Rebuild a handle from pthread_t.
    ///
    /// # Safety
    /// `tcb` must come from `into_raw` of a not-yet-joined thread.
    pub unsafe fn from_raw(tcb: *mut Tcb) -> Self {
        Thread { tcb }
    }

    /// Wait for the thread to exit, retire its mapping, return the start
    /// routine's result.
    pub fn join(self) -> usize {
        // SAFETY: the TCB lives until we retire the mapping below.
        let (base, len, ret) = unsafe {
            wait_tid_clear(&(*self.tcb).tid);
            (
                (*self.tcb).map_base,
                (*self.tcb).map_len,
                (*self.tcb).retval,
            )
        };
        retire(base, len, self.tcb);
        ret
    }

    /// Detach a running thread: from now on it cleans up after itself.
    /// Returns false when the thread already entered its exit path — the
    /// caller must still `join` to reap it (musl does exactly that inside
    /// pthread_detach).
    pub fn detach(&self) -> bool {
        // SAFETY: the TCB lives while the handle does.
        unsafe {
            (*self.tcb)
                .detach_state
                .compare_exchange(
                    DT_JOINABLE,
                    DT_DETACHED,
                    Ordering::AcqRel,
                    Ordering::Acquire,
                )
                .is_ok()
        }
    }
}
