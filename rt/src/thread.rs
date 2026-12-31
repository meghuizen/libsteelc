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
use crate::tcb::{wait_tid_clear, StartFn, Tcb};
use core::sync::atomic::Ordering;
use steelc_sys as sys;

/// musl's default stack size.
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
    let (start, arg, detached, base, len) = unsafe {
        (
            (*tcb).start,
            (*tcb).arg,
            (*tcb).detached,
            (*tcb).map_base,
            (*tcb).map_len,
        )
    };
    // SAFETY: the rseq area lives in the TCB for the thread's lifetime;
    // EBUSY/ENOSYS are fine (best-effort).
    unsafe { sys::rseq_register((*tcb).rseq.0.as_mut_ptr(), 32) };
    if let Some(f) = start {
        f(arg);
    }
    if detached {
        // Self-unmap: no Rust frame may be touched after this point.
        // SAFETY: our whole stack lies inside the mapping; unmapself exits.
        unsafe { arch::unmapself(base, len) };
    }
    // Joinable: leave the mapping to the joiner. The kernel clears tid and
    // wakes the join futex (CHILD_CLEARTID).
    sys::exit(0)
}

/// Spawn a thread running `f(arg)`. Returns the handle, or -errno.
/// `detached`: the thread cleans up after itself and must not be joined.
pub fn spawn(f: StartFn, arg: usize, detached: bool) -> Result<Thread, i32> {
    let page = auxv::page_size();
    let round = |n: usize| n.div_ceil(page) * page;
    let guard = round(DEFAULT_GUARD);
    let stack = round(DEFAULT_STACK);
    let tcb_area = round(size_of::<Tcb>());
    let len = guard + stack + tcb_area;

    // SAFETY: fresh anonymous mapping.
    let base = unsafe {
        sys::mmap(
            core::ptr::null_mut(),
            len,
            sys::mman::PROT_READ | sys::mman::PROT_WRITE,
            sys::mman::MAP_PRIVATE | sys::mman::MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    if base < 0 {
        return Err(-base as i32);
    }
    let base = base as usize;
    // Guard pages: MADV_GUARD_INSTALL (6.13+: faulting markers, no VMA
    // split) with mprotect(PROT_NONE) as the fallback on older kernels
    // and qemu-user.
    // SAFETY: the low pages of our own fresh mapping become the guard.
    unsafe {
        if sys::madvise(base as *mut u8, guard, sys::mman::MADV_GUARD_INSTALL) < 0 {
            sys::mprotect(base as *mut u8, guard, sys::mman::PROT_NONE);
        }
    }

    let tcb = (base + guard + stack) as *mut Tcb;
    // SAFETY: tcb_area bytes of zeroed, writable mapping.
    unsafe {
        Tcb::init(tcb);
        (*tcb).map_base = base;
        (*tcb).map_len = len;
        (*tcb).start = Some(f);
        (*tcb).arg = arg;
        (*tcb).detached = detached;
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

    /// Wait for the thread to exit, then release its mapping.
    pub fn join(self) {
        // SAFETY: the TCB lives until we unmap below.
        let (base, len) = unsafe {
            wait_tid_clear(&(*self.tcb).tid);
            ((*self.tcb).map_base, (*self.tcb).map_len)
        };
        // SAFETY: the thread is gone (tid cleared); the mapping is ours.
        unsafe { sys::munmap(base as *mut u8, len) };
    }
}
