//! pthread_create/join/detach/exit/self/equal + attrs, on rt::thread.
//! pthread_t is the TCB pointer (musl: struct pthread*, same identity).

use core::sync::atomic::{AtomicU32, Ordering};
use steelc_rt::tcb::Tcb;
use steelc_rt::thread as rtt;

/// C start routine.
pub type CStart = extern "C" fn(*mut u8) -> *mut u8;

/// Our state inside musl's 56-byte pthread_attr_t envelope.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Attr {
    /// Requested stack size (0 = default).
    pub stack_size: usize,
    /// Requested guard size (usize::MAX = default).
    pub guard_size: usize,
    /// PTHREAD_CREATE_DETACHED(1) or JOINABLE(0).
    pub detach: u32,
    _reserved: [u32; 9],
}

const _: () = assert!(size_of::<Attr>() == 56); // musl pthread_attr_t, 64-bit
const _: () = assert!(align_of::<Attr>() <= 8);

impl Attr {
    /// pthread_attr_init defaults.
    pub fn defaults() -> Attr {
        Attr {
            stack_size: 0,
            guard_size: usize::MAX,
            detach: 0,
            _reserved: [0; 9],
        }
    }

    /// The stack size a create with this attr would use (musl's getter
    /// reports the default, never the 0 sentinel).
    pub fn effective_stack_size(&self) -> usize {
        if self.stack_size == 0 {
            rtt::DEFAULT_STACK
        } else {
            self.stack_size
        }
    }

    /// The guard size a create with this attr would use.
    pub fn effective_guard_size(&self) -> usize {
        if self.guard_size == usize::MAX {
            rtt::DEFAULT_GUARD
        } else {
            self.guard_size
        }
    }
}

/// The start routine and its argument travel in a small heap carrier (the
/// rt TCB stores one fn + one word, both taken by the trampoline).
#[repr(C)]
struct Carrier {
    f: CStart,
    arg: *mut u8,
}

fn trampoline(carrier: usize) -> usize {
    let c = carrier as *mut Carrier;
    // SAFETY: pthread_create allocated the carrier for exactly this read.
    let (f, arg) = unsafe { ((*c).f, (*c).arg) };
    steelc_alloc::free(c.cast());
    f(arg) as usize
}

static HOOK_SET: AtomicU32 = AtomicU32::new(0);

/// pthread_create. Returns 0 or an errno value (EAGAIN on resource
/// failure, musl behavior).
pub fn create(out: &mut usize, attr: Option<&Attr>, f: CStart, arg: *mut u8) -> i32 {
    if HOOK_SET.swap(1, Ordering::AcqRel) == 0 {
        // TSD destructors run on every thread exit path from now on.
        rtt::set_exit_hook(crate::cleanup::thread_exit_hook);
    }
    let carrier = steelc_alloc::malloc(size_of::<Carrier>()) as *mut Carrier;
    if carrier.is_null() {
        return crate::EAGAIN;
    }
    // SAFETY: fresh allocation of Carrier size.
    unsafe { carrier.write(Carrier { f, arg }) };
    let (stack, guard, detached) = match attr {
        Some(a) => (
            if a.stack_size == 0 {
                rtt::DEFAULT_STACK
            } else {
                a.stack_size
            },
            if a.guard_size == usize::MAX {
                rtt::DEFAULT_GUARD
            } else {
                a.guard_size
            },
            a.detach == 1,
        ),
        None => (rtt::DEFAULT_STACK, rtt::DEFAULT_GUARD, false),
    };
    match rtt::spawn_opts(trampoline, carrier as usize, detached, stack, guard) {
        Ok(t) => {
            *out = t.into_raw() as usize;
            0
        }
        Err(_) => {
            steelc_alloc::free(carrier.cast());
            crate::EAGAIN
        }
    }
}

/// pthread_join. `ret` receives the start routine's result when non-null.
///
/// # Safety
/// `t` must be a joinable pthread_t not joined before (POSIX UB envelope;
/// the allocator's pagemap would catch many stale pointers, but a forged
/// one is the caller's crime).
pub unsafe fn join(t: usize, ret: Option<&mut *mut u8>) -> i32 {
    if t == 0 {
        return crate::ESRCH;
    }
    // SAFETY: caller contract.
    let r = unsafe { rtt::Thread::from_raw(t as *mut Tcb) }.join();
    if let Some(slot) = ret {
        *slot = r as *mut u8;
    }
    0
}

/// pthread_detach. musl semantics: detaching a thread that already entered
/// exit reaps it via join.
///
/// # Safety
/// `t` must be a live, joinable pthread_t.
pub unsafe fn detach(t: usize) -> i32 {
    if t == 0 {
        return crate::ESRCH;
    }
    // SAFETY: caller contract.
    let handle = unsafe { rtt::Thread::from_raw(t as *mut Tcb) };
    if !handle.detach() {
        // Already exiting: reap it (musl does the same).
        handle.join();
    }
    0
}

/// pthread_exit (never returns; TSD destructors run via the exit hook).
pub fn exit(ret: *mut u8) -> ! {
    rtt::exit_thread(ret as usize)
}

/// pthread_self.
///
/// # Safety
/// The calling thread must carry an rt TCB (rt-spawned, or the main
/// thread in the freestanding world).
pub unsafe fn self_() -> usize {
    // SAFETY: caller contract.
    unsafe { Tcb::current() as usize }
}
