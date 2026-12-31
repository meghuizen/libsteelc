//! mq_notify(3) SIGEV_THREAD engine: musl's model (src/mq/mq_notify.c,
//! MIT), ported onto rt::thread. The kernel's SIGEV_THREAD contract is a
//! cookie protocol, not a signal: userspace registers with sigev_signo
//! set to a netlink socket fd and sigev_value pointing at a 32-byte
//! cookie buffer; when a message arrives on the empty queue the kernel
//! sends the cookie over that socket with its last byte set to
//! NOTIFY_WOKENUP. We park a helper thread in recv() and call the user's
//! function when the cookie says woken (not when the registration was
//! removed/superseded).
//!
//! The helper thread performs the registration itself so the kernel ties
//! the notification to a live tid+socket pair atomically; the caller
//! waits on a futex for the registration's errno (musl uses a semaphore,
//! same handshake). All signals are blocked across spawn so the helper
//! inherits a full mask: the callback runs on a quiet thread, as musl's
//! does.

use core::sync::atomic::{AtomicU32, Ordering};
use steelc_rt::thread as rtt;
use steelc_sys as sys;

/// sigev_notify value SIGEV_THREAD (musl signal.h).
pub const SIGEV_THREAD: i32 = 2;

/// struct sigevent, musl layout (64 bytes on 64-bit): union sigval,
/// signo, notify, then a union holding tid or (function, attributes).
#[repr(C)]
pub struct Sigevent {
    /// union sigval (int folded into the pointer slot on LP64).
    pub value: usize,
    /// Signal number, or (kernel SIGEV_THREAD contract) a socket fd.
    pub signo: i32,
    /// SIGEV_SIGNAL/SIGEV_NONE/SIGEV_THREAD/SIGEV_THREAD_ID.
    pub notify: i32,
    /// void (*sigev_notify_function)(union sigval).
    pub func: usize,
    /// pthread_attr_t *sigev_notify_attributes.
    pub attrs: usize,
    /// Pad to musl's 64-byte envelope.
    pub pad: [u8; 32],
}

const _: () = assert!(size_of::<Sigevent>() == 64);

const NOTIFY_COOKIE_LEN: usize = 32;
/// Kernel cookie tag: a message arrived (linux/mqueue.h NOTIFY_WOKENUP).
const NOTIFY_WOKENUP: u8 = 1;

const AF_NETLINK: i32 = 16;
const SOCK_RAW: i32 = 3;
const SOCK_CLOEXEC: i32 = 0o2000000;
const MSG_WAITALL: i32 = 0x100;
const MSG_NOSIGNAL: i32 = 0x4000;

const SIG_BLOCK: i32 = 0;
const SIG_SETMASK: i32 = 2;

/// Registration cookie target: the kernel copies these bytes back with
/// the final byte rewritten to the notification kind.
static ZEROS: [u8; NOTIFY_COOKIE_LEN] = [0; NOTIFY_COOKIE_LEN];

/// Handshake block on the caller's stack; the helper never touches it
/// after publishing `state`.
struct Args {
    /// 0 = registration pending, 1 = `err` is valid.
    state: AtomicU32,
    /// Registration result: 0 or an errno value.
    err: AtomicU32,
    sock: i32,
    mqd: i32,
    func: usize,
    val: usize,
}

fn helper(p: usize) -> usize {
    // SAFETY: the caller keeps Args alive until we publish state=1.
    let a = unsafe { &*(p as *const Args) };
    let (s, mqd, func, val) = (a.sock, a.mqd, a.func, a.val);

    let sev2 = Sigevent {
        value: ZEROS.as_ptr() as usize,
        signo: s,
        notify: SIGEV_THREAD,
        func: 0,
        attrs: 0,
        pad: [0; 32],
    };
    // SAFETY: sev2 is a valid sigevent; registration from this thread
    // binds the kernel's notification target to our tid+socket.
    let r = unsafe { sys::mq_notify(mqd, (&raw const sev2).cast()) };
    let err = if r < 0 { (-r) as u32 } else { 0 };
    a.err.store(err, Ordering::Release);
    a.state.store(1, Ordering::Release);
    sys::futex_wake(&a.state, 1);
    // `a` may be gone from here on.
    if err != 0 {
        return 0;
    }

    let mut buf = [0u8; NOTIFY_COOKIE_LEN];
    // SAFETY: local buffer; WAITALL so a short read means socket teardown.
    let n = unsafe {
        sys::recvfrom(
            s,
            buf.as_mut_ptr(),
            NOTIFY_COOKIE_LEN,
            MSG_NOSIGNAL | MSG_WAITALL,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    };
    sys::close(s as isize);
    if n == NOTIFY_COOKIE_LEN as isize && buf[NOTIFY_COOKIE_LEN - 1] == NOTIFY_WOKENUP {
        // SAFETY: func came from the caller's sigevent; the C contract is
        // void (*)(union sigval) — one register argument on our ABIs.
        let f: extern "C" fn(usize) = unsafe { core::mem::transmute(func) };
        f(val);
    }
    0
}

/// mq_notify(3). Returns 0 or -errno (the cabi layer folds).
///
/// # Safety
/// `sev` NULL or a valid struct sigevent per the C contract.
pub unsafe fn mq_notify(mqd: i32, sev: *const Sigevent) -> isize {
    // SAFETY: caller contract.
    if sev.is_null() || unsafe { (*sev).notify } != SIGEV_THREAD {
        // SAFETY: NULL removes the registration; non-thread sigevents
        // pass through (same layout as the kernel's).
        return unsafe { sys::mq_notify(mqd, sev.cast()) };
    }

    let s = sys::socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, 0);
    if s < 0 {
        return s;
    }
    let s = s as i32;

    // SAFETY: sev is valid per contract (SIGEV_THREAD branch).
    let (func, val, attrs) = unsafe { ((*sev).func, (*sev).value, (*sev).attrs) };
    let args = Args {
        state: AtomicU32::new(0),
        err: AtomicU32::new(0),
        sock: s,
        mqd,
        func,
        val,
    };

    // Stack geometry from sigev_notify_attributes when given (musl
    // honors the attr, minus the detach state).
    let (stack, guard) = if attrs == 0 {
        (rtt::DEFAULT_STACK, rtt::DEFAULT_GUARD)
    } else {
        // SAFETY: a non-null attrs is a pthread_attr_t per the contract.
        let a = unsafe { &*(attrs as *const crate::pthread::Attr) };
        (a.effective_stack_size(), a.effective_guard_size())
    };

    // Block all signals across spawn: the helper inherits the full mask.
    let allset: u64 = !0;
    let mut oldset: u64 = 0;
    // SAFETY: local sigsets.
    unsafe { sys::rt_sigprocmask(SIG_BLOCK, &allset, &mut oldset) };
    let spawned = rtt::spawn_opts(helper, &raw const args as usize, false, stack, guard);
    // SAFETY: restore the caller's mask.
    unsafe { sys::rt_sigprocmask(SIG_SETMASK, &oldset, core::ptr::null_mut()) };

    let t = match spawned {
        Ok(t) => t,
        Err(_) => {
            sys::close(s as isize);
            return -(crate::EAGAIN as isize);
        }
    };

    // Wait for the helper's registration verdict.
    while args.state.load(Ordering::Acquire) == 0 {
        sys::futex_wait(&args.state, 0);
    }
    let err = args.err.load(Ordering::Acquire);
    if err != 0 {
        sys::close(s as isize);
        t.join();
        return -(err as isize);
    }
    // Success: the helper parks in recv and cleans up after itself. If it
    // already exited (notification raced ahead), reap it.
    if !t.detach() {
        t.join();
    }
    0
}
