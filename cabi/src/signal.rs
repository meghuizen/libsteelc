//! Signal ABI: sigaction/signal/raise, sigset ops, sigprocmask,
//! sigsuspend. Delegation to sys plus the musl<->kernel struct
//! conversion the ABI requires (that conversion IS the contract).
//!
//! musl's `struct sigaction`: handler, 128-byte sigset, flags,
//! restorer. The kernel's: handler, flags, [restorer,] 8-byte mask.
//! x86_64 requires SA_RESTORER with a userspace rt_sigreturn
//! trampoline; aarch64/riscv64 use the kernel/vDSO default.

use crate::errno::err;
use core::ffi::c_int;

/// musl struct sigaction (x86_64/aarch64/riscv64 layout).
#[repr(C)]
pub struct MuslSigaction {
    handler: usize,
    mask: [u64; 16],
    flags: c_int,
    restorer: usize,
}

const SA_RESTORER: usize = 0x0400_0000;
const SIG_ERR: usize = usize::MAX;

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    r#"
.hidden __steelc_restore_rt
.globl __steelc_restore_rt
.type __steelc_restore_rt,@function
__steelc_restore_rt:
    mov $15, %rax
    syscall
"#,
    options(att_syntax)
);

#[cfg(target_arch = "x86_64")]
extern "C" {
    fn __steelc_restore_rt();
}

/// Kernel sigaction on our targets: restorer slot present on x86_64.
#[repr(C)]
struct KSigaction {
    handler: usize,
    flags: usize,
    #[cfg(target_arch = "x86_64")]
    restorer: usize,
    mask: u64,
}

/// sigaction(2) with musl's userspace struct.
///
/// # Safety
/// `act`/`old` are NULL or valid `struct sigaction`s.
#[no_mangle]
pub unsafe extern "C" fn steelc_sigaction(
    sig: c_int,
    act: *const MuslSigaction,
    old: *mut MuslSigaction,
) -> c_int {
    if !(1..=64).contains(&sig) {
        steelc_rt::errno::set(err::EINVAL);
        return -1;
    }
    let mut kact = KSigaction {
        handler: 0,
        flags: 0,
        #[cfg(target_arch = "x86_64")]
        restorer: 0,
        mask: 0,
    };
    let kact_ptr = if act.is_null() {
        core::ptr::null()
    } else {
        // SAFETY: act is valid per contract.
        let a = unsafe { &*act };
        kact.handler = a.handler;
        kact.mask = a.mask[0];
        #[cfg(target_arch = "x86_64")]
        {
            kact.flags = a.flags as usize | SA_RESTORER;
            kact.restorer = __steelc_restore_rt as *const () as usize;
        }
        #[cfg(not(target_arch = "x86_64"))]
        {
            kact.flags = a.flags as usize & !SA_RESTORER;
        }
        (&kact as *const KSigaction).cast::<u8>()
    };
    let mut kold = KSigaction {
        handler: 0,
        flags: 0,
        #[cfg(target_arch = "x86_64")]
        restorer: 0,
        mask: 0,
    };
    let kold_ptr = if old.is_null() {
        core::ptr::null_mut()
    } else {
        (&mut kold as *mut KSigaction).cast::<u8>()
    };
    // SAFETY: kernel structs above; sizes fixed by arch.
    let r = unsafe { steelc_sys::rt_sigaction(sig, kact_ptr, kold_ptr) };
    if r < 0 {
        steelc_rt::errno::set(-(r as i32));
        return -1;
    }
    if !old.is_null() {
        // SAFETY: old valid per contract.
        unsafe {
            (*old).handler = kold.handler;
            (*old).flags = (kold.flags & !SA_RESTORER) as c_int;
            (*old).mask = [0; 16];
            (*old).mask[0] = kold.mask;
            (*old).restorer = 0;
        }
    }
    0
}

/// signal(2): sigaction with SA_RESTART (musl/glibc BSD semantics).
///
/// # Safety
/// `handler` is SIG_DFL/SIG_IGN or a valid handler.
#[no_mangle]
pub unsafe extern "C" fn steelc_signal(sig: c_int, handler: usize) -> usize {
    const SA_RESTART: c_int = 0x1000_0000;
    let act = MuslSigaction {
        handler,
        mask: [0; 16],
        flags: SA_RESTART,
        restorer: 0,
    };
    let mut old = MuslSigaction {
        handler: 0,
        mask: [0; 16],
        flags: 0,
        restorer: 0,
    };
    // SAFETY: both structs live above.
    if unsafe { steelc_sigaction(sig, &act, &mut old) } < 0 {
        return SIG_ERR;
    }
    old.handler
}

/// raise(3): tgkill to self, signal-safe.
#[no_mangle]
pub extern "C" fn steelc_raise(sig: c_int) -> c_int {
    let r = steelc_sys::tgkill_self(sig);
    if r < 0 {
        steelc_rt::errno::set(-(r as i32));
        return -1;
    }
    0
}

/// sigemptyset(3).
///
/// # Safety
/// `set` is a valid musl sigset_t (128 bytes).
#[no_mangle]
pub unsafe extern "C" fn steelc_sigemptyset(set: *mut u64) -> c_int {
    // SAFETY: caller contract.
    unsafe { core::ptr::write_bytes(set, 0, 16) };
    0
}

/// sigfillset(3): all of _NSIG-1 = 64 signals (musl fills set[0]).
///
/// # Safety
/// `set` is a valid musl sigset_t.
#[no_mangle]
pub unsafe extern "C" fn steelc_sigfillset(set: *mut u64) -> c_int {
    // SAFETY: caller contract.
    unsafe {
        core::ptr::write_bytes(set, 0, 16);
        *set = u64::MAX;
    }
    0
}

fn sigbit(sig: c_int) -> Option<(usize, u64)> {
    if (1..=64).contains(&sig) {
        let n = (sig - 1) as usize;
        Some((n / 64, 1u64 << (n % 64)))
    } else {
        None
    }
}

/// sigaddset(3).
///
/// # Safety
/// `set` is a valid musl sigset_t.
#[no_mangle]
pub unsafe extern "C" fn steelc_sigaddset(set: *mut u64, sig: c_int) -> c_int {
    match sigbit(sig) {
        // SAFETY: word < 16 within the 128-byte set.
        Some((w, b)) => unsafe {
            *set.add(w) |= b;
            0
        },
        None => {
            steelc_rt::errno::set(err::EINVAL);
            -1
        }
    }
}

/// sigdelset(3).
///
/// # Safety
/// `set` is a valid musl sigset_t.
#[no_mangle]
pub unsafe extern "C" fn steelc_sigdelset(set: *mut u64, sig: c_int) -> c_int {
    match sigbit(sig) {
        // SAFETY: word < 16.
        Some((w, b)) => unsafe {
            *set.add(w) &= !b;
            0
        },
        None => {
            steelc_rt::errno::set(err::EINVAL);
            -1
        }
    }
}

/// sigismember(3).
///
/// # Safety
/// `set` is a valid musl sigset_t.
#[no_mangle]
pub unsafe extern "C" fn steelc_sigismember(set: *const u64, sig: c_int) -> c_int {
    match sigbit(sig) {
        // SAFETY: word < 16.
        Some((w, b)) => unsafe { (*set.add(w) & b != 0) as c_int },
        None => {
            steelc_rt::errno::set(err::EINVAL);
            -1
        }
    }
}

/// sigprocmask(2) (first 64 signals, Linux kernel set).
///
/// # Safety
/// `set`/`old` NULL or valid musl sigset_t.
#[no_mangle]
pub unsafe extern "C" fn steelc_sigprocmask(how: c_int, set: *const u64, old: *mut u64) -> c_int {
    if !old.is_null() {
        // SAFETY: old valid per contract; clear the full 128 bytes.
        unsafe { core::ptr::write_bytes(old, 0, 16) };
    }
    // SAFETY: 8-byte kernel views of the musl sets.
    let r = unsafe { steelc_sys::rt_sigprocmask(how, set, old) };
    if r < 0 {
        steelc_rt::errno::set(-(r as i32));
        return -1;
    }
    0
}

/// sigsuspend(2). Always returns -1/EINTR on delivery.
///
/// # Safety
/// `mask` is a valid musl sigset_t.
#[no_mangle]
pub unsafe extern "C" fn steelc_sigsuspend(mask: *const u64) -> c_int {
    // SAFETY: first 8 bytes are the kernel set.
    let r = unsafe { steelc_sys::rt_sigsuspend(mask) };
    steelc_rt::errno::set(-(r as i32));
    -1
}

// killpg-style helpers intentionally deferred. TODO phase 2: kill,
// sigwait, sigqueue, sigaltstack.
