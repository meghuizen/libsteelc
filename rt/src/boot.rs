//! Process bring-up (`_start` → `main`), docs/rt-design.md steps 1–7.
//! Only compiled with the `boot` feature (the freestanding dist build):
//! hosted test binaries get `_start` from their host libc — ours is a WEAK
//! symbol precisely so both worlds link.
//!
//! Static non-PIE today. TODO phase C remainder: static-PIE self-reloc
//! before touching globals, AT_SECURE hardening decisions, vDSO parse,
//! RELRO seal of dispatch tables, dlstart handoff for the dynamic linker.

use crate::tcb::Tcb;
use crate::{auxv, hwcaps};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use steelc_sys as sys;

// Step 1 (per arch): capture the SysV entry stack pointer, clear the frame
// pointer, align, call the Rust bring-up. `.weak` so a host libc's strong
// `_start` wins in hosted links of the same staticlib.
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".weak _start",
    "_start:",
    "xor ebp, ebp",
    "mov rdi, rsp",
    "and rsp, -16",
    "call __steelc_start_main",
    "ud2",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".weak _start",
    "_start:",
    "mov x29, xzr",
    "mov x30, xzr",
    "mov x0, sp",
    "bl __steelc_start_main",
    "brk #0x1",
);

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    ".weak _start",
    "_start:",
    "li fp, 0",
    "li ra, 0",
    "mv a0, sp",
    "andi sp, sp, -16",
    "call __steelc_start_main",
    "unimp",
);

/// Stack-protector guard for arches/compilers that use the global symbol
/// (aarch64/riscv64; x86_64 reads the TCB canary at %fs:0x28 instead).
/// Written once during bring-up, before any protected frame returns.
#[unsafe(no_mangle)]
static mut __stack_chk_guard: usize = 0;

/// A smashed stack is a process-fatal event; no unwinding, no recovery.
#[unsafe(no_mangle)]
extern "C" fn __stack_chk_fail() -> ! {
    sys::trap()
}

struct MainTcb(UnsafeCell<MaybeUninit<Tcb>>);
// SAFETY: written once during single-threaded bring-up, then owned by the
// main thread.
unsafe impl Sync for MainTcb {}
static MAIN_TCB: MainTcb = MainTcb(UnsafeCell::new(MaybeUninit::uninit()));

unsafe extern "C" {
    fn main(argc: i32, argv: *const *const u8, envp: *const *const u8) -> i32;
    static __init_array_start: u8;
    static __init_array_end: u8;
}

fn run_init_arrays() {
    let (start, end) = (
        &raw const __init_array_start as *const extern "C" fn(),
        &raw const __init_array_end as *const extern "C" fn(),
    );
    if start.is_null() || end <= start {
        return;
    }
    // SAFETY: the linker script guarantees an array of function pointers.
    let n = unsafe { end.offset_from(start) } as usize;
    for i in 0..n {
        // SAFETY: in-bounds entry of that array.
        unsafe { (*start.add(i))() };
    }
}

/// Rust bring-up: SysV entry stack in, never returns. Order is
/// load-bearing (docs/rt-design.md).
///
/// # Safety
/// Called exactly once, by `_start`, with the kernel's entry stack
/// pointer.
#[unsafe(no_mangle)]
unsafe extern "C" fn __steelc_start_main(sp: *const usize) -> ! {
    // Step 3: argc/argv/envp/auxv from the entry stack.
    // SAFETY: the kernel guarantees this layout at process entry.
    let (argc, argv, envp) = unsafe {
        let argc = *sp;
        let argv = sp.add(1) as *const *const u8;
        (argc, argv, argv.add(argc + 1))
    };
    // SAFETY: envp is NULL-terminated; auxv pairs follow.
    unsafe {
        let mut e = envp;
        while !(*e).is_null() {
            e = e.add(1);
        }
        auxv::init_from_pairs(e.add(1) as *const usize);
    }

    // Step 4: main-thread TCB, thread pointer, errno live from here.
    let tcb = MAIN_TCB.0.get() as *mut Tcb;
    // SAFETY: static storage, single-threaded, written once.
    unsafe {
        core::ptr::write_bytes(tcb.cast::<u8>(), 0, size_of::<Tcb>());
        Tcb::init(tcb); // self pointer + canary from getrandom (step 5)
        (*tcb)
            .tid
            .store(sys::gettid(), core::sync::atomic::Ordering::Relaxed);
        sys::arch::set_thread_ptr(tcb as usize);
        // Best-effort rseq for the main thread (step: rt-design, threads).
        sys::rseq_register((*tcb).rseq.0.as_mut_ptr(), 32);
    }

    // Step 5: the global ssp guard shares the TCB canary's entropy draw.
    // SAFETY: single-threaded bring-up; no protected frame has run yet.
    unsafe { __stack_chk_guard = (*tcb).canary };

    // Step 6: hwcaps for dispatch (the RELRO seal joins with the simdstr
    // dispatch table, TODO phase 2 simdstr).
    let _ = hwcaps::get();

    // Step 7: init arrays, main, exit path.
    run_init_arrays();
    // SAFETY: the C program defines main; this is its contract.
    let code = unsafe { main(argc as i32, argv, envp) };
    crate::exit::exit_process(code)
}
