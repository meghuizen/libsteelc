//! Process bring-up (`_start` → `main`), docs/rt-design.md steps 1–7.
//! Only compiled with the `boot` feature (the freestanding dist build):
//! hosted test binaries get `_start` from their host libc — ours is a WEAK
//! symbol precisely so both worlds link.
//!
//! Handles static non-PIE and static-PIE: `_start` hands over the
//! PC-relative addresses of `_DYNAMIC` (weak, 0 when absent) and
//! `__ehdr_start`, and bring-up applies the R_*_RELATIVE relocations
//! before anything touches a pointer-carrying global. After bring-up the
//! PT_GNU_RELRO segment is re-protected read-only and sealed (mseal,
//! best-effort). AT_SECURE is the gate where environment-derived knobs
//! must be ignored — none exist by design (SECURITY.md), so the gate is
//! a checkpoint, not a branch. TODO phase D: dlstart handoff for the
//! dynamic linker.

use crate::tcb::Tcb;
use crate::{auxv, hwcaps};
use core::cell::UnsafeCell;
use core::mem::MaybeUninit;
use steelc_sys as sys;

// Step 1 (per arch): capture the SysV entry stack pointer, clear the frame
// pointer, align, call the Rust bring-up. `.weak` so a host libc's strong
// `_start` wins in hosted links of the same staticlib.
// The second and third arguments are PC-relative (no relocation needed to
// compute them): `_DYNAMIC` is weak, so a static non-PIE link resolves it
// to 0 and bring-up skips self-relocation; `__ehdr_start` is the image
// base, which for a PIE equals the load bias (its link-time vaddr is 0).
#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    ".weak _DYNAMIC",
    ".hidden _DYNAMIC",
    ".weak _start",
    "_start:",
    "xor ebp, ebp",
    "mov rdi, rsp",
    "lea rsi, [rip + _DYNAMIC]",
    "lea rdx, [rip + __ehdr_start]",
    "and rsp, -16",
    "call __steelc_start_main",
    "ud2",
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    ".weak _DYNAMIC",
    ".hidden _DYNAMIC",
    ".weak _start",
    "_start:",
    "mov x29, xzr",
    "mov x30, xzr",
    "mov x0, sp",
    "adrp x1, _DYNAMIC",
    "add x1, x1, :lo12:_DYNAMIC",
    "adrp x2, __ehdr_start",
    "add x2, x2, :lo12:__ehdr_start",
    "bl __steelc_start_main",
    "brk #0x1",
);

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    ".weak _DYNAMIC",
    ".hidden _DYNAMIC",
    ".weak _start",
    "_start:",
    "li fp, 0",
    "li ra, 0",
    "mv a0, sp",
    "lla a1, _DYNAMIC",
    "lla a2, __ehdr_start",
    "andi sp, sp, -16",
    "call __steelc_start_main",
    "unimp",
);

#[cfg(target_arch = "x86_64")]
const R_RELATIVE: i64 = 8; // R_X86_64_RELATIVE
#[cfg(target_arch = "aarch64")]
const R_RELATIVE: i64 = 1027; // R_AARCH64_RELATIVE
#[cfg(target_arch = "riscv64")]
const R_RELATIVE: i64 = 3; // R_RISCV_RELATIVE

/// Apply R_*_RELATIVE relocations for a static-PIE image. Runs before
/// anything else: it must not touch any global itself (parameters only),
/// because globals holding pointers are exactly what it fixes up.
unsafe fn relocate_self(dynv: *const [i64; 2], bias: usize) {
    if dynv.is_null() || bias == 0 {
        return; // non-PIE (no _DYNAMIC) or loaded at link address
    }
    let (mut rela, mut relasz) = (0usize, 0usize);
    // SAFETY: _DYNAMIC is a DT_NULL-terminated pair array (ELF contract).
    unsafe {
        let mut d = dynv;
        while (*d)[0] != 0 {
            match (*d)[0] {
                7 => rela = bias + (*d)[1] as usize, // DT_RELA
                8 => relasz = (*d)[1] as usize,      // DT_RELASZ
                _ => {}
            }
            d = d.add(1);
        }
        if rela == 0 {
            return;
        }
        let mut p = rela as *const [usize; 3]; // r_offset, r_info, r_addend
        let end = (rela + relasz) as *const [usize; 3];
        while p < end {
            if (*p)[1] as i64 == R_RELATIVE {
                *((bias + (*p)[0]) as *mut usize) = bias + (*p)[2];
            }
            p = p.add(1);
        }
    }
}

/// Re-protect PT_GNU_RELRO read-only and seal it. The loader (the kernel,
/// for a static binary) maps it writable so relocation can run; once
/// bring-up is done nothing may write there again.
fn seal_relro() {
    const PT_GNU_RELRO: u32 = 0x6474_e552;
    const PT_PHDR: u32 = 6;
    let a = auxv::get();
    if a.phdr == 0 || a.phent < 56 {
        return;
    }
    let page = a.page_size;
    let mut bias = 0usize;
    // First pass: load bias from PT_PHDR (runtime phdr addr - link vaddr).
    for i in 0..a.phnum {
        // SAFETY: AT_PHDR/AT_PHENT/AT_PHNUM describe our own image.
        let ph = unsafe { &*((a.phdr + i * a.phent) as *const [usize; 7]) };
        if ph[0] as u32 == PT_PHDR {
            bias = a.phdr.wrapping_sub(ph[2]);
        }
    }
    for i in 0..a.phnum {
        // SAFETY: as above.
        let ph = unsafe { &*((a.phdr + i * a.phent) as *const [usize; 7]) };
        if ph[0] as u32 == PT_GNU_RELRO {
            let (vaddr, memsz) = (bias.wrapping_add(ph[2]), ph[5]);
            let start = vaddr & !(page - 1);
            let len = (vaddr + memsz - start).next_multiple_of(page);
            // SAFETY: shrinking permissions on our own RELRO segment.
            unsafe {
                sys::mprotect(start as *mut u8, len, sys::mman::PROT_READ);
            }
            // SAFETY: sealing our own RELRO; nothing remaps it later.
            unsafe { sys::mseal(start as *mut u8, len) }; // best-effort
        }
    }
}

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

/// The kernel-provided envp, published before the init arrays run so
/// the C environ symbol can be pointed at it (cabi's take-charge layer).
static STARTUP_ENVP: core::sync::atomic::AtomicPtr<*const u8> =
    core::sync::atomic::AtomicPtr::new(core::ptr::null_mut());

/// envp as captured at process entry (null before boot / when hosted).
pub fn startup_envp() -> *const *const u8 {
    STARTUP_ENVP.load(core::sync::atomic::Ordering::Acquire) as *const *const u8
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
unsafe extern "C" fn __steelc_start_main(
    sp: *const usize,
    dynv: *const [i64; 2],
    base: usize,
) -> ! {
    // Step 2: static-PIE self-relocation, before any pointer-carrying
    // global is read. For a PIE the link-time image base is 0, so the
    // runtime address of __ehdr_start IS the load bias.
    // SAFETY: dynv/base come from _start, PC-relative.
    unsafe { relocate_self(dynv, if dynv.is_null() { 0 } else { base }) };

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

    // Step 6: hwcaps for dispatch — fill simdstr's function-pointer table
    // (CPUID AVX2 + OS ymm state via xgetbv) — then lock the image down:
    // RELRO (which holds that table) becomes read-only and sealed now
    // that relocation and bring-up writes are done. AT_SECURE checkpoint:
    // a secure (setuid-ish) process must ignore environment-derived
    // tuning — hwcaps dispatch is hardware-derived, not environment-
    // derived, so it stays; any future env knob must consult
    // rt::secure() here.
    steelc_simdstr::dispatch::init(hwcaps::get().avx2);
    seal_relro();

    // Step 7: publish envp (environ setup runs from the init array),
    // then init arrays, main, exit path.
    STARTUP_ENVP.store(envp as *mut _, core::sync::atomic::Ordering::Release);
    run_init_arrays();
    // SAFETY: the C program defines main; this is its contract.
    let code = unsafe { main(argc as i32, argv, envp) };
    crate::exit::exit_process(code)
}
