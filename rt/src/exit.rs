//! Process exit (docs/rt-design.md bring-up step 7): atexit handlers in
//! LIFO order, then the ELF fini arrays in reverse, then exit_group(2).
//! The atexit table is fixed-capacity and lock-free (no allocation on the
//! exit path); musl's is dynamic — revisit if real software exhausts 64
//! slots (musl guarantees 32).

use core::sync::atomic::{AtomicUsize, Ordering};
use steelc_sys as sys;

const ATEXIT_CAP: usize = 64;
static ATEXIT_LEN: AtomicUsize = AtomicUsize::new(0);
static ATEXIT: [AtomicUsize; ATEXIT_CAP] = [const { AtomicUsize::new(0) }; ATEXIT_CAP];

/// Register `f` to run at normal process exit, LIFO. Returns false when
/// the table is full (the C wrapper translates that to a nonzero return).
pub fn atexit(f: extern "C" fn()) -> bool {
    let i = ATEXIT_LEN.fetch_add(1, Ordering::AcqRel);
    if i >= ATEXIT_CAP {
        ATEXIT_LEN.fetch_sub(1, Ordering::AcqRel);
        return false;
    }
    ATEXIT[i].store(f as usize, Ordering::Release);
    true
}

/// The fini side of the ELF init/fini arrays. The symbols are weak so a
/// link without such sections resolves them to 0 (both weak-undefined),
/// and the walk skips.
fn run_fini_arrays() {
    unsafe extern "C" {
        static __fini_array_start: u8;
        static __fini_array_end: u8;
    }
    let (start, end) = (
        &raw const __fini_array_start as *const extern "C" fn(),
        &raw const __fini_array_end as *const extern "C" fn(),
    );
    if start.is_null() || end <= start {
        return;
    }
    // Reverse of registration/init order, per the ELF spec.
    // SAFETY: the linker script guarantees an array of function pointers.
    let n = unsafe { end.offset_from(start) } as usize;
    for i in (0..n).rev() {
        // SAFETY: in-bounds entry of that array.
        unsafe { (*start.add(i))() };
    }
}

/// C `exit`: atexit handlers (LIFO; handlers registered DURING exit run
/// too, musl behavior), fini arrays, stdio flush, exit_group. Never
/// returns.
pub fn exit_process(code: i32) -> ! {
    loop {
        let n = ATEXIT_LEN.load(Ordering::Acquire).min(ATEXIT_CAP);
        if n == 0 {
            break;
        }
        ATEXIT_LEN.store(n - 1, Ordering::Release);
        let f = ATEXIT[n - 1].swap(0, Ordering::AcqRel);
        if f != 0 {
            // SAFETY: only `atexit` stores here, always a valid handler.
            unsafe { core::mem::transmute::<usize, extern "C" fn()>(f)() };
        }
    }
    run_fini_arrays();
    // musl order: streams flush last, after atexit and fini.
    let fl = STDIO_FLUSH.load(Ordering::Acquire);
    if fl != 0 {
        // SAFETY: only set_stdio_flush stores here, with a fn pointer.
        unsafe { core::mem::transmute::<usize, fn()>(fl)() };
    }
    sys::exit_group(code)
}

static STDIO_FLUSH: AtomicUsize = AtomicUsize::new(0);

/// Register the stdio flush-all hook, run last in exit_process (musl
/// order: after atexit handlers and fini arrays).
pub fn set_stdio_flush(f: fn()) {
    STDIO_FLUSH.store(f as usize, Ordering::Release);
}
