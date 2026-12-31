//! Fuzz the vDSO ELF symbol-table parser (rt::vdso::lookup): on
//! arbitrary bytes it must never panic, never read outside the given
//! window (every load is bounds- and overflow-checked) and only ever
//! return addresses derived from the window's own contents.

#![no_main]

use libfuzzer_sys::fuzz_target;
use steelc_rt::vdso;

fuzz_target!(|data: &[u8]| {
    if data.len() > 64 * 1024 {
        return;
    }
    let base = data.as_ptr() as usize;
    for name in [
        b"__vdso_getrandom".as_slice(),
        b"__kernel_getrandom",
        b"__vdso_clock_gettime",
        b"",
        b"\xff\xfe",
    ] {
        // SAFETY: the whole window [base, base+len) is readable (it is
        // `data`), which satisfies lookup's contract for any content.
        let _ = unsafe { vdso::lookup(base, data.len(), name) };
    }
});
