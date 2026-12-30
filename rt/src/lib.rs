//! Runtime: `_start`, auxv parsing, TLS setup following the musl layout,
//! clone-based thread start, setjmp/longjmp (asm, with pointer mangling).
//! Also provides crt1.o/crti.o/crtn.o/Scrt1.o (see rt/asm).
#![no_std]

/// Hwcap detection at process start; fills the simdstr dispatch tables
/// BEFORE the RELRO seal, read-only afterwards.
pub fn init_hwcaps() {
    // TODO phase 2: AT_HWCAP/AT_HWCAP2 via auxv, cpuid on x86, hwprobe on riscv.
}
