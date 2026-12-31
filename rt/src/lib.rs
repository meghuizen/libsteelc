//! Runtime: process and thread bring-up (docs/rt-design.md). Phase A: auxv,
//! hwcaps, the TCB layout and errno. Phase B: thread create/join/exit
//! (clone3 + legacy fallback, CHILD_CLEARTID join, `__unmapself` for
//! detached) and fork with allocator quiescence. Phase C (TODO): `_start`,
//! static-PIE self-reloc, init arrays, the pthread ABI surface, crt objects
//! (rt/asm), and the main thread's own TCB — until then the host libc owns
//! process start and the main thread's TP.
#![no_std]

pub mod arch_stubs {
    //! Per-arch naked thread asm (clone entry, `__unmapself`).
    #[cfg(target_arch = "aarch64")]
    mod aarch64;
    #[cfg(target_arch = "aarch64")]
    pub use aarch64::*;

    #[cfg(target_arch = "riscv64")]
    mod riscv64;
    #[cfg(target_arch = "riscv64")]
    pub use riscv64::*;

    #[cfg(target_arch = "x86_64")]
    mod x86_64;
    #[cfg(target_arch = "x86_64")]
    pub use x86_64::*;
}
use arch_stubs as arch;

pub mod auxv;
#[cfg(feature = "boot")]
pub mod boot;
pub mod errno;
pub mod exit;
pub mod fork;
pub mod hwcaps;
pub mod process;
pub mod random;
pub mod tcb;
pub mod thread;
pub mod vdso;

pub use fork::fork;
pub use thread::{spawn, Thread};

/// AT_SECURE: true for setuid-ish execution; the gate for any future
/// environment-derived knob (none exist by design, SECURITY.md).
pub fn secure() -> bool {
    auxv::get().secure
}

/// Hwcap detection; fills the simdstr dispatch tables BEFORE the RELRO
/// seal, read-only afterwards (TODO phase 2 simdstr: the dispatch table
/// itself — hwcaps::get() is the source it will consume).
pub fn init_hwcaps() -> hwcaps::Hwcaps {
    hwcaps::get()
}
