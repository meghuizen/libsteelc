//! aarch64 thread asm: clone3/clone entry stubs and `__unmapself`
//! (docs/rt-design.md). See x86_64.rs for the contract.

/// clone3(2) + child entry; parent gets tid or -errno, child runs `f(arg)`.
///
/// # Safety
/// See x86_64 `clone3`.
#[unsafe(naked)]
pub unsafe extern "C" fn clone3(
    args: *const u8,
    size: usize,
    f: extern "C" fn(usize) -> !,
    arg: usize,
) -> isize {
    core::arch::naked_asm!(
        "mov x9, x2",  // f
        "mov x10, x3", // arg
        "mov x8, #435",
        "svc #0",
        "cbnz x0, 2f",
        "mov x29, xzr",
        "mov x0, x10",
        "blr x9",
        "brk #0x1",
        "2:",
        "ret",
    )
}

/// Legacy clone(2) fallback. Kernel arg order here: flags, stack, ptid,
/// tls, ctid — the stub swaps from the uniform (…, ptid, ctid, tls, …)
/// Rust-visible signature.
///
/// # Safety
/// See x86_64 `clone_legacy`.
#[unsafe(naked)]
pub unsafe extern "C" fn clone_legacy(
    flags: usize,
    stack_top: usize,
    ptid: usize,
    ctid: usize,
    tls: usize,
    f: extern "C" fn(usize) -> !,
    arg: usize,
) -> isize {
    core::arch::naked_asm!(
        "stp x5, x6, [x1, #-16]!",
        "mov x7, x3", // ctid
        "mov x3, x4", // tls into kernel arg3
        "mov x4, x7", // ctid into kernel arg4
        "mov x8, #220",
        "svc #0",
        "cbnz x0, 2f",
        "mov x29, xzr",
        "ldp x1, x0, [sp], #16",
        "blr x1",
        "brk #0x1",
        "2:",
        "ret",
    )
}

/// munmap own mapping then exit(0), stackless tail. Detached-thread exit.
///
/// # Safety
/// See x86_64 `unmapself`.
#[unsafe(naked)]
pub unsafe extern "C" fn unmapself(base: usize, len: usize) -> ! {
    core::arch::naked_asm!(
        "mov x8, #215", // munmap
        "svc #0",
        "mov x0, #0",
        "mov x8, #93", // exit
        "svc #0",
        "brk #0x1",
    )
}
