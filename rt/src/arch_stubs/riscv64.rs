//! riscv64 thread asm: clone3/clone entry stubs and `__unmapself`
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
        "mv t0, a2", // f
        "mv t1, a3", // arg
        "li a7, 435",
        "ecall",
        "bnez a0, 2f",
        "li s0, 0",
        "mv a0, t1",
        "jalr t0",
        "unimp",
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
        "addi a1, a1, -16",
        "sd a5, 0(a1)",
        "sd a6, 8(a1)",
        "mv t0, a3", // ctid
        "mv a3, a4", // tls into kernel arg3
        "mv a4, t0", // ctid into kernel arg4
        "li a7, 220",
        "ecall",
        "bnez a0, 2f",
        "li s0, 0",
        "ld t0, 0(sp)",
        "ld a0, 8(sp)",
        "jalr t0",
        "unimp",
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
        "li a7, 215", // munmap
        "ecall",
        "li a0, 0",
        "li a7, 93", // exit
        "ecall",
        "unimp",
    )
}
