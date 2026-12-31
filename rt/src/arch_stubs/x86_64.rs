//! x86_64 thread asm: clone3/clone entry stubs and `__unmapself`. These are
//! naked because the child materializes on a fresh stack — no Rust frame
//! exists there, so the jump into Rust must be hand-made (docs/rt-design).

/// clone3(2) + child entry. In the parent: returns tid or -errno. In the
/// child: clears the frame pointer and calls `f(arg)` on the new stack;
/// `f` never returns.
///
/// # Safety
/// `args` must be a valid `Clone3Args` whose stack/tls fields the caller
/// owns; `f` must not return.
#[unsafe(naked)]
pub unsafe extern "C" fn clone3(
    args: *const u8,
    size: usize,
    f: extern "C" fn(usize) -> !,
    arg: usize,
) -> isize {
    core::arch::naked_asm!(
        "mov r8, rdx", // f: rdx is clobbered by syscall-adjacent moves
        "mov r9, rcx", // arg
        "mov eax, 435",
        "syscall",
        "test rax, rax",
        "jnz 2f",
        "xor ebp, ebp",
        "mov rdi, r9",
        "call r8",
        "ud2",
        "2:",
        "ret",
    )
}

/// Legacy clone(2) fallback (qemu-user and pre-5.3 kernels lack clone3).
/// Same contract as `clone3`; argument order is this arch's syscall order.
///
/// # Safety
/// `stack_top` must be the writable top of a fresh stack (16 bytes are
/// consumed for `f`/`arg`); `f` must not return.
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
        // SysV in: rdi flags, rsi stack, rdx ptid, rcx ctid, r8 tls, r9 f,
        // [rsp+8] arg. Kernel wants: rdi, rsi, rdx, r10 ctid, r8 tls.
        "mov r10, rcx",
        "sub rsi, 16",
        "mov qword ptr [rsi], r9",
        "mov rax, qword ptr [rsp + 8]",
        "mov qword ptr [rsi + 8], rax",
        "mov eax, 56",
        "syscall",
        "test rax, rax",
        "jnz 2f",
        "xor ebp, ebp",
        "pop rax",
        "pop rdi",
        "call rax",
        "ud2",
        "2:",
        "ret",
    )
}

/// munmap this thread's own mapping, then exit(0) — without ever touching
/// the stack after the munmap. Detached-thread exit path.
///
/// # Safety
/// The caller's entire stack lies inside `base..base+len`; nothing of this
/// thread may run afterwards.
#[unsafe(naked)]
pub unsafe extern "C" fn unmapself(base: usize, len: usize) -> ! {
    core::arch::naked_asm!(
        "mov eax, 11", // munmap
        "syscall",
        "xor edi, edi",
        "mov eax, 60", // exit
        "syscall",
        "ud2",
    )
}
