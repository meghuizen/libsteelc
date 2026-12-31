//! setjmp/longjmp: pure per-arch asm, ported from musl (MIT).
//!
//! Only built take-charge: hosted builds use the host libc's setjmp.
//! `siglongjmp` is an alias of `longjmp` and `_setjmp`/`_longjmp` of
//! the plain ones, as in musl (no signal-mask save without sigsetjmp;
//! TODO phase 2: sigsetjmp/__sigsetjmp_tail).

#![cfg(feature = "take-charge")]

#[cfg(target_arch = "x86_64")]
core::arch::global_asm!(
    r#"
.globl setjmp
.globl _setjmp
.hidden __steelc_setjmp_impl
.type setjmp,@function
.type _setjmp,@function
setjmp:
_setjmp:
__steelc_setjmp_impl:
    mov %rbx, (%rdi)
    mov %rbp, 8(%rdi)
    mov %r12, 16(%rdi)
    mov %r13, 24(%rdi)
    mov %r14, 32(%rdi)
    mov %r15, 40(%rdi)
    lea 8(%rsp), %rdx
    mov %rdx, 48(%rdi)
    mov (%rsp), %rdx
    mov %rdx, 56(%rdi)
    xor %eax, %eax
    ret

.globl longjmp
.globl _longjmp
.globl siglongjmp
.type longjmp,@function
.type _longjmp,@function
.type siglongjmp,@function
longjmp:
_longjmp:
siglongjmp:
    xor %eax, %eax
    cmp $1, %esi
    adc %esi, %eax
    mov (%rdi), %rbx
    mov 8(%rdi), %rbp
    mov 16(%rdi), %r12
    mov 24(%rdi), %r13
    mov 32(%rdi), %r14
    mov 40(%rdi), %r15
    mov 48(%rdi), %rsp
    jmp *56(%rdi)
"#,
    options(att_syntax)
);

#[cfg(target_arch = "aarch64")]
core::arch::global_asm!(
    r#"
.globl setjmp
.globl _setjmp
.type setjmp,%function
.type _setjmp,%function
setjmp:
_setjmp:
    stp x19, x20, [x0]
    stp x21, x22, [x0, #16]
    stp x23, x24, [x0, #32]
    stp x25, x26, [x0, #48]
    stp x27, x28, [x0, #64]
    stp x29, x30, [x0, #80]
    mov x2, sp
    str x2, [x0, #104]
    stp d8, d9, [x0, #112]
    stp d10, d11, [x0, #128]
    stp d12, d13, [x0, #144]
    stp d14, d15, [x0, #160]
    mov x0, #0
    ret

.globl longjmp
.globl _longjmp
.globl siglongjmp
.type longjmp,%function
.type _longjmp,%function
.type siglongjmp,%function
longjmp:
_longjmp:
siglongjmp:
    ldp x19, x20, [x0]
    ldp x21, x22, [x0, #16]
    ldp x23, x24, [x0, #32]
    ldp x25, x26, [x0, #48]
    ldp x27, x28, [x0, #64]
    ldp x29, x30, [x0, #80]
    ldr x2, [x0, #104]
    mov sp, x2
    ldp d8, d9, [x0, #112]
    ldp d10, d11, [x0, #128]
    ldp d12, d13, [x0, #144]
    ldp d14, d15, [x0, #160]
    cmp w1, 0
    csinc w0, w1, wzr, ne
    br x30
"#
);

#[cfg(target_arch = "riscv64")]
core::arch::global_asm!(
    r#"
.globl setjmp
.globl _setjmp
.type setjmp,@function
.type _setjmp,@function
setjmp:
_setjmp:
    sd s0, 0(a0)
    sd s1, 8(a0)
    sd s2, 16(a0)
    sd s3, 24(a0)
    sd s4, 32(a0)
    sd s5, 40(a0)
    sd s6, 48(a0)
    sd s7, 56(a0)
    sd s8, 64(a0)
    sd s9, 72(a0)
    sd s10, 80(a0)
    sd s11, 88(a0)
    sd sp, 96(a0)
    sd ra, 104(a0)
    fsd fs0, 112(a0)
    fsd fs1, 120(a0)
    fsd fs2, 128(a0)
    fsd fs3, 136(a0)
    fsd fs4, 144(a0)
    fsd fs5, 152(a0)
    fsd fs6, 160(a0)
    fsd fs7, 168(a0)
    fsd fs8, 176(a0)
    fsd fs9, 184(a0)
    fsd fs10, 192(a0)
    fsd fs11, 200(a0)
    li a0, 0
    ret

.globl longjmp
.globl _longjmp
.globl siglongjmp
.type longjmp,@function
.type _longjmp,@function
.type siglongjmp,@function
longjmp:
_longjmp:
siglongjmp:
    ld s0, 0(a0)
    ld s1, 8(a0)
    ld s2, 16(a0)
    ld s3, 24(a0)
    ld s4, 32(a0)
    ld s5, 40(a0)
    ld s6, 48(a0)
    ld s7, 56(a0)
    ld s8, 64(a0)
    ld s9, 72(a0)
    ld s10, 80(a0)
    ld s11, 88(a0)
    ld sp, 96(a0)
    ld ra, 104(a0)
    fld fs0, 112(a0)
    fld fs1, 120(a0)
    fld fs2, 128(a0)
    fld fs3, 136(a0)
    fld fs4, 144(a0)
    fld fs5, 152(a0)
    fld fs6, 160(a0)
    fld fs7, 168(a0)
    fld fs8, 176(a0)
    fld fs9, 184(a0)
    fld fs10, 192(a0)
    fld fs11, 200(a0)
    seqz a0, a1
    add a0, a0, a1
    ret
"#
);
