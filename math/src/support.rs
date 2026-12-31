//! Helpers ported from musl's `src/internal/libm.h` and the
//! `__math_*.c` error-return files.
//!
//! musl never sets errno in libm (its `math_errhandling` is
//! `MATH_ERREXCEPT` only), so neither do we. The hardware exception
//! FLAGS are still raised by really executing the offending arithmetic
//! at runtime: the volatile barriers below stop constant folding, the
//! same job musl's `fp_barrier`/`FORCE_EVAL` volatiles do. Reading the
//! flags back (fenv.h) is TODO phase 2.
//!
//! `eval_as_double`/`eval_as_float` from musl are identities on every
//! supported target (`FLT_EVAL_METHOD == 0`, no x87 excess precision)
//! and are dropped rather than ported.

#![allow(dead_code)] // each helper lands with the family that uses it

/// Single-rounding x*y + z, the `__builtin_fma` behind musl's
/// `__FP_FAST_FMA` paths. musl's aarch64/riscv64 builds define
/// __FP_FAST_FMA (one instruction) and take those paths in
/// log/log2/pow; baseline x86_64 does not. The frozen-ABI rule means
/// we mirror that per-arch choice bit-for-bit, so this helper exists
/// exactly on the arches where musl's #if is live.
#[cfg(target_arch = "aarch64")]
#[inline]
pub fn fma_fast(x: f64, y: f64, z: f64) -> f64 {
    let o: f64;
    // SAFETY: register-only instruction, no memory or flags contract.
    unsafe {
        core::arch::asm!(
            "fmadd {o:d}, {x:d}, {y:d}, {z:d}",
            o = lateout(vreg) o, x = in(vreg) x, y = in(vreg) y, z = in(vreg) z,
            options(pure, nomem, nostack)
        );
    }
    o
}

/// See the aarch64 `fma_fast` (riscv64 D extension form).
#[cfg(target_arch = "riscv64")]
#[inline]
pub fn fma_fast(x: f64, y: f64, z: f64) -> f64 {
    let o: f64;
    // SAFETY: register-only instruction (D extension), no memory.
    unsafe {
        core::arch::asm!(
            "fmadd.d {o}, {x}, {y}, {z}",
            o = lateout(freg) o, x = in(freg) x, y = in(freg) y, z = in(freg) z,
            options(pure, nomem, nostack)
        );
    }
    o
}

/// musl `fp_barrier`: returns its input while blocking value-based
/// optimization, as if it had a side effect.
#[inline]
pub fn fp_barrier(x: f64) -> f64 {
    // SAFETY: volatile read of a plain initialized local.
    unsafe { core::ptr::read_volatile(&x) }
}

/// musl `fp_barrierf` (float variant of [`fp_barrier`]).
#[inline]
pub fn fp_barrierf(x: f32) -> f32 {
    // SAFETY: volatile read of a plain initialized local.
    unsafe { core::ptr::read_volatile(&x) }
}

/// musl `FORCE_EVAL`/`fp_force_eval`: evaluate a double expression for
/// its fenv side effects only (the caller computes `x` with barriered
/// operands where folding would otherwise remove the operation).
#[inline]
pub fn force_eval(x: f64) {
    let mut y = core::mem::MaybeUninit::uninit();
    // SAFETY: volatile store to a local; the value is never read.
    unsafe { core::ptr::write_volatile(y.as_mut_ptr(), x) }
    let _ = y;
}

/// musl `FORCE_EVAL`/`fp_force_evalf` (float variant of [`force_eval`]).
#[inline]
pub fn force_evalf(x: f32) {
    let mut y = core::mem::MaybeUninit::uninit();
    // SAFETY: volatile store to a local; the value is never read.
    unsafe { core::ptr::write_volatile(y.as_mut_ptr(), x) }
    let _ = y;
}

/// musl `__math_xflow`: ±`y*y`, overflowing or underflowing per `y`.
#[inline]
pub fn math_xflow(sign: u32, y: f64) -> f64 {
    fp_barrier(if sign != 0 { -y } else { y }) * y
}

/// musl `__math_oflow`: overflow to ±inf with the overflow+inexact flags.
#[inline]
pub fn math_oflow(sign: u32) -> f64 {
    // 0x1p769 (musl's constant: squares to overflow).
    math_xflow(sign, f64::from_bits((0x3ff + 769) << 52))
}

/// musl `__math_uflow`: underflow to ±0 with the underflow+inexact flags.
#[inline]
pub fn math_uflow(sign: u32) -> f64 {
    // 0x1p-767 (musl's constant: squares to underflow).
    math_xflow(sign, f64::from_bits((0x3ffu64 - 767) << 52))
}

/// musl `__math_invalid`: NaN with the invalid flag, via a real 0/0.
#[inline]
#[allow(clippy::eq_op)] // deliberate: 0/0 must execute to raise FE_INVALID
pub fn math_invalid(x: f64) -> f64 {
    let d = x - x;
    fp_barrier(d) / d
}

/// musl `__math_divzero`: ±inf with the divide-by-zero flag.
#[inline]
pub fn math_divzero(sign: u32) -> f64 {
    fp_barrier(if sign != 0 { -1.0 } else { 1.0 }) / 0.0
}

/// musl `__math_xflowf` (float variant of [`math_xflow`]).
#[inline]
pub fn math_xflowf(sign: u32, y: f32) -> f32 {
    fp_barrierf(if sign != 0 { -y } else { y }) * y
}

/// musl `__math_oflowf` (float variant of [`math_oflow`]).
#[inline]
pub fn math_oflowf(sign: u32) -> f32 {
    // 0x1p97f.
    math_xflowf(sign, f32::from_bits((0x7f + 97) << 23))
}

/// musl `__math_uflowf` (float variant of [`math_uflow`]).
#[inline]
pub fn math_uflowf(sign: u32) -> f32 {
    // 0x1p-95f.
    math_xflowf(sign, f32::from_bits((0x7fu32 - 95) << 23))
}

/// musl `__math_invalidf` (float variant of [`math_invalid`]).
#[inline]
#[allow(clippy::eq_op)] // deliberate: 0/0 must execute to raise FE_INVALID
pub fn math_invalidf(x: f32) -> f32 {
    let d = x - x;
    fp_barrierf(d) / d
}

/// musl `__math_divzerof` (float variant of [`math_divzero`]).
#[inline]
pub fn math_divzerof(sign: u32) -> f32 {
    fp_barrierf(if sign != 0 { -1.0 } else { 1.0 }) / 0.0
}
