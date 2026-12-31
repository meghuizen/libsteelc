//! Double-precision log2(x) function: port of musl src/math/log2.c
//! (Copyright (c) 2018, Arm Limited. SPDX-License-Identifier: MIT),
//! WANT_ROUNDING = 1. Data in [`crate::log2_data`].
//!
//! Both sides of musl's `__FP_FAST_FMA` split are ported and chosen
//! per arch exactly as musl's preprocessor does: the compiler defines
//! that macro on aarch64 and riscv64, so real musl takes the fma path
//! there (bit-exactness requires following it; see
//! `support::fma_fast`), while x86_64-baseline musl takes the non-fma
//! path.

#[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
use crate::log2_data::TAB2;
use crate::log2_data::{INVLN2HI, INVLN2LO, LOG2_TABLE_BITS, POLY, POLY1, TAB};
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use crate::support::fma_fast;
use crate::support::{math_divzero, math_invalid};

const N: u64 = 1 << LOG2_TABLE_BITS;
const OFF: u64 = 0x3fe6000000000000;

/// log2(3): the base-2 logarithm of x. Port of musl src/math/log2.c.
#[allow(clippy::many_single_char_names)] // ported musl code keeps musl's names
pub fn log2(x: f64) -> f64 {
    // B = __log2_data.poly1, A = __log2_data.poly.
    let b = &POLY1;
    let a = &POLY;

    let mut ix = x.to_bits();
    /* Top 16 bits of a double.  */
    let top = (ix >> 48) as u32;
    const LO: u64 = 0x3feea4af00000000; // asuint64(1.0 - 0x1.5b51p-5)
    const HI: u64 = 0x3ff0b55900000000; // asuint64(1.0 + 0x1.6ab2p-5)
    if ix.wrapping_sub(LO) < HI - LO {
        /* Handle close to 1.0 inputs separately.  */
        /* Fix sign of zero with downward rounding when x==1 (WANT_ROUNDING).  */
        if ix == 1.0f64.to_bits() {
            return 0.0;
        }
        let r = x - 1.0;
        #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
        let (hi, mut lo) = {
            /* musl __FP_FAST_FMA path.  */
            let hi = r * INVLN2HI;
            let lo = r * INVLN2LO + fma_fast(r, INVLN2HI, -hi);
            (hi, lo)
        };
        #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
        let (hi, mut lo) = {
            let rhi = f64::from_bits(r.to_bits() & (u64::MAX << 32));
            let rlo = r - rhi;
            let hi = rhi * INVLN2HI;
            let lo = rlo * INVLN2HI + r * INVLN2LO;
            (hi, lo)
        };
        let r2 = r * r; /* rounding error: 0x1p-62.  */
        let r4 = r2 * r2;
        /* Worst-case error is less than 0.54 ULP (0.55 ULP without fma).  */
        let p = r2 * (b[0] + r * b[1]);
        let mut y = hi + p;
        lo += hi - y + p;
        lo += r4
            * (b[2]
                + r * b[3]
                + r2 * (b[4] + r * b[5])
                + r4 * (b[6] + r * b[7] + r2 * (b[8] + r * b[9])));
        y += lo;
        return y;
    }
    if top.wrapping_sub(0x0010) >= 0x7ff0 - 0x0010 {
        /* x < 0x1p-1022 or inf or nan.  */
        if ix.wrapping_mul(2) == 0 {
            return math_divzero(1);
        }
        if ix == f64::INFINITY.to_bits() {
            /* log(inf) == inf.  */
            return x;
        }
        if (top & 0x8000) != 0 || (top & 0x7ff0) == 0x7ff0 {
            return math_invalid(x);
        }
        /* x is subnormal, normalize it.  */
        ix = (x * f64::from_bits((0x3ff + 52) << 52)).to_bits(); // x * 0x1p52
        ix = ix.wrapping_sub(52u64 << 52);
    }

    /* x = 2^k z; where z is in range [OFF,2*OFF) and exact.
    The range is split into N subintervals.
    The ith subinterval contains z and c is near its center.  */
    let tmp = ix.wrapping_sub(OFF);
    let i = ((tmp >> (52 - LOG2_TABLE_BITS)) % N) as usize;
    let k = (tmp as i64) >> 52; /* arithmetic shift */
    let iz = ix.wrapping_sub(tmp & (0xfffu64 << 52));
    let invc = TAB[i].invc;
    let logc = TAB[i].logc;
    let z = f64::from_bits(iz);
    let kd = k as f64;

    /* log2(x) = log2(z/c) + log2(c) + k.  */
    /* r ~= z/c - 1, |r| < 1/(2*N).  */
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    let (r, t1, t2) = {
        /* musl __FP_FAST_FMA path; rounding error: 0x1p-55/N.  */
        let r = fma_fast(z, invc, -1.0);
        let t1 = r * INVLN2HI;
        let t2 = r * INVLN2LO + fma_fast(r, INVLN2HI, -t1);
        (r, t1, t2)
    };
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    let (r, t1, t2) = {
        /* rounding error: 0x1p-55/N + 0x1p-65.  */
        let r = (z - TAB2[i].chi - TAB2[i].clo) * invc;
        let rhi = f64::from_bits(r.to_bits() & (u64::MAX << 32));
        let rlo = r - rhi;
        let t1 = rhi * INVLN2HI;
        let t2 = rlo * INVLN2HI + r * INVLN2LO;
        (r, t1, t2)
    };

    /* hi + lo = r/ln2 + log2(c) + k.  */
    let t3 = kd + logc;
    let hi = t3 + t1;
    let lo = t3 - hi + t1 + t2;

    /* log2(r+1) = r/ln2 + r^2*poly(r).  */
    /* Evaluation is optimized assuming superscalar pipelined execution.  */
    let r2 = r * r; /* rounding error: 0x1p-54/N^2.  */
    let r4 = r2 * r2;
    /* Worst-case error if |y| > 0x1p-4: 0.547 ULP (0.550 ULP without fma).
    ~ 0.5 + 2/N/ln2 + abs-poly-error*0x1p56 ULP (+ 0.003 ULP without fma).  */
    let p = a[0] + r * a[1] + r2 * (a[2] + r * a[3]) + r4 * (a[4] + r * a[5]);
    lo + r2 * p + hi
}

#[cfg(test)]
// ULP is 0 on the musl targets by design; keep one cross-target `<=` assert.
#[allow(clippy::absurd_extreme_comparisons)]
mod tests {
    use crate::testing::{check1, ulp_diff, XorShift64};

    // On the qemu-musl targets the oracle is musl itself: bit-exact.
    // glibc x86_64 uses the same ARM optimized-routines but selects an
    // fma variant on fma-capable CPUs; x86_64 takes our non-fma path,
    // so a handful of samples differ by exactly 1 ulp there (sub-ulp
    // rounding flips; measured at budget 0: 1-27 per 160k samples).
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 1 };

    #[test]
    fn differential() {
        check1("log2", super::log2, f64::log2, ULP, 100_000);
        let mut rng = XorShift64(0x209);
        for _ in 0..20_000 {
            let x = rng.next_f64_range(0.0, 1e308);
            let (got, want) = (super::log2(x), x.log2());
            assert!(
                ulp_diff(got, want) <= ULP,
                "log2({x:e}): got {got:e}, host {want:e}"
            );
            let x = rng.next_f64_range(0.0, 2.0);
            let (got, want) = (super::log2(x), x.log2());
            assert!(
                ulp_diff(got, want) <= ULP,
                "log2({x:e}): got {got:e}, host {want:e}"
            );
        }
    }
}
