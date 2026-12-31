//! Double-precision log(x) function: port of musl src/math/log.c
//! (Copyright (c) 2018, Arm Limited. SPDX-License-Identifier: MIT),
//! WANT_ROUNDING = 1. Data in [`crate::log_data`].
//!
//! Both sides of musl's `__FP_FAST_FMA` split are ported and chosen
//! per arch exactly as musl's preprocessor does: the compiler defines
//! that macro on aarch64 and riscv64, so real musl takes the fma path
//! there (bit-exactness requires following it; see
//! `support::fma_fast`), while x86_64-baseline musl takes the non-fma
//! path.

#[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
use crate::log_data::TAB2;
use crate::log_data::{LN2HI, LN2LO, LOG_TABLE_BITS, POLY, POLY1, TAB};
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use crate::support::fma_fast;
use crate::support::{math_divzero, math_invalid};

const N: u64 = 1 << LOG_TABLE_BITS;
const OFF: u64 = 0x3fe6000000000000;

/// log(3): the natural logarithm of x. Port of musl src/math/log.c.
#[allow(clippy::many_single_char_names)] // ported musl code keeps musl's names
pub fn log(x: f64) -> f64 {
    // B = __log_data.poly1, A = __log_data.poly.
    let b = &POLY1;
    let a = &POLY;

    let mut ix = x.to_bits();
    /* Top 16 bits of a double.  */
    let top = (ix >> 48) as u32;
    const LO: u64 = 0x3fee000000000000; // asuint64(1.0 - 0x1p-4)
    const HI: u64 = 0x3ff1090000000000; // asuint64(1.0 + 0x1.09p-4)
    if ix.wrapping_sub(LO) < HI - LO {
        /* Handle close to 1.0 inputs separately.  */
        /* Fix sign of zero with downward rounding when x==1 (WANT_ROUNDING).  */
        if ix == 1.0f64.to_bits() {
            return 0.0;
        }
        let r = x - 1.0;
        let r2 = r * r;
        let r3 = r * r2;
        let mut y = r3
            * (b[1]
                + r * b[2]
                + r2 * b[3]
                + r3 * (b[4]
                    + r * b[5]
                    + r2 * b[6]
                    + r3 * (b[7] + r * b[8] + r2 * b[9] + r3 * b[10])));
        /* Worst-case error is around 0.507 ULP.  */
        let mut w = r * f64::from_bits((0x3ff + 27) << 52); // r * 0x1p27
        let rhi = r + w - w;
        let rlo = r - rhi;
        w = rhi * rhi * b[0]; /* B[0] == -0.5.  */
        let hi = r + w;
        let mut lo = r - hi + w;
        lo += b[0] * rlo * (rhi + r);
        y += lo;
        y += hi;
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
    let i = ((tmp >> (52 - LOG_TABLE_BITS)) % N) as usize;
    let k = (tmp as i64) >> 52; /* arithmetic shift */
    let iz = ix.wrapping_sub(tmp & (0xfffu64 << 52));
    let invc = TAB[i].invc;
    let logc = TAB[i].logc;
    let z = f64::from_bits(iz);

    /* log(x) = log1p(z/c-1) + log(c) + k*Ln2.  */
    /* r ~= z/c - 1, |r| < 1/(2*N).  */
    /* rounding error: 0x1p-55/N (musl __FP_FAST_FMA path).  */
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    let r = fma_fast(z, invc, -1.0);
    /* rounding error: 0x1p-55/N + 0x1p-66.  */
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    let r = (z - TAB2[i].chi - TAB2[i].clo) * invc;
    let kd = k as f64;

    /* hi + lo = r + log(c) + k*Ln2.  */
    let w = kd * LN2HI + logc;
    let hi = w + r;
    let lo = w - hi + r + kd * LN2LO;

    /* log(x) = lo + (log1p(r) - r) + hi.  */
    let r2 = r * r; /* rounding error: 0x1p-54/N^2.  */
    /* Worst case error if |y| > 0x1p-5:
    0.5 + 4.13/N + abs-poly-error*2^57 ULP (+ 0.002 ULP without fma)
    Worst case error if |y| > 0x1p-4:
    0.5 + 2.06/N + abs-poly-error*2^56 ULP (+ 0.001 ULP without fma).  */
    lo + r2 * a[0] + r * r2 * (a[1] + r * a[2] + r2 * (a[3] + r * a[4])) + hi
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
        check1("log", super::log, f64::ln, ULP, 100_000);
        let mut rng = XorShift64(0x109);
        for _ in 0..20_000 {
            let x = rng.next_f64_range(0.0, 1e308);
            let (got, want) = (super::log(x), x.ln());
            assert!(
                ulp_diff(got, want) <= ULP,
                "log({x:e}): got {got:e}, host {want:e}"
            );
            let x = rng.next_f64_range(0.0, 2.0);
            let (got, want) = (super::log(x), x.ln());
            assert!(
                ulp_diff(got, want) <= ULP,
                "log({x:e}): got {got:e}, host {want:e}"
            );
        }
    }
}
