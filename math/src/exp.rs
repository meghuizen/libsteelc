//! Double-precision e^x function: port of musl src/math/exp.c
//! (Copyright (c) 2018, Arm Limited. SPDX-License-Identifier: MIT),
//! with the TOINT_INTRINSICS = 0, EXP_USE_TOINT_NARROW = 0,
//! WANT_ROUNDING = 1 configuration. Data in [`crate::exp_data`].

use crate::exp_data::{EXP_TABLE_BITS, INVLN2N, NEGLN2HIN, NEGLN2LON, POLY, SHIFT, TAB};
use crate::support::{force_eval, fp_barrier, math_oflow, math_uflow};

const N: u64 = 1 << EXP_TABLE_BITS;

// C2..C5 = __exp_data.poly[5 - EXP_POLY_ORDER ..].
const C2: f64 = POLY[0];
const C3: f64 = POLY[1];
const C4: f64 = POLY[2];
const C5: f64 = POLY[3];

/* Handle cases that may overflow or underflow when computing the result that
is scale*(1+TMP) without intermediate rounding.  The bit representation of
scale is in SBITS, however it has a computed exponent that may have
overflown into the sign bit so that needs to be adjusted before using it as
a double.  (int32_t)KI is the k used in the argument reduction and exponent
adjustment of scale, positive k here means the result may overflow and
negative k means the result may underflow.  */
#[inline]
pub(crate) fn specialcase(tmp: f64, sbits: u64, ki: u64) -> f64 {
    if ki & 0x80000000 == 0 {
        /* k > 0, the exponent of scale might have overflowed by <= 460.  */
        let sbits = sbits.wrapping_sub(1009u64 << 52);
        let scale = f64::from_bits(sbits);
        // 0x1p1009:
        let y = f64::from_bits((0x3ff + 1009) << 52) * (scale + scale * tmp);
        return y;
    }
    /* k < 0, need special care in the subnormal range.  */
    let sbits = sbits.wrapping_add(1022u64 << 52);
    let scale = f64::from_bits(sbits);
    let mut y = scale + scale * tmp;
    if y < 1.0 {
        /* Round y to the right precision before scaling it into the subnormal
        range to avoid double rounding that can cause 0.5+E/2 ulp error where
        E is the worst-case ulp error outside the subnormal range.  So this
        is only useful if the goal is better than 1 ulp worst-case error.  */
        let mut lo = scale - y + scale * tmp;
        let hi = 1.0 + y;
        lo += 1.0 - hi + y;
        y = (hi + lo) - 1.0;
        /* Avoid -0.0 with downward rounding (WANT_ROUNDING).  */
        if y == 0.0 {
            y = 0.0;
        }
        /* The underflow exception needs to be signaled explicitly.  */
        force_eval(fp_barrier(f64::from_bits(1 << 52)) * f64::from_bits(1 << 52));
        // 0x1p-1022
    }
    f64::from_bits(1 << 52) * y // 0x1p-1022 * y
}

/// Top 12 bits of a double (sign and exponent bits).
#[inline]
pub(crate) fn top12(x: f64) -> u32 {
    (x.to_bits() >> 52) as u32
}

/// exp(3): the base-e exponential of x. Port of musl src/math/exp.c.
pub fn exp(x: f64) -> f64 {
    let mut abstop = top12(x) & 0x7ff;
    // top12(0x1p-54) == 0x3c9, top12(512.0) == 0x408.
    if abstop.wrapping_sub(0x3c9) >= 0x408 - 0x3c9 {
        if abstop.wrapping_sub(0x3c9) >= 0x80000000 {
            /* Avoid spurious underflow for tiny x.  */
            /* Note: 0 is common input.  */
            return 1.0 + x; // WANT_ROUNDING
        }
        if abstop >= 0x409 {
            // top12(1024.0)
            if x.to_bits() == f64::NEG_INFINITY.to_bits() {
                return 0.0;
            }
            if abstop >= 0x7ff {
                // top12(INFINITY)
                return 1.0 + x;
            }
            if x.to_bits() >> 63 != 0 {
                return math_uflow(0);
            } else {
                return math_oflow(0);
            }
        }
        /* Large x is special cased below.  */
        abstop = 0;
    }

    /* exp(x) = 2^(k/N) * exp(r), with exp(r) in [2^(-1/2N),2^(1/2N)].  */
    /* x = ln2/N*k + r, with int k and r in [-ln2/2N, ln2/2N].  */
    let z = INVLN2N * x;
    /* z - kd is in [-1, 1] in non-nearest rounding modes.  */
    let mut kd = z + SHIFT;
    let ki = kd.to_bits();
    kd -= SHIFT;
    let r = x + kd * NEGLN2HIN + kd * NEGLN2LON;
    /* 2^(k/N) ~= scale * (1 + tail).  */
    let idx = (2 * (ki % N)) as usize;
    let top = ki << (52 - EXP_TABLE_BITS);
    let tail = f64::from_bits(TAB[idx]);
    /* This is only a valid scale when -1023*N < k < 1024*N.  */
    let sbits = TAB[idx + 1].wrapping_add(top);
    /* exp(x) = 2^(k/N) * exp(r) ~= scale + scale * (tail + exp(r) - 1).  */
    /* Evaluation is optimized assuming superscalar pipelined execution.  */
    let r2 = r * r;
    /* Without fma the worst case error is 0.25/N ulp larger.  */
    /* Worst case error is less than 0.5+1.11/N+(abs poly error * 2^53) ulp.  */
    let tmp = tail + r + r2 * (C2 + r * C3) + r2 * r2 * (C4 + r * C5);
    if abstop == 0 {
        return specialcase(tmp, sbits, ki);
    }
    let scale = f64::from_bits(sbits);
    /* Note: tmp == 0 or |tmp| > 2^-200 and scale > 2^-739, so there
    is no spurious underflow here even without fma.  */
    scale + scale * tmp
}

#[cfg(test)]
// ULP is 0 on the musl targets by design; keep one cross-target `<=` assert.
#[allow(clippy::absurd_extreme_comparisons)]
mod tests {
    use crate::testing::{check1, ulp_diff, XorShift64};

    // On the qemu-musl targets the oracle is musl itself: bit-exact.
    // glibc x86_64 uses the same ARM optimized-routines but selects an
    // fma variant on fma-capable CPUs; we port the non-fma path, so a
    // handful of samples differ by exactly 1 ulp there (sub-ulp
    // rounding flips; measured at budget 0: 1-27 per 160k samples).
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 1 };

    #[test]
    fn differential() {
        check1("exp", super::exp, f64::exp, ULP, 100_000);
        let mut rng = XorShift64(0xe4b);
        for _ in 0..20_000 {
            let x = rng.next_f64_range(-760.0, 760.0);
            let (got, want) = (super::exp(x), x.exp());
            assert!(
                ulp_diff(got, want) <= ULP,
                "exp({x:e}): got {got:e}, host {want:e}"
            );
        }
    }
}
