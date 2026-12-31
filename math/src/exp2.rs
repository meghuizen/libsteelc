//! Double-precision 2^x function: port of musl src/math/exp2.c
//! (Copyright (c) 2018, Arm Limited. SPDX-License-Identifier: MIT),
//! with the WANT_ROUNDING = 1 configuration. Data in
//! [`crate::exp_data`]; the overflow/underflow specialcase and top12
//! are shared with [`crate::exp`].

use crate::exp::{specialcase, top12};
use crate::exp_data::{EXP2_POLY, EXP2_SHIFT, EXP_TABLE_BITS, TAB};
use crate::support::{math_oflow, math_uflow};

const N: u64 = 1 << EXP_TABLE_BITS;

// C1..C5 = __exp_data.exp2_poly[0..5].
const C1: f64 = EXP2_POLY[0];
const C2: f64 = EXP2_POLY[1];
const C3: f64 = EXP2_POLY[2];
const C4: f64 = EXP2_POLY[3];
const C5: f64 = EXP2_POLY[4];

/// exp2(3): the base-2 exponential of x. Port of musl src/math/exp2.c.
pub fn exp2(x: f64) -> f64 {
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
            if x.to_bits() >> 63 == 0 {
                return math_oflow(0);
            } else if x.to_bits() >= (-1075.0f64).to_bits() {
                return math_uflow(0);
            }
        }
        if x.to_bits().wrapping_mul(2) > 928.0f64.to_bits().wrapping_mul(2) {
            /* Large x is special cased below.  */
            abstop = 0;
        }
    }

    /* exp2(x) = 2^(k/N) * 2^r, with 2^r in [2^(-1/2N),2^(1/2N)].  */
    /* x = k/N + r, with int k and r in [-1/2N, 1/2N].  */
    let mut kd = x + EXP2_SHIFT;
    let ki = kd.to_bits(); /* k.  */
    kd -= EXP2_SHIFT; /* k/N for int k.  */
    let r = x - kd;
    /* 2^(k/N) ~= scale * (1 + tail).  */
    let idx = (2 * (ki % N)) as usize;
    let top = ki << (52 - EXP_TABLE_BITS);
    let tail = f64::from_bits(TAB[idx]);
    /* This is only a valid scale when -1023*N < k < 1024*N.  */
    let sbits = TAB[idx + 1].wrapping_add(top);
    /* exp2(x) = 2^(k/N) * 2^r ~= scale + scale * (tail + 2^r - 1).  */
    /* Evaluation is optimized assuming superscalar pipelined execution.  */
    let r2 = r * r;
    /* Without fma the worst case error is 0.5/N ulp larger.  */
    /* Worst case error is less than 0.5+0.86/N+(abs poly error * 2^53) ulp.  */
    let tmp = tail + r * C1 + r2 * (C2 + r * C3) + r2 * r2 * (C4 + r * C5);
    if abstop == 0 {
        return specialcase(tmp, sbits, ki);
    }
    let scale = f64::from_bits(sbits);
    /* Note: tmp == 0 or |tmp| > 2^-65 and scale > 2^-928, so there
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
        check1("exp2", super::exp2, f64::exp2, ULP, 100_000);
        let mut rng = XorShift64(0xe4b2);
        for _ in 0..20_000 {
            let x = rng.next_f64_range(-1080.0, 1080.0);
            let (got, want) = (super::exp2(x), x.exp2());
            assert!(
                ulp_diff(got, want) <= ULP,
                "exp2({x:e}): got {got:e}, host {want:e}"
            );
        }
    }
}
