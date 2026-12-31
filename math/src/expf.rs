//! expf: single-precision e^x — port of musl src/math/expf.c
//! (Copyright (c) 2017-2018, Arm Limited; MIT). Table shared with
//! exp2f and powf in exp2f_data.rs. Computes internally in f64, as
//! musl does.

use crate::exp2f_data::{EXP2F_TABLE_BITS, INVLN2_SCALED, POLY_SCALED, SHIFT, TAB};
use crate::support::{math_oflowf, math_uflowf};

// musl expf.c:
//   EXP2F_TABLE_BITS = 5
//   EXP2F_POLY_ORDER = 3
//
//   ULP error: 0.502 (nearest rounding.)
//   Relative error: 1.69 * 2^-34 in [-ln2/64, ln2/64] (before rounding.)
//   Wrong count: 170635 (all nearest rounding wrong results with fma.)
//   Non-nearest ULP error: 1 (rounded ULP error)

const N: u64 = 1 << EXP2F_TABLE_BITS;

const fn top12(x: f32) -> u32 {
    x.to_bits() >> 20
}

/// expf(3): single-precision e^x — port of musl src/math/expf.c.
pub fn expf(x: f32) -> f32 {
    let xd = x as f64;
    let abstop = top12(x) & 0x7ff;
    if abstop >= top12(88.0) {
        // |x| >= 88 or x is nan.
        if x.to_bits() == f32::NEG_INFINITY.to_bits() {
            return 0.0;
        }
        if abstop >= top12(f32::INFINITY) {
            return x + x;
        }
        if x > f32::from_bits(0x42b1_7217) {
            // x > log(0x1p128) ~= 88.72 (0x1.62e42ep6f)
            return math_oflowf(0);
        }
        if x < f32::from_bits(0xc2cf_f1b4) {
            // x < log(0x1p-150) ~= -103.97 (-0x1.9fe368p6f)
            return math_uflowf(0);
        }
    }

    // x*N/Ln2 = k + r with r in [-1/2, 1/2] and int k.
    let z = INVLN2_SCALED * xd;

    // Round and convert z to int, the result is in [-150*N, 128*N] and
    // ideally ties-to-even rule is used, otherwise the magnitude of r
    // can be bigger which gives larger approximation error.
    // (TOINT_INTRINSICS == 0: the shift trick, as in musl's default.)
    let mut kd = z + SHIFT;
    let ki = kd.to_bits();
    kd -= SHIFT;
    let r = z - kd;

    // exp(x) = 2^(k/N) * 2^(r/N) ~= s * (C0*r^3 + C1*r^2 + C2*r + 1)
    let mut t = TAB[(ki % N) as usize];
    t = t.wrapping_add(ki << (52 - EXP2F_TABLE_BITS));
    let s = f64::from_bits(t);
    let z = POLY_SCALED[0] * r + POLY_SCALED[1];
    let r2 = r * r;
    let mut y = POLY_SCALED[2] * r + 1.0;
    y += z * r2;
    y *= s;
    y as f32
}

#[cfg(test)]
mod tests {
    use crate::testing::{check1f, XorShift64};

    // glibc's expf is the same Arm optimized-routines code with the
    // same table: bit-exact on glibc hosts and on musl.
    const ULP: u32 = 0;

    fn assert_close(x: f32) {
        let got = super::expf(x);
        let want = x.exp();
        // ULP == 0: bit-exact (NaN just has to be NaN), as in check1f.
        let ok = (got.is_nan() && want.is_nan()) || got.to_bits() == want.to_bits();
        assert!(
            ok,
            "expf({x:e} [{:#010x}]): got {got:e} [{:#010x}], want {want:e} [{:#010x}]",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
    }

    #[test]
    fn differential() {
        check1f("expf", super::expf, f32::exp, ULP, 100_000);
    }

    #[test]
    fn targeted_range() {
        // The whole useful domain, linearly.
        let mut rng = XorShift64(0x5eed_0001);
        for _ in 0..100_000 {
            assert_close(rng.next_f64_range(-104.0, 89.0) as f32);
        }
        // Fine sweep around 0 where the reduction cancels.
        for _ in 0..100_000 {
            assert_close(rng.next_f64_range(-1.0, 1.0) as f32);
        }
    }
}
