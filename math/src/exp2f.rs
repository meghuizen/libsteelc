//! exp2f: single-precision 2^x — port of musl src/math/exp2f.c
//! (Copyright (c) 2017-2018, Arm Limited; MIT). Table shared with
//! expf and powf in exp2f_data.rs. Computes internally in f64, as
//! musl does.

use crate::exp2f_data::{EXP2F_TABLE_BITS, POLY, SHIFT_SCALED, TAB};
use crate::support::{math_oflowf, math_uflowf};

// musl exp2f.c:
//   EXP2F_TABLE_BITS = 5
//   EXP2F_POLY_ORDER = 3
//
//   ULP error: 0.502 (nearest rounding.)
//   Relative error: 1.69 * 2^-34 in [-1/64, 1/64] (before rounding.)
//   Wrong count: 168353 (all nearest rounding wrong results with fma.)
//   Non-nearest ULP error: 1 (rounded ULP error)

const N: u64 = 1 << EXP2F_TABLE_BITS;

const fn top12(x: f32) -> u32 {
    x.to_bits() >> 20
}

/// exp2f(3): single-precision 2^x — port of musl src/math/exp2f.c.
pub fn exp2f(x: f32) -> f32 {
    let xd = x as f64;
    let abstop = top12(x) & 0x7ff;
    if abstop >= top12(128.0) {
        // |x| >= 128 or x is nan.
        if x.to_bits() == f32::NEG_INFINITY.to_bits() {
            return 0.0;
        }
        if abstop >= top12(f32::INFINITY) {
            return x + x;
        }
        if x > 0.0 {
            return math_oflowf(0);
        }
        if x <= -150.0 {
            return math_uflowf(0);
        }
    }

    // x = k/N + r with r in [-1/(2N), 1/(2N)] and int k.
    let mut kd = xd + SHIFT_SCALED;
    let ki = kd.to_bits();
    kd -= SHIFT_SCALED; // k/N for int k.
    let r = xd - kd;

    // exp2(x) = 2^(k/N) * 2^r ~= s * (C0*r^3 + C1*r^2 + C2*r + 1)
    let mut t = TAB[(ki % N) as usize];
    t = t.wrapping_add(ki << (52 - EXP2F_TABLE_BITS));
    let s = f64::from_bits(t);
    let z = POLY[0] * r + POLY[1];
    let r2 = r * r;
    let mut y = POLY[2] * r + 1.0;
    y += z * r2;
    y *= s;
    y as f32
}

#[cfg(test)]
mod tests {
    use crate::testing::{check1f, XorShift64};

    // glibc's exp2f is the same Arm optimized-routines code with the
    // same table: bit-exact on glibc hosts and on musl.
    const ULP: u32 = 0;

    fn assert_close(x: f32) {
        let got = super::exp2f(x);
        let want = x.exp2();
        // ULP == 0: bit-exact (NaN just has to be NaN), as in check1f.
        let ok = (got.is_nan() && want.is_nan()) || got.to_bits() == want.to_bits();
        assert!(
            ok,
            "exp2f({x:e} [{:#010x}]): got {got:e} [{:#010x}], want {want:e} [{:#010x}]",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
    }

    #[test]
    fn differential() {
        check1f("exp2f", super::exp2f, f32::exp2, ULP, 100_000);
    }

    #[test]
    fn targeted_range() {
        // The whole useful domain, linearly (underflow to overflow).
        let mut rng = XorShift64(0x5eed_0002);
        for _ in 0..100_000 {
            assert_close(rng.next_f64_range(-151.0, 129.0) as f32);
        }
        // Fine sweep around 0.
        for _ in 0..100_000 {
            assert_close(rng.next_f64_range(-1.0, 1.0) as f32);
        }
    }
}
