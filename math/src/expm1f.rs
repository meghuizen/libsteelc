//! expm1f: single-precision e^x - 1 — port of musl src/math/expm1f.c
//! (origin: FreeBSD /usr/src/lib/msun/src/s_expm1f.c; conversion to
//! float by Ian Lance Taylor, Cygnus Support; Copyright (C) 1993 by
//! Sun Microsystems, Inc., developed at SunPro).

use crate::support::force_evalf;

const LN2_HI: f32 = f32::from_bits(0x3f317180); // 6.9313812256e-01
const LN2_LO: f32 = f32::from_bits(0x3717f7d1); // 9.0580006145e-06
const INVLN2: f32 = f32::from_bits(0x3fb8aa3b); // 1.4426950216e+00

// Domain [-0.34568, 0.34568], range ~[-6.694e-10, 6.696e-10]:
// |6 / x * (1 + 2 * (1 / (exp(x) - 1) - 1 / x)) - q(x)| < 2**-30.04
// Scaled coefficients: Qn_here = 2**n * Qn_for_q (see s_expm1.c):
const Q1: f32 = f32::from_bits(0xbd088868); // -3.3333212137e-2 = -0x888868.0p-28
const Q2: f32 = f32::from_bits(0x3acf3010); //  1.5807170421e-3 =  0xcf3010.0p-33

/// expm1f(3): single-precision e^x - 1 — port of musl
/// src/math/expm1f.c.
pub fn expm1f(x: f32) -> f32 {
    let mut x = x;
    let hx = x.to_bits() & 0x7fff_ffff;
    let sign = x.to_bits() >> 31;
    let k: i32;

    // filter out huge and non-finite argument
    if hx >= 0x4195_b844 {
        // if |x|>=27*ln2
        if hx > 0x7f80_0000 {
            // NaN
            return x;
        }
        if sign != 0 {
            return -1.0;
        }
        if hx > 0x42b1_7217 {
            // x > log(FLT_MAX)
            x *= f32::from_bits(0x7f00_0000); // 0x1p127f
            return x;
        }
    }

    // argument reduction
    let mut c = 0.0f32;
    if hx > 0x3eb1_7218 {
        // if  |x| > 0.5 ln2
        let hi: f32;
        let lo: f32;
        if hx < 0x3f85_1592 {
            // and |x| < 1.5 ln2
            if sign == 0 {
                hi = x - LN2_HI;
                lo = LN2_LO;
                k = 1;
            } else {
                hi = x + LN2_HI;
                lo = -LN2_LO;
                k = -1;
            }
        } else {
            k = (INVLN2 * x + if sign != 0 { -0.5 } else { 0.5 }) as i32;
            let t = k as f32;
            hi = x - t * LN2_HI; // t*ln2_hi is exact here
            lo = t * LN2_LO;
        }
        x = hi - lo;
        c = (hi - x) - lo;
    } else if hx < 0x3300_0000 {
        // when |x|<2**-25, return x
        if hx < 0x0080_0000 {
            force_evalf(x * x);
        }
        return x;
    } else {
        k = 0;
    }

    // x is now in primary range
    let hfx = 0.5 * x;
    let hxs = x * hfx;
    let r1 = 1.0 + hxs * (Q1 + hxs * Q2);
    let t = 3.0 - r1 * hfx;
    let mut e = hxs * ((r1 - t) / (6.0 - x * t));
    if k == 0 {
        // c is 0
        return x - (x * e - hxs);
    }
    e = x * (e - c) - c;
    e -= hxs;
    // exp(x) ~ 2^k (x_reduced - e + 1)
    if k == -1 {
        return 0.5 * (x - e) - 0.5;
    }
    if k == 1 {
        if x < -0.25 {
            return -2.0 * (e - (x + 0.5));
        }
        return 1.0 + 2.0 * (x - e);
    }
    let twopk = f32::from_bits(((0x7f + k) as u32) << 23); // 2^k
    #[allow(clippy::manual_range_contains)] // mirror musl's control flow
    if k < 0 || k > 56 {
        // suffice to return exp(x)-1
        let mut y = x - e + 1.0;
        if k == 128 {
            y = y * 2.0 * f32::from_bits(0x7f00_0000); // 0x1p127f
        } else {
            y *= twopk;
        }
        return y - 1.0;
    }
    let uf = f32::from_bits(((0x7f - k) as u32) << 23); // 2^-k
    if k < 23 {
        (x - e + (1.0 - uf)) * twopk
    } else {
        (x - (e + uf) + 1.0) * twopk
    }
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check1f, ulp_diff_f, XorShift64};

    // musl's Sun/FreeBSD expm1f is not correctly rounded (glibc's
    // host oracle is); observed differences stay within 1 ulp, budget
    // kept at the documented 2 for headroom. On musl targets the
    // oracle is this very algorithm: bit-exact.
    const ULP: u32 = if cfg!(target_env = "musl") { 0 } else { 2 };

    fn assert_close(x: f32) {
        let got = super::expm1f(x);
        let want = x.exp_m1();
        let ok = (got.is_nan() && want.is_nan())
            || if ULP == 0 {
                got.to_bits() == want.to_bits()
            } else {
                ulp_diff_f(got, want) <= ULP
            };
        assert!(
            ok,
            "expm1f({x:e} [{:#010x}]): got {got:e} [{:#010x}], want {want:e} [{:#010x}]",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
    }

    #[test]
    fn differential() {
        check1f("expm1f", super::expm1f, f32::exp_m1, ULP, 100_000);
    }

    #[test]
    fn targeted_range() {
        // The whole useful domain, linearly.
        let mut rng = XorShift64(0x5eed_0003);
        for _ in 0..100_000 {
            assert_close(rng.next_f64_range(-104.0, 89.0) as f32);
        }
        // Fine sweep around 0 (the cancellation-sensitive region).
        for _ in 0..100_000 {
            assert_close(rng.next_f64_range(-1.0, 1.0) as f32);
        }
    }
}
