//! tan: port of musl src/math/tan.c (origin: FreeBSD msun s_tan.c).

// origin: FreeBSD /usr/src/lib/msun/src/s_tan.c
//
// ====================================================
// Copyright (C) 1993 by Sun Microsystems, Inc. All rights reserved.
//
// Developed at SunPro, a Sun Microsystems, Inc. business.
// Permission to use, copy, modify, and distribute this
// software is freely granted, provided that this notice
// is preserved.
// ====================================================
//
// tan(x)
// Return tangent function of x.
//
// kernel function:
//      __tan           ... tangent function on [-pi/4,pi/4]
//      __rem_pio2      ... argument reduction routine
//
// Method.
//      Let S,C and T denote the sin, cos and tan respectively on
//      [-PI/4, +PI/4]. Reduce the argument x to y1+y2 = x-k*pi/2
//      in [-pi/4 , +pi/4], and let n = k mod 4.
//      We have
//
//          n        sin(x)      cos(x)        tan(x)
//     ----------------------------------------------------------
//          0          S           C             T
//          1          C          -S            -1/T
//          2         -S          -C             T
//          3         -C           S            -1/T
//     ----------------------------------------------------------
//
// Special cases:
//      Let trig be any of sin, cos, or tan.
//      trig(+-INF)  is NaN, with signals;
//      trig(NaN)    is that NaN;
//
// Accuracy:
//      TRIG(x) returns trig(x) nearly rounded

use crate::k_tan::k_tan;
use crate::rem_pio2::rem_pio2;
use crate::support::force_eval;

/// tan(3).
pub fn tan(x: f64) -> f64 {
    let mut ix = (x.to_bits() >> 32) as u32;
    ix &= 0x7fffffff;

    /* |x| ~< pi/4 */
    if ix <= 0x3fe921fb {
        if ix < 0x3e400000 {
            /* |x| < 2**-27 */
            /* raise inexact if x!=0 and underflow if subnormal */
            force_eval(if ix < 0x00100000 {
                x / f64::from_bits((0x3ff + 120) << 52) // x/0x1p120f
            } else {
                x + f64::from_bits((0x3ff + 120) << 52) // x+0x1p120f
            });
            return x;
        }
        return k_tan(x, 0.0, 0);
    }

    /* tan(Inf or NaN) is NaN */
    if ix >= 0x7ff00000 {
        // deliberate musl idiom: inf - inf raises invalid, NaN propagates
        #[allow(clippy::eq_op)]
        return x - x;
    }

    /* argument reduction */
    let (n, y) = rem_pio2(x);
    k_tan(y[0], y[1], n & 1)
}

#[cfg(test)]
mod tests {
    use crate::testing::check1;

    // musl targets must be bit-exact. Host glibc tan is correctly
    // rounded while musl's kernel is not: measured max diff is
    // exactly 1 ulp on ~1.8% of samples (glibc 2.4x, x86_64).
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 1 };

    #[test]
    fn differential() {
        // raw-bit randoms exercise the Payne-Hanek reduction hard.
        check1("tan", super::tan, f64::tan, ULP, 100_000);
    }

    #[test]
    fn ranges() {
        crate::rem_pio2::test_ranges::sweep("tan", super::tan, f64::tan, ULP);
    }
}
