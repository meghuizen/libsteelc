//! sin: port of musl src/math/sin.c (origin: FreeBSD msun s_sin.c).

// origin: FreeBSD /usr/src/lib/msun/src/s_sin.c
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
// sin(x)
// Return sine function of x.
//
// kernel function:
//      __sin            ... sine function on [-pi/4,pi/4]
//      __cos            ... cose function on [-pi/4,pi/4]
//      __rem_pio2       ... argument reduction routine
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

use crate::k_cos::k_cos;
use crate::k_sin::k_sin;
use crate::rem_pio2::rem_pio2;
use crate::support::force_eval;

/// sin(3).
pub fn sin(x: f64) -> f64 {
    /* High word of x. */
    let mut ix = (x.to_bits() >> 32) as u32;
    ix &= 0x7fffffff;

    /* |x| ~< pi/4 */
    if ix <= 0x3fe921fb {
        if ix < 0x3e500000 {
            /* |x| < 2**-26 */
            /* raise inexact if x != 0 and underflow if subnormal */
            force_eval(if ix < 0x00100000 {
                x / f64::from_bits((0x3ff + 120) << 52) // x/0x1p120f
            } else {
                x + f64::from_bits((0x3ff + 120) << 52) // x+0x1p120f
            });
            return x;
        }
        return k_sin(x, 0.0, 0);
    }

    /* sin(Inf or NaN) is NaN */
    if ix >= 0x7ff00000 {
        // deliberate musl idiom: inf - inf raises invalid, NaN propagates
        #[allow(clippy::eq_op)]
        return x - x;
    }

    /* argument reduction needed */
    let (n, y) = rem_pio2(x);
    match n & 3 {
        0 => k_sin(y[0], y[1], 1),
        1 => k_cos(y[0], y[1]),
        2 => -k_sin(y[0], y[1], 1),
        _ => -k_cos(y[0], y[1]),
    }
}

#[cfg(test)]
mod tests {
    use crate::testing::check1;

    // musl targets must be bit-exact. Host glibc sin is correctly
    // rounded while musl's kernel is only < 1 ulp: measured max diff
    // is exactly 1 ulp on ~1.5% of samples (glibc 2.4x, x86_64).
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 1 };

    #[test]
    fn differential() {
        // raw-bit randoms exercise the Payne-Hanek reduction hard.
        check1("sin", super::sin, f64::sin, ULP, 100_000);
    }

    #[test]
    fn ranges() {
        crate::rem_pio2::test_ranges::sweep("sin", super::sin, f64::sin, ULP);
    }
}
