//! tanf: port of musl src/math/tanf.c (origin: FreeBSD msun s_tanf.c).

// origin: FreeBSD /usr/src/lib/msun/src/s_tanf.c
//
// Conversion to float by Ian Lance Taylor, Cygnus Support, ian@cygnus.com.
// Optimized by Bruce D. Evans.
//
// ====================================================
// Copyright (C) 1993 by Sun Microsystems, Inc. All rights reserved.
//
// Developed at SunPro, a Sun Microsystems, Inc. business.
// Permission to use, copy, modify, and distribute this
// software is freely granted, provided that this notice
// is preserved.
// ====================================================

use crate::k_trigf::k_tandf;
use crate::rem_pio2f::rem_pio2f;
use crate::support::force_evalf;

/* Small multiples of pi/2 rounded to double precision. */
const T1PIO2: f64 = f64::from_bits(0x3FF921FB54442D18); // 1*M_PI_2
const T2PIO2: f64 = f64::from_bits(0x400921FB54442D18); // 2*M_PI_2
const T3PIO2: f64 = f64::from_bits(0x4012D97C7F3321D2); // 3*M_PI_2
const T4PIO2: f64 = f64::from_bits(0x401921FB54442D18); // 4*M_PI_2

/// tanf(3).
pub fn tanf(x: f32) -> f32 {
    let ui = x.to_bits(); // GET_FLOAT_WORD(ix, x)
    let sign = ui >> 31;
    let ix = ui & 0x7fffffff;

    if ix <= 0x3f490fda {
        /* |x| ~<= pi/4 */
        if ix < 0x39800000 {
            /* |x| < 2**-12 */
            /* raise inexact if x!=0 and underflow if subnormal */
            force_evalf(if ix < 0x00800000 {
                x / f32::from_bits((0x7f + 120) << 23) // x/0x1p120f
            } else {
                x + f32::from_bits((0x7f + 120) << 23) // x+0x1p120f
            });
            return x;
        }
        return k_tandf(x as f64, 0);
    }
    if ix <= 0x407b53d1 {
        /* |x| ~<= 5*pi/4 */
        if ix <= 0x4016cbe3 {
            /* |x| ~<= 3pi/4 */
            return k_tandf(
                if sign != 0 {
                    x as f64 + T1PIO2
                } else {
                    x as f64 - T1PIO2
                },
                1,
            );
        } else {
            return k_tandf(
                if sign != 0 {
                    x as f64 + T2PIO2
                } else {
                    x as f64 - T2PIO2
                },
                0,
            );
        }
    }
    if ix <= 0x40e231d5 {
        /* |x| ~<= 9*pi/4 */
        if ix <= 0x40afeddf {
            /* |x| ~<= 7*pi/4 */
            return k_tandf(
                if sign != 0 {
                    x as f64 + T3PIO2
                } else {
                    x as f64 - T3PIO2
                },
                1,
            );
        } else {
            return k_tandf(
                if sign != 0 {
                    x as f64 + T4PIO2
                } else {
                    x as f64 - T4PIO2
                },
                0,
            );
        }
    }

    /* tan(Inf or NaN) is NaN */
    if ix >= 0x7f800000 {
        // deliberate musl idiom: inf - inf raises invalid, NaN propagates
        #[allow(clippy::eq_op)]
        return x - x;
    }

    /* argument reduction */
    let (n, y) = rem_pio2f(x);
    k_tandf(y, n & 1)
}

#[cfg(test)]
mod tests {
    use crate::testing::check1f;

    // musl targets must be bit-exact. Host glibc tanf is correctly
    // rounded while musl's __tandf is not: measured max diff is
    // exactly 1 ulp on ~7% of samples (glibc 2.4x, x86_64).
    const ULP: u32 = if cfg!(target_env = "musl") { 0 } else { 1 };

    #[test]
    fn differential() {
        // raw-bit randoms exercise the Payne-Hanek reduction hard.
        check1f("tanf", super::tanf, f32::tan, ULP, 100_000);
    }

    #[test]
    fn ranges() {
        crate::rem_pio2f::test_ranges::sweep("tanf", super::tanf, f32::tan, ULP);
    }
}
