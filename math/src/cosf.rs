//! cosf: port of musl src/math/cosf.c (origin: FreeBSD msun s_cosf.c).

// origin: FreeBSD /usr/src/lib/msun/src/s_cosf.c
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

use crate::k_trigf::{k_cosdf, k_sindf};
use crate::rem_pio2f::rem_pio2f;
use crate::support::force_evalf;

/* Small multiples of pi/2 rounded to double precision. */
const C1PIO2: f64 = f64::from_bits(0x3FF921FB54442D18); // 1*M_PI_2
const C2PIO2: f64 = f64::from_bits(0x400921FB54442D18); // 2*M_PI_2
const C3PIO2: f64 = f64::from_bits(0x4012D97C7F3321D2); // 3*M_PI_2
const C4PIO2: f64 = f64::from_bits(0x401921FB54442D18); // 4*M_PI_2

/// cosf(3).
pub fn cosf(x: f32) -> f32 {
    let ui = x.to_bits(); // GET_FLOAT_WORD(ix, x)
    let sign = ui >> 31;
    let ix = ui & 0x7fffffff;

    if ix <= 0x3f490fda {
        /* |x| ~<= pi/4 */
        if ix < 0x39800000 {
            /* |x| < 2**-12 */
            /* raise inexact if x != 0 */
            force_evalf(x + f32::from_bits((0x7f + 120) << 23)); // x + 0x1p120f
            return 1.0;
        }
        return k_cosdf(x as f64);
    }
    if ix <= 0x407b53d1 {
        /* |x| ~<= 5*pi/4 */
        if ix > 0x4016cbe3 {
            /* |x|  ~> 3*pi/4 */
            return -k_cosdf(if sign != 0 {
                x as f64 + C2PIO2
            } else {
                x as f64 - C2PIO2
            });
        } else if sign != 0 {
            return k_sindf(x as f64 + C1PIO2);
        } else {
            return k_sindf(C1PIO2 - x as f64);
        }
    }
    if ix <= 0x40e231d5 {
        /* |x| ~<= 9*pi/4 */
        if ix > 0x40afeddf {
            /* |x| ~> 7*pi/4 */
            return k_cosdf(if sign != 0 {
                x as f64 + C4PIO2
            } else {
                x as f64 - C4PIO2
            });
        } else if sign != 0 {
            return k_sindf(-x as f64 - C3PIO2);
        } else {
            return k_sindf(x as f64 - C3PIO2);
        }
    }

    /* cos(Inf or NaN) is NaN */
    if ix >= 0x7f800000 {
        // deliberate musl idiom: inf - inf raises invalid, NaN propagates
        #[allow(clippy::eq_op)]
        return x - x;
    }

    /* general argument reduction needed */
    let (n, y) = rem_pio2f(x);
    match n & 3 {
        0 => k_cosdf(y),
        1 => k_sindf(-y),
        2 => -k_cosdf(y),
        _ => k_sindf(y),
    }
}

#[cfg(test)]
mod tests {
    use crate::testing::check1f;

    // musl targets must be bit-exact. Host glibc cosf is correctly
    // rounded while musl's __cosdf is not: measured max diff is
    // exactly 1 ulp on ~0.6% of samples (glibc 2.4x, x86_64).
    const ULP: u32 = if cfg!(target_env = "musl") { 0 } else { 1 };

    #[test]
    fn differential() {
        // raw-bit randoms exercise the Payne-Hanek reduction hard.
        check1f("cosf", super::cosf, f32::cos, ULP, 100_000);
    }

    #[test]
    fn ranges() {
        crate::rem_pio2f::test_ranges::sweep("cosf", super::cosf, f32::cos, ULP);
    }
}
