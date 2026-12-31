//! sincosf: port of musl src/math/sincosf.c (derived from FreeBSD
//! msun s_sinf.c).

// origin: FreeBSD /usr/src/lib/msun/src/s_sinf.c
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
const S1PIO2: f64 = f64::from_bits(0x3FF921FB54442D18); // 1*M_PI_2
const S2PIO2: f64 = f64::from_bits(0x400921FB54442D18); // 2*M_PI_2
const S3PIO2: f64 = f64::from_bits(0x4012D97C7F3321D2); // 3*M_PI_2
const S4PIO2: f64 = f64::from_bits(0x401921FB54442D18); // 4*M_PI_2

/// sincosf(3) (GNU extension): returns `(sinf(x), cosf(x))`; the C
/// ABI out-pointers live in cabi.
pub fn sincosf(x: f32) -> (f32, f32) {
    let ui = x.to_bits(); // GET_FLOAT_WORD(ix, x)
    let sign = ui >> 31;
    let ix = ui & 0x7fffffff;

    /* |x| ~<= pi/4 */
    if ix <= 0x3f490fda {
        /* |x| < 2**-12 */
        if ix < 0x39800000 {
            /* raise inexact if x!=0 and underflow if subnormal */
            force_evalf(if ix < 0x00100000 {
                x / f32::from_bits((0x7f + 120) << 23) // x/0x1p120f
            } else {
                x + f32::from_bits((0x7f + 120) << 23) // x+0x1p120f
            });
            return (x, 1.0);
        }
        return (k_sindf(x as f64), k_cosdf(x as f64));
    }

    /* |x| ~<= 5*pi/4 */
    if ix <= 0x407b53d1 {
        if ix <= 0x4016cbe3 {
            /* |x| ~<= 3pi/4 */
            if sign != 0 {
                return (-k_cosdf(x as f64 + S1PIO2), k_sindf(x as f64 + S1PIO2));
            }
            return (k_cosdf(S1PIO2 - x as f64), k_sindf(S1PIO2 - x as f64));
        }
        /* -sin(x+c) is not correct if x+c could be 0: -0 vs +0 */
        let arg = if sign != 0 {
            x as f64 + S2PIO2
        } else {
            x as f64 - S2PIO2
        };
        return (-k_sindf(arg), -k_cosdf(arg));
    }

    /* |x| ~<= 9*pi/4 */
    if ix <= 0x40e231d5 {
        if ix <= 0x40afeddf {
            /* |x| ~<= 7*pi/4 */
            if sign != 0 {
                return (k_cosdf(x as f64 + S3PIO2), -k_sindf(x as f64 + S3PIO2));
            }
            return (-k_cosdf(x as f64 - S3PIO2), k_sindf(x as f64 - S3PIO2));
        }
        let arg = if sign != 0 {
            x as f64 + S4PIO2
        } else {
            x as f64 - S4PIO2
        };
        return (k_sindf(arg), k_cosdf(arg));
    }

    /* sin(Inf or NaN) is NaN */
    if ix >= 0x7f800000 {
        // deliberate musl idiom: inf - inf raises invalid, NaN propagates
        #[allow(clippy::eq_op)]
        return (x - x, x - x);
    }

    /* general argument reduction needed */
    let (n, y) = rem_pio2f(x);
    let s = k_sindf(y);
    let c = k_cosdf(y);
    match n & 3 {
        0 => (s, c),
        1 => (c, -s),
        2 => (-s, -c),
        _ => (-c, s),
    }
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{edges32, ulp_diff_f, XorShift64};

    // musl targets must be bit-exact vs the host; glibc rounds
    // differently by at most 1 ulp (measured; see sinf.rs/cosf.rs).
    const ULP: u32 = if cfg!(target_env = "musl") { 0 } else { 1 };

    #[test]
    fn differential() {
        let mut xs = edges32();
        let mut rng = XorShift64(0x51c0_f32f_32f3_2f32);
        for _ in 0..100_000 {
            xs.push(rng.next_f32_bits());
        }
        for &x in &xs {
            let (s, c) = super::sincosf(x);
            // bit-exact agreement with the crate's own sinf/cosf
            let (cs, cc) = (crate::sinf::sinf(x), crate::cosf::cosf(x));
            assert!(
                s.to_bits() == cs.to_bits() || (s.is_nan() && cs.is_nan()),
                "sincosf({x:e}).0 [{:#010x}] != sinf [{:#010x}]",
                s.to_bits(),
                cs.to_bits()
            );
            assert!(
                c.to_bits() == cc.to_bits() || (c.is_nan() && cc.is_nan()),
                "sincosf({x:e}).1 [{:#010x}] != cosf [{:#010x}]",
                c.to_bits(),
                cc.to_bits()
            );
            // and within budget of the host libm
            let (hs, hc) = x.sin_cos();
            assert!(
                ulp_diff_f(s, hs) <= ULP && ulp_diff_f(c, hc) <= ULP,
                "sincosf({x:e}): got ({s:e}, {c:e}), host ({hs:e}, {hc:e})"
            );
        }
    }
}
