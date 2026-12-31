//! sincos: port of musl src/math/sincos.c (derived from FreeBSD msun
//! s_sin.c).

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

use crate::k_cos::k_cos;
use crate::k_sin::k_sin;
use crate::rem_pio2::rem_pio2;
use crate::support::force_eval;

/// sincos(3) (GNU extension): returns `(sin(x), cos(x))`; the C ABI
/// out-pointers live in cabi.
pub fn sincos(x: f64) -> (f64, f64) {
    let mut ix = (x.to_bits() >> 32) as u32;
    ix &= 0x7fffffff;

    /* |x| ~< pi/4 */
    if ix <= 0x3fe921fb {
        /* if |x| < 2**-27 * sqrt(2) */
        if ix < 0x3e46a09e {
            /* raise inexact if x!=0 and underflow if subnormal */
            force_eval(if ix < 0x00100000 {
                x / f64::from_bits((0x3ff + 120) << 52) // x/0x1p120f
            } else {
                x + f64::from_bits((0x3ff + 120) << 52) // x+0x1p120f
            });
            return (x, 1.0);
        }
        return (k_sin(x, 0.0, 0), k_cos(x, 0.0));
    }

    /* sincos(Inf or NaN) is NaN */
    if ix >= 0x7ff00000 {
        // deliberate musl idiom: inf - inf raises invalid, NaN propagates
        #[allow(clippy::eq_op)]
        return (x - x, x - x);
    }

    /* argument reduction needed */
    let (n, y) = rem_pio2(x);
    let s = k_sin(y[0], y[1], 1);
    let c = k_cos(y[0], y[1]);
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
    use crate::testing::{edges64, ulp_diff, XorShift64};

    // musl targets must be bit-exact vs the host; glibc rounds
    // differently by at most 1 ulp (measured; see sin.rs/cos.rs).
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 1 };

    #[test]
    fn differential() {
        let mut xs = edges64();
        let mut rng = XorShift64(0x51c0_51c0_51c0_51c0);
        for _ in 0..100_000 {
            xs.push(rng.next_f64_bits());
        }
        for &x in &xs {
            let (s, c) = super::sincos(x);
            // bit-exact agreement with the crate's own sin/cos
            let (cs, cc) = (crate::sin::sin(x), crate::cos::cos(x));
            assert!(
                s.to_bits() == cs.to_bits() || (s.is_nan() && cs.is_nan()),
                "sincos({x:e}).0 [{:#018x}] != sin [{:#018x}]",
                s.to_bits(),
                cs.to_bits()
            );
            assert!(
                c.to_bits() == cc.to_bits() || (c.is_nan() && cc.is_nan()),
                "sincos({x:e}).1 [{:#018x}] != cos [{:#018x}]",
                c.to_bits(),
                cc.to_bits()
            );
            // and within budget of the host libm
            let (hs, hc) = x.sin_cos();
            assert!(
                ulp_diff(s, hs) <= ULP && ulp_diff(c, hc) <= ULP,
                "sincos({x:e}): got ({s:e}, {c:e}), host ({hs:e}, {hc:e})"
            );
        }
    }

    #[test]
    fn pythagorean_identity() {
        // sin^2 + cos^2 ~= 1 (forgiving tolerance; pure sanity)
        let mut rng = XorShift64(0x9d2c5680_1bd11bd1);
        for _ in 0..50_000 {
            let x = rng.next_f64_range(-1e6, 1e6);
            let (s, c) = super::sincos(x);
            let p = s * s + c * c;
            assert!((p - 1.0).abs() < 1e-15, "sin^2+cos^2 at {x:e}: {p:e}");
        }
    }

    #[test]
    fn periodicity() {
        // sin(x + 2pi*k) ~= sin(x): 2pi*k as double carries an error
        // of ~k*2.4e-16, so keep k small and the tolerance loose.
        let two_pi = 2.0 * core::f64::consts::PI;
        let mut rng = XorShift64(0x0123_4567_89ab_cdef);
        for _ in 0..10_000 {
            let x = rng.next_f64_range(-3.0, 3.0);
            let (s0, c0) = super::sincos(x);
            let (s1, c1) = super::sincos(x + 100.0 * two_pi);
            assert!((s0 - s1).abs() < 1e-12, "sin periodicity at {x:e}");
            assert!((c0 - c1).abs() < 1e-12, "cos periodicity at {x:e}");
        }
    }
}
