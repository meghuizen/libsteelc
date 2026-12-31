//! __rem_pio2f: float argument reduction mod pi/2; port of musl
//! src/math/__rem_pio2f.c (origin: FreeBSD msun e_rem_pio2f.c).

// origin: FreeBSD /usr/src/lib/msun/src/e_rem_pio2f.c
//
// Conversion to float by Ian Lance Taylor, Cygnus Support, ian@cygnus.com.
// Debugged and optimized by Bruce D. Evans.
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
// __rem_pio2f(x,y)
//
// return the remainder of x rem pi/2 in *y
// use double precision for everything except passing x
// use __rem_pio2_large() for large x

use crate::rem_pio2_large::rem_pio2_large;

// EPS is DBL_EPSILON (FLT_EVAL_METHOD == 0 on all our targets).
const TOINT: f64 = f64::from_bits(0x4338000000000000); // 1.5/EPS = 0x1.8p52

// invpio2:  53 bits of 2/pi
// pio2_1:   first 25 bits of pi/2
// pio2_1t:  pi/2 - pio2_1
const PIO4: f64 = f64::from_bits(0x3FE921FB60000000); // 0x1.921fb6p-1
const INVPIO2: f64 = f64::from_bits(0x3FE45F306DC9C883); // 6.36619772367581382433e-01
const PIO2_1: f64 = f64::from_bits(0x3FF921FB50000000); // 1.57079631090164184570e+00
const PIO2_1T: f64 = f64::from_bits(0x3E5110B4611A6263); // 1.58932547735281966916e-08

/// musl `__rem_pio2f`: returns `(n, y)` with the remainder of x rem
/// pi/2 in `y`, using double precision for everything except passing
/// x; uses [`rem_pio2_large`] for large x.
pub(crate) fn rem_pio2f(x: f32) -> (i32, f64) {
    let ui = x.to_bits();
    let ix = ui & 0x7fffffff;
    /* 25+53 bit pi is good enough for medium size */
    if ix < 0x4dc90fdb {
        /* |x| ~< 2^28*(pi/2), medium size */
        /* Use a specialized rint() to get fn. */
        let mut f_n = x as f64 * INVPIO2 + TOINT - TOINT;
        let mut n = f_n as i32;
        let mut y = x as f64 - f_n * PIO2_1 - f_n * PIO2_1T;
        /* Matters with directed rounding. */
        if y < -PIO4 {
            n -= 1;
            f_n -= 1.0;
            y = x as f64 - f_n * PIO2_1 - f_n * PIO2_1T;
        } else if y > PIO4 {
            n += 1;
            f_n += 1.0;
            y = x as f64 - f_n * PIO2_1 - f_n * PIO2_1T;
        }
        return (n, y);
    }
    if ix >= 0x7f800000 {
        /* x is inf or NaN */
        // deliberate musl idiom: inf - inf raises invalid, NaN propagates
        #[allow(clippy::eq_op)]
        return (0, (x - x) as f64);
    }
    /* scale x into [2^23, 2^24-1] */
    let sign = ui >> 31;
    let e0 = (ix >> 23) as i32 - (0x7f + 23); /* e0 = ilogb(|x|)-23, positive */
    let tx = [f32::from_bits(ix - ((e0 as u32) << 23)) as f64];
    let mut ty = [0.0f64];
    let n = rem_pio2_large(&tx, &mut ty, e0, 0);
    if sign != 0 {
        return (-n, -ty[0]);
    }
    (n, ty[0])
}

/// Shared targeted-range sweeps for the sinf/cosf/tanf differential
/// tests: these ranges stress every branch of [`rem_pio2f`] (the
/// small-multiple-of-pi/2 fast paths in the callers, the medium rint
/// path, and the Payne-Hanek [`rem_pio2_large`] path).
#[cfg(test)]
pub(crate) mod test_ranges {
    use crate::testing::{ulp_diff_f, XorShift64};

    /// Sweep `ours` vs `host` over the trig stress ranges at
    /// `max_ulp` (0 = bit-exact modulo NaN payload).
    pub(crate) fn sweep(name: &str, ours: fn(f32) -> f32, host: fn(f32) -> f32, max_ulp: u32) {
        let mut bad = 0usize;
        let mut check = |x: f32| {
            let (got, want) = (ours(x), host(x));
            let d = ulp_diff_f(got, want);
            if d > max_ulp {
                if bad < 20 {
                    std::eprintln!(
                        "{name}({x:e} [{:#010x}]): got {got:e} [{:#010x}], host {want:e} [{:#010x}], {d} ulp",
                        x.to_bits(),
                        got.to_bits(),
                        want.to_bits()
                    );
                }
                bad += 1;
            }
        };

        let mut rng = XorShift64(0xf10a_75ee_dc0d_e001);
        // dense [-2pi, 2pi]: the small-multiple-of-pi/2 fast paths
        for _ in 0..100_000 {
            let two_pi = 2.0 * core::f64::consts::PI;
            check(rng.next_f64_range(-two_pi, two_pi) as f32);
        }
        // [-1e6, 1e6]: the medium rint-based reduction
        for _ in 0..100_000 {
            check(rng.next_f64_range(-1e6, 1e6) as f32);
        }
        // [~1e9, ~3e38] log-uniform-ish (random exponent + mantissa):
        // the Payne-Hanek path
        for _ in 0..20_000 {
            let e = 0x9b + (rng.next_u64() % (0xfe - 0x9b)) as u32;
            let m = (rng.next_u64() as u32) & ((1u32 << 23) - 1);
            let x = f32::from_bits((e << 23) | m);
            check(x);
            check(-x);
        }
        // integer multiples of pi/2 (as floats): maximal cancellation
        for k in (1u32..=1_000_000).step_by(7) {
            let x = k as f32 * core::f32::consts::FRAC_PI_2;
            check(x);
            check(-x);
        }
        // the medium/large boundary 2^28*(pi/2) and its neighbors
        for d in 0..=200u32 {
            check(f32::from_bits(0x4dc90fdb - 100 + d));
        }
        assert!(
            bad == 0,
            "{name} ranges: {bad} mismatches (max_ulp={max_ulp})"
        );
    }
}
