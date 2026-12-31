//! __rem_pio2: double argument reduction mod pi/2; port of musl
//! src/math/__rem_pio2.c (origin: FreeBSD msun e_rem_pio2.c).

// origin: FreeBSD /usr/src/lib/msun/src/e_rem_pio2.c
//
// ====================================================
// Copyright (C) 1993 by Sun Microsystems, Inc. All rights reserved.
//
// Developed at SunSoft, a Sun Microsystems, Inc. business.
// Permission to use, copy, modify, and distribute this
// software is freely granted, provided that this notice
// is preserved.
// ====================================================
//
// Optimized by Bruce D. Evans.
//
// __rem_pio2(x,y)
//
// return the remainder of x rem pi/2 in y[0]+y[1]
// use __rem_pio2_large() for large x

use crate::rem_pio2_large::rem_pio2_large;

// EPS is DBL_EPSILON (FLT_EVAL_METHOD == 0 on all our targets).
const TOINT: f64 = f64::from_bits(0x4338000000000000); // 1.5/EPS = 0x1.8p52

// invpio2:  53 bits of 2/pi
// pio2_1:   first  33 bit of pi/2
// pio2_1t:  pi/2 - pio2_1
// pio2_2:   second 33 bit of pi/2
// pio2_2t:  pi/2 - (pio2_1+pio2_2)
// pio2_3:   third  33 bit of pi/2
// pio2_3t:  pi/2 - (pio2_1+pio2_2+pio2_3)
const PIO4: f64 = f64::from_bits(0x3FE921FB54442D18); // 0x1.921fb54442d18p-1
const INVPIO2: f64 = f64::from_bits(0x3FE45F306DC9C883); // 6.36619772367581382433e-01
const PIO2_1: f64 = f64::from_bits(0x3FF921FB54400000); // 1.57079632673412561417e+00
const PIO2_1T: f64 = f64::from_bits(0x3DD0B4611A626331); // 6.07710050650619224932e-11
const PIO2_2: f64 = f64::from_bits(0x3DD0B4611A600000); // 6.07710050630396597660e-11
const PIO2_2T: f64 = f64::from_bits(0x3BA3198A2E037073); // 2.02226624879595063154e-21
const PIO2_3: f64 = f64::from_bits(0x3BA3198A2E000000); // 2.02226624871116645580e-21
const PIO2_3T: f64 = f64::from_bits(0x397B839A252049C1); // 8.47842766036889956997e-32

/// C's `medium:` label in `__rem_pio2`: reduction for
/// |x| ~< 2^20*(pi/2) via rounding x/(pi/2) to the nearest integer.
fn medium(x: f64, ix: u32) -> (i32, [f64; 2]) {
    let mut y = [0.0f64; 2];

    /* rint(x/(pi/2)) */
    let mut f_n = x * INVPIO2 + TOINT - TOINT;
    let mut n = f_n as i32;
    let mut r = x - f_n * PIO2_1;
    let mut w = f_n * PIO2_1T; /* 1st round, good to 85 bits */
    /* Matters with directed rounding. */
    if r - w < -PIO4 {
        n -= 1;
        f_n -= 1.0;
        r = x - f_n * PIO2_1;
        w = f_n * PIO2_1T;
    } else if r - w > PIO4 {
        n += 1;
        f_n += 1.0;
        r = x - f_n * PIO2_1;
        w = f_n * PIO2_1T;
    }
    y[0] = r - w;
    let ey = (y[0].to_bits() >> 52 & 0x7ff) as i32;
    let ex = (ix >> 20) as i32;
    if ex - ey > 16 {
        /* 2nd round, good to 118 bits */
        let t = r;
        w = f_n * PIO2_2;
        r = t - w;
        w = f_n * PIO2_2T - ((t - r) - w);
        y[0] = r - w;
        let ey = (y[0].to_bits() >> 52 & 0x7ff) as i32;
        if ex - ey > 49 {
            /* 3rd round, good to 151 bits, covers all cases */
            let t = r;
            w = f_n * PIO2_3;
            r = t - w;
            w = f_n * PIO2_3T - ((t - r) - w);
            y[0] = r - w;
        }
    }
    y[1] = (r - y[0]) - w;
    (n, y)
}

/// musl `__rem_pio2`: returns `(n, y)` with the remainder of x rem
/// pi/2 in `y[0]+y[1]`; uses [`rem_pio2_large`] for large x. The
/// caller must handle the case when reduction is not needed:
/// |x| ~<= pi/4.
pub(crate) fn rem_pio2(x: f64) -> (i32, [f64; 2]) {
    let u = x.to_bits();
    let sign = (u >> 63) as i32;
    let ix = (u >> 32) as u32 & 0x7fffffff;
    if ix <= 0x400f6a7a {
        /* |x| ~<= 5pi/4 */
        if (ix & 0xfffff) == 0x921fb {
            /* |x| ~= pi/2 or 2pi/2 */
            return medium(x, ix); /* cancellation -- use medium case */
        }
        if ix <= 0x4002d97c {
            /* |x| ~<= 3pi/4 */
            if sign == 0 {
                let z = x - PIO2_1; /* one round good to 85 bits */
                let y0 = z - PIO2_1T;
                let y1 = (z - y0) - PIO2_1T;
                return (1, [y0, y1]);
            } else {
                let z = x + PIO2_1;
                let y0 = z + PIO2_1T;
                let y1 = (z - y0) + PIO2_1T;
                return (-1, [y0, y1]);
            }
        } else if sign == 0 {
            let z = x - 2.0 * PIO2_1;
            let y0 = z - 2.0 * PIO2_1T;
            let y1 = (z - y0) - 2.0 * PIO2_1T;
            return (2, [y0, y1]);
        } else {
            let z = x + 2.0 * PIO2_1;
            let y0 = z + 2.0 * PIO2_1T;
            let y1 = (z - y0) + 2.0 * PIO2_1T;
            return (-2, [y0, y1]);
        }
    }
    if ix <= 0x401c463b {
        /* |x| ~<= 9pi/4 */
        if ix <= 0x4015fdbc {
            /* |x| ~<= 7pi/4 */
            if ix == 0x4012d97c {
                /* |x| ~= 3pi/2 */
                return medium(x, ix);
            }
            if sign == 0 {
                let z = x - 3.0 * PIO2_1;
                let y0 = z - 3.0 * PIO2_1T;
                let y1 = (z - y0) - 3.0 * PIO2_1T;
                return (3, [y0, y1]);
            } else {
                let z = x + 3.0 * PIO2_1;
                let y0 = z + 3.0 * PIO2_1T;
                let y1 = (z - y0) + 3.0 * PIO2_1T;
                return (-3, [y0, y1]);
            }
        } else {
            if ix == 0x401921fb {
                /* |x| ~= 4pi/2 */
                return medium(x, ix);
            }
            if sign == 0 {
                let z = x - 4.0 * PIO2_1;
                let y0 = z - 4.0 * PIO2_1T;
                let y1 = (z - y0) - 4.0 * PIO2_1T;
                return (4, [y0, y1]);
            } else {
                let z = x + 4.0 * PIO2_1;
                let y0 = z + 4.0 * PIO2_1T;
                let y1 = (z - y0) + 4.0 * PIO2_1T;
                return (-4, [y0, y1]);
            }
        }
    }
    if ix < 0x413921fb {
        /* |x| ~< 2^20*(pi/2), medium size */
        return medium(x, ix);
    }
    /*
     * all other (large) arguments
     */
    if ix >= 0x7ff00000 {
        /* x is inf or NaN */
        // deliberate musl idiom: inf - inf raises invalid, NaN propagates
        #[allow(clippy::eq_op)]
        let y0 = x - x;
        return (0, [y0, y0]);
    }
    /* set z = scalbn(|x|,-ilogb(x)+23) */
    let mut ui = u;
    ui &= u64::MAX >> 12;
    ui |= (0x3ff + 23) << 52;
    let mut z = f64::from_bits(ui);
    let mut tx = [0.0f64; 3];
    for txi in tx.iter_mut().take(2) {
        *txi = z as i32 as f64;
        z = (z - *txi) * f64::from_bits(0x4170000000000000); // 0x1p24
    }
    tx[2] = z;
    /* skip zero terms, first term is non-zero */
    let mut i = 2;
    while tx[i] == 0.0 {
        i -= 1;
    }
    let mut ty = [0.0f64; 2];
    let n = rem_pio2_large(&tx[..=i], &mut ty, (ix >> 20) as i32 - (0x3ff + 23), 1);
    if sign != 0 {
        return (-n, [-ty[0], -ty[1]]);
    }
    (n, [ty[0], ty[1]])
}

/// Shared targeted-range sweeps for the sin/cos/tan differential
/// tests: these ranges stress every branch of [`rem_pio2`] (small
/// multiples of pi/2, the medium rint path with its 2nd/3rd rounds,
/// and the Payne-Hanek [`rem_pio2_large`] path with its known worst
/// cases).
#[cfg(test)]
pub(crate) mod test_ranges {
    use crate::testing::{ulp_diff, XorShift64};

    /// Sweep `ours` vs `host` over the trig stress ranges at
    /// `max_ulp` (0 = bit-exact modulo NaN payload).
    pub(crate) fn sweep(name: &str, ours: fn(f64) -> f64, host: fn(f64) -> f64, max_ulp: u64) {
        let mut bad = 0usize;
        let mut check = |x: f64| {
            let (got, want) = (ours(x), host(x));
            let d = ulp_diff(got, want);
            if d > max_ulp {
                if bad < 20 {
                    std::eprintln!(
                        "{name}({x:e} [{:#018x}]): got {got:e} [{:#018x}], host {want:e} [{:#018x}], {d} ulp",
                        x.to_bits(),
                        got.to_bits(),
                        want.to_bits()
                    );
                }
                bad += 1;
            }
        };

        let mut rng = XorShift64(0x5eed_1234_5678_9abc);
        // dense [-2pi, 2pi]: the small-multiple-of-pi/2 fast paths
        for _ in 0..100_000 {
            check(rng.next_f64_range(-2.0 * core::f64::consts::PI, 2.0 * core::f64::consts::PI));
        }
        // [-1e6, 1e6]: the medium rint-based reduction
        for _ in 0..100_000 {
            check(rng.next_f64_range(-1e6, 1e6));
        }
        // [1e6, ~1e300] log-uniform-ish (random exponent + mantissa):
        // the Payne-Hanek path
        for _ in 0..20_000 {
            let e = 0x413 + rng.next_u64() % (0x7fd - 0x413);
            let m = rng.next_u64() & ((1u64 << 52) - 1);
            let x = f64::from_bits((e << 52) | m);
            check(x);
            check(-x);
        }
        // integer multiples of pi/2 (as doubles): maximal cancellation
        for k in (1u32..=1_000_000).step_by(7) {
            let x = k as f64 * core::f64::consts::FRAC_PI_2;
            check(x);
            check(-x);
        }
        // the medium/large boundary 0x1p20*(pi/2) and its neighbors
        for d in 0..=1000u64 {
            check(f64::from_bits(0x413921fb54442d18 - 500 + d));
        }
        // famous argument-reduction worst case: 0x1.6ac5b262ca1ffp+849
        // (closest double to a multiple of pi/2 in a huge range)
        for d in 0..=40u64 {
            check(f64::from_bits(0x7506AC5B262CA1FF - 20 + d));
        }
        assert!(
            bad == 0,
            "{name} ranges: {bad} mismatches (max_ulp={max_ulp})"
        );
    }
}
