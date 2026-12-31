//! expm1(x): port of musl src/math/expm1.c (origin: FreeBSD
//! /usr/src/lib/msun/src/s_expm1.c, Copyright (C) 1993 by Sun
//! Microsystems, Inc.; see musl COPYRIGHT).
//!
//! Method (musl comment, abridged; see the C source for the full
//! derivation):
//!   1. Argument reduction: x = k*ln2 + r, |r| <= 0.5*ln2, with a
//!      correction term c for the rounding error in r.
//!   2. expm1(r) approximated with a degree-5 Remez polynomial R1 in
//!      r*r on [0, 0.347] (error < 2^-61), evaluated in the specific
//!      way that minimizes accumulated rounding error; expm1(r+c) ~
//!      expm1(r) + c + r*c.
//!   3. Scale back: expm1(x) = 2^k*[expm1(r)+1] - 1, with k-specific
//!      paths for maximum accuracy.
//!
//! Special cases: expm1(INF) is INF, expm1(NaN) is NaN, expm1(-INF)
//! is -1; for finite argument, only expm1(0)=0 is exact.
//!
//! Accuracy: the error is always less than 1 ulp.

use crate::support::force_evalf;

const O_THRESHOLD: f64 = f64::from_bits(0x40862e42fefa39ef); // 7.09782712893383973096e+02
const LN2_HI: f64 = f64::from_bits(0x3fe62e42fee00000); // 6.93147180369123816490e-01
const LN2_LO: f64 = f64::from_bits(0x3dea39ef35793c76); // 1.90821492927058770002e-10
const INVLN2: f64 = f64::from_bits(0x3ff71547652b82fe); // 1.44269504088896338700e+00
                                                        /* Scaled Q's: Qn_here = 2**n * Qn_above, for R(2*z) where z = hxs = x*x/2: */
const Q1: f64 = f64::from_bits(0xbfa11111111110f4); // -3.33333333333331316428e-02
const Q2: f64 = f64::from_bits(0x3f5a01a019fe5585); // 1.58730158725481460165e-03
const Q3: f64 = f64::from_bits(0xbf14ce199eaadbb7); // -7.93650757867487942473e-05
const Q4: f64 = f64::from_bits(0x3ed0cfca86e65239); // 4.00821782732936239552e-06
const Q5: f64 = f64::from_bits(0xbe8afdb76e09c32d); // -2.01099218183624371326e-07

/// expm1(3): e^x - 1, accurate near 0. Port of musl src/math/expm1.c.
#[allow(clippy::many_single_char_names)] // ported musl code keeps musl's names
pub fn expm1(mut x: f64) -> f64 {
    let mut ui = x.to_bits();
    let hx = (ui >> 32) as u32 & 0x7fffffff;
    let k: i32;
    let sign = (ui >> 63) as u32;

    /* filter out huge and non-finite argument */
    if hx >= 0x4043687A {
        /* if |x|>=56*ln2 */
        if x.is_nan() {
            return x;
        }
        if sign != 0 {
            return -1.0;
        }
        if x > O_THRESHOLD {
            x *= f64::from_bits((0x3ff + 1023) << 52); // 0x1p1023
            return x;
        }
    }

    let mut c = 0.0;

    /* argument reduction */
    if hx > 0x3fd62e42 {
        /* if  |x| > 0.5 ln2 */
        let hi: f64;
        let lo: f64;
        if hx < 0x3FF0A2B2 {
            /* and |x| < 1.5 ln2 */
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
            let t = k as f64;
            hi = x - t * LN2_HI; /* t*ln2_hi is exact here */
            lo = t * LN2_LO;
        }
        x = hi - lo;
        c = (hi - x) - lo;
    } else if hx < 0x3c900000 {
        /* |x| < 2**-54, return x */
        if hx < 0x00100000 {
            force_evalf(x as f32);
        }
        return x;
    } else {
        k = 0;
    }

    /* x is now in primary range */
    let hfx = 0.5 * x;
    let hxs = x * hfx;
    let r1 = 1.0 + hxs * (Q1 + hxs * (Q2 + hxs * (Q3 + hxs * (Q4 + hxs * Q5))));
    let t = 3.0 - r1 * hfx;
    let mut e = hxs * ((r1 - t) / (6.0 - x * t));
    if k == 0 {
        /* c is 0 */
        return x - (x * e - hxs);
    }
    e = x * (e - c) - c;
    e -= hxs;
    /* exp(x) ~ 2^k (x_reduced - e + 1) */
    if k == -1 {
        return 0.5 * (x - e) - 0.5;
    }
    if k == 1 {
        if x < -0.25 {
            return -2.0 * (e - (x + 0.5));
        }
        return 1.0 + 2.0 * (x - e);
    }
    ui = ((0x3ff + k) as u64) << 52; /* 2^k */
    let twopk = f64::from_bits(ui);
    let y;
    #[allow(clippy::manual_range_contains)] // keep musl's explicit k bounds
    if k < 0 || k > 56 {
        /* suffice to return exp(x)-1 */
        y = x - e + 1.0;
        let y = if k == 1024 {
            y * 2.0 * f64::from_bits((0x3ff + 1023) << 52) // 0x1p1023
        } else {
            y * twopk
        };
        return y - 1.0;
    }
    ui = ((0x3ff - k) as u64) << 52; /* 2^-k */
    let uf = f64::from_bits(ui);
    if k < 20 {
        y = (x - e + (1.0 - uf)) * twopk;
    } else {
        y = (x - (e + uf) + 1.0) * twopk;
    }
    y
}

#[cfg(test)]
// ULP is 0 on the musl targets by design; keep one cross-target `<=` assert.
#[allow(clippy::absurd_extreme_comparisons)]
mod tests {
    use crate::testing::{check1, ulp_diff, XorShift64};

    // On the qemu-musl targets the oracle is musl itself: bit-exact.
    // On glibc hosts: musl's expm1 is the Sun-derived code (error < 1
    // ulp by its own analysis) while glibc uses a different
    // implementation; measured 1 sample at 1 ulp per 160k, budget 2
    // for glibc-version variance.
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 2 };

    #[test]
    fn differential() {
        check1("expm1", super::expm1, f64::exp_m1, ULP, 100_000);
        let mut rng = XorShift64(0xeb1);
        for _ in 0..20_000 {
            let x = rng.next_f64_range(-760.0, 760.0);
            let (got, want) = (super::expm1(x), x.exp_m1());
            assert!(
                ulp_diff(got, want) <= ULP,
                "expm1({x:e}): got {got:e}, host {want:e}"
            );
        }
    }
}
