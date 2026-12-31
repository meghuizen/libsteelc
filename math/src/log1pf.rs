//! log1pf: single-precision log(1+x) — port of musl
//! src/math/log1pf.c (origin: FreeBSD
//! /usr/src/lib/msun/src/s_log1pf.c; Copyright (C) 1993 by Sun
//! Microsystems, Inc., developed at SunPro).

use crate::support::force_evalf;

const LN2_HI: f32 = f32::from_bits(0x3f317180); // 6.9313812256e-01
const LN2_LO: f32 = f32::from_bits(0x3717f7d1); // 9.0580006145e-06

// |(log(1+s)-log(1-s))/s - Lg(s)| < 2**-34.24 (~[-4.95e-11, 4.97e-11]).
const LG1: f32 = f32::from_bits(0x3f2aaaaa); // 0xaaaaaa.0p-24 = 0.66666662693
const LG2: f32 = f32::from_bits(0x3eccce13); // 0xccce13.0p-25 = 0.40000972152
const LG3: f32 = f32::from_bits(0x3e91e9ee); // 0x91e9ee.0p-25 = 0.28498786688
const LG4: f32 = f32::from_bits(0x3e789e26); // 0xf89e26.0p-26 = 0.24279078841

/// log1pf(3): single-precision log(1+x) — port of musl
/// src/math/log1pf.c.
#[allow(clippy::eq_op)] // deliberate: (x-x)/0 must execute to raise FE_INVALID
pub fn log1pf(x: f32) -> f32 {
    let ix = x.to_bits();
    let mut k: i32 = 1;
    let mut c: f32 = 0.0;
    let mut f: f32 = x;

    if ix < 0x3ed4_13d0 || ix >> 31 != 0 {
        // 1+x < sqrt(2)+
        if ix >= 0xbf80_0000 {
            // x <= -1.0
            if x == -1.0 {
                return x / 0.0; // log1p(-1)=+inf
            }
            return (x - x) / 0.0; // log1p(x<-1)=NaN
        }
        if ix << 1 < 0x3380_0000 << 1 {
            // |x| < 2**-24
            // underflow if subnormal
            if (ix & 0x7f80_0000) == 0 {
                force_evalf(x * x);
            }
            return x;
        }
        if ix <= 0xbe95_f619 {
            // sqrt(2)/2- <= 1+x < sqrt(2)+
            k = 0;
            c = 0.0;
            f = x;
        }
    } else if ix >= 0x7f80_0000 {
        return x;
    }
    if k != 0 {
        let u = 1.0 + x;
        let mut iu = u.to_bits();
        iu = iu.wrapping_add(0x3f80_0000 - 0x3f35_04f3);
        k = (iu >> 23) as i32 - 0x7f;
        // correction term ~ log(1+x)-log(u), avoid underflow in c/u
        if k < 25 {
            c = if k >= 2 { 1.0 - (u - x) } else { x - (u - 1.0) };
            c /= u;
        } else {
            c = 0.0;
        }
        // reduce u into [sqrt(2)/2, sqrt(2)]
        iu = (iu & 0x007f_ffff) + 0x3f35_04f3;
        f = f32::from_bits(iu) - 1.0;
    }
    let s = f / (2.0 + f);
    let z = s * s;
    let w = z * z;
    let t1 = w * (LG2 + w * LG4);
    let t2 = z * (LG1 + w * LG3);
    let r = t2 + t1;
    let hfsq = 0.5 * f * f;
    let dk = k as f32;
    s * (hfsq + r) + (dk * LN2_LO + c) - hfsq + f + dk * LN2_HI
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check1f, ulp_diff_f, XorShift64};

    // musl's Sun/FreeBSD log1pf is not correctly rounded (glibc's
    // host oracle is); observed differences stay within 1 ulp, budget
    // kept at the documented 2 for headroom. On musl targets the
    // oracle is this very algorithm: bit-exact.
    const ULP: u32 = if cfg!(target_env = "musl") { 0 } else { 2 };

    fn assert_close(x: f32) {
        let got = super::log1pf(x);
        let want = x.ln_1p();
        let ok = (got.is_nan() && want.is_nan())
            || if ULP == 0 {
                got.to_bits() == want.to_bits()
            } else {
                ulp_diff_f(got, want) <= ULP
            };
        assert!(
            ok,
            "log1pf({x:e} [{:#010x}]): got {got:e} [{:#010x}], want {want:e} [{:#010x}]",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
    }

    #[test]
    fn differential() {
        check1f("log1pf", super::log1pf, f32::ln_1p, ULP, 100_000);
    }

    #[test]
    fn targeted_range() {
        // Fine sweep over (-1, 4): the cancellation-heavy region.
        let mut rng = XorShift64(0x5eed_0007);
        for _ in 0..100_000 {
            assert_close(rng.next_f64_range(-1.0, 4.0) as f32);
        }
        // Exponent-uniform positives up to 1e10 (bit-space uniform).
        let hi = 1e10f32.to_bits();
        for _ in 0..100_000 {
            assert_close(f32::from_bits(rng.next_u64() as u32 % (hi + 1)));
        }
    }
}
