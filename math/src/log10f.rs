//! log10f: single-precision base-10 logarithm — port of musl
//! src/math/log10f.c (origin: FreeBSD
//! /usr/src/lib/msun/src/e_log10f.c; Copyright (C) 1993 by Sun
//! Microsystems, Inc., developed at SunPro).
//!
//! See comments in musl's log10.c.

const IVLN10HI: f32 = f32::from_bits(0x3ede6000); //  4.3432617188e-01
const IVLN10LO: f32 = f32::from_bits(0xb804ead9); // -3.1689971365e-05
const LOG10_2HI: f32 = f32::from_bits(0x3e9a2080); //  3.0102920532e-01
const LOG10_2LO: f32 = f32::from_bits(0x355427db); //  7.9034151668e-07

// |(log(1+s)-log(1-s))/s - Lg(s)| < 2**-34.24 (~[-4.95e-11, 4.97e-11]).
const LG1: f32 = f32::from_bits(0x3f2aaaaa); // 0xaaaaaa.0p-24 = 0.66666662693
const LG2: f32 = f32::from_bits(0x3eccce13); // 0xccce13.0p-25 = 0.40000972152
const LG3: f32 = f32::from_bits(0x3e91e9ee); // 0x91e9ee.0p-25 = 0.28498786688
const LG4: f32 = f32::from_bits(0x3e789e26); // 0xf89e26.0p-26 = 0.24279078841

/// log10f(3): single-precision base-10 logarithm — port of musl
/// src/math/log10f.c.
#[allow(clippy::eq_op)] // deliberate: (x-x)/0 must execute to raise FE_INVALID
pub fn log10f(x: f32) -> f32 {
    let mut x = x;
    let mut ix = x.to_bits();
    let mut k: i32 = 0;
    if ix < 0x0080_0000 || ix >> 31 != 0 {
        // x < 2**-126
        if ix << 1 == 0 {
            return -1.0 / (x * x); // log(+-0)=-inf
        }
        if ix >> 31 != 0 {
            return (x - x) / 0.0; // log(-#) = NaN
        }
        // subnormal number, scale up x
        k -= 25;
        x *= f32::from_bits(0x4c00_0000); // 0x1p25f
        ix = x.to_bits();
    } else if ix >= 0x7f80_0000 {
        return x;
    } else if ix == 0x3f80_0000 {
        return 0.0;
    }

    // reduce x into [sqrt(2)/2, sqrt(2)]
    ix = ix.wrapping_add(0x3f80_0000 - 0x3f35_04f3);
    k += (ix >> 23) as i32 - 0x7f;
    ix = (ix & 0x007f_ffff) + 0x3f35_04f3;
    x = f32::from_bits(ix);

    let f = x - 1.0;
    let s = f / (2.0 + f);
    let z = s * s;
    let w = z * z;
    let t1 = w * (LG2 + w * LG4);
    let t2 = z * (LG1 + w * LG3);
    let r = t2 + t1;
    let hfsq = 0.5 * f * f;

    let mut hi = f - hfsq;
    let mut ui = hi.to_bits();
    ui &= 0xffff_f000;
    hi = f32::from_bits(ui);
    let lo = f - hi - hfsq + s * (hfsq + r);
    let dk = k as f32;
    dk * LOG10_2LO + (lo + hi) * IVLN10LO + lo * IVLN10HI + hi * IVLN10HI + dk * LOG10_2HI
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check1f, ulp_diff_f, XorShift64};

    // musl's Sun/FreeBSD log10f is not correctly rounded (glibc's
    // host oracle is); observed differences stay within 1 ulp, budget
    // kept at the documented 2 for headroom. On musl targets the
    // oracle is this very algorithm: bit-exact.
    const ULP: u32 = if cfg!(target_env = "musl") { 0 } else { 2 };

    fn assert_close(x: f32) {
        let got = super::log10f(x);
        let want = x.log10();
        let ok = (got.is_nan() && want.is_nan())
            || if ULP == 0 {
                got.to_bits() == want.to_bits()
            } else {
                ulp_diff_f(got, want) <= ULP
            };
        assert!(
            ok,
            "log10f({x:e} [{:#010x}]): got {got:e} [{:#010x}], want {want:e} [{:#010x}]",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
    }

    #[test]
    fn differential() {
        check1f("log10f", super::log10f, f32::log10, ULP, 100_000);
    }

    #[test]
    fn targeted_range() {
        // Every positive finite bit pattern class: uniform over the
        // bit space of (0, 3.4e38] (exponent-uniform values).
        let mut rng = XorShift64(0x5eed_0006);
        for _ in 0..100_000 {
            assert_close(f32::from_bits(rng.next_u64() as u32 % 0x7f80_0001));
        }
        // Fine sweep over (0, 2), around the x == 1 cancellation.
        for _ in 0..100_000 {
            assert_close(rng.next_f64_range(0.0, 2.0) as f32);
        }
    }
}
