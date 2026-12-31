//! sinh: port of musl src/math/sinh.c.
//!
//! ```text
//! sinh(x) = (exp(x) - 1/exp(x))/2
//!         = (exp(x)-1 + (exp(x)-1)/exp(x))/2
//!         = x + x^3/6 + o(x^5)
//! ```

use crate::expm1::expm1;
use crate::expo2::expo2;

/// sinh(3): port of musl src/math/sinh.c.
pub fn sinh(x: f64) -> f64 {
    let mut ui = x.to_bits();
    let mut h = 0.5;
    if ui >> 63 != 0 {
        h = -h;
    }
    /* |x| */
    ui &= u64::MAX / 2;
    let absx = f64::from_bits(ui);
    let w = (ui >> 32) as u32;

    /* |x| < log(DBL_MAX) */
    if w < 0x40862e42 {
        let t = expm1(absx);
        if w < 0x3ff00000 {
            if w < 0x3ff00000 - (26 << 20) {
                /* note: inexact and underflow are raised by expm1 */
                /* note: this branch avoids spurious underflow */
                return x;
            }
            return h * (2.0 * t - t * t / (t + 1.0));
        }
        /* note: |x|>log(0x1p26)+eps could be just h*exp(x) */
        return h * (t + t / (t + 1.0));
    }

    /* |x| > log(DBL_MAX) or nan */
    /* note: the result is stored to handle overflow */
    expo2(absx, 2.0 * h)
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check1, ulp_diff, XorShift64};

    /// Host budget: measured max 1 ulp vs glibc 2.42 over all test
    /// distributions (musl's expm1-based path is faithful; glibc is
    /// correctly rounded). musl targets must be bit-exact.
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 1 };

    fn run(x: f64, worst: &mut u64) {
        let (got, want) = (super::sinh(x), f64::sinh(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff(got, want)
        };
        assert!(
            d <= ULP,
            "sinh({x:e} [{:#018x}]): got {:#018x}, host {:#018x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check1("sinh", super::sinh, f64::sinh, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0x51a4_0001_dead_0001);
        // overflow edges live near +-710.47
        for _ in 0..200_000 {
            run(rng.next_f64_range(-712.0, 712.0), &mut worst);
        }
        // straddle the overflow threshold bit-by-bit
        let thresh = 710.475_860_073_944_f64;
        for k in 0..1000u64 {
            run(f64::from_bits(thresh.to_bits() - k), &mut worst);
            run(f64::from_bits(thresh.to_bits() + k), &mut worst);
            run(-f64::from_bits(thresh.to_bits() - k), &mut worst);
            run(-f64::from_bits(thresh.to_bits() + k), &mut worst);
        }
        eprintln!("sinh dense max ulp: {worst}");
    }
}
