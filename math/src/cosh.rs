//! cosh: port of musl src/math/cosh.c.
//!
//! ```text
//! cosh(x) = (exp(x) + 1/exp(x))/2
//!         = 1 + 0.5*(exp(x)-1)*(exp(x)-1)/exp(x)
//!         = 1 + x*x/2 + o(x^4)
//! ```

use crate::exp::exp;
use crate::expm1::expm1;
use crate::expo2::expo2;
use crate::support::force_eval;

/// 0x1p120f (exact in f64; the C literal promotes to double).
const X1P120: f64 = f64::from_bits(0x4770000000000000);

/// cosh(3): port of musl src/math/cosh.c.
pub fn cosh(x: f64) -> f64 {
    let mut ui = x.to_bits();

    /* |x| */
    ui &= u64::MAX / 2;
    let x = f64::from_bits(ui);
    let w = (ui >> 32) as u32;

    /* |x| < log(2) */
    if w < 0x3fe62e42 {
        if w < 0x3ff00000 - (26 << 20) {
            /* raise inexact if x!=0 */
            force_eval(x + X1P120);
            return 1.0;
        }
        let t = expm1(x);
        return 1.0 + t * t / (2.0 * (1.0 + t));
    }

    /* |x| < log(DBL_MAX) */
    if w < 0x40862e42 {
        let t = exp(x);
        /* note: if x>log(0x1p26) then the 1/t is not needed */
        return 0.5 * (t + 1.0 / t);
    }

    /* |x| > log(DBL_MAX) or nan */
    /* note: the result is stored to handle overflow */
    expo2(x, 1.0)
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check1, ulp_diff, XorShift64};

    /// Host budget: measured max 1 ulp vs glibc 2.42 over all test
    /// distributions (musl is faithful, glibc correctly rounded).
    /// musl targets must be bit-exact.
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 1 };

    fn run(x: f64, worst: &mut u64) {
        let (got, want) = (super::cosh(x), f64::cosh(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff(got, want)
        };
        assert!(
            d <= ULP,
            "cosh({x:e} [{:#018x}]): got {:#018x}, host {:#018x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check1("cosh", super::cosh, f64::cosh, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0xc054_0001_beef_0001);
        // overflow edges live near +-710.47
        for _ in 0..200_000 {
            run(rng.next_f64_range(-712.0, 712.0), &mut worst);
        }
        let thresh = 710.475_860_073_944_f64;
        for k in 0..1000u64 {
            run(f64::from_bits(thresh.to_bits() - k), &mut worst);
            run(f64::from_bits(thresh.to_bits() + k), &mut worst);
            run(-f64::from_bits(thresh.to_bits() - k), &mut worst);
            run(-f64::from_bits(thresh.to_bits() + k), &mut worst);
        }
        eprintln!("cosh dense max ulp: {worst}");
    }

    #[test]
    fn identity_cosh2_minus_sinh2() {
        // cosh^2 - sinh^2 == 1, tolerantly: the subtraction cancels
        // catastrophically as |x| grows, so compare against the host's
        // own residue scale.
        let mut rng = XorShift64(0x1de4_717e_0000_0007);
        for _ in 0..20_000 {
            let x = rng.next_f64_range(-20.0, 20.0);
            let c = super::cosh(x);
            let s = crate::sinh::sinh(x);
            let r = c * c - s * s;
            // c*c relative error ~2^-50; absolute slack scales with c*c.
            let tol = 1e-13 * (c * c).max(1.0);
            assert!(
                (r - 1.0).abs() <= tol,
                "cosh^2-sinh^2 at {x}: {r} (tol {tol})"
            );
        }
    }
}
