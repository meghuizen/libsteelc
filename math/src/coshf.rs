//! coshf: port of musl src/math/coshf.c.

use crate::expf::expf;
use crate::expm1f::expm1f;
use crate::expo2::expo2f;
use crate::support::force_evalf;

/// 0x1p120f (exact).
const X1P120F: f32 = f32::from_bits(0x7b800000);

/// coshf(3): port of musl src/math/coshf.c.
pub fn coshf(x: f32) -> f32 {
    let mut ui = x.to_bits();

    /* |x| */
    ui &= 0x7fffffff;
    let x = f32::from_bits(ui);
    let w = ui;

    /* |x| < log(2) */
    if w < 0x3f317217 {
        if w < 0x3f800000 - (12 << 23) {
            force_evalf(x + X1P120F);
            return 1.0;
        }
        let t = expm1f(x);
        return 1.0 + t * t / (2.0 * (1.0 + t));
    }

    /* |x| < log(FLT_MAX) */
    if w < 0x42b17217 {
        let t = expf(x);
        return 0.5 * (t + 1.0 / t);
    }

    /* |x| > log(FLT_MAX) or nan */
    expo2f(x, 1.0)
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check1f, ulp_diff_f, XorShift64};

    /// Host budget: measured max 1 ulp vs glibc 2.42 (musl is faithful,
    /// glibc correctly rounded). musl targets must be bit-exact.
    const ULP: u32 = if cfg!(target_env = "musl") { 0 } else { 1 };

    fn run(x: f32, worst: &mut u32) {
        let (got, want) = (super::coshf(x), f32::cosh(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff_f(got, want)
        };
        assert!(
            d <= ULP,
            "coshf({x:e} [{:#010x}]): got {:#010x}, host {:#010x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check1f("coshf", super::coshf, f32::cosh, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0xc05f_0001_0000_0013);
        for _ in 0..200_000 {
            run(rng.next_f64_range(-90.0, 90.0) as f32, &mut worst);
        }
        let thresh = 89.415_985_f32;
        for k in 0..1000u32 {
            run(f32::from_bits(thresh.to_bits() - k), &mut worst);
            run(f32::from_bits(thresh.to_bits() + k), &mut worst);
            run(-f32::from_bits(thresh.to_bits() - k), &mut worst);
            run(-f32::from_bits(thresh.to_bits() + k), &mut worst);
        }
        eprintln!("coshf dense max ulp: {worst}");
    }
}
