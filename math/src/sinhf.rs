//! sinhf: port of musl src/math/sinhf.c.

use crate::expm1f::expm1f;
use crate::expo2::expo2f;

/// sinhf(3): port of musl src/math/sinhf.c.
pub fn sinhf(x: f32) -> f32 {
    let mut ui = x.to_bits();
    let mut h = 0.5f32;
    if ui >> 31 != 0 {
        h = -h;
    }
    /* |x| */
    ui &= 0x7fffffff;
    let absx = f32::from_bits(ui);
    let w = ui;

    /* |x| < log(FLT_MAX) */
    if w < 0x42b17217 {
        let t = expm1f(absx);
        if w < 0x3f800000 {
            if w < 0x3f800000 - (12 << 23) {
                return x;
            }
            return h * (2.0 * t - t * t / (t + 1.0));
        }
        return h * (t + t / (t + 1.0));
    }

    /* |x| > logf(FLT_MAX) or nan */
    expo2f(absx, 2.0 * h)
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check1f, ulp_diff_f, XorShift64};

    /// Host budget: musl's expm1f-based path is faithful (~1.5 ulp);
    /// measured max vs glibc 2.42 (correctly rounded) is 2 ulp. musl
    /// targets must be bit-exact.
    const ULP: u32 = if cfg!(target_env = "musl") { 0 } else { 2 };

    fn run(x: f32, worst: &mut u32) {
        let (got, want) = (super::sinhf(x), f32::sinh(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff_f(got, want)
        };
        assert!(
            d <= ULP,
            "sinhf({x:e} [{:#010x}]): got {:#010x}, host {:#010x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check1f("sinhf", super::sinhf, f32::sinh, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0x51f4_0001_0000_0011);
        // overflow edges live near +-89.4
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
        eprintln!("sinhf dense max ulp: {worst}");
    }
}
