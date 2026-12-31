//! tanhf: port of musl src/math/tanhf.c.

use crate::expm1f::expm1f;
use crate::support::force_evalf;

/// tanhf(3): port of musl src/math/tanhf.c.
pub fn tanhf(x: f32) -> f32 {
    let mut ui = x.to_bits();

    /* x = |x| */
    let sign = ui >> 31 != 0;
    ui &= 0x7fffffff;
    let x = f32::from_bits(ui);
    let w = ui;

    let mut t: f32;
    if w > 0x3f0c9f54 {
        /* |x| > log(3)/2 ~= 0.5493 or nan */
        if w > 0x41200000 {
            /* |x| > 10 */
            t = 1.0 + 0.0 / x;
        } else {
            t = expm1f(2.0 * x);
            t = 1.0 - 2.0 / (t + 2.0);
        }
    } else if w > 0x3e82c578 {
        /* |x| > log(5/3)/2 ~= 0.2554 */
        t = expm1f(2.0 * x);
        t = t / (t + 2.0);
    } else if w >= 0x00800000 {
        /* |x| >= 0x1p-126 */
        t = expm1f(-2.0 * x);
        t = -t / (t + 2.0);
    } else {
        /* |x| is subnormal */
        force_evalf(x * x);
        t = x;
    }
    if sign {
        -t
    } else {
        t
    }
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check1f, ulp_diff_f, XorShift64};

    /// Host budget: musl's double tanh documents up to 2 ulp in
    /// [0.1,0.2554] and the float version shares the structure;
    /// measured max vs glibc 2.42 (correctly rounded) is 2 ulp. musl
    /// targets must be bit-exact.
    const ULP: u32 = if cfg!(target_env = "musl") { 0 } else { 2 };

    fn run(x: f32, worst: &mut u32) {
        let (got, want) = (super::tanhf(x), f32::tanh(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff_f(got, want)
        };
        assert!(
            d <= ULP,
            "tanhf({x:e} [{:#010x}]): got {:#010x}, host {:#010x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check1f("tanhf", super::tanhf, f32::tanh, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0x7a4f_0001_0000_0017);
        for _ in 0..200_000 {
            run(rng.next_f64_range(-15.0, 15.0) as f32, &mut worst);
        }
        for b in [0.1f32, 0.2554, 0.5493, 10.0] {
            for k in 0..200u32 {
                run(f32::from_bits(b.to_bits() - k), &mut worst);
                run(f32::from_bits(b.to_bits() + k), &mut worst);
                run(-f32::from_bits(b.to_bits() - k), &mut worst);
                run(-f32::from_bits(b.to_bits() + k), &mut worst);
            }
        }
        eprintln!("tanhf dense max ulp: {worst}");
    }
}
