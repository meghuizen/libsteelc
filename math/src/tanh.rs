//! tanh: port of musl src/math/tanh.c.
//!
//! ```text
//! tanh(x) = (exp(x) - exp(-x))/(exp(x) + exp(-x))
//!         = (exp(2*x) - 1)/(exp(2*x) - 1 + 2)
//!         = (1 - exp(-2*x))/(exp(-2*x) - 1 + 2)
//! ```

use crate::expm1::expm1;
use crate::support::force_evalf;

/// tanh(3): port of musl src/math/tanh.c.
pub fn tanh(x: f64) -> f64 {
    let mut ui = x.to_bits();

    /* x = |x| */
    let sign = ui >> 63 != 0;
    ui &= u64::MAX / 2;
    let x = f64::from_bits(ui);
    let w = (ui >> 32) as u32;

    let mut t: f64;
    if w > 0x3fe193ea {
        /* |x| > log(3)/2 ~= 0.5493 or nan */
        if w > 0x40340000 {
            /* |x| > 20 or nan */
            /* note: this branch avoids raising overflow */
            t = 1.0 - 0.0 / x;
        } else {
            t = expm1(2.0 * x);
            t = 1.0 - 2.0 / (t + 2.0);
        }
    } else if w > 0x3fd058ae {
        /* |x| > log(5/3)/2 ~= 0.2554 */
        t = expm1(2.0 * x);
        t = t / (t + 2.0);
    } else if w >= 0x00100000 {
        /* |x| >= 0x1p-1022, up to 2ulp error in [0.1,0.2554] */
        t = expm1(-2.0 * x);
        t = -t / (t + 2.0);
    } else {
        /* |x| is subnormal */
        /* note: the branch above would not raise underflow in [0x1p-1023,0x1p-1022) */
        force_evalf(x as f32);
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
    use crate::testing::{check1, ulp_diff, XorShift64};

    /// Host budget: musl documents up to 2 ulp error in [0.1,0.2554];
    /// measured max vs glibc 2.42 (correctly rounded) is 2 ulp, in
    /// exactly that band. musl targets must be bit-exact.
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 2 };

    fn run(x: f64, worst: &mut u64) {
        let (got, want) = (super::tanh(x), f64::tanh(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff(got, want)
        };
        assert!(
            d <= ULP,
            "tanh({x:e} [{:#018x}]): got {:#018x}, host {:#018x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check1("tanh", super::tanh, f64::tanh, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0x7a4b_0000_0000_0001);
        for _ in 0..200_000 {
            run(rng.next_f64_range(-30.0, 30.0), &mut worst);
        }
        // the branch boundaries
        for b in [0.1f64, 0.2554, 0.5493, 20.0] {
            for k in 0..200u64 {
                run(f64::from_bits(b.to_bits() - k), &mut worst);
                run(f64::from_bits(b.to_bits() + k), &mut worst);
                run(-f64::from_bits(b.to_bits() - k), &mut worst);
                run(-f64::from_bits(b.to_bits() + k), &mut worst);
            }
        }
        eprintln!("tanh dense max ulp: {worst}");
    }
}
