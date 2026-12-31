//! acosh: port of musl src/math/acosh.c.
//!
//! ```text
//! acosh(x) = log(x + sqrt(x*x-1))
//! ```
//!
//! musl's `FLT_EVAL_METHOD==2` sqrt redirect does not apply on our
//! targets (`FLT_EVAL_METHOD == 0`).

use crate::log::log;
use crate::log1p::log1p;
use crate::sqrt::sqrt;

/// log(2); musl writes the decimal literal
/// 0.693147180559945309417232121458176568.
const LN2: f64 = f64::from_bits(0x3fe62e42fefa39ef);

/// acosh(3): port of musl src/math/acosh.c.
pub fn acosh(x: f64) -> f64 {
    let ui = x.to_bits();
    let e = ((ui >> 52) & 0x7ff) as u32;

    /* x < 1 domain error is handled in the called functions */

    if e < 0x3ff + 1 {
        /* |x| < 2, up to 2ulp error in [1,1.125] */
        return log1p(x - 1.0 + sqrt((x - 1.0) * (x - 1.0) + 2.0 * (x - 1.0)));
    }
    if e < 0x3ff + 26 {
        /* |x| < 0x1p26 */
        return log(2.0 * x - 1.0 / (x + sqrt(x * x - 1.0)));
    }
    /* |x| >= 0x1p26 or nan */
    log(x) + LN2
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{edges64, ulp_diff, XorShift64};

    /// Host budget: musl documents up to 2 ulp error in [1,1.125];
    /// measured max vs glibc 2.42 (correctly rounded) is 2 ulp. musl
    /// targets must be bit-exact.
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 2 };

    fn run(x: f64, worst: &mut u64) {
        if !cfg!(target_env = "musl") && x < 1.0 {
            // Domain error: the host returns NaN for every x < 1, but
            // musl's acosh tests only the exponent, so this musl
            // version returns an unspecified finite value for
            // x in (-0x1p26, -2] ("x < 1 domain error is handled in
            // the called functions" does not hold there). Covered by
            // nan_domain below; on musl targets the comparison against
            // musl itself stays bit-exact over all inputs.
            return;
        }
        let (got, want) = (super::acosh(x), f64::acosh(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff(got, want)
        };
        assert!(
            d <= ULP,
            "acosh({x:e} [{:#018x}]): got {:#018x}, host {:#018x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    /// Positive finite f64 >= 1 with uniformly distributed exponent.
    fn exp_spread_ge1(rng: &mut XorShift64) -> f64 {
        let m = rng.next_u64() & ((1 << 52) - 1);
        let e = 0x3ff + rng.next_u64() % (2047 - 0x3ff); // 1.0 <= x < inf
        f64::from_bits((e << 52) | m)
    }

    #[test]
    fn differential() {
        // open-coded check1: run() must skip x < 1 on glibc hosts
        let mut worst = 0;
        for x in edges64() {
            run(x, &mut worst);
        }
        let mut rng = XorShift64(0x9e3779b97f4a7c15);
        for _ in 0..100_000 {
            run(rng.next_f64_bits(), &mut worst);
        }
    }

    #[test]
    fn nan_domain() {
        // where musl's acosh does produce the domain-error NaN
        for x in [
            0.999,
            0.5,
            0.0,
            -0.0,
            -1.0,
            -1.999,
            f64::from_bits(0x3ff0000000000000 - 1), // 1 - eps
            -134217728.0,                           // -0x1p27 (third branch)
            f64::NEG_INFINITY,
            f64::NAN,
        ] {
            assert!(super::acosh(x).is_nan(), "acosh({x}) not NaN");
        }
        assert_eq!(super::acosh(f64::INFINITY), f64::INFINITY);
        assert_eq!(super::acosh(1.0), 0.0);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0xac05_4000_0000_0005);
        // exponent-spread over [1, ~1.8e308]
        for _ in 0..200_000 {
            run(exp_spread_ge1(&mut rng), &mut worst);
        }
        // dense in [1, 2], where the error bound is worst
        for _ in 0..200_000 {
            run(rng.next_f64_range(1.0, 2.0), &mut worst);
        }
        // the edges: 1 +- k ulps (below 1 must be NaN)
        for k in 0..1000u64 {
            run(f64::from_bits(0x3ff0000000000000 + k), &mut worst);
            run(f64::from_bits(0x3ff0000000000000 - k), &mut worst);
        }
        eprintln!("acosh dense max ulp: {worst}");
    }
}
