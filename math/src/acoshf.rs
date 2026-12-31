//! acoshf: port of musl src/math/acoshf.c.
//!
//! ```text
//! acosh(x) = log(x + sqrt(x*x-1))
//! ```
//!
//! musl's `FLT_EVAL_METHOD` sqrt redirects do not apply on our targets
//! (`FLT_EVAL_METHOD == 0`).

use crate::log1pf::log1pf;
use crate::logf::logf;
use crate::sqrtf::sqrtf;

/// log(2); musl writes the decimal literal
/// 0.693147180559945309417232121458176568f.
const LN2F: f32 = f32::from_bits(0x3f317218);

/// acoshf(3): port of musl src/math/acoshf.c.
pub fn acoshf(x: f32) -> f32 {
    let ui = x.to_bits();
    let a = ui & 0x7fffffff;

    if a < 0x3f800000 + (1 << 23) {
        /* |x| < 2, invalid if x < 1 */
        /* up to 2ulp error in [1,1.125] */
        return log1pf(x - 1.0 + sqrtf((x - 1.0) * (x - 1.0) + 2.0 * (x - 1.0)));
    }
    if ui < 0x3f800000 + (12 << 23) {
        /* 2 <= x < 0x1p12 */
        return logf(2.0 * x - 1.0 / (x + sqrtf(x * x - 1.0)));
    }
    /* x >= 0x1p12 or x <= -2 or nan */
    logf(x) + LN2F
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check1f, ulp_diff_f, XorShift64};

    /// Host budget: musl documents up to 2 ulp error in [1,1.125];
    /// measured max vs glibc 2.42 (correctly rounded) is 2 ulp. musl
    /// targets must be bit-exact.
    const ULP: u32 = if cfg!(target_env = "musl") { 0 } else { 2 };

    fn run(x: f32, worst: &mut u32) {
        let (got, want) = (super::acoshf(x), f32::acosh(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff_f(got, want)
        };
        assert!(
            d <= ULP,
            "acoshf({x:e} [{:#010x}]): got {:#010x}, host {:#010x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    /// Positive finite f32 >= 1 with uniformly distributed exponent.
    fn exp_spread_ge1(rng: &mut XorShift64) -> f32 {
        let b = rng.next_u64();
        let m = (b as u32) & ((1 << 23) - 1);
        let e = 0x7f + ((b >> 32) % (255 - 0x7f)) as u32; // 1.0 <= x < inf
        f32::from_bits((e << 23) | m)
    }

    #[test]
    fn differential() {
        check1f("acoshf", super::acoshf, f32::acosh, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0xac0f_4001_0000_0021);
        for _ in 0..200_000 {
            run(exp_spread_ge1(&mut rng), &mut worst);
        }
        for _ in 0..200_000 {
            run(rng.next_f64_range(1.0, 2.0) as f32, &mut worst);
        }
        // the edges: 1 +- k ulps (below 1 must be NaN)
        for k in 0..1000u32 {
            run(f32::from_bits(0x3f800000 + k), &mut worst);
            run(f32::from_bits(0x3f800000 - k), &mut worst);
        }
        eprintln!("acoshf dense max ulp: {worst}");
    }
}
