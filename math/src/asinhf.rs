//! asinhf: port of musl src/math/asinhf.c.
//!
//! ```text
//! asinh(x) = sign(x)*log(|x|+sqrt(x*x+1)) ~= x - x^3/6 + o(x^5)
//! ```

use crate::log1pf::log1pf;
use crate::logf::logf;
use crate::sqrtf::sqrtf;
use crate::support::force_evalf;

/// log(2); musl writes the decimal literal
/// 0.693147180559945309417232121458176568f.
const LN2F: f32 = f32::from_bits(0x3f317218);

/// 0x1p120f (exact).
const X1P120F: f32 = f32::from_bits(0x7b800000);

/// asinhf(3): port of musl src/math/asinhf.c.
pub fn asinhf(x: f32) -> f32 {
    let ui = x.to_bits();
    let i = ui & 0x7fffffff;
    let s = ui >> 31 != 0;

    /* |x| */
    let mut x = f32::from_bits(i);

    if i >= 0x3f800000 + (12 << 23) {
        /* |x| >= 0x1p12 or inf or nan */
        x = logf(x) + LN2F;
    } else if i >= 0x3f800000 + (1 << 23) {
        /* |x| >= 2 */
        x = logf(2.0 * x + 1.0 / (sqrtf(x * x + 1.0) + x));
    } else if i >= 0x3f800000 - (12 << 23) {
        /* |x| >= 0x1p-12, up to 1.6ulp error in [0.125,0.5] */
        x = log1pf(x + x * x / (sqrtf(x * x + 1.0) + 1.0));
    } else {
        /* |x| < 0x1p-12, raise inexact if x!=0 */
        force_evalf(x + X1P120F);
    }
    if s {
        -x
    } else {
        x
    }
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check1f, ulp_diff_f, XorShift64};

    /// Host budget: musl documents up to 1.6 ulp error in [0.125,0.5];
    /// measured max vs glibc 2.42 (correctly rounded) is 2 ulp. musl
    /// targets must be bit-exact.
    const ULP: u32 = if cfg!(target_env = "musl") { 0 } else { 2 };

    fn run(x: f32, worst: &mut u32) {
        let (got, want) = (super::asinhf(x), f32::asinh(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff_f(got, want)
        };
        assert!(
            d <= ULP,
            "asinhf({x:e} [{:#010x}]): got {:#010x}, host {:#010x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    /// Finite f32 with uniformly distributed exponent (and random sign).
    fn exp_spread(rng: &mut XorShift64) -> f32 {
        let b = rng.next_u64();
        let m = (b as u32) & ((1 << 23) - 1);
        let e = ((b >> 32) % 255) as u32; // biased exponent 0..=254: finite
        let s = (b >> 63) as u32;
        f32::from_bits((s << 31) | (e << 23) | m)
    }

    #[test]
    fn differential() {
        check1f("asinhf", super::asinhf, f32::asinh, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0xa51f_0001_0000_0019);
        for _ in 0..200_000 {
            run(exp_spread(&mut rng), &mut worst);
        }
        for _ in 0..200_000 {
            run(rng.next_f64_range(-4.0, 4.0) as f32, &mut worst);
        }
        eprintln!("asinhf dense max ulp: {worst}");
    }
}
