//! asinh: port of musl src/math/asinh.c.
//!
//! ```text
//! asinh(x) = sign(x)*log(|x|+sqrt(x*x+1)) ~= x - x^3/6 + o(x^5)
//! ```

use crate::log::log;
use crate::log1p::log1p;
use crate::sqrt::sqrt;
use crate::support::force_eval;

/// log(2); musl writes the decimal literal
/// 0.693147180559945309417232121458176568.
const LN2: f64 = f64::from_bits(0x3fe62e42fefa39ef);

/// 0x1p120f (exact in f64; the C literal promotes to double).
const X1P120: f64 = f64::from_bits(0x4770000000000000);

/// asinh(3): port of musl src/math/asinh.c.
#[allow(clippy::int_plus_one)] // keep musl's `e >= 0x3ff + 1` comparison shape
pub fn asinh(x: f64) -> f64 {
    let mut ui = x.to_bits();
    let e = ((ui >> 52) & 0x7ff) as u32;
    let s = ui >> 63 != 0;

    /* |x| */
    ui &= u64::MAX / 2;
    let mut x = f64::from_bits(ui);

    if e >= 0x3ff + 26 {
        /* |x| >= 0x1p26 or inf or nan */
        x = log(x) + LN2;
    } else if e >= 0x3ff + 1 {
        /* |x| >= 2 */
        x = log(2.0 * x + 1.0 / (sqrt(x * x + 1.0) + x));
    } else if e >= 0x3ff - 26 {
        /* |x| >= 0x1p-26, up to 1.6ulp error in [0.125,0.5] */
        x = log1p(x + x * x / (sqrt(x * x + 1.0) + 1.0));
    } else {
        /* |x| < 0x1p-26, raise inexact if x != 0 */
        force_eval(x + X1P120);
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
    use crate::testing::{check1, ulp_diff, XorShift64};

    /// Host budget: musl documents up to 1.6 ulp error in [0.125,0.5];
    /// measured max vs glibc 2.42 (correctly rounded) is 2 ulp. musl
    /// targets must be bit-exact.
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 2 };

    fn run(x: f64, worst: &mut u64) {
        let (got, want) = (super::asinh(x), f64::asinh(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff(got, want)
        };
        assert!(
            d <= ULP,
            "asinh({x:e} [{:#018x}]): got {:#018x}, host {:#018x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    /// Finite f64 with uniformly distributed exponent (and random sign).
    fn exp_spread(rng: &mut XorShift64) -> f64 {
        let m = rng.next_u64() & ((1 << 52) - 1);
        let e = rng.next_u64() % 2047; // biased exponent 0..=2046: finite
        let s = rng.next_u64() & (1 << 63);
        f64::from_bits(s | (e << 52) | m)
    }

    #[test]
    fn differential() {
        check1("asinh", super::asinh, f64::asinh, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0xa517_0001_0000_0003);
        // exponent-spread over the whole finite range
        for _ in 0..200_000 {
            run(exp_spread(&mut rng), &mut worst);
        }
        // dense around the branch points in [-4,4]
        for _ in 0..200_000 {
            run(rng.next_f64_range(-4.0, 4.0), &mut worst);
        }
        eprintln!("asinh dense max ulp: {worst}");
    }
}
