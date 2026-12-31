//! atanhf: port of musl src/math/atanhf.c.
//!
//! ```text
//! atanh(x) = log((1+x)/(1-x))/2 = log1p(2x/(1-x))/2 ~= x + x^3/3 + o(x^5)
//! ```

use crate::log1pf::log1pf;
use crate::support::force_evalf;

/// atanhf(3): port of musl src/math/atanhf.c.
pub fn atanhf(x: f32) -> f32 {
    let ui = x.to_bits();
    let s = ui >> 31 != 0;

    /* |x| */
    let ui = ui & 0x7fffffff;
    let mut y = f32::from_bits(ui);

    if ui < 0x3f800000 - (1 << 23) {
        if ui < 0x3f800000 - (32 << 23) {
            /* handle underflow */
            if ui < (1 << 23) {
                force_evalf(y * y);
            }
        } else {
            /* |x| < 0.5, up to 1.7ulp error */
            y = 0.5 * log1pf(2.0 * y + 2.0 * y * y / (1.0 - y));
        }
    } else {
        /* avoid overflow */
        y = 0.5 * log1pf(2.0 * (y / (1.0 - y)));
    }
    if s {
        -y
    } else {
        y
    }
}

#[cfg(test)]
mod tests {
    use crate::testing::{check1f, ulp_diff_f, XorShift64};

    /// Budget: Rust's std does NOT call libm for atanh (see atanh.rs),
    /// so there is no bit-exact oracle even on musl targets. Measured
    /// max vs the symmetrized std oracle is 2 ulp on both the glibc
    /// host and the qemu musl targets.
    const ULP: u32 = 2;

    /// atanh is odd, but Rust's std computes `0.5*ln_1p(2x/(1-x))`
    /// directly, where `1-x` rounds for x near -1. musl evaluates |x|
    /// and applies the sign; mirror that in the oracle (see atanh.rs).
    fn host(x: f32) -> f32 {
        f32::atanh(x.abs()).copysign(x)
    }

    fn run(x: f32, worst: &mut u32) {
        let (got, want) = (super::atanhf(x), host(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff_f(got, want)
        };
        assert!(
            d <= ULP,
            "atanhf({x:e} [{:#010x}]): got {:#010x}, host {:#010x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check1f("atanhf", super::atanhf, host, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0xa7af_4001_0000_0023);
        for _ in 0..200_000 {
            run(rng.next_f64_range(-1.0, 1.0) as f32, &mut worst);
        }
        // the edges: +-1 -+ k ulps (atanh(+-1) = +-inf; beyond: NaN)
        for k in 0..1000u32 {
            run(f32::from_bits(0x3f800000 - k), &mut worst);
            run(-f32::from_bits(0x3f800000 - k), &mut worst);
        }
        for k in 0..4u32 {
            run(f32::from_bits(0x3f800000 + k), &mut worst);
            run(-f32::from_bits(0x3f800000 + k), &mut worst);
        }
        eprintln!("atanhf dense max ulp: {worst}");
    }
}
