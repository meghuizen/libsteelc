//! atanh: port of musl src/math/atanh.c.
//!
//! ```text
//! atanh(x) = log((1+x)/(1-x))/2 = log1p(2x/(1-x))/2 ~= x + x^3/3 + o(x^5)
//! ```

use crate::log1p::log1p;
use crate::support::force_evalf;

/// atanh(3): port of musl src/math/atanh.c.
pub fn atanh(x: f64) -> f64 {
    let mut ui = x.to_bits();
    let e = ((ui >> 52) & 0x7ff) as u32;
    let s = ui >> 63 != 0;

    /* |x| */
    ui &= u64::MAX / 2;
    let mut y = f64::from_bits(ui);

    if e < 0x3ff - 1 {
        if e < 0x3ff - 32 {
            /* handle underflow */
            if e == 0 {
                force_evalf(y as f32);
            }
        } else {
            /* |x| < 0.5, up to 1.7ulp error */
            y = 0.5 * log1p(2.0 * y + 2.0 * y * y / (1.0 - y));
        }
    } else {
        /* avoid overflow */
        y = 0.5 * log1p(2.0 * (y / (1.0 - y)));
    }
    if s {
        -y
    } else {
        y
    }
}

#[cfg(test)]
mod tests {
    use crate::testing::{check1, ulp_diff, XorShift64};

    /// Budget: unlike the other hyperbolics, Rust's std does NOT call
    /// libm for atanh (it computes `0.5*ln_1p(2x/(1-x))` itself), so
    /// there is no bit-exact oracle even on musl targets. musl
    /// documents up to 1.7 ulp error for |x| < 0.5; measured max vs
    /// the symmetrized std oracle is 2 ulp on both the glibc host and
    /// the qemu musl targets.
    const ULP: u64 = 2;

    /// atanh is odd, but Rust's std computes `0.5*ln_1p(2x/(1-x))`
    /// directly, where `1-x` rounds for x near -1 (e.g.
    /// `atanh(-(1-2^-53))` comes out 0.35 too small). musl evaluates
    /// |x| and applies the sign; mirror that in the oracle so the edge
    /// is compared against a correct value.
    fn host(x: f64) -> f64 {
        f64::atanh(x.abs()).copysign(x)
    }

    fn run(x: f64, worst: &mut u64) {
        let (got, want) = (super::atanh(x), host(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff(got, want)
        };
        assert!(
            d <= ULP,
            "atanh({x:e} [{:#018x}]): got {:#018x}, host {:#018x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check1("atanh", super::atanh, host, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0xa7a4_4000_0000_0009);
        for _ in 0..200_000 {
            run(rng.next_f64_range(-1.0, 1.0), &mut worst);
        }
        // the edges: +-1 -+ k ulps (atanh(+-1) = +-inf; beyond: NaN)
        for k in 0..1000u64 {
            run(f64::from_bits(0x3ff0000000000000 - k), &mut worst);
            run(-f64::from_bits(0x3ff0000000000000 - k), &mut worst);
        }
        for k in 0..4u64 {
            run(f64::from_bits(0x3ff0000000000000 + k), &mut worst);
            run(-f64::from_bits(0x3ff0000000000000 + k), &mut worst);
        }
        eprintln!("atanh dense max ulp: {worst}");
    }
}
