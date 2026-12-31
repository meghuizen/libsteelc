//! logb/logbf: port of musl src/math/logb.c, logbf.c.
//!
//! special cases: logb(+-0) = -inf and raises divbyzero;
//! logb(+-inf) = +inf; logb(nan) = nan.

use crate::ilogb::{ilogb, ilogbf};
use crate::support::fp_barrier;

/// logb(3).
pub fn logb(x: f64) -> f64 {
    if !x.is_finite() {
        return x * x;
    }
    if x == 0.0 {
        return -1.0 / fp_barrier(x * x);
    }
    ilogb(x) as f64
}

/// logbf(3).
pub fn logbf(x: f32) -> f32 {
    if !x.is_finite() {
        return x * x;
    }
    if x == 0.0 {
        return -1.0 / crate::support::fp_barrierf(x * x);
    }
    ilogbf(x) as f32
}

#[cfg(test)]
mod tests {
    use crate::testing::{check1, check1f};

    fn host(x: f64) -> f64 {
        if x.is_nan() {
            f64::NAN
        } else if x.is_infinite() {
            f64::INFINITY
        } else if x == 0.0 {
            f64::NEG_INFINITY
        } else {
            // exact: exponent of x
            let b = x.to_bits() & (u64::MAX >> 1);
            let e = (b >> 52) as i32;
            (if e > 0 {
                e - 1023
            } else {
                -1011 - (b.leading_zeros() as i32)
            }) as f64
        }
    }

    #[test]
    fn differential() {
        check1("logb", super::logb, host, 0, 50_000);
        check1f("logbf", super::logbf, |x| host(x as f64) as f32, 0, 50_000);
    }
}
