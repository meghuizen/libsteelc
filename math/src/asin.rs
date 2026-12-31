//! asin: port of musl src/math/asin.c (FreeBSD e_asin.c, Sun).
//!
//! ```text
//! asin(x)
//! Method :
//!      Since  asin(x) = x + x^3/6 + x^5*3/40 + x^7*15/336 + ...
//!      we approximate asin(x) on [0,0.5] by
//!              asin(x) = x + x*x^2*R(x^2)
//!      where
//!              R(x^2) is a rational approximation of (asin(x)-x)/x^3
//!      and its remez error is bounded by
//!              |(asin(x)-x)/x^3 - R(x^2)| < 2^(-58.75)
//!
//!      For x in [0.5,1]
//!              asin(x) = pi/2-2*asin(sqrt((1-x)/2))
//!      Let y = (1-x), z = y/2, s := sqrt(z), and pio2_hi+pio2_lo=pi/2;
//!      then for x>0.98
//!              asin(x) = pi/2 - 2*(s+s*z*R(z))
//!                      = pio2_hi - (2*(s+s*z*R(z)) - pio2_lo)
//!      For x<=0.98, let pio4_hi = pio2_hi/2, then
//!              f = hi part of s;
//!              c = sqrt(z) - f = (z-f*f)/(s+f)         ...f+c=sqrt(z)
//!      and
//!              asin(x) = pi/2 - 2*(s+s*z*R(z))
//!                      = pio4_hi+(pio4-2s)-(2s*z*R(z)-pio2_lo)
//!                      = pio4_hi+(pio4-2f)-(2s*z*R(z)-(pio2_lo+2c))
//!
//! Special cases:
//!      if x is NaN, return x itself;
//!      if |x|>1, return NaN with invalid signal.
//! ```

use crate::fabs::fabs;
use crate::sqrt::sqrt;

const PIO2_HI: f64 = f64::from_bits(0x3ff921fb54442d18); // 1.57079632679489655800e+00
const PIO2_LO: f64 = f64::from_bits(0x3c91a62633145c07); // 6.12323399573676603587e-17
                                                         /* coefficients for R(x^2) */
const P_S0: f64 = f64::from_bits(0x3fc5555555555555); //  1.66666666666666657415e-01
const P_S1: f64 = f64::from_bits(0xbfd4d61203eb6f7d); // -3.25565818622400915405e-01
const P_S2: f64 = f64::from_bits(0x3fc9c1550e884455); //  2.01212532134862925881e-01
const P_S3: f64 = f64::from_bits(0xbfa48228b5688f3b); // -4.00555345006794114027e-02
const P_S4: f64 = f64::from_bits(0x3f49efe07501b288); //  7.91534994289814532176e-04
const P_S5: f64 = f64::from_bits(0x3f023de10dfdf709); //  3.47933107596021167570e-05
const Q_S1: f64 = f64::from_bits(0xc0033a271c8a2d4b); // -2.40339491173441421878e+00
const Q_S2: f64 = f64::from_bits(0x40002ae59c598ac8); //  2.02094576023350569471e+00
const Q_S3: f64 = f64::from_bits(0xbfe6066c1b8d0159); // -6.88283971605453293030e-01
const Q_S4: f64 = f64::from_bits(0x3fb3b8c5b12e9282); //  7.70381505559019352791e-02

/// 0x1p-120f (exact in f64).
const X1P_120: f64 = f64::from_bits(0x3870000000000000);

fn r(z: f64) -> f64 {
    let p = z * (P_S0 + z * (P_S1 + z * (P_S2 + z * (P_S3 + z * (P_S4 + z * P_S5)))));
    let q = 1.0 + z * (Q_S1 + z * (Q_S2 + z * (Q_S3 + z * Q_S4)));
    p / q
}

/// asin(3): port of musl src/math/asin.c.
#[allow(clippy::eq_op)] // musl idiom: 0/(x-x) raises invalid and yields NaN
#[allow(clippy::manual_range_contains)] // keep musl's comparison shape
pub fn asin(mut x: f64) -> f64 {
    let hx = (x.to_bits() >> 32) as u32;
    let ix = hx & 0x7fffffff;
    /* |x| >= 1 or nan */
    if ix >= 0x3ff00000 {
        let lx = x.to_bits() as u32;
        if (ix.wrapping_sub(0x3ff00000) | lx) == 0 {
            /* asin(1) = +-pi/2 with inexact */
            return x * PIO2_HI + X1P_120;
        }
        return 0.0 / (x - x);
    }
    /* |x| < 0.5 */
    if ix < 0x3fe00000 {
        /* if 0x1p-1022 <= |x| < 0x1p-26, avoid raising underflow */
        if ix < 0x3e500000 && ix >= 0x00100000 {
            return x;
        }
        return x + x * r(x * x);
    }
    /* 1 > |x| >= 0.5 */
    let z = (1.0 - fabs(x)) * 0.5;
    let s = sqrt(z);
    let rz = r(z);
    if ix >= 0x3fef3333 {
        /* if |x| > 0.975 */
        x = PIO2_HI - (2.0 * (s + s * rz) - PIO2_LO);
    } else {
        /* f+c = sqrt(z) */
        let f = f64::from_bits(s.to_bits() & 0xffff_ffff_0000_0000); // SET_LOW_WORD(f,0)
        let c = (z - f * f) / (s + f);
        x = 0.5 * PIO2_HI - (2.0 * s * rz - (PIO2_LO - 2.0 * c) - (0.5 * PIO2_HI - 2.0 * f));
    }
    if hx >> 31 != 0 {
        return -x;
    }
    x
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check1, ulp_diff, XorShift64};

    /// Host budget: glibc 2.42's implementation is correctly rounded
    /// while Sun's code here is faithful; measured max over all test
    /// distributions is 1 ulp. musl targets must be bit-exact.
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 1 };

    fn run(x: f64, worst: &mut u64) {
        let (got, want) = (super::asin(x), f64::asin(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff(got, want)
        };
        assert!(
            d <= ULP,
            "asin({x:e} [{:#018x}]): got {:#018x}, host {:#018x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check1("asin", super::asin, f64::asin, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0x1157_a51f_0000_0001);
        for _ in 0..200_000 {
            run(rng.next_f64_range(-1.0, 1.0), &mut worst);
        }
        // the edges: +-1 -+ k ulps, +-1 themselves, just outside
        for k in 0..1000u64 {
            run(f64::from_bits(0x3ff0000000000000 - k), &mut worst);
            run(-f64::from_bits(0x3ff0000000000000 - k), &mut worst);
        }
        for k in 0..4u64 {
            run(f64::from_bits(0x3ff0000000000000 + k), &mut worst);
            run(-f64::from_bits(0x3ff0000000000000 + k), &mut worst);
        }
        eprintln!("asin dense max ulp: {worst}");
    }
}
