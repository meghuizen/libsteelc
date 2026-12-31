//! acos: port of musl src/math/acos.c (FreeBSD e_acos.c, Sun).
//!
//! ```text
//! acos(x)
//! Method :
//!      acos(x)  = pi/2 - asin(x)
//!      acos(-x) = pi/2 + asin(x)
//! For |x|<=0.5
//!      acos(x) = pi/2 - (x + x*x^2*R(x^2))     (see asin.c)
//! For x>0.5
//!      acos(x) = pi/2 - (pi/2 - 2asin(sqrt((1-x)/2)))
//!              = 2asin(sqrt((1-x)/2))
//!              = 2s + 2s*z*R(z)        ...z=(1-x)/2, s=sqrt(z)
//!              = 2f + (2c + 2s*z*R(z))
//!     where f=hi part of s, and c = (z-f*f)/(s+f) is the correction term
//!     for f so that f+c ~ sqrt(z).
//! For x<-0.5
//!      acos(x) = pi - 2asin(sqrt((1-|x|)/2))
//!              = pi - 0.5*(s+s*z*R(z)), where z=(1-|x|)/2,s=sqrt(z)
//!
//! Special cases:
//!      if x is NaN, return x itself;
//!      if |x|>1, return NaN with invalid signal.
//!
//! Function needed: sqrt
//! ```

use crate::sqrt::sqrt;

const PIO2_HI: f64 = f64::from_bits(0x3ff921fb54442d18); // 1.57079632679489655800e+00
const PIO2_LO: f64 = f64::from_bits(0x3c91a62633145c07); // 6.12323399573676603587e-17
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

/// acos(3): port of musl src/math/acos.c.
#[allow(clippy::eq_op)] // musl idiom: 0/(x-x) raises invalid and yields NaN
pub fn acos(x: f64) -> f64 {
    let hx = (x.to_bits() >> 32) as u32;
    let ix = hx & 0x7fffffff;
    /* |x| >= 1 or nan */
    if ix >= 0x3ff00000 {
        let lx = x.to_bits() as u32;
        if (ix.wrapping_sub(0x3ff00000) | lx) == 0 {
            /* acos(1)=0, acos(-1)=pi */
            if hx >> 31 != 0 {
                return 2.0 * PIO2_HI + X1P_120;
            }
            return 0.0;
        }
        return 0.0 / (x - x);
    }
    /* |x| < 0.5 */
    if ix < 0x3fe00000 {
        if ix <= 0x3c600000 {
            /* |x| < 2**-57 */
            return PIO2_HI + X1P_120;
        }
        return PIO2_HI - (x - (PIO2_LO - x * r(x * x)));
    }
    /* x < -0.5 */
    if hx >> 31 != 0 {
        let z = (1.0 + x) * 0.5;
        let s = sqrt(z);
        let w = r(z) * s - PIO2_LO;
        return 2.0 * (PIO2_HI - (s + w));
    }
    /* x > 0.5 */
    let z = (1.0 - x) * 0.5;
    let s = sqrt(z);
    let df = f64::from_bits(s.to_bits() & 0xffff_ffff_0000_0000); // SET_LOW_WORD(df,0)
    let c = (z - df * df) / (s + df);
    let w = r(z) * s + c;
    2.0 * (df + w)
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
        let (got, want) = (super::acos(x), f64::acos(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff(got, want)
        };
        assert!(
            d <= ULP,
            "acos({x:e} [{:#018x}]): got {:#018x}, host {:#018x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check1("acos", super::acos, f64::acos, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0xaca5_0000_dead_0001);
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
        eprintln!("acos dense max ulp: {worst}");
    }
}
