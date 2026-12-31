//! atan: port of musl src/math/atan.c (FreeBSD s_atan.c, Sun).
//!
//! ```text
//! atan(x)
//! Method
//!   1. Reduce x to positive by atan(x) = -atan(-x).
//!   2. According to the integer k=4t+0.25 chopped, t=x, the argument
//!      is further reduced to one of the following intervals and the
//!      arctangent of t is evaluated by the corresponding formula:
//!
//!      [0,7/16]      atan(x) = t-t^3*(a1+t^2*(a2+...(a10+t^2*a11)...)
//!      [7/16,11/16]  atan(x) = atan(1/2) + atan( (t-0.5)/(1+t/2) )
//!      [11/16.19/16] atan(x) = atan( 1 ) + atan( (t-1)/(1+t) )
//!      [19/16,39/16] atan(x) = atan(3/2) + atan( (t-1.5)/(1+1.5t) )
//!      [39/16,INF]   atan(x) = atan(INF) + atan( -1/t )
//! ```

use crate::fabs::fabs;
use crate::support::force_evalf;

const ATANHI: [f64; 4] = [
    f64::from_bits(0x3fddac670561bb4f), // atan(0.5)hi 4.63647609000806093515e-01
    f64::from_bits(0x3fe921fb54442d18), // atan(1.0)hi 7.85398163397448278999e-01
    f64::from_bits(0x3fef730bd281f69b), // atan(1.5)hi 9.82793723247329054082e-01
    f64::from_bits(0x3ff921fb54442d18), // atan(inf)hi 1.57079632679489655800e+00
];

const ATANLO: [f64; 4] = [
    f64::from_bits(0x3c7a2b7f222f65e2), // atan(0.5)lo 2.26987774529616870924e-17
    f64::from_bits(0x3c81a62633145c07), // atan(1.0)lo 3.06161699786838301793e-17
    f64::from_bits(0x3c7007887af0cbbd), // atan(1.5)lo 1.39033110312309984516e-17
    f64::from_bits(0x3c91a62633145c07), // atan(inf)lo 6.12323399573676603587e-17
];

const AT: [f64; 11] = [
    f64::from_bits(0x3fd555555555550d), //  3.33333333333329318027e-01
    f64::from_bits(0xbfc999999998ebc4), // -1.99999999998764832476e-01
    f64::from_bits(0x3fc24924920083ff), //  1.42857142725034663711e-01
    f64::from_bits(0xbfbc71c6fe231671), // -1.11111104054623557880e-01
    f64::from_bits(0x3fb745cdc54c206e), //  9.09088713343650656196e-02
    f64::from_bits(0xbfb3b0f2af749a6d), // -7.69187620504482999495e-02
    f64::from_bits(0x3fb10d66a0d03d51), //  6.66107313738753120669e-02
    f64::from_bits(0xbfadde2d52defd9a), // -5.83357013379057348645e-02
    f64::from_bits(0x3fa97b4b24760deb), //  4.97687799461593236017e-02
    f64::from_bits(0xbfa2b4442c6a6c2f), // -3.65315727442169155270e-02
    f64::from_bits(0x3f90ad3ae322da11), //  1.62858201153657823623e-02
];

/// 0x1p-120f (exact in f64).
const X1P_120: f64 = f64::from_bits(0x3870000000000000);

/// atan(3): port of musl src/math/atan.c.
pub fn atan(mut x: f64) -> f64 {
    let mut ix = (x.to_bits() >> 32) as u32;
    let sign = ix >> 31;
    ix &= 0x7fffffff;
    if ix >= 0x44100000 {
        /* if |x| >= 2^66 */
        if x.is_nan() {
            return x;
        }
        let z = ATANHI[3] + X1P_120;
        return if sign != 0 { -z } else { z };
    }
    let id: i32;
    if ix < 0x3fdc0000 {
        /* |x| < 0.4375 */
        if ix < 0x3e400000 {
            /* |x| < 2^-27 */
            if ix < 0x00100000 {
                /* raise underflow for subnormal x */
                force_evalf(x as f32);
            }
            return x;
        }
        id = -1;
    } else {
        x = fabs(x);
        if ix < 0x3ff30000 {
            /* |x| < 1.1875 */
            if ix < 0x3fe60000 {
                /*  7/16 <= |x| < 11/16 */
                id = 0;
                x = (2.0 * x - 1.0) / (2.0 + x);
            } else {
                /* 11/16 <= |x| < 19/16 */
                id = 1;
                x = (x - 1.0) / (x + 1.0);
            }
        } else if ix < 0x40038000 {
            /* |x| < 2.4375 */
            id = 2;
            x = (x - 1.5) / (1.0 + 1.5 * x);
        } else {
            /* 2.4375 <= |x| < 2^66 */
            id = 3;
            x = -1.0 / x;
        }
    }
    /* end of argument reduction */
    let z = x * x;
    let w = z * z;
    /* break sum from i=0 to 10 aT[i]z**(i+1) into odd and even poly */
    let s1 = z * (AT[0] + w * (AT[2] + w * (AT[4] + w * (AT[6] + w * (AT[8] + w * AT[10])))));
    let s2 = w * (AT[1] + w * (AT[3] + w * (AT[5] + w * (AT[7] + w * AT[9]))));
    if id < 0 {
        return x - x * (s1 + s2);
    }
    let z = ATANHI[id as usize] - (x * (s1 + s2) - ATANLO[id as usize] - x);
    if sign != 0 {
        -z
    } else {
        z
    }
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
        let (got, want) = (super::atan(x), f64::atan(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff(got, want)
        };
        assert!(
            d <= ULP,
            "atan({x:e} [{:#018x}]): got {:#018x}, host {:#018x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check1("atan", super::atan, f64::atan, ULP, 100_000);
    }

    #[test]
    fn dense_ranges() {
        let mut worst = 0;
        let mut rng = XorShift64(0xa7a0_0000_0000_0001);
        // exponent-spread over the full finite range [-1e308, 1e308]:
        // random raw bits, finite and in-range only
        let mut n = 0;
        while n < 200_000 {
            let x = f64::from_bits(rng.next_u64());
            if !x.is_finite() || x.abs() > 1e308 {
                continue;
            }
            run(x, &mut worst);
            n += 1;
        }
        // dense around the reduction breakpoints
        for _ in 0..200_000 {
            run(rng.next_f64_range(-20.0, 20.0), &mut worst);
        }
        eprintln!("atan dense max ulp: {worst}");
    }
}
