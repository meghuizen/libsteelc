//! atanf: port of musl src/math/atanf.c (FreeBSD s_atanf.c, Sun;
//! conversion to float by Ian Lance Taylor, Cygnus Support).

use crate::fabs::fabsf;
use crate::support::force_evalf;

const ATANHI: [f32; 4] = [
    f32::from_bits(0x3eed6338), // atan(0.5)hi 4.6364760399e-01
    f32::from_bits(0x3f490fda), // atan(1.0)hi 7.8539812565e-01
    f32::from_bits(0x3f7b985e), // atan(1.5)hi 9.8279368877e-01
    f32::from_bits(0x3fc90fda), // atan(inf)hi 1.5707962513e+00
];

const ATANLO: [f32; 4] = [
    f32::from_bits(0x31ac3769), // atan(0.5)lo 5.0121582440e-09
    f32::from_bits(0x33222168), // atan(1.0)lo 3.7748947079e-08
    f32::from_bits(0x33140fb4), // atan(1.5)lo 3.4473217170e-08
    f32::from_bits(0x33a22168), // atan(inf)lo 7.5497894159e-08
];

const AT: [f32; 5] = [
    f32::from_bits(0x3eaaaaa9), //  3.3333328366e-01
    f32::from_bits(0xbe4cca98), // -1.9999158382e-01
    f32::from_bits(0x3e11f50d), //  1.4253635705e-01
    f32::from_bits(0xbdda1247), // -1.0648017377e-01
    f32::from_bits(0x3d7cac25), //  6.1687607318e-02
];

/// 0x1p-120f.
const X1P_120F: f32 = f32::from_bits(0x03800000);

/// atanf(3): port of musl src/math/atanf.c.
pub fn atanf(mut x: f32) -> f32 {
    let mut ix = x.to_bits();
    let sign = ix >> 31;
    ix &= 0x7fffffff;
    if ix >= 0x4c800000 {
        /* if |x| >= 2**26 */
        if x.is_nan() {
            return x;
        }
        let z = ATANHI[3] + X1P_120F;
        return if sign != 0 { -z } else { z };
    }
    let id: i32;
    if ix < 0x3ee00000 {
        /* |x| < 0.4375 */
        if ix < 0x39800000 {
            /* |x| < 2**-12 */
            if ix < 0x00800000 {
                /* raise underflow for subnormal x */
                force_evalf(x * x);
            }
            return x;
        }
        id = -1;
    } else {
        x = fabsf(x);
        if ix < 0x3f980000 {
            /* |x| < 1.1875 */
            if ix < 0x3f300000 {
                /*  7/16 <= |x| < 11/16 */
                id = 0;
                x = (2.0 * x - 1.0) / (2.0 + x);
            } else {
                /* 11/16 <= |x| < 19/16 */
                id = 1;
                x = (x - 1.0) / (x + 1.0);
            }
        } else if ix < 0x401c0000 {
            /* |x| < 2.4375 */
            id = 2;
            x = (x - 1.5) / (1.0 + 1.5 * x);
        } else {
            /* 2.4375 <= |x| < 2**26 */
            id = 3;
            x = -1.0 / x;
        }
    }
    /* end of argument reduction */
    let z = x * x;
    let w = z * z;
    /* break sum from i=0 to 10 aT[i]z**(i+1) into odd and even poly */
    let s1 = z * (AT[0] + w * (AT[2] + w * AT[4]));
    let s2 = w * (AT[1] + w * AT[3]);
    if id < 0 {
        return x - x * (s1 + s2);
    }
    let z = ATANHI[id as usize] - ((x * (s1 + s2) - ATANLO[id as usize]) - x);
    if sign != 0 {
        -z
    } else {
        z
    }
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check1f, ulp_diff_f, XorShift64};

    /// Host budget: glibc 2.42's implementation is correctly rounded
    /// while Sun's code here is faithful; measured max over all test
    /// distributions is 1 ulp. musl targets must be bit-exact.
    const ULP: u32 = if cfg!(target_env = "musl") { 0 } else { 1 };

    fn run(x: f32, worst: &mut u32) {
        let (got, want) = (super::atanf(x), f32::atan(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff_f(got, want)
        };
        assert!(
            d <= ULP,
            "atanf({x:e} [{:#010x}]): got {:#010x}, host {:#010x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check1f("atanf", super::atanf, f32::atan, ULP, 100_000);
    }

    #[test]
    fn dense_ranges() {
        let mut worst = 0;
        let mut rng = XorShift64(0xa7a0_0000_0000_0002);
        // exponent-spread: random raw bits, finite only
        let mut n = 0;
        while n < 200_000 {
            let x = f32::from_bits(rng.next_u64() as u32);
            if !x.is_finite() {
                continue;
            }
            run(x, &mut worst);
            n += 1;
        }
        // dense around the reduction breakpoints
        for _ in 0..200_000 {
            run(rng.next_f64_range(-20.0, 20.0) as f32, &mut worst);
        }
        eprintln!("atanf dense max ulp: {worst}");
    }
}
