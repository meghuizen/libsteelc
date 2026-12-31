//! asinf: port of musl src/math/asinf.c (FreeBSD e_asinf.c, Sun;
//! conversion to float by Ian Lance Taylor, Cygnus Support).

use crate::fabs::fabsf;
use crate::sqrt::sqrt;

const PIO2: f64 = f64::from_bits(0x3ff921fb54442d18); // 1.570796326794896558e+00

/* coefficients for R(x^2) */
const P_S0: f32 = f32::from_bits(0x3e2aaa75); //  1.6666586697e-01
const P_S1: f32 = f32::from_bits(0xbd2f13ba); // -4.2743422091e-02
const P_S2: f32 = f32::from_bits(0xbc0dd36b); // -8.6563630030e-03
const Q_S1: f32 = f32::from_bits(0xbf34e5ae); // -7.0662963390e-01

/// 0x1p-120f.
const X1P_120F: f64 = f64::from_bits(0x3870000000000000);

fn r(z: f32) -> f32 {
    let p = z * (P_S0 + z * (P_S1 + z * P_S2));
    let q = 1.0 + z * Q_S1;
    p / q
}

/// asinf(3): port of musl src/math/asinf.c.
#[allow(clippy::eq_op)] // musl idiom: 0/(x-x) raises invalid and yields NaN
#[allow(clippy::manual_range_contains)] // keep musl's comparison shape
pub fn asinf(x: f32) -> f32 {
    let hx = x.to_bits();
    let ix = hx & 0x7fffffff;
    if ix >= 0x3f800000 {
        /* |x| >= 1 */
        if ix == 0x3f800000 {
            /* |x| == 1 */
            return ((x as f64) * PIO2 + X1P_120F) as f32; /* asin(+-1) = +-pi/2 with inexact */
        }
        return 0.0 / (x - x); /* asin(|x|>1) is NaN */
    }
    if ix < 0x3f000000 {
        /* |x| < 0.5 */
        /* if 0x1p-126 <= |x| < 0x1p-12, avoid raising underflow */
        if ix < 0x39800000 && ix >= 0x00800000 {
            return x;
        }
        return x + x * r(x * x);
    }
    /* 1 > |x| >= 0.5 */
    let z = (1.0 - fabsf(x)) * 0.5;
    let s = sqrt(z as f64);
    let x = (PIO2 - 2.0 * (s + s * (r(z) as f64))) as f32;
    if hx >> 31 != 0 {
        return -x;
    }
    x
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
        let (got, want) = (super::asinf(x), f32::asin(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff_f(got, want)
        };
        assert!(
            d <= ULP,
            "asinf({x:e} [{:#010x}]): got {:#010x}, host {:#010x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check1f("asinf", super::asinf, f32::asin, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0x1157_a51f_0000_0002);
        for _ in 0..200_000 {
            run(rng.next_f64_range(-1.0, 1.0) as f32, &mut worst);
        }
        // the edges: +-1 -+ k ulps, +-1 themselves, just outside
        for k in 0..1000u32 {
            run(f32::from_bits(0x3f800000 - k), &mut worst);
            run(-f32::from_bits(0x3f800000 - k), &mut worst);
        }
        for k in 0..4u32 {
            run(f32::from_bits(0x3f800000 + k), &mut worst);
            run(-f32::from_bits(0x3f800000 + k), &mut worst);
        }
        eprintln!("asinf dense max ulp: {worst}");
    }
}
