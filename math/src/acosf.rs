//! acosf: port of musl src/math/acosf.c (FreeBSD e_acosf.c, Sun;
//! conversion to float by Ian Lance Taylor, Cygnus Support).

use crate::sqrtf::sqrtf;

const PIO2_HI: f32 = f32::from_bits(0x3fc90fda); // 1.5707962513e+00
const PIO2_LO: f32 = f32::from_bits(0x33a22168); // 7.5497894159e-08
const P_S0: f32 = f32::from_bits(0x3e2aaa75); //  1.6666586697e-01
const P_S1: f32 = f32::from_bits(0xbd2f13ba); // -4.2743422091e-02
const P_S2: f32 = f32::from_bits(0xbc0dd36b); // -8.6563630030e-03
const Q_S1: f32 = f32::from_bits(0xbf34e5ae); // -7.0662963390e-01

/// 0x1p-120f.
const X1P_120F: f32 = f32::from_bits(0x03800000);

fn r(z: f32) -> f32 {
    let p = z * (P_S0 + z * (P_S1 + z * P_S2));
    let q = 1.0 + z * Q_S1;
    p / q
}

/// acosf(3): port of musl src/math/acosf.c.
#[allow(clippy::eq_op)] // musl idiom: 0/(x-x) raises invalid and yields NaN
pub fn acosf(x: f32) -> f32 {
    let hx = x.to_bits();
    let ix = hx & 0x7fffffff;
    /* |x| >= 1 or nan */
    if ix >= 0x3f800000 {
        if ix == 0x3f800000 {
            if hx >> 31 != 0 {
                return 2.0 * PIO2_HI + X1P_120F;
            }
            return 0.0;
        }
        return 0.0 / (x - x);
    }
    /* |x| < 0.5 */
    if ix < 0x3f000000 {
        if ix <= 0x32800000 {
            /* |x| < 2**-26 */
            return PIO2_HI + X1P_120F;
        }
        return PIO2_HI - (x - (PIO2_LO - x * r(x * x)));
    }
    /* x < -0.5 */
    if hx >> 31 != 0 {
        let z = (1.0 + x) * 0.5;
        let s = sqrtf(z);
        let w = r(z) * s - PIO2_LO;
        return 2.0 * (PIO2_HI - (s + w));
    }
    /* x > 0.5 */
    let z = (1.0 - x) * 0.5;
    let s = sqrtf(z);
    let df = f32::from_bits(s.to_bits() & 0xfffff000); // hi part of s
    let c = (z - df * df) / (s + df);
    let w = r(z) * s + c;
    2.0 * (df + w)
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
        let (got, want) = (super::acosf(x), f32::acos(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff_f(got, want)
        };
        assert!(
            d <= ULP,
            "acosf({x:e} [{:#010x}]): got {:#010x}, host {:#010x}",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check1f("acosf", super::acosf, f32::acos, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0xaca5_0000_dead_0002);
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
        eprintln!("acosf dense max ulp: {worst}");
    }
}
