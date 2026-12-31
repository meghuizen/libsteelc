//! atan2f: port of musl src/math/atan2f.c (FreeBSD e_atan2f.c, Sun;
//! conversion to float by Ian Lance Taylor, Cygnus Support).

use crate::atanf::atanf;
use crate::fabs::fabsf;

const PI: f32 = f32::from_bits(0x40490fdb); // 3.1415927410e+00
const PI_LO: f32 = f32::from_bits(0xb3bbbd2e); // -8.7422776573e-08

/// atan2f(3): port of musl src/math/atan2f.c. Argument order as in C:
/// `atan2f(y, x)`.
pub fn atan2f(y: f32, x: f32) -> f32 {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    let ix = x.to_bits();
    let iy = y.to_bits();
    if ix == 0x3f800000 {
        /* x=1.0 */
        return atanf(y);
    }
    let m = ((iy >> 31) & 1) | ((ix >> 30) & 2); /* 2*sign(x)+sign(y) */
    let ix = ix & 0x7fffffff;
    let iy = iy & 0x7fffffff;

    /* when y = 0 */
    if iy == 0 {
        match m {
            0 | 1 => return y, /* atan(+-0,+anything)=+-0 */
            2 => return PI,    /* atan(+0,-anything) = pi */
            _ => return -PI,   /* case 3: atan(-0,-anything) =-pi */
        }
    }
    /* when x = 0 */
    if ix == 0 {
        return if m & 1 != 0 { -PI / 2.0 } else { PI / 2.0 };
    }
    /* when x is INF */
    if ix == 0x7f800000 {
        if iy == 0x7f800000 {
            match m {
                0 => return PI / 4.0,        /* atan(+INF,+INF) */
                1 => return -PI / 4.0,       /* atan(-INF,+INF) */
                2 => return 3.0 * PI / 4.0,  /* atan(+INF,-INF) */
                _ => return -3.0 * PI / 4.0, /* case 3: atan(-INF,-INF) */
            }
        } else {
            match m {
                0 => return 0.0,  /* atan(+...,+INF) */
                1 => return -0.0, /* atan(-...,+INF) */
                2 => return PI,   /* atan(+...,-INF) */
                _ => return -PI,  /* case 3: atan(-...,-INF) */
            }
        }
    }
    /* |y/x| > 0x1p26 */
    if ix + (26 << 23) < iy || iy == 0x7f800000 {
        return if m & 1 != 0 { -PI / 2.0 } else { PI / 2.0 };
    }

    /* z = atan(|y/x|) with correct underflow */
    let z = if (m & 2) != 0 && iy + (26 << 23) < ix {
        /* |y/x| < 0x1p-26, x < 0 */
        0.0
    } else {
        atanf(fabsf(y / x))
    };
    match m {
        0 => z,                /* atan(+,+) */
        1 => -z,               /* atan(-,+) */
        2 => PI - (z - PI_LO), /* atan(+,-) */
        _ => (z - PI_LO) - PI, /* case 3: atan(-,-) */
    }
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check2f, ulp_diff_f, XorShift64};

    /// Host budget: glibc 2.42's implementation is correctly rounded
    /// while Sun's code here is faithful; measured max over all test
    /// distributions is 1 ulp. musl targets must be bit-exact.
    const ULP: u32 = if cfg!(target_env = "musl") { 0 } else { 1 };

    fn run(y: f32, x: f32, worst: &mut u32) {
        let (got, want) = (super::atan2f(y, x), f32::atan2(y, x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff_f(got, want)
        };
        assert!(
            d <= ULP,
            "atan2f({y:e}, {x:e}) [{:#010x},{:#010x}]: got {:#010x}, host {:#010x}",
            y.to_bits(),
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check2f("atan2f", super::atan2f, f32::atan2, ULP, 100_000);
    }

    #[test]
    fn dense_pairs() {
        let mut worst = 0;
        let mut rng = XorShift64(0xa7a2_0000_0000_0002);
        for _ in 0..200_000 {
            let y = rng.next_f64_range(-1e10, 1e10) as f32;
            let x = rng.next_f64_range(-1e10, 1e10) as f32;
            run(y, x, &mut worst);
        }
        eprintln!("atan2f dense max ulp: {worst}");
    }

    /// C99 F.9.4.4 special values, checked bit-exactly (exact branch
    /// paths; the host agrees on every one).
    #[test]
    fn specials() {
        const PI: f32 = super::PI;
        let inf = f32::INFINITY;
        let cases: &[(f32, f32, f32)] = &[
            // (y, x, expected)
            (0.0, 0.0, 0.0),
            (-0.0, 0.0, -0.0),
            (0.0, -0.0, PI),
            (-0.0, -0.0, -PI),
            (0.0, 5.0, 0.0),
            (-0.0, 5.0, -0.0),
            (0.0, -5.0, PI),
            (-0.0, -5.0, -PI),
            (5.0, 0.0, PI / 2.0),
            (-5.0, 0.0, -PI / 2.0),
            (5.0, -0.0, PI / 2.0),
            (-5.0, -0.0, -PI / 2.0),
            (5.0, inf, 0.0),
            (-5.0, inf, -0.0),
            (5.0, -inf, PI),
            (-5.0, -inf, -PI),
            (inf, 5.0, PI / 2.0),
            (-inf, 5.0, -PI / 2.0),
            (inf, -5.0, PI / 2.0),
            (-inf, -5.0, -PI / 2.0),
            (inf, inf, PI / 4.0),
            (-inf, inf, -PI / 4.0),
            (inf, -inf, 3.0 * PI / 4.0),
            (-inf, -inf, -3.0 * PI / 4.0),
        ];
        for &(y, x, want) in cases {
            let got = super::atan2f(y, x);
            assert!(
                got.to_bits() == want.to_bits(),
                "atan2f({y:e}, {x:e}): got {:#010x}, want {:#010x}",
                got.to_bits(),
                want.to_bits()
            );
            // and the host agrees
            assert_eq!(f32::atan2(y, x).to_bits(), want.to_bits());
        }
        // NaN in, NaN out
        assert!(super::atan2f(f32::NAN, 1.0).is_nan());
        assert!(super::atan2f(1.0, f32::NAN).is_nan());
        assert!(super::atan2f(f32::NAN, f32::NAN).is_nan());
    }
}
