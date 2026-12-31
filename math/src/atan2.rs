//! atan2: port of musl src/math/atan2.c (FreeBSD e_atan2.c, Sun).
//!
//! ```text
//! atan2(y,x)
//! Method :
//!      1. Reduce y to positive by atan2(y,x)=-atan2(-y,x).
//!      2. Reduce x to positive by (if x and y are unexceptional):
//!              ARG (x+iy) = arctan(y/x)           ... if x > 0,
//!              ARG (x+iy) = pi - arctan[y/(-x)]   ... if x < 0,
//!
//! Special cases:
//!
//!      ATAN2((anything), NaN ) is NaN;
//!      ATAN2(NAN , (anything) ) is NaN;
//!      ATAN2(+-0, +(anything but NaN)) is +-0  ;
//!      ATAN2(+-0, -(anything but NaN)) is +-pi ;
//!      ATAN2(+-(anything but 0 and NaN), 0) is +-pi/2;
//!      ATAN2(+-(anything but INF and NaN), +INF) is +-0 ;
//!      ATAN2(+-(anything but INF and NaN), -INF) is +-pi;
//!      ATAN2(+-INF,+INF ) is +-pi/4 ;
//!      ATAN2(+-INF,-INF ) is +-3pi/4;
//!      ATAN2(+-INF, (anything but,0,NaN, and INF)) is +-pi/2;
//! ```

use crate::atan::atan;
use crate::fabs::fabs;

const PI: f64 = f64::from_bits(0x400921fb54442d18); // 3.1415926535897931160E+00
const PI_LO: f64 = f64::from_bits(0x3ca1a62633145c07); // 1.2246467991473531772E-16

/// atan2(3): port of musl src/math/atan2.c. Argument order as in C:
/// `atan2(y, x)`.
pub fn atan2(y: f64, x: f64) -> f64 {
    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    let ix = (x.to_bits() >> 32) as u32; // EXTRACT_WORDS(ix, lx, x)
    let lx = x.to_bits() as u32;
    let iy = (y.to_bits() >> 32) as u32; // EXTRACT_WORDS(iy, ly, y)
    let ly = y.to_bits() as u32;
    if (ix.wrapping_sub(0x3ff00000) | lx) == 0 {
        /* x = 1.0 */
        return atan(y);
    }
    let m = ((iy >> 31) & 1) | ((ix >> 30) & 2); /* 2*sign(x)+sign(y) */
    let ix = ix & 0x7fffffff;
    let iy = iy & 0x7fffffff;

    /* when y = 0 */
    if (iy | ly) == 0 {
        match m {
            0 | 1 => return y, /* atan(+-0,+anything)=+-0 */
            2 => return PI,    /* atan(+0,-anything) = pi */
            _ => return -PI,   /* case 3: atan(-0,-anything) =-pi */
        }
    }
    /* when x = 0 */
    if (ix | lx) == 0 {
        return if m & 1 != 0 { -PI / 2.0 } else { PI / 2.0 };
    }
    /* when x is INF */
    if ix == 0x7ff00000 {
        if iy == 0x7ff00000 {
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
    /* |y/x| > 0x1p64 */
    if ix + (64 << 20) < iy || iy == 0x7ff00000 {
        return if m & 1 != 0 { -PI / 2.0 } else { PI / 2.0 };
    }

    /* z = atan(|y/x|) without spurious underflow */
    let z = if (m & 2) != 0 && iy + (64 << 20) < ix {
        /* |y/x| < 0x1p-64, x<0 */
        0.0
    } else {
        atan(fabs(y / x))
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
    use crate::testing::{check2, ulp_diff, XorShift64};

    /// Host budget: glibc 2.42's implementation is correctly rounded
    /// while Sun's code here is faithful; measured max over all test
    /// distributions is 1 ulp. musl targets must be bit-exact.
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 1 };

    fn run(y: f64, x: f64, worst: &mut u64) {
        let (got, want) = (super::atan2(y, x), f64::atan2(y, x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff(got, want)
        };
        assert!(
            d <= ULP,
            "atan2({y:e}, {x:e}) [{:#018x},{:#018x}]: got {:#018x}, host {:#018x}",
            y.to_bits(),
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    #[test]
    fn differential() {
        check2("atan2", super::atan2, f64::atan2, ULP, 100_000);
    }

    #[test]
    fn dense_pairs() {
        let mut worst = 0;
        let mut rng = XorShift64(0xa7a2_0000_0000_0001);
        for _ in 0..200_000 {
            let y = rng.next_f64_range(-1e10, 1e10);
            let x = rng.next_f64_range(-1e10, 1e10);
            run(y, x, &mut worst);
        }
        eprintln!("atan2 dense max ulp: {worst}");
    }

    /// C99 F.9.4.4 special values: every sign combination of +-0,
    /// +-inf, and ordinary values, checked bit-exactly (these all take
    /// exact branch paths; the host agrees on every one).
    #[test]
    fn specials() {
        const PI: f64 = super::PI;
        let inf = f64::INFINITY;
        let cases: &[(f64, f64, f64)] = &[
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
            let got = super::atan2(y, x);
            assert!(
                got.to_bits() == want.to_bits(),
                "atan2({y:e}, {x:e}): got {:#018x}, want {:#018x}",
                got.to_bits(),
                want.to_bits()
            );
            // and the host agrees
            assert_eq!(f64::atan2(y, x).to_bits(), want.to_bits());
        }
        // NaN in, NaN out
        assert!(super::atan2(f64::NAN, 1.0).is_nan());
        assert!(super::atan2(1.0, f64::NAN).is_nan());
        assert!(super::atan2(f64::NAN, f64::NAN).is_nan());
    }
}
