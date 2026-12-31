//! scalbn/scalbnf + ldexp/ldexpf + scalbln/scalblnf: port of musl
//! src/math/scalbn.c, scalbnf.c, ldexp.c, ldexpf.c, scalbln.c,
//! scalblnf.c.

/// scalbn(3): x * 2^n with correct overflow/underflow behavior.
pub fn scalbn(x: f64, mut n: i32) -> f64 {
    let mut y = x;

    if n > 1023 {
        y *= f64::from_bits((0x3ff + 1023) << 52); // 0x1p1023
        n -= 1023;
        if n > 1023 {
            y *= f64::from_bits((0x3ff + 1023) << 52);
            n -= 1023;
            if n > 1023 {
                n = 1023;
            }
        }
    } else if n < -1022 {
        // make sure final n < -53 to avoid double
        // rounding in the subnormal range
        y *= f64::MIN_POSITIVE * f64::from_bits((0x3ff + 53) << 52); // 0x1p-1022 * 0x1p53
        n += 1022 - 53;
        if n < -1022 {
            y *= f64::MIN_POSITIVE * f64::from_bits((0x3ff + 53) << 52);
            n += 1022 - 53;
            if n < -1022 {
                n = -1022;
            }
        }
    }
    y * f64::from_bits(((0x3ff + n as i64) as u64) << 52)
}

/// scalbnf(3).
pub fn scalbnf(x: f32, mut n: i32) -> f32 {
    let mut y = x;

    if n > 127 {
        y *= f32::from_bits((0x7f + 127) << 23); // 0x1p127f
        n -= 127;
        if n > 127 {
            y *= f32::from_bits((0x7f + 127) << 23);
            n -= 127;
            if n > 127 {
                n = 127;
            }
        }
    } else if n < -126 {
        y *= f32::MIN_POSITIVE * f32::from_bits((0x7f + 24) << 23); // 0x1p-126f * 0x1p24f
        n += 126 - 24;
        if n < -126 {
            y *= f32::MIN_POSITIVE * f32::from_bits((0x7f + 24) << 23);
            n += 126 - 24;
            if n < -126 {
                n = -126;
            }
        }
    }
    y * f32::from_bits(((0x7f + n) as u32) << 23)
}

/// ldexp(3): identical to scalbn (FLT_RADIX == 2).
pub fn ldexp(x: f64, n: i32) -> f64 {
    scalbn(x, n)
}

/// ldexpf(3).
pub fn ldexpf(x: f32, n: i32) -> f32 {
    scalbnf(x, n)
}

/// scalbln(3): scalbn with the long argument clamped to int range.
pub fn scalbln(x: f64, n: i64) -> f64 {
    scalbn(x, n.clamp(i32::MIN as i64, i32::MAX as i64) as i32)
}

/// scalblnf(3).
pub fn scalblnf(x: f32, n: i64) -> f32 {
    scalbnf(x, n.clamp(i32::MIN as i64, i32::MAX as i64) as i32)
}

#[cfg(test)]
mod tests {
    use crate::testing::{edges32, edges64, XorShift64};

    #[test]
    fn differential() {
        let ns: Vec<i32> = vec![
            i32::MIN,
            -4000,
            -2100,
            -1075,
            -1024,
            -1022,
            -53,
            -2,
            -1,
            0,
            1,
            2,
            52,
            127,
            128,
            1023,
            1024,
            2047,
            3000,
            i32::MAX,
        ];
        let mut rng = XorShift64(7);
        let mut xs = edges64();
        for _ in 0..5_000 {
            xs.push(rng.next_f64_bits());
        }
        for &x in &xs {
            for &n in &ns {
                let got = super::scalbn(x, n);
                let want = crate::testing::ref_scalbn(x, n);
                assert!(
                    got.to_bits() == want.to_bits() || (got.is_nan() && want.is_nan()),
                    "scalbn({x:e}, {n}): got {got:e}, want {want:e}"
                );
                assert_eq!(
                    super::ldexp(x, n).to_bits(),
                    got.to_bits(),
                    "ldexp != scalbn"
                );
                assert_eq!(
                    super::scalbln(x, n as i64).to_bits(),
                    got.to_bits(),
                    "scalbln != scalbn"
                );
            }
        }
        let mut xs = edges32();
        let mut rng = XorShift64(8);
        for _ in 0..5_000 {
            xs.push(rng.next_f32_bits());
        }
        for &x in &xs {
            for &n in &ns {
                let got = super::scalbnf(x, n);
                let want = crate::testing::ref_scalbnf(x, n);
                assert!(
                    got.to_bits() == want.to_bits() || (got.is_nan() && want.is_nan()),
                    "scalbnf({x:e}, {n}): got {got:e}, want {want:e}"
                );
            }
        }
        // long-arg clamping
        assert_eq!(super::scalbln(1.0, i64::MAX), f64::INFINITY);
        assert_eq!(super::scalbln(1.0, i64::MIN), 0.0);
    }
}
