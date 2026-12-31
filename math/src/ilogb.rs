//! ilogb/ilogbf: port of musl src/math/ilogb.c, ilogbf.c.

use crate::support::{force_evalf, fp_barrierf};

/// musl math.h FP_ILOGBNAN (== FP_ILOGB0).
pub const FP_ILOGBNAN: i32 = i32::MIN;
/// musl math.h FP_ILOGB0.
pub const FP_ILOGB0: i32 = i32::MIN;

/// ilogb(3): exponent of x as an int; FP_ILOGB0/FP_ILOGBNAN/INT_MAX
/// specials raise invalid like musl (a real 0/0.0f).
pub fn ilogb(x: f64) -> i32 {
    let u = x.to_bits();
    let mut i = u;
    let mut e = (u >> 52 & 0x7ff) as i32;

    if e == 0 {
        i <<= 12;
        if i == 0 {
            force_evalf(fp_barrierf(0.0) / 0.0);
            return FP_ILOGB0;
        }
        // subnormal x
        e = -0x3ff;
        while i >> 63 == 0 {
            e -= 1;
            i <<= 1;
        }
        return e;
    }
    if e == 0x7ff {
        force_evalf(fp_barrierf(0.0) / 0.0);
        return if u << 12 != 0 { FP_ILOGBNAN } else { i32::MAX };
    }
    e - 0x3ff
}

/// ilogbf(3).
pub fn ilogbf(x: f32) -> i32 {
    let u = x.to_bits();
    let mut i = u;
    let mut e = (u >> 23 & 0xff) as i32;

    if e == 0 {
        i <<= 9;
        if i == 0 {
            force_evalf(fp_barrierf(0.0) / 0.0);
            return FP_ILOGB0;
        }
        // subnormal x
        e = -0x7f;
        while i >> 31 == 0 {
            e -= 1;
            i <<= 1;
        }
        return e;
    }
    if e == 0xff {
        force_evalf(fp_barrierf(0.0) / 0.0);
        return if u << 9 != 0 { FP_ILOGBNAN } else { i32::MAX };
    }
    e - 0x7f
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{edges32, edges64, XorShift64};

    // Independent oracle: exponent via the mantissa's bit position.
    fn ref_ilogb(x: f64) -> i32 {
        if x == 0.0 {
            return FP_ILOGB0;
        }
        if x.is_nan() {
            return FP_ILOGBNAN;
        }
        if x.is_infinite() {
            return i32::MAX;
        }
        let b = x.to_bits() & (u64::MAX >> 1);
        let e = (b >> 52) as i32;
        if e > 0 {
            e - 1023
        } else {
            // subnormal: value = m * 2^-1074
            -1011 - (b.leading_zeros() as i32)
        }
    }

    fn ref_ilogbf(x: f32) -> i32 {
        if x == 0.0 {
            return FP_ILOGB0;
        }
        if x.is_nan() {
            return FP_ILOGBNAN;
        }
        if x.is_infinite() {
            return i32::MAX;
        }
        let b = x.to_bits() & (u32::MAX >> 1);
        let e = (b >> 23) as i32;
        if e > 0 {
            e - 127
        } else {
            -118 - (b.leading_zeros() as i32)
        }
    }

    #[test]
    fn differential() {
        let mut xs = edges64();
        let mut rng = XorShift64(31);
        for _ in 0..50_000 {
            xs.push(rng.next_f64_bits());
        }
        for &x in &xs {
            assert_eq!(ilogb(x), ref_ilogb(x), "ilogb({x:e})");
        }
        let mut xs = edges32();
        let mut rng = XorShift64(32);
        for _ in 0..50_000 {
            xs.push(rng.next_f32_bits());
        }
        for &x in &xs {
            assert_eq!(ilogbf(x), ref_ilogbf(x), "ilogbf({x:e})");
        }
    }
}
