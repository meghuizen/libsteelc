//! __fpclassify/__fpclassifyf/__signbit/__signbitf: port of musl
//! src/math/__fpclassify.c etc. In musl, `fpclassify()`/`signbit()`
//! are math.h macros over these REAL exported symbols; the FP_* values
//! below are musl math.h's.

/// musl math.h FP_NAN.
pub const FP_NAN: i32 = 0;
/// musl math.h FP_INFINITE.
pub const FP_INFINITE: i32 = 1;
/// musl math.h FP_ZERO.
pub const FP_ZERO: i32 = 2;
/// musl math.h FP_SUBNORMAL.
pub const FP_SUBNORMAL: i32 = 3;
/// musl math.h FP_NORMAL.
pub const FP_NORMAL: i32 = 4;

/// __fpclassify (double).
pub fn fpclassify(x: f64) -> i32 {
    let u = x.to_bits();
    let e = (u >> 52 & 0x7ff) as i32;
    if e == 0 {
        return if u << 1 != 0 { FP_SUBNORMAL } else { FP_ZERO };
    }
    if e == 0x7ff {
        return if u << 12 != 0 { FP_NAN } else { FP_INFINITE };
    }
    FP_NORMAL
}

/// __fpclassifyf (float).
pub fn fpclassifyf(x: f32) -> i32 {
    let u = x.to_bits();
    let e = (u >> 23 & 0xff) as i32;
    if e == 0 {
        return if u << 1 != 0 { FP_SUBNORMAL } else { FP_ZERO };
    }
    if e == 0xff {
        return if u << 9 != 0 { FP_NAN } else { FP_INFINITE };
    }
    FP_NORMAL
}

/// __signbit (double): 1 for negative sign bit, else 0.
pub fn signbit(x: f64) -> i32 {
    (x.to_bits() >> 63) as i32
}

/// __signbitf (float).
pub fn signbitf(x: f32) -> i32 {
    (x.to_bits() >> 31) as i32
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::testing::{edges32, edges64, XorShift64};

    fn class_of(c: std::num::FpCategory) -> i32 {
        use std::num::FpCategory::*;
        match c {
            Nan => FP_NAN,
            Infinite => FP_INFINITE,
            Zero => FP_ZERO,
            Subnormal => FP_SUBNORMAL,
            Normal => FP_NORMAL,
        }
    }

    #[test]
    fn differential() {
        let mut rng = XorShift64(42);
        let mut xs = edges64();
        for _ in 0..20_000 {
            xs.push(rng.next_f64_bits());
        }
        for x in xs {
            assert_eq!(fpclassify(x), class_of(x.classify()), "fpclassify({x:e})");
            assert_eq!(signbit(x), x.is_sign_negative() as i32, "signbit({x:e})");
        }
        let mut rng = XorShift64(43);
        let mut xs = edges32();
        for _ in 0..20_000 {
            xs.push(rng.next_f32_bits());
        }
        for x in xs {
            assert_eq!(fpclassifyf(x), class_of(x.classify()), "fpclassifyf({x:e})");
            assert_eq!(signbitf(x), x.is_sign_negative() as i32, "signbitf({x:e})");
        }
    }
}
