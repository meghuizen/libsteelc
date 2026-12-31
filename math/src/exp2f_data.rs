//! Shared data between expf, exp2f and powf: port of musl
//! src/math/exp2f_data.c + exp2f_data.h (Copyright (c) 2017-2018,
//! Arm Limited; MIT).

/// `EXP2F_TABLE_BITS` from musl exp2f_data.h (`EXP2F_POLY_ORDER` is 3).
pub(crate) const EXP2F_TABLE_BITS: u32 = 5;

// N = 1 << EXP2F_TABLE_BITS

/// tab\[i\] = uint(2^(i/N)) - (i << 52-BITS)
/// used for computing 2^(k/N) for an int |k| < 150 N as
/// double(tab\[k%N\] + (k << 52-BITS))
pub(crate) const TAB: [u64; 1 << EXP2F_TABLE_BITS] = [
    0x3ff0000000000000,
    0x3fefd9b0d3158574,
    0x3fefb5586cf9890f,
    0x3fef9301d0125b51,
    0x3fef72b83c7d517b,
    0x3fef54873168b9aa,
    0x3fef387a6e756238,
    0x3fef1e9df51fdee1,
    0x3fef06fe0a31b715,
    0x3feef1a7373aa9cb,
    0x3feedea64c123422,
    0x3feece086061892d,
    0x3feebfdad5362a27,
    0x3feeb42b569d4f82,
    0x3feeab07dd485429,
    0x3feea47eb03a5585,
    0x3feea09e667f3bcd,
    0x3fee9f75e8ec5f74,
    0x3feea11473eb0187,
    0x3feea589994cce13,
    0x3feeace5422aa0db,
    0x3feeb737b0cdc5e5,
    0x3feec49182a3f090,
    0x3feed503b23e255d,
    0x3feee89f995ad3ad,
    0x3feeff76f2fb5e47,
    0x3fef199bdd85529c,
    0x3fef3720dcef9069,
    0x3fef5818dcfba487,
    0x3fef7c97337b9b5f,
    0x3fefa4afa2a490da,
    0x3fefd0765b6e4540,
];

/// musl `.shift_scaled`: 0x1.8p+52 / N.
pub(crate) const SHIFT_SCALED: f64 = f64::from_bits(0x42e8000000000000); // 0x1.8p+47

/// musl `.poly` (exp2f's polynomial, unscaled).
pub(crate) const POLY: [f64; 3] = [
    f64::from_bits(0x3fac6af84b912394), // 0x1.c6af84b912394p-5
    f64::from_bits(0x3fcebfce50fac4f3), // 0x1.ebfce50fac4f3p-3
    f64::from_bits(0x3fe62e42ff0c52d6), // 0x1.62e42ff0c52d6p-1
];

/// musl `.shift`: 0x1.8p+52.
pub(crate) const SHIFT: f64 = f64::from_bits(0x4338000000000000); // 0x1.8p+52

/// musl `.invln2_scaled`: 0x1.71547652b82fep+0 * N.
pub(crate) const INVLN2_SCALED: f64 = f64::from_bits(0x40471547652b82fe);

/// musl `.poly_scaled`: poly\[0\]/N/N/N, poly\[1\]/N/N, poly\[2\]/N.
pub(crate) const POLY_SCALED: [f64; 3] = [
    f64::from_bits(0x3ebc6af84b912394), // 0x1.c6af84b912394p-5/N/N/N
    f64::from_bits(0x3f2ebfce50fac4f3), // 0x1.ebfce50fac4f3p-3/N/N
    f64::from_bits(0x3f962e42ff0c52d6), // 0x1.62e42ff0c52d6p-1/N
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_constants_match_definitions() {
        // The C file derives these at compile time; prove the baked
        // bits equal the same expressions.
        let n = (1u64 << EXP2F_TABLE_BITS) as f64;
        assert_eq!(SHIFT_SCALED.to_bits(), (SHIFT / n).to_bits());
        assert_eq!(
            INVLN2_SCALED.to_bits(),
            (f64::from_bits(0x3ff71547652b82fe) * n).to_bits() // 0x1.71547652b82fep+0
        );
        assert_eq!(POLY_SCALED[0].to_bits(), (POLY[0] / n / n / n).to_bits());
        assert_eq!(POLY_SCALED[1].to_bits(), (POLY[1] / n / n).to_bits());
        assert_eq!(POLY_SCALED[2].to_bits(), (POLY[2] / n).to_bits());
    }
}
