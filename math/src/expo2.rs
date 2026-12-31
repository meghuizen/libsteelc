//! __expo2/__expo2f: port of musl src/math/__expo2.c and __expo2f.c.
//!
//! `exp(x)/2` for `x >= log(DBL_MAX)` (resp. `expf(x)/2` for
//! `x >= log(FLT_MAX)`), slightly better than `0.5*exp(x/2)*exp(x/2)`;
//! the shared overflow helper for sinh/cosh.

use crate::exp::exp;
use crate::expf::expf;

/* k is such that k*ln2 has minimal relative error and x - kln2 > log(DBL_MIN) */
const K: i32 = 2043;
const KLN2: f64 = f64::from_bits(0x40962066151add8b); // 0x1.62066151add8bp+10

/// exp(x)/2 for x >= log(DBL_MAX): port of musl src/math/__expo2.c.
pub(crate) fn expo2(x: f64, sign: f64) -> f64 {
    /* note that k is odd and scale*scale overflows */
    // INSERT_WORDS(scale, (uint32_t)(0x3ff + k/2) << 20, 0)
    let scale = f64::from_bits(((0x3ff + K / 2) as u64) << 52);
    /* exp(x - k ln2) * 2**(k-1) */
    /* in directed rounding correct sign before rounding or overflow is important */
    exp(x - KLN2) * (sign * scale) * scale
}

/* k is such that k*ln2 has minimal relative error and x - kln2 > log(FLT_MIN) */
const KF: i32 = 235;
const KLN2F: f32 = f32::from_bits(0x4322e3bc); // 0x1.45c778p+7f

/// expf(x)/2 for x >= log(FLT_MAX): port of musl src/math/__expo2f.c.
pub(crate) fn expo2f(x: f32, sign: f32) -> f32 {
    /* note that k is odd and scale*scale overflows */
    // SET_FLOAT_WORD(scale, (uint32_t)(0x7f + k/2) << 23)
    let scale = f32::from_bits(((0x7f + KF / 2) as u32) << 23);
    /* exp(x - k ln2) * 2**(k-1) */
    /* in directed rounding correct sign before rounding or overflow is important */
    expf(x - KLN2F) * (sign * scale) * scale
}
