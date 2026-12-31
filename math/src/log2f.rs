//! log2f: single-precision base-2 logarithm — port of musl
//! src/math/log2f.c (Copyright (c) 2017-2018, Arm Limited; MIT).
//! Data in log2f_data.rs. Computes internally in f64, as musl does.

use crate::log2f_data::{LOG2F_TABLE_BITS, POLY, TAB};
use crate::support::{math_divzerof, math_invalidf};

// musl log2f.c:
//   LOG2F_TABLE_BITS = 4
//   LOG2F_POLY_ORDER = 4
//
//   ULP error: 0.752 (nearest rounding.)
//   Relative error: 1.9 * 2^-26 (before rounding.)

const N: u32 = 1 << LOG2F_TABLE_BITS;
const OFF: u32 = 0x3f33_0000;

/// log2f(3): single-precision base-2 logarithm — port of musl
/// src/math/log2f.c.
pub fn log2f(x: f32) -> f32 {
    let mut ix = x.to_bits();
    // Fix sign of zero with downward rounding when x==1.
    // (WANT_ROUNDING == 1 in musl's libm.h.)
    if ix == 0x3f80_0000 {
        return 0.0;
    }
    if ix.wrapping_sub(0x0080_0000) >= 0x7f80_0000 - 0x0080_0000 {
        // x < 0x1p-126 or inf or nan.
        if ix.wrapping_mul(2) == 0 {
            return math_divzerof(1);
        }
        if ix == 0x7f80_0000 {
            // log2(inf) == inf.
            return x;
        }
        if (ix & 0x8000_0000) != 0 || ix.wrapping_mul(2) >= 0xff00_0000 {
            return math_invalidf(x);
        }
        // x is subnormal, normalize it.
        ix = (x * f32::from_bits(0x4b00_0000)).to_bits(); // x * 0x1p23f
        ix = ix.wrapping_sub(23 << 23);
    }

    // x = 2^k z; where z is in range [OFF,2*OFF] and exact.
    // The range is split into N subintervals.
    // The ith subinterval contains z and c is near its center.
    let tmp = ix.wrapping_sub(OFF);
    let i = ((tmp >> (23 - LOG2F_TABLE_BITS)) % N) as usize;
    let top = tmp & 0xff80_0000;
    let iz = ix.wrapping_sub(top);
    let k = (tmp as i32) >> 23; // arithmetic shift
    let (invc, logc) = TAB[i];
    let z = f32::from_bits(iz) as f64;

    // log2(x) = log1p(z/c-1)/ln2 + log2(c) + k
    let r = z * invc - 1.0;
    let y0 = logc + k as f64;

    // Pipelined polynomial evaluation to approximate log1p(r)/ln2.
    let r2 = r * r;
    let mut y = POLY[1] * r + POLY[2];
    y += POLY[0] * r2;
    let p = POLY[3] * r + y0;
    y = y * r2 + p;
    y as f32
}

#[cfg(test)]
mod tests {
    use crate::testing::{check1f, XorShift64};

    // glibc's log2f is the same Arm optimized-routines code with the
    // same table: bit-exact on glibc hosts and on musl.
    const ULP: u32 = 0;

    fn assert_close(x: f32) {
        let got = super::log2f(x);
        let want = x.log2();
        // ULP == 0: bit-exact (NaN just has to be NaN), as in check1f.
        let ok = (got.is_nan() && want.is_nan()) || got.to_bits() == want.to_bits();
        assert!(
            ok,
            "log2f({x:e} [{:#010x}]): got {got:e} [{:#010x}], want {want:e} [{:#010x}]",
            x.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
    }

    #[test]
    fn differential() {
        check1f("log2f", super::log2f, f32::log2, ULP, 100_000);
    }

    #[test]
    fn targeted_range() {
        // Every positive finite bit pattern class: uniform over the
        // bit space of (0, 3.4e38] (exponent-uniform values).
        let mut rng = XorShift64(0x5eed_0005);
        for _ in 0..100_000 {
            assert_close(f32::from_bits(rng.next_u64() as u32 % 0x7f80_0001));
        }
        // Fine sweep over (0, 2), around the x == 1 cancellation.
        for _ in 0..100_000 {
            assert_close(rng.next_f64_range(0.0, 2.0) as f32);
        }
    }
}
