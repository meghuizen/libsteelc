//! powf: single-precision x^y — port of musl src/math/powf.c
//! (Copyright (c) 2017-2018, Arm Limited; MIT). Uses the exp2f table
//! (exp2f_data.rs) and its own log2 table (powf_data.rs). Computes
//! internally in f64, as musl does.
//!
//! musl's libm.h defines `issignalingf_inline(x)` as 0, so signaling
//! NaNs behave like quiet NaNs here (powf(sNaN, 0) == 1).

use crate::exp2f_data::{self, EXP2F_TABLE_BITS};
use crate::powf_data::{self, POWF_LOG2_TABLE_BITS, POWF_SCALE, POWF_SCALE_BITS};
use crate::support::{fp_barrierf, math_invalidf, math_oflowf, math_uflowf};

// musl powf.c:
//   POWF_LOG2_POLY_ORDER = 5
//   EXP2F_TABLE_BITS = 5
//
//   ULP error: 0.82 (~ 0.5 + relerr*2^24)
//   relerr: 1.27 * 2^-26 (Relative error ~= 128*Ln2*relerr_log2 + relerr_exp2)
//   relerr_log2: 1.83 * 2^-33 (Relative error of logx.)
//   relerr_exp2: 1.69 * 2^-34 (Relative error of exp2(ylogx).)

const OFF: u32 = 0x3f33_0000;

/// Subnormal input is normalized so ix has negative biased exponent.
/// Output is multiplied by N (POWF_SCALE) if TOINT_INTRINICS is set
/// (it is not here).
fn log2_inline(ix: u32) -> f64 {
    const N: u32 = 1 << POWF_LOG2_TABLE_BITS;
    let a = &powf_data::POLY;

    // x = 2^k z; where z is in range [OFF,2*OFF] and exact.
    // The range is split into N subintervals.
    // The ith subinterval contains z and c is near its center.
    let tmp = ix.wrapping_sub(OFF);
    let i = ((tmp >> (23 - POWF_LOG2_TABLE_BITS)) % N) as usize;
    let top = tmp & 0xff80_0000;
    let iz = ix.wrapping_sub(top);
    let k = (top as i32) >> (23 - POWF_SCALE_BITS); // arithmetic shift
    let (invc, logc) = powf_data::TAB[i];
    let z = f32::from_bits(iz) as f64;

    // log2(x) = log1p(z/c-1)/ln2 + log2(c) + k
    let r = z * invc - 1.0;
    let y0 = logc + k as f64;

    // Pipelined polynomial evaluation to approximate log1p(r)/ln2.
    let r2 = r * r;
    let mut y = a[0] * r + a[1];
    let p = a[2] * r + a[3];
    let r4 = r2 * r2;
    let mut q = a[4] * r + y0;
    q += p * r2;
    y = y * r4 + q;
    y
}

/// The output of log2 and thus the input of exp2 is either scaled by N
/// (in case of fast toint intrinsics) or not. The unscaled xd must be
/// in [-1021,1023], sign_bias sets the sign of the result.
fn exp2_inline(xd: f64, sign_bias: u32) -> f32 {
    const N: u64 = 1 << EXP2F_TABLE_BITS;
    let c = &exp2f_data::POLY;

    // x = k/N + r with r in [-1/(2N), 1/(2N)]
    // (TOINT_INTRINSICS == 0: the shift trick, as in musl's default.)
    let mut kd = xd + exp2f_data::SHIFT_SCALED;
    let ki = kd.to_bits();
    kd -= exp2f_data::SHIFT_SCALED; // k/N
    let r = xd - kd;

    // exp2(x) = 2^(k/N) * 2^r ~= s * (C0*r^3 + C1*r^2 + C2*r + 1)
    let mut t = exp2f_data::TAB[(ki % N) as usize];
    let ski = ki.wrapping_add(sign_bias as u64);
    t = t.wrapping_add(ski << (52 - EXP2F_TABLE_BITS));
    let s = f64::from_bits(t);
    let z = c[0] * r + c[1];
    let r2 = r * r;
    let mut y = c[2] * r + 1.0;
    y += z * r2;
    y *= s;
    y as f32
}

/// Returns 0 if not int, 1 if odd int, 2 if even int. The argument is
/// the bit representation of a non-zero finite floating-point value.
fn checkint(iy: u32) -> i32 {
    let e = ((iy >> 23) & 0xff) as i32;
    if e < 0x7f {
        return 0;
    }
    if e > 0x7f + 23 {
        return 2;
    }
    if iy & ((1u32 << (0x7f + 23 - e)) - 1) != 0 {
        return 0;
    }
    if iy & (1u32 << (0x7f + 23 - e)) != 0 {
        return 1;
    }
    2
}

fn zeroinfnan(ix: u32) -> bool {
    ix.wrapping_mul(2).wrapping_sub(1) >= 2 * 0x7f80_0000 - 1
}

/// powf(3): single-precision x^y — port of musl src/math/powf.c.
pub fn powf(x: f32, y: f32) -> f32 {
    const SIGN_BIAS: u32 = 1 << (EXP2F_TABLE_BITS + 11);
    let mut sign_bias: u32 = 0;

    let mut ix = x.to_bits();
    let iy = y.to_bits();
    if ix.wrapping_sub(0x0080_0000) >= 0x7f80_0000 - 0x0080_0000 || zeroinfnan(iy) {
        // Either (x < 0x1p-126 or inf or nan) or (y is 0 or inf or nan).
        if zeroinfnan(iy) {
            if iy.wrapping_mul(2) == 0 {
                return 1.0; // issignalingf_inline(x) is 0 in musl's libm.h
            }
            if ix == 0x3f80_0000 {
                return 1.0; // issignalingf_inline(y) is 0 in musl's libm.h
            }
            if ix.wrapping_mul(2) > 2 * 0x7f80_0000 || iy.wrapping_mul(2) > 2 * 0x7f80_0000 {
                return x + y;
            }
            if ix.wrapping_mul(2) == 2 * 0x3f80_0000 {
                return 1.0;
            }
            if (ix.wrapping_mul(2) < 2 * 0x3f80_0000) == (iy & 0x8000_0000 == 0) {
                return 0.0; // |x|<1 && y==inf or |x|>1 && y==-inf.
            }
            return y * y;
        }
        if zeroinfnan(ix) {
            let mut x2 = x * x;
            if ix & 0x8000_0000 != 0 && checkint(iy) == 1 {
                x2 = -x2;
            }
            // Without the barrier some versions of clang hoist the 1/x2 and
            // thus division by zero exception can be signaled spuriously.
            return if iy & 0x8000_0000 != 0 {
                fp_barrierf(1.0 / x2)
            } else {
                x2
            };
        }
        // x and y are non-zero finite.
        if ix & 0x8000_0000 != 0 {
            // Finite x < 0.
            let yint = checkint(iy);
            if yint == 0 {
                return math_invalidf(x);
            }
            if yint == 1 {
                sign_bias = SIGN_BIAS;
            }
            ix &= 0x7fff_ffff;
        }
        if ix < 0x0080_0000 {
            // Normalize subnormal x so exponent becomes negative.
            ix = (x * f32::from_bits(0x4b00_0000)).to_bits(); // x * 0x1p23f
            ix &= 0x7fff_ffff;
            ix = ix.wrapping_sub(23 << 23);
        }
    }
    let logx = log2_inline(ix);
    let ylogx = y as f64 * logx; // cannot overflow, y is single prec.
    if (ylogx.to_bits() >> 47) & 0xffff >= (126.0 * POWF_SCALE).to_bits() >> 47 {
        // |y*log(x)| >= 126.
        if ylogx > f64::from_bits(0x405fffffffd1d571) * POWF_SCALE {
            // 0x1.fffffffd1d571p+6
            return math_oflowf(sign_bias);
        }
        if ylogx <= -150.0 * POWF_SCALE {
            return math_uflowf(sign_bias);
        }
    }
    exp2_inline(ylogx, sign_bias)
}

#[cfg(test)]
mod tests {
    use crate::testing::{check2f, XorShift64};

    // glibc's powf is the same Arm optimized-routines code with the
    // same tables: bit-exact on glibc hosts and on musl.
    const ULP: u32 = 0;

    /// musl's libm.h defines issignalingf_inline(x) as 0, so powf
    /// treats sNaN arguments exactly like qNaNs (powf(sNaN, 0) == 1);
    /// glibc distinguishes them and returns NaN there. Quiet the
    /// oracle's inputs so both implementations see the same contract.
    fn quiet(x: f32) -> f32 {
        if x.is_nan() {
            f32::from_bits(x.to_bits() | 0x0040_0000)
        } else {
            x
        }
    }

    fn host(x: f32, y: f32) -> f32 {
        quiet(x).powf(quiet(y))
    }

    fn assert_close(x: f32, y: f32) {
        let got = super::powf(x, y);
        let want = host(x, y);
        // ULP == 0: bit-exact (NaN just has to be NaN), as in check2f.
        let ok = (got.is_nan() && want.is_nan()) || got.to_bits() == want.to_bits();
        assert!(
            ok,
            "powf({x:e}, {y:e}) [{:#010x},{:#010x}]: got {got:e} [{:#010x}], want {want:e} [{:#010x}]",
            x.to_bits(),
            y.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
    }

    #[test]
    fn differential() {
        check2f("powf", super::powf, host, ULP, 100_000);
    }

    #[test]
    fn targeted_ranges() {
        let mut rng = XorShift64(0x5eed_0008);
        // Positive x over the useful exponent range.
        for _ in 0..50_000 {
            let x = rng.next_f64_range(0.0, 1000.0) as f32;
            let y = rng.next_f64_range(-130.0, 130.0) as f32;
            assert_close(x, y);
        }
        // Negative x with exactly-integer y (odd and even).
        for _ in 0..50_000 {
            let x = -(rng.next_f64_range(0.0, 1000.0) as f32);
            let y = rng.next_f64_range(-130.0, 130.0).trunc() as f32;
            assert_close(x, y);
        }
    }

    /// C99 F.9.4.4 special cases.
    #[test]
    fn special_cases() {
        use super::powf;
        let inf = f32::INFINITY;
        let nan = f32::NAN;

        // pow(x, +-0) returns 1 for any x, even a NaN.
        assert_eq!(powf(0.0, 0.0), 1.0);
        assert_eq!(powf(-0.0, -0.0), 1.0);
        assert_eq!(powf(nan, 0.0), 1.0);
        assert_eq!(powf(inf, -0.0), 1.0);
        assert_eq!(powf(-5.5, 0.0), 1.0);
        // pow(1, y) returns 1 for any y, even a NaN.
        assert_eq!(powf(1.0, nan), 1.0);
        assert_eq!(powf(1.0, inf), 1.0);
        assert_eq!(powf(1.0, -inf), 1.0);
        // pow(+-0, y) for odd/even integer and non-integer y.
        assert_eq!(powf(0.0, 3.0).to_bits(), 0.0f32.to_bits());
        assert_eq!(powf(-0.0, 3.0).to_bits(), (-0.0f32).to_bits());
        assert_eq!(powf(0.0, 4.0).to_bits(), 0.0f32.to_bits());
        assert_eq!(powf(-0.0, 4.0).to_bits(), 0.0f32.to_bits());
        assert_eq!(powf(-0.0, 0.5).to_bits(), 0.0f32.to_bits());
        assert_eq!(powf(0.0, -3.0), inf);
        assert_eq!(powf(-0.0, -3.0), -inf);
        assert_eq!(powf(0.0, -4.0), inf);
        assert_eq!(powf(-0.0, -4.0), inf);
        assert_eq!(powf(0.0, inf), 0.0);
        assert_eq!(powf(0.0, -inf), inf);
        // pow(-1, +-inf) returns 1.
        assert_eq!(powf(-1.0, inf), 1.0);
        assert_eq!(powf(-1.0, -inf), 1.0);
        // |x| vs 1 with +-inf exponent.
        assert_eq!(powf(0.5, inf), 0.0);
        assert_eq!(powf(0.5, -inf), inf);
        assert_eq!(powf(2.0, inf), inf);
        assert_eq!(powf(2.0, -inf), 0.0);
        // pow(+-inf, y).
        assert_eq!(powf(inf, 3.0), inf);
        assert_eq!(powf(inf, -3.0).to_bits(), 0.0f32.to_bits());
        assert_eq!(powf(-inf, 3.0), -inf);
        assert_eq!(powf(-inf, 4.0), inf);
        assert_eq!(powf(-inf, -3.0).to_bits(), (-0.0f32).to_bits());
        assert_eq!(powf(-inf, -4.0).to_bits(), 0.0f32.to_bits());
        // Negative x: odd/even integer y works, non-integer y is NaN.
        assert_eq!(powf(-2.0, 3.0), -8.0);
        assert_eq!(powf(-2.0, 4.0), 16.0);
        assert!(powf(-2.0, 3.5).is_nan());
        // Overflow / underflow edges, including the sign of the result.
        assert_eq!(
            powf(2.0, 127.0).to_bits(),
            f32::from_bits(0x7f00_0000).to_bits()
        );
        assert_eq!(powf(2.0, 128.0), inf);
        assert_eq!(powf(-2.0, 129.0), -inf); // odd y: overflow keeps the sign
        assert_eq!(powf(-2.0, 130.0), inf);
        assert_eq!(powf(2.0, -149.0).to_bits(), 1u32); // min subnormal
        assert_eq!(powf(2.0, -150.0).to_bits(), 0.0f32.to_bits());
        assert_eq!(powf(-2.0, -151.0).to_bits(), (-0.0f32).to_bits()); // odd y: -0
        assert_eq!(powf(-2.0, -152.0).to_bits(), 0.0f32.to_bits());
        // NaN propagation.
        assert!(powf(nan, 1.0).is_nan());
        assert!(powf(2.0, nan).is_nan());
        assert!(powf(nan, nan).is_nan());
    }
}
