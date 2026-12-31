//! Double-precision x^y function: port of musl src/math/pow.c
//! (Copyright (c) 2018, Arm Limited. SPDX-License-Identifier: MIT),
//! TOINT_INTRINSICS = 0, WANT_ROUNDING = 1, WANT_SNAN = 0
//! (issignaling is constant 0). Data in [`crate::pow_data`] (log
//! part) and [`crate::exp_data`] (exp part).
//!
//! Both sides of musl's `__FP_FAST_FMA` split are ported and chosen
//! per arch exactly as musl's preprocessor does: the compiler defines
//! that macro on aarch64 and riscv64, so real musl takes the fma path
//! there (bit-exactness requires following it; see
//! `support::fma_fast`), while x86_64-baseline musl takes the non-fma
//! path.
//!
//! Worst-case error: 0.54 ULP (~= ulperr_exp + 1024*Ln2*relerr_log*2^53)
//! relerr_log: 1.3 * 2^-68 (Relative error of log, 1.5 * 2^-68 without fma)
//! ulperr_exp: 0.509 ULP (ULP error of exp, 0.511 ULP without fma)

use crate::exp_data::{EXP_TABLE_BITS, INVLN2N, NEGLN2HIN, NEGLN2LON, SHIFT};
use crate::exp_data::{POLY as EXP_POLY, TAB as EXP_TAB};
use crate::pow_data::{LN2HI, LN2LO, POLY, POW_LOG_TABLE_BITS, TAB};
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
use crate::support::fma_fast;
use crate::support::{force_eval, fp_barrier, math_invalid, math_oflow, math_uflow};

const OFF: u64 = 0x3fe6955500000000;

/// Top 12 bits of a double (sign and exponent bits).
#[inline]
fn top12(x: f64) -> u32 {
    (x.to_bits() >> 52) as u32
}

/* Compute y+TAIL = log(x) where the rounded result is y and TAIL has about
additional 15 bits precision.  IX is the bit representation of x, but
normalized in the subnormal range using the sign bit for the exponent.  */
#[inline]
#[allow(clippy::many_single_char_names)] // ported musl code keeps musl's names
fn log_inline(ix: u64, tail: &mut f64) -> f64 {
    const N: u64 = 1 << POW_LOG_TABLE_BITS;
    // A = __pow_log_data.poly.
    let a = &POLY;

    /* x = 2^k z; where z is in range [OFF,2*OFF) and exact.
    The range is split into N subintervals.
    The ith subinterval contains z and c is near its center.  */
    let tmp = ix.wrapping_sub(OFF);
    let i = ((tmp >> (52 - POW_LOG_TABLE_BITS)) % N) as usize;
    let k = (tmp as i64) >> 52; /* arithmetic shift */
    let iz = ix.wrapping_sub(tmp & (0xfffu64 << 52));
    let z = f64::from_bits(iz);
    let kd = k as f64;

    /* log(x) = k*Ln2 + log(c) + log1p(z/c-1).  */
    let invc = TAB[i].invc;
    let logc = TAB[i].logc;
    let logctail = TAB[i].logctail;

    /* Note: 1/c is j/N or j/N/2 where j is an integer in [N,2N) and
    |z/c - 1| < 1/N, so r = z/c - 1 is exactly representible.  */
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    let r = fma_fast(z, invc, -1.0); /* musl __FP_FAST_FMA path.  */
    /* Split z such that rhi, rlo and rhi*rhi are exact and |rlo| <= |r|.  */
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    let (r, rhi, rlo) = {
        let zhi = f64::from_bits(iz.wrapping_add(1u64 << 31) & (u64::MAX << 32));
        let zlo = z - zhi;
        let rhi = zhi * invc - 1.0;
        let rlo = zlo * invc;
        (rhi + rlo, rhi, rlo)
    };

    /* k*Ln2 + log(c) + r.  */
    let t1 = kd * LN2HI + logc;
    let t2 = t1 + r;
    let lo1 = kd * LN2LO + logctail;
    let lo2 = t1 - t2 + r;

    /* Evaluation is optimized assuming superscalar pipelined execution.  */
    let ar = a[0] * r; /* A[0] = -0.5.  */
    let ar2 = r * ar;
    let ar3 = r * ar2;
    /* k*Ln2 + log(c) + r + A[0]*r*r.  */
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    let (hi, lo3, lo4) = {
        /* musl __FP_FAST_FMA path.  */
        let hi = t2 + ar2;
        let lo3 = fma_fast(ar, r, -ar2);
        let lo4 = t2 - hi + ar2;
        (hi, lo3, lo4)
    };
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    let (hi, lo3, lo4) = {
        let arhi = a[0] * rhi;
        let arhi2 = rhi * arhi;
        let hi = t2 + arhi2;
        let lo3 = rlo * (ar + arhi);
        let lo4 = t2 - hi + arhi2;
        (hi, lo3, lo4)
    };
    /* p = log1p(r) - r - A[0]*r*r.  */
    let p = ar3 * (a[1] + r * a[2] + ar2 * (a[3] + r * a[4] + ar2 * (a[5] + r * a[6])));
    let lo = lo1 + lo2 + lo3 + lo4 + p;
    let y = hi + lo;
    *tail = hi - y + lo;
    y
}

const N: u64 = 1 << EXP_TABLE_BITS;

// C2..C5 = __exp_data.poly[5 - EXP_POLY_ORDER ..].
const C2: f64 = EXP_POLY[0];
const C3: f64 = EXP_POLY[1];
const C4: f64 = EXP_POLY[2];
const C5: f64 = EXP_POLY[3];

/* Handle cases that may overflow or underflow when computing the result that
is scale*(1+TMP) without intermediate rounding.  The bit representation of
scale is in SBITS, however it has a computed exponent that may have
overflown into the sign bit so that needs to be adjusted before using it as
a double.  (int32_t)KI is the k used in the argument reduction and exponent
adjustment of scale, positive k here means the result may overflow and
negative k means the result may underflow.  */
#[inline]
fn specialcase(tmp: f64, sbits: u64, ki: u64) -> f64 {
    if ki & 0x80000000 == 0 {
        /* k > 0, the exponent of scale might have overflowed by <= 460.  */
        let sbits = sbits.wrapping_sub(1009u64 << 52);
        let scale = f64::from_bits(sbits);
        // 0x1p1009:
        return f64::from_bits((0x3ff + 1009) << 52) * (scale + scale * tmp);
    }
    /* k < 0, need special care in the subnormal range.  */
    let sbits = sbits.wrapping_add(1022u64 << 52);
    /* Note: sbits is signed scale.  */
    let scale = f64::from_bits(sbits);
    let mut y = scale + scale * tmp;
    if crate::fabs(y) < 1.0 {
        /* Round y to the right precision before scaling it into the subnormal
        range to avoid double rounding that can cause 0.5+E/2 ulp error where
        E is the worst-case ulp error outside the subnormal range.  So this
        is only useful if the goal is better than 1 ulp worst-case error.  */
        let mut one = 1.0;
        if y < 0.0 {
            one = -1.0;
        }
        let mut lo = scale - y + scale * tmp;
        let hi = one + y;
        lo += one - hi + y;
        y = (hi + lo) - one;
        /* Fix the sign of 0.  */
        if y == 0.0 {
            y = f64::from_bits(sbits & 0x8000000000000000);
        }
        /* The underflow exception needs to be signaled explicitly.  */
        force_eval(fp_barrier(f64::from_bits(1 << 52)) * f64::from_bits(1 << 52));
        // 0x1p-1022
    }
    f64::from_bits(1 << 52) * y // 0x1p-1022 * y
}

const SIGN_BIAS: u32 = 0x800 << EXP_TABLE_BITS;

/* Computes sign*exp(x+xtail) where |xtail| < 2^-8/N and |xtail| <= |x|.
The sign_bias argument is SIGN_BIAS or 0 and sets the sign to -1 or 1.  */
#[inline]
fn exp_inline(x: f64, xtail: f64, sign_bias: u32) -> f64 {
    let mut abstop = top12(x) & 0x7ff;
    // top12(0x1p-54) == 0x3c9, top12(512.0) == 0x408.
    if abstop.wrapping_sub(0x3c9) >= 0x408 - 0x3c9 {
        if abstop.wrapping_sub(0x3c9) >= 0x80000000 {
            /* Avoid spurious underflow for tiny x.  */
            /* Note: 0 is common input.  */
            let one = 1.0 + x; // WANT_ROUNDING
            return if sign_bias != 0 { -one } else { one };
        }
        if abstop >= 0x409 {
            // top12(1024.0)
            /* Note: inf and nan are already handled.  */
            if x.to_bits() >> 63 != 0 {
                return math_uflow(sign_bias);
            } else {
                return math_oflow(sign_bias);
            }
        }
        /* Large x is special cased below.  */
        abstop = 0;
    }

    /* exp(x) = 2^(k/N) * exp(r), with exp(r) in [2^(-1/2N),2^(1/2N)].  */
    /* x = ln2/N*k + r, with int k and r in [-ln2/2N, ln2/2N].  */
    let z = INVLN2N * x;
    /* z - kd is in [-1, 1] in non-nearest rounding modes.  */
    let mut kd = z + SHIFT;
    let ki = kd.to_bits();
    kd -= SHIFT;
    let mut r = x + kd * NEGLN2HIN + kd * NEGLN2LON;
    /* The code assumes 2^-200 < |xtail| < 2^-8/N.  */
    r += xtail;
    /* 2^(k/N) ~= scale * (1 + tail).  */
    let idx = (2 * (ki % N)) as usize;
    let top = ki.wrapping_add(sign_bias as u64) << (52 - EXP_TABLE_BITS);
    let tail = f64::from_bits(EXP_TAB[idx]);
    /* This is only a valid scale when -1023*N < k < 1024*N.  */
    let sbits = EXP_TAB[idx + 1].wrapping_add(top);
    /* exp(x) = 2^(k/N) * exp(r) ~= scale + scale * (tail + exp(r) - 1).  */
    /* Evaluation is optimized assuming superscalar pipelined execution.  */
    let r2 = r * r;
    /* Without fma the worst case error is 0.25/N ulp larger.  */
    /* Worst case error is less than 0.5+1.11/N+(abs poly error * 2^53) ulp.  */
    let tmp = tail + r + r2 * (C2 + r * C3) + r2 * r2 * (C4 + r * C5);
    if abstop == 0 {
        return specialcase(tmp, sbits, ki);
    }
    let scale = f64::from_bits(sbits);
    /* Note: tmp == 0 or |tmp| > 2^-200 and scale > 2^-739, so there
    is no spurious underflow here even without fma.  */
    scale + scale * tmp
}

/* Returns 0 if not int, 1 if odd int, 2 if even int.  The argument is
the bit representation of a non-zero finite floating-point value.  */
#[inline]
fn checkint(iy: u64) -> i32 {
    let e = (iy >> 52 & 0x7ff) as i32;
    if e < 0x3ff {
        return 0;
    }
    if e > 0x3ff + 52 {
        return 2;
    }
    if iy & ((1u64 << (0x3ff + 52 - e)) - 1) != 0 {
        return 0;
    }
    if iy & (1u64 << (0x3ff + 52 - e)) != 0 {
        return 1;
    }
    2
}

/* Returns 1 if input is the bit representation of 0, infinity or nan.  */
#[inline]
fn zeroinfnan(i: u64) -> bool {
    // 2 * i - 1 >= 2 * asuint64(INFINITY) - 1
    i.wrapping_mul(2).wrapping_sub(1) >= (0x7ff0000000000000u64 * 2) - 1
}

/// pow(3): x raised to the power y. Port of musl src/math/pow.c.
pub fn pow(x: f64, y: f64) -> f64 {
    let mut sign_bias: u32 = 0;

    let mut ix = x.to_bits();
    let iy = y.to_bits();
    let mut topx = top12(x);
    let topy = top12(y);
    if topx.wrapping_sub(0x001) >= 0x7ff - 0x001
        || (topy & 0x7ff).wrapping_sub(0x3be) >= 0x43e - 0x3be
    {
        /* Note: if |y| > 1075 * ln2 * 2^53 ~= 0x1.749p62 then pow(x,y) = inf/0
        and if |y| < 2^-54 / 1075 ~= 0x1.e7b6p-65 then pow(x,y) = +-1.  */
        /* Special cases: (x < 0x1p-126 or inf or nan) or
        (|y| < 0x1p-65 or |y| >= 0x1p63 or nan).  */
        if zeroinfnan(iy) {
            if iy.wrapping_mul(2) == 0 {
                /* issignaling(x) is 0 (WANT_SNAN = 0): pow(x, +-0) = 1.  */
                return 1.0;
            }
            if ix == 1.0f64.to_bits() {
                /* issignaling(y) is 0 (WANT_SNAN = 0): pow(1, y) = 1.  */
                return 1.0;
            }
            if ix.wrapping_mul(2) > 0x7ff0000000000000u64 * 2
                || iy.wrapping_mul(2) > 0x7ff0000000000000u64 * 2
            {
                return x + y;
            }
            if ix.wrapping_mul(2) == 1.0f64.to_bits() * 2 {
                return 1.0;
            }
            if (ix.wrapping_mul(2) < 1.0f64.to_bits() * 2) == (iy >> 63 == 0) {
                return 0.0; /* |x|<1 && y==inf or |x|>1 && y==-inf.  */
            }
            return y * y;
        }
        if zeroinfnan(ix) {
            let mut x2 = x * x;
            if ix >> 63 != 0 && checkint(iy) == 1 {
                x2 = -x2;
            }
            /* Without the barrier some versions of clang hoist the 1/x2 and
            thus division by zero exception can be signaled spuriously.  */
            return if iy >> 63 != 0 {
                fp_barrier(1.0 / x2)
            } else {
                x2
            };
        }
        /* Here x and y are non-zero finite.  */
        if ix >> 63 != 0 {
            /* Finite x < 0.  */
            let yint = checkint(iy);
            if yint == 0 {
                return math_invalid(x);
            }
            if yint == 1 {
                sign_bias = SIGN_BIAS;
            }
            ix &= 0x7fffffffffffffff;
            topx &= 0x7ff;
        }
        if (topy & 0x7ff).wrapping_sub(0x3be) >= 0x43e - 0x3be {
            /* Note: sign_bias == 0 here because y is not odd.  */
            if ix == 1.0f64.to_bits() {
                return 1.0;
            }
            if (topy & 0x7ff) < 0x3be {
                /* |y| < 2^-65, x^y ~= 1 + y*log(x).  */
                // WANT_ROUNDING:
                return if ix > 1.0f64.to_bits() {
                    1.0 + y
                } else {
                    1.0 - y
                };
            }
            return if (ix > 1.0f64.to_bits()) == (topy < 0x800) {
                math_oflow(0)
            } else {
                math_uflow(0)
            };
        }
        if topx == 0 {
            /* Normalize subnormal x so exponent becomes negative.  */
            ix = (x * f64::from_bits((0x3ff + 52) << 52)).to_bits(); // x * 0x1p52
            ix &= 0x7fffffffffffffff;
            ix = ix.wrapping_sub(52u64 << 52);
        }
    }

    let mut lo = 0.0;
    let hi = log_inline(ix, &mut lo);
    #[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
    let (ehi, elo) = {
        /* musl __FP_FAST_FMA path.  */
        let ehi = y * hi;
        let elo = y * lo + fma_fast(y, hi, -ehi);
        (ehi, elo)
    };
    /* Split y and hi for an exact ehi.  */
    #[cfg(not(any(target_arch = "aarch64", target_arch = "riscv64")))]
    let (ehi, elo) = {
        let yhi = f64::from_bits(iy & (u64::MAX << 27));
        let ylo = y - yhi;
        let lhi = f64::from_bits(hi.to_bits() & (u64::MAX << 27));
        let llo = hi - lhi + lo;
        let ehi = yhi * lhi;
        let elo = ylo * lhi + y * llo; /* |elo| < |ehi| * 2^-25.  */
        (ehi, elo)
    };
    exp_inline(ehi, elo, sign_bias)
}

#[cfg(test)]
// ULP is 0 on the musl targets by design; keep one cross-target `<=` assert.
#[allow(clippy::absurd_extreme_comparisons)]
mod tests {
    use crate::testing::{check2, ulp_diff, XorShift64};

    // On the qemu-musl targets the oracle is musl itself: bit-exact.
    // glibc x86_64 uses the same ARM optimized-routines but selects an
    // fma variant on fma-capable CPUs; x86_64 takes our non-fma path,
    // so a handful of samples differ by exactly 1 ulp there (sub-ulp
    // rounding flips; measured at budget 0: 1-27 per 160k samples).
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 1 };

    #[test]
    fn differential() {
        check2("pow", super::pow, f64::powf, ULP, 100_000);
        let mut rng = XorShift64(0xb0b);
        for _ in 0..20_000 {
            // random positive base, large exponent range
            let x = rng.next_f64_range(0.0, 1000.0);
            let y = rng.next_f64_range(-300.0, 300.0);
            let (got, want) = (super::pow(x, y), x.powf(y));
            assert!(
                ulp_diff(got, want) <= ULP,
                "pow({x:e}, {y:e}): got {got:e}, host {want:e}"
            );
            // signed base with integral exponent
            let x = rng.next_f64_range(-1000.0, 1000.0);
            let y = rng.next_f64_range(-300.0, 300.0).round();
            let (got, want) = (super::pow(x, y), x.powf(y));
            assert!(
                ulp_diff(got, want) <= ULP,
                "pow({x:e}, {y:e}): got {got:e}, host {want:e}"
            );
        }
    }

    /// The C99 F.9.4.4 special-value table, differentially against the
    /// host (which implements the same annex) with exact expectations.
    #[test]
    fn special_cases() {
        const INF: f64 = f64::INFINITY;
        const NINF: f64 = f64::NEG_INFINITY;
        const NAN: f64 = f64::NAN;
        let p = super::pow;
        let eq = |a: f64, b: f64| a.to_bits() == b.to_bits() || (a.is_nan() && b.is_nan());

        // pow(+-0, y) for odd integer y < 0: +-inf (divide-by-zero)
        assert!(eq(p(0.0, -3.0), INF) && eq(p(0.0, -3.0), 0.0f64.powf(-3.0)));
        assert!(eq(p(-0.0, -3.0), NINF) && eq(p(-0.0, -3.0), (-0.0f64).powf(-3.0)));
        // pow(+-0, y) for y < 0, not odd integer: +inf
        assert!(eq(p(0.0, -2.0), INF) && eq(p(-0.0, -2.0), INF));
        assert!(eq(p(0.0, -0.5), INF) && eq(p(-0.0, -0.5), INF));
        // pow(+-0, -inf): +inf
        assert!(eq(p(0.0, NINF), INF) && eq(p(-0.0, NINF), INF));
        // pow(+-0, y) for odd integer y > 0: +-0
        assert!(eq(p(0.0, 3.0), 0.0) && eq(p(-0.0, 3.0), -0.0));
        // pow(+-0, y) for y > 0, not odd integer: +0
        assert!(eq(p(0.0, 2.0), 0.0) && eq(p(-0.0, 2.0), 0.0));
        assert!(eq(p(0.0, 0.5), 0.0) && eq(p(-0.0, 0.5), 0.0));
        // pow(-1, +-inf): 1
        assert!(eq(p(-1.0, INF), 1.0) && eq(p(-1.0, NINF), 1.0));
        // pow(1, y): 1 for any y, even NaN
        for y in [0.0, -0.0, 2.5, -7.0, INF, NINF, NAN] {
            assert!(eq(p(1.0, y), 1.0) && eq(p(1.0, y), 1.0f64.powf(y)));
        }
        // pow(x, +-0): 1 for any x, even NaN
        for x in [0.0, -0.0, 2.5, -7.0, INF, NINF, NAN] {
            assert!(eq(p(x, 0.0), 1.0) && eq(p(x, -0.0), 1.0));
            assert!(eq(p(x, 0.0), x.powf(0.0)));
        }
        // pow(x, y) for finite x < 0 and finite non-integer y: NaN (invalid)
        assert!(eq(p(-2.0, 0.5), NAN) && eq(p(-2.0, 0.5), (-2.0f64).powf(0.5)));
        // pow(x, -inf): |x|<1 -> +inf; |x|>1 -> +0
        assert!(eq(p(0.5, NINF), INF) && eq(p(2.0, NINF), 0.0));
        // pow(x, +inf): |x|<1 -> +0; |x|>1 -> +inf
        assert!(eq(p(0.5, INF), 0.0) && eq(p(2.0, INF), INF));
        // pow(-inf, y): as pow(-0, -y)
        assert!(eq(p(NINF, -3.0), -0.0) && eq(p(NINF, -2.0), 0.0));
        assert!(eq(p(NINF, 3.0), NINF) && eq(p(NINF, 2.0), INF));
        // pow(+inf, y): y<0 -> +0; y>0 -> +inf
        assert!(eq(p(INF, -2.0), 0.0) && eq(p(INF, 2.0), INF));
        // odd/even integer exponents with negative base
        assert!(eq(p(-2.0, 3.0), -8.0) && eq(p(-2.0, 4.0), 16.0));
        assert!(eq(p(-2.0, -3.0), -0.125) && eq(p(-2.0, -2.0), 0.25));
        // and against the host for the same table
        for &(x, y) in &[
            (-2.0, 3.0),
            (-2.0, 4.0),
            (-2.0, -3.0),
            (-2.0, -2.0),
            (NINF, -3.0),
            (NINF, 2.0),
            (INF, -2.0),
            (0.5, NINF),
            (2.0, INF),
            (-1.0, INF),
            (-1.0, NINF),
        ] {
            let (got, want) = (p(x, y), x.powf(y));
            assert!(
                eq(got, want),
                "pow({x:e},{y:e}): got {got:e}, host {want:e}"
            );
        }
    }
}
