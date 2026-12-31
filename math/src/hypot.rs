//! hypot: port of musl src/math/hypot.c.
//!
//! `double_t == double` on all our targets (`FLT_EVAL_METHOD == 0`),
//! so musl's ld80 `SPLIT` variant does not apply.

use crate::sqrt::sqrt;

/// SPLIT == 0x1p27 + 1 (exact).
const SPLIT: f64 = f64::from_bits(0x41a0000002000000);

/// 0x1p700 (exact).
const X1P700: f64 = f64::from_bits(0x6bb0000000000000);
/// 0x1p-700 (exact).
const X1P_700: f64 = f64::from_bits(0x1430000000000000);

/// musl's `sq`: x*x as an exact hi+lo pair (out-parameters become a
/// tuple; the arithmetic is unchanged).
fn sq(x: f64) -> (f64, f64) {
    let xc = x * SPLIT;
    let xh = x - xc + xc;
    let xl = x - xh;
    let hi = x * x;
    let lo = xh * xh - hi + 2.0 * xh * xl + xl * xl;
    (hi, lo)
}

/// hypot(3): port of musl src/math/hypot.c.
pub fn hypot(x: f64, y: f64) -> f64 {
    let mut ux = x.to_bits();
    let mut uy = y.to_bits();

    /* arrange |x| >= |y| */
    ux &= u64::MAX >> 1;
    uy &= u64::MAX >> 1;
    if ux < uy {
        core::mem::swap(&mut ux, &mut uy);
    }

    /* special cases */
    let ex = (ux >> 52) as i32;
    let ey = (uy >> 52) as i32;
    let mut x = f64::from_bits(ux);
    let mut y = f64::from_bits(uy);
    /* note: hypot(inf,nan) == inf */
    if ey == 0x7ff {
        return y;
    }
    if ex == 0x7ff || uy == 0 {
        return x;
    }
    /* note: hypot(x,y) ~= x + y*y/x/2 with inexact for small y/x */
    /* 64 difference is enough for ld80 double_t */
    if ex - ey > 64 {
        return x + y;
    }

    /* precise sqrt argument in nearest rounding mode without overflow */
    /* xh*xh must not overflow and xl*xl must not underflow in sq */
    let mut z = 1.0;
    if ex > 0x3ff + 510 {
        z = X1P700;
        x *= X1P_700;
        y *= X1P_700;
    } else if ey < 0x3ff - 450 {
        z = X1P_700;
        x *= X1P700;
        y *= X1P700;
    }
    let (hx, lx) = sq(x);
    let (hy, ly) = sq(y);
    z * sqrt(ly + lx + hy + hx)
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check2, ulp_diff, XorShift64};

    /// Host budget: musl's hi/lo-compensated hypot is < 1 ulp from
    /// exact; measured max vs glibc 2.42 is 1 ulp. musl targets must be
    /// bit-exact.
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 1 };

    fn run(x: f64, y: f64, worst: &mut u64) {
        let (got, want) = (super::hypot(x, y), f64::hypot(x, y));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff(got, want)
        };
        assert!(
            d <= ULP,
            "hypot({x:e}, {y:e}) [{:#018x},{:#018x}]: got {:#018x}, host {:#018x}",
            x.to_bits(),
            y.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    /// Finite f64 with uniformly distributed exponent (and random sign).
    fn exp_spread(rng: &mut XorShift64) -> f64 {
        let m = rng.next_u64() & ((1 << 52) - 1);
        let e = rng.next_u64() % 2047;
        let s = rng.next_u64() & (1 << 63);
        f64::from_bits(s | (e << 52) | m)
    }

    #[test]
    fn differential() {
        check2("hypot", super::hypot, f64::hypot, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0x4970_7001_0000_0027);
        // exponent-spread pairs
        for _ in 0..200_000 {
            run(exp_spread(&mut rng), exp_spread(&mut rng), &mut worst);
        }
        // pairs where x*x+y*y naively overflows / underflows
        for _ in 0..50_000 {
            let a = rng.next_f64_range(0.5, 2.0) * 1e300;
            let b = rng.next_f64_range(0.5, 2.0) * 1e300;
            run(a, b, &mut worst);
            run(a * 1e-600, b * 1e-600, &mut worst);
        }
        eprintln!("hypot dense max ulp: {worst}");
    }

    #[test]
    fn c99_specials() {
        // C99 F.9.4.3: hypot(+-inf, y) = +inf even when y is NaN.
        let inf = f64::INFINITY;
        for y in [f64::NAN, 0.0, -0.0, 1.0, inf, -inf] {
            assert_eq!(super::hypot(inf, y), inf);
            assert_eq!(super::hypot(-inf, y), inf);
            assert_eq!(super::hypot(y, inf), inf);
            assert_eq!(super::hypot(y, -inf), inf);
        }
        assert!(super::hypot(f64::NAN, 1.0).is_nan());
        assert!(super::hypot(1.0, f64::NAN).is_nan());
        assert_eq!(super::hypot(0.0, -0.0), 0.0);
    }

    #[test]
    fn symmetry() {
        let mut rng = XorShift64(0x5e11_a4e7_0000_0029);
        for _ in 0..50_000 {
            let (x, y) = (rng.next_f64_bits(), rng.next_f64_bits());
            let r = super::hypot(x, y).to_bits();
            assert_eq!(r, super::hypot(y, x).to_bits());
            assert_eq!(r, super::hypot(-x, y).to_bits());
            assert_eq!(r, super::hypot(x, -y).to_bits());
        }
    }
}
