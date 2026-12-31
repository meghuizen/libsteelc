//! hypotf: port of musl src/math/hypotf.c.

use crate::sqrtf::sqrtf;

/// 0x1p90f (exact).
const X1P90F: f32 = f32::from_bits(0x6c800000);
/// 0x1p-90f (exact).
const X1P_90F: f32 = f32::from_bits(0x12800000);

/// hypotf(3): port of musl src/math/hypotf.c.
pub fn hypotf(x: f32, y: f32) -> f32 {
    let mut ux = x.to_bits();
    let mut uy = y.to_bits();

    ux &= u32::MAX >> 1;
    uy &= u32::MAX >> 1;
    if ux < uy {
        core::mem::swap(&mut ux, &mut uy);
    }

    let mut x = f32::from_bits(ux);
    let mut y = f32::from_bits(uy);
    if uy == 0xff << 23 {
        return y;
    }
    if ux >= 0xff << 23 || uy == 0 || ux - uy >= 25 << 23 {
        return x + y;
    }

    let mut z = 1.0f32;
    if ux >= (0x7f + 60) << 23 {
        z = X1P90F;
        x *= X1P_90F;
        y *= X1P_90F;
    } else if uy < (0x7f - 60) << 23 {
        z = X1P_90F;
        x *= X1P90F;
        y *= X1P90F;
    }
    // C: z*sqrtf((double)x*x + (double)y*y) — the double sum converts
    // to float at the call.
    z * sqrtf((x as f64 * x as f64 + y as f64 * y as f64) as f32)
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check2f, ulp_diff_f, XorShift64};

    /// Host budget: the double-precision sum keeps musl within 1 ulp;
    /// measured max vs glibc 2.42 is 1 ulp. musl targets must be
    /// bit-exact.
    const ULP: u32 = if cfg!(target_env = "musl") { 0 } else { 1 };

    fn run(x: f32, y: f32, worst: &mut u32) {
        let (got, want) = (super::hypotf(x, y), f32::hypot(x, y));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff_f(got, want)
        };
        assert!(
            d <= ULP,
            "hypotf({x:e}, {y:e}) [{:#010x},{:#010x}]: got {:#010x}, host {:#010x}",
            x.to_bits(),
            y.to_bits(),
            got.to_bits(),
            want.to_bits()
        );
        *worst = (*worst).max(d);
    }

    /// Finite f32 with uniformly distributed exponent (and random sign).
    fn exp_spread(rng: &mut XorShift64) -> f32 {
        let b = rng.next_u64();
        let m = (b as u32) & ((1 << 23) - 1);
        let e = ((b >> 32) % 255) as u32;
        let s = (b >> 63) as u32;
        f32::from_bits((s << 31) | (e << 23) | m)
    }

    #[test]
    fn differential() {
        check2f("hypotf", super::hypotf, f32::hypot, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0x4970_7f01_0000_0031);
        for _ in 0..200_000 {
            run(exp_spread(&mut rng), exp_spread(&mut rng), &mut worst);
        }
        // pairs where x*x+y*y naively overflows / underflows in f32
        for _ in 0..50_000 {
            let a = rng.next_f64_range(0.5, 2.0) as f32 * 1e30;
            let b = rng.next_f64_range(0.5, 2.0) as f32 * 1e30;
            run(a, b, &mut worst);
            run(a * 1e-60, b * 1e-60, &mut worst);
        }
        eprintln!("hypotf dense max ulp: {worst}");
    }

    #[test]
    fn c99_specials() {
        // C99 F.9.4.3: hypotf(+-inf, y) = +inf even when y is NaN.
        let inf = f32::INFINITY;
        for y in [f32::NAN, 0.0, -0.0, 1.0, inf, -inf] {
            assert_eq!(super::hypotf(inf, y), inf);
            assert_eq!(super::hypotf(-inf, y), inf);
            assert_eq!(super::hypotf(y, inf), inf);
            assert_eq!(super::hypotf(y, -inf), inf);
        }
        assert!(super::hypotf(f32::NAN, 1.0).is_nan());
        assert!(super::hypotf(1.0, f32::NAN).is_nan());
        assert_eq!(super::hypotf(0.0, -0.0), 0.0);
    }

    #[test]
    fn symmetry() {
        let mut rng = XorShift64(0x5e11_a4ef_0000_0033);
        for _ in 0..50_000 {
            let (x, y) = (rng.next_f32_bits(), rng.next_f32_bits());
            let r = super::hypotf(x, y).to_bits();
            assert_eq!(r, super::hypotf(y, x).to_bits());
            assert_eq!(r, super::hypotf(-x, y).to_bits());
            assert_eq!(r, super::hypotf(x, -y).to_bits());
        }
    }
}
