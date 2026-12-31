//! cbrtf: port of musl src/math/cbrtf.c (FreeBSD s_cbrtf.c, Sun;
//! conversion to float by Ian Lance Taylor; debugged and optimized by
//! Bruce D. Evans). Return cube root of x.

const B1: u32 = 709958130; /* B1 = (127-127.0/3-0.03306235651)*2**23 */
const B2: u32 = 642849266; /* B2 = (127-127.0/3-24/3-0.03306235651)*2**23 */

/// 0x1p24f (exact).
const X1P24F: f32 = f32::from_bits(0x4b800000);

/// cbrtf(3): port of musl src/math/cbrtf.c.
pub fn cbrtf(x: f32) -> f32 {
    let mut ui = x.to_bits();
    let mut hx = ui & 0x7fffffff;

    if hx >= 0x7f800000 {
        /* cbrt(NaN,INF) is itself */
        return x + x;
    }

    /* rough cbrt to 5 bits */
    if hx < 0x00800000 {
        /* zero or subnormal? */
        if hx == 0 {
            return x; /* cbrt(+-0) is itself */
        }
        ui = (x * X1P24F).to_bits();
        hx = ui & 0x7fffffff;
        hx = hx / 3 + B2;
    } else {
        hx = hx / 3 + B1;
    }
    ui &= 0x80000000;
    ui |= hx;

    /*
     * First step Newton iteration (solving t*t-x/t == 0) to 16 bits.  In
     * double precision so that its terms can be arranged for efficiency
     * without causing overflow or underflow.
     */
    let mut t = f32::from_bits(ui) as f64;
    let mut r = t * t * t;
    t = t * (x as f64 + x as f64 + r) / (x as f64 + r + r);

    /*
     * Second step Newton iteration to 47 bits.  In double precision for
     * efficiency and accuracy.
     */
    r = t * t * t;
    t = t * (x as f64 + x as f64 + r) / (x as f64 + r + r);

    /* rounding to 24 bits is perfect in round-to-nearest mode */
    t as f32
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check1f, ulp_diff_f, XorShift64};

    /// Host budget: the 47-bit double-precision iterate rounds to a
    /// correct f32 ("perfect in round-to-nearest mode"); measured max vs
    /// glibc 2.42 is 0 — keep 1 as slack for other hosts. musl targets
    /// must be bit-exact.
    const ULP: u32 = if cfg!(target_env = "musl") { 0 } else { 1 };

    fn run(x: f32, worst: &mut u32) {
        let (got, want) = (super::cbrtf(x), f32::cbrt(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff_f(got, want)
        };
        assert!(
            d <= ULP,
            "cbrtf({x:e} [{:#010x}]): got {:#010x}, host {:#010x}",
            x.to_bits(),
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
        check1f("cbrtf", super::cbrtf, f32::cbrt, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0xcb47_f001_0000_0043);
        for _ in 0..200_000 {
            run(exp_spread(&mut rng), &mut worst);
        }
        for _ in 0..200_000 {
            run(rng.next_f64_range(-8.0, 8.0) as f32, &mut worst);
        }
        eprintln!("cbrtf dense max ulp: {worst}");
    }

    #[test]
    fn cube_roundtrip() {
        for x in [-2.0f32, -1.0, 0.0, 1.0, 2.0, 3.0, 4.0, 10.0] {
            assert_eq!(super::cbrtf(x * x * x), x);
        }
    }
}
