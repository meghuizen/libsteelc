//! cbrt: port of musl src/math/cbrt.c (FreeBSD s_cbrt.c, Sun; optimized
//! by Bruce D. Evans). Return cube root of x.

const B1: u32 = 715094163; /* B1 = (1023-1023/3-0.03306235651)*2**20 */
const B2: u32 = 696219795; /* B2 = (1023-1023/3-54/3-0.03306235651)*2**20 */

/* |1/cbrt(x) - p(x)| < 2**-23.5 (~[-7.93e-8, 7.929e-8]). */
const P0: f64 = f64::from_bits(0x3ffe03e60f61e692); //  1.87595182427177009643
const P1: f64 = f64::from_bits(0xbffe28e092f02420); // -1.88497979543377169875
const P2: f64 = f64::from_bits(0x3ff9f1604a49d6c2); //  1.621429720105354466140
const P3: f64 = f64::from_bits(0xbfe844cbbee751d9); // -0.758397934778766047437
const P4: f64 = f64::from_bits(0x3fc2b000d4e4edd7); //  0.145996192886612446982

/// 0x1p54 (exact).
const X1P54: f64 = f64::from_bits(0x4350000000000000);

/// cbrt(3): port of musl src/math/cbrt.c.
pub fn cbrt(x: f64) -> f64 {
    let mut ui = x.to_bits();
    let mut hx = (ui >> 32) as u32 & 0x7fffffff;

    if hx >= 0x7ff00000 {
        /* cbrt(NaN,INF) is itself */
        return x + x;
    }

    /*
     * Rough cbrt to 5 bits:
     *    cbrt(2**e*(1+m) ~= 2**(e/3)*(1+(e%3+m)/3)
     * where e is integral and >= 0, m is real and in [0, 1), and "/" and
     * "%" are integer division and modulus with rounding towards minus
     * infinity.  The RHS is always >= the LHS and has a maximum relative
     * error of about 1 in 16.  Adding a bias of -0.03306235651 to the
     * (e%3+m)/3 term reduces the error to about 1 in 32. With the IEEE
     * floating point representation, for finite positive normal values,
     * ordinary integer divison of the value in bits magically gives
     * almost exactly the RHS of the above provided we first subtract the
     * exponent bias (1023 for doubles) and later add it back.  We do the
     * subtraction virtually to keep e >= 0 so that ordinary integer
     * division rounds towards minus infinity; this is also efficient.
     */
    if hx < 0x00100000 {
        /* zero or subnormal? */
        ui = (x * X1P54).to_bits();
        hx = (ui >> 32) as u32 & 0x7fffffff;
        if hx == 0 {
            return x; /* cbrt(0) is itself */
        }
        hx = hx / 3 + B2;
    } else {
        hx = hx / 3 + B1;
    }
    ui &= 1 << 63;
    ui |= (hx as u64) << 32;
    let mut t = f64::from_bits(ui);

    /*
     * New cbrt to 23 bits:
     *    cbrt(x) = t*cbrt(x/t**3) ~= t*P(t**3/x)
     * where P(r) is a polynomial of degree 4 that approximates 1/cbrt(r)
     * to within 2**-23.5 when |r - 1| < 1/10.  The rough approximation
     * has produced t such than |t/cbrt(x) - 1| ~< 1/32, and cubing this
     * gives us bounds for r = t**3/x.
     *
     * Try to optimize for parallel evaluation as in __tanf.c.
     */
    let mut r = (t * t) * (t / x);
    t *= (P0 + r * (P1 + r * P2)) + ((r * r) * r) * (P3 + r * P4);

    /*
     * Round t away from zero to 23 bits (sloppily except for ensuring that
     * the result is larger in magnitude than cbrt(x) but not much more than
     * 2 23-bit ulps larger).  With rounding towards zero, the error bound
     * would be ~5/6 instead of ~4/6.  With a maximum error of 2 23-bit ulps
     * in the rounded t, the infinite-precision error in the Newton
     * approximation barely affects third digit in the final error
     * 0.667; the error in the rounded t can be up to about 3 23-bit ulps
     * before the final error is larger than 0.667 ulps.
     */
    ui = t.to_bits();
    ui = ui.wrapping_add(0x80000000) & 0xffffffffc0000000;
    t = f64::from_bits(ui);

    /* one step Newton iteration to 53 bits with error < 0.667 ulps */
    let s = t * t; /* t*t is exact */
    r = x / s; /* error <= 0.5 ulps; |r| < |t| */
    let w = t + t; /* t+t is exact */
    r = (r - t) / (w + r); /* r-t is exact; w+r ~= 3*t */
    t += t * r; /* error <= 0.5 + 0.5/3 + epsilon */
    t
}

#[cfg(test)]
#[allow(clippy::absurd_extreme_comparisons)] // musl-target ULP budget is 0 by design
mod tests {
    use crate::testing::{check1, ulp_diff, XorShift64};

    /// Host budget: Sun's cbrt has error < 0.667 ulp; measured max vs
    /// glibc 2.42 (correctly rounded) is 1 ulp. musl targets must be
    /// bit-exact.
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 1 };

    fn run(x: f64, worst: &mut u64) {
        let (got, want) = (super::cbrt(x), f64::cbrt(x));
        let d = if got.is_nan() && want.is_nan() {
            0
        } else {
            ulp_diff(got, want)
        };
        assert!(
            d <= ULP,
            "cbrt({x:e} [{:#018x}]): got {:#018x}, host {:#018x}",
            x.to_bits(),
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
        check1("cbrt", super::cbrt, f64::cbrt, ULP, 100_000);
    }

    #[test]
    fn dense_domain() {
        let mut worst = 0;
        let mut rng = XorShift64(0xcb47_0001_0000_0037);
        for _ in 0..200_000 {
            run(exp_spread(&mut rng), &mut worst);
        }
        for _ in 0..200_000 {
            run(rng.next_f64_range(-8.0, 8.0), &mut worst);
        }
        eprintln!("cbrt dense max ulp: {worst}");
    }

    #[test]
    fn cube_roundtrip() {
        // cbrt(x^3) ~= x on exactly-representable cubes
        let mut rng = XorShift64(0xcb3e_0001_0000_0041);
        for _ in 0..20_000 {
            let x = rng.next_f64_range(-100_000.0, 100_000.0).trunc();
            let c = super::cbrt(x * x * x);
            // x*x*x itself rounds, so allow the derived slack
            assert!((c - x).abs() <= x.abs() * 1e-15, "cbrt({x}^3) = {c}");
        }
        for x in [-2.0f64, -1.0, 0.0, 1.0, 2.0, 3.0, 4.0, 10.0] {
            assert_eq!(super::cbrt(x * x * x), x);
        }
    }
}
