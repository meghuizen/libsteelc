//! log10(x): port of musl src/math/log10.c (origin: FreeBSD
//! /usr/src/lib/msun/src/e_log10.c, Copyright (C) 1993 by Sun
//! Microsystems, Inc.; see musl COPYRIGHT).
//!
//! Return the base 10 logarithm of x.  See log.c for most comments.
//!
//! Reduce x to 2^k (1+f) and calculate r = log(1+f) - f + f*f/2
//! as in log.c, then combine and scale in extra precision:
//!    log10(x) = (f - f*f/2 + r)/log(10) + k*log10(2)

const IVLN10HI: f64 = f64::from_bits(0x3fdbcb7b15200000); // 4.34294481878168880939e-01
const IVLN10LO: f64 = f64::from_bits(0x3dbb9438ca9aadd5); // 2.50829467116452752298e-11
const LOG10_2HI: f64 = f64::from_bits(0x3fd34413509f6000); // 3.01029995663611771306e-01
const LOG10_2LO: f64 = f64::from_bits(0x3d59fef311f12b36); // 3.69423907715893078616e-13
const LG1: f64 = f64::from_bits(0x3fe5555555555593); // 6.666666666666735130e-01
const LG2: f64 = f64::from_bits(0x3fd999999997fa04); // 3.999999999940941908e-01
const LG3: f64 = f64::from_bits(0x3fd2492494229359); // 2.857142874366239149e-01
const LG4: f64 = f64::from_bits(0x3fcc71c51d8e78af); // 2.222219843214978396e-01
const LG5: f64 = f64::from_bits(0x3fc7466496cb03de); // 1.818357216161805012e-01
const LG6: f64 = f64::from_bits(0x3fc39a09d078c69f); // 1.531383769920937332e-01
const LG7: f64 = f64::from_bits(0x3fc2f112df3e5244); // 1.479819860511658591e-01

/// log10(3): the base-10 logarithm of x. Port of musl src/math/log10.c.
#[allow(clippy::many_single_char_names)] // ported musl code keeps musl's names
pub fn log10(mut x: f64) -> f64 {
    let mut ui = x.to_bits();
    let mut hx = (ui >> 32) as u32;
    let mut k = 0i32;
    if hx < 0x00100000 || hx >> 31 != 0 {
        if ui << 1 == 0 {
            return -1.0 / (x * x); /* log(+-0)=-inf */
        }
        if hx >> 31 != 0 {
            #[allow(clippy::eq_op)] // deliberate: (x-x)/0 must execute to raise FE_INVALID
            return (x - x) / 0.0; /* log(-#) = NaN */
        }
        /* subnormal number, scale x up */
        k -= 54;
        x *= f64::from_bits((0x3ff + 54) << 52); // 0x1p54
        ui = x.to_bits();
        hx = (ui >> 32) as u32;
    } else if hx >= 0x7ff00000 {
        return x;
    } else if hx == 0x3ff00000 && ui << 32 == 0 {
        return 0.0;
    }

    /* reduce x into [sqrt(2)/2, sqrt(2)] */
    hx = hx.wrapping_add(0x3ff00000 - 0x3fe6a09e);
    k += (hx >> 20) as i32 - 0x3ff;
    hx = (hx & 0x000fffff) + 0x3fe6a09e;
    ui = ((hx as u64) << 32) | (ui & 0xffffffff);
    x = f64::from_bits(ui);

    let f = x - 1.0;
    let hfsq = 0.5 * f * f;
    let s = f / (2.0 + f);
    let z = s * s;
    let mut w = z * z;
    let t1 = w * (LG2 + w * (LG4 + w * LG6));
    let t2 = z * (LG1 + w * (LG3 + w * (LG5 + w * LG7)));
    let r = t2 + t1;

    /* See log2.c for details. */
    /* hi+lo = f - hfsq + s*(hfsq+R) ~ log(1+f) */
    let mut hi = f - hfsq;
    ui = hi.to_bits();
    ui &= u64::MAX << 32;
    hi = f64::from_bits(ui);
    let lo = f - hi - hfsq + s * (hfsq + r);

    /* val_hi+val_lo ~ log10(1+f) + k*log10(2) */
    let mut val_hi = hi * IVLN10HI;
    let dk = k as f64;
    let y = dk * LOG10_2HI;
    let mut val_lo = dk * LOG10_2LO + (lo + hi) * IVLN10LO + lo * IVLN10HI;

    /*
     * Extra precision in for adding y is not strictly needed
     * since there is no very large cancellation near x = sqrt(2) or
     * x = 1/sqrt(2), but we do it anyway since it costs little on CPUs
     * with some parallelism and it reduces the error for many args.
     */
    w = y + val_hi;
    val_lo += (y - w) + val_hi;
    val_hi = w;

    val_lo + val_hi
}

#[cfg(test)]
// ULP is 0 on the musl targets by design; keep one cross-target `<=` assert.
#[allow(clippy::absurd_extreme_comparisons)]
mod tests {
    use crate::testing::{check1, ulp_diff, XorShift64};

    // On the qemu-musl targets the oracle is musl itself: bit-exact.
    // On glibc hosts: musl's log10 is the Sun-derived code (~1 ulp)
    // while glibc uses a different implementation; measured 121
    // samples at 1 ulp per 160k, budget 2 for glibc-version variance.
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 2 };

    #[test]
    fn differential() {
        check1("log10", super::log10, f64::log10, ULP, 100_000);
        let mut rng = XorShift64(0x10a);
        for _ in 0..20_000 {
            let x = rng.next_f64_range(0.0, 1e308);
            let (got, want) = (super::log10(x), x.log10());
            assert!(
                ulp_diff(got, want) <= ULP,
                "log10({x:e}): got {got:e}, host {want:e}"
            );
            let x = rng.next_f64_range(0.0, 2.0);
            let (got, want) = (super::log10(x), x.log10());
            assert!(
                ulp_diff(got, want) <= ULP,
                "log10({x:e}): got {got:e}, host {want:e}"
            );
        }
    }
}
