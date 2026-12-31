//! log1p(x): port of musl src/math/log1p.c (origin: FreeBSD
//! /usr/src/lib/msun/src/s_log1p.c, Copyright (C) 1993 by Sun
//! Microsystems, Inc.; see musl COPYRIGHT).
//!
//! Return the natural logarithm of 1+x.
//!
//! Method (musl comment, abridged; see the C source for the full
//! derivation):
//!   1. Argument reduction: find k and f such that 1+x = 2^k*(1+f)
//!      with sqrt(2)/2 < 1+f < sqrt(2). If k != 0, f may not be exact:
//!      with u = 1+x rounded, c = (1+x)-u, the correction term c/u is
//!      added back.
//!   2. Approximation of log(1+f): see log.c.
//!   3. log1p(x) = k*ln2 + log(1+f) + c/u.
//!
//! Special cases: log1p(x) is NaN with signal if x < -1 (including
//! -INF); log1p(+INF) is +INF; log1p(-1) is -INF with signal;
//! log1p(NaN) is that NaN with no signal.
//!
//! Accuracy: the error is always less than 1 ulp.

use crate::support::force_evalf;

const LN2_HI: f64 = f64::from_bits(0x3fe62e42fee00000); // 6.93147180369123816490e-01
const LN2_LO: f64 = f64::from_bits(0x3dea39ef35793c76); // 1.90821492927058770002e-10
const LG1: f64 = f64::from_bits(0x3fe5555555555593); // 6.666666666666735130e-01
const LG2: f64 = f64::from_bits(0x3fd999999997fa04); // 3.999999999940941908e-01
const LG3: f64 = f64::from_bits(0x3fd2492494229359); // 2.857142874366239149e-01
const LG4: f64 = f64::from_bits(0x3fcc71c51d8e78af); // 2.222219843214978396e-01
const LG5: f64 = f64::from_bits(0x3fc7466496cb03de); // 1.818357216161805012e-01
const LG6: f64 = f64::from_bits(0x3fc39a09d078c69f); // 1.531383769920937332e-01
const LG7: f64 = f64::from_bits(0x3fc2f112df3e5244); // 1.479819860511658591e-01

/// log1p(3): log(1+x), accurate near 0. Port of musl src/math/log1p.c.
#[allow(clippy::many_single_char_names)] // ported musl code keeps musl's names
pub fn log1p(x: f64) -> f64 {
    let mut ui = x.to_bits();
    let hx = (ui >> 32) as u32;
    let mut k = 1i32;
    let mut c = 0.0;
    let mut f = 0.0;

    if hx < 0x3fda827a || hx >> 31 != 0 {
        /* 1+x < sqrt(2)+ */
        if hx >= 0xbff00000 {
            /* x <= -1.0 */
            if x == -1.0 {
                return x / 0.0; /* log1p(-1) = -inf */
            }
            #[allow(clippy::eq_op)] // deliberate: (x-x)/0 must execute to raise FE_INVALID
            return (x - x) / 0.0; /* log1p(x<-1) = NaN */
        }
        if hx << 1 < 0x3ca00000 << 1 {
            /* |x| < 2**-53 */
            /* underflow if subnormal */
            if (hx & 0x7ff00000) == 0 {
                force_evalf(x as f32);
            }
            return x;
        }
        if hx <= 0xbfd2bec4 {
            /* sqrt(2)/2- <= 1+x < sqrt(2)+ */
            k = 0;
            c = 0.0;
            f = x;
        }
    } else if hx >= 0x7ff00000 {
        return x;
    }
    if k != 0 {
        ui = (1.0 + x).to_bits();
        let mut hu = (ui >> 32) as u32;
        hu = hu.wrapping_add(0x3ff00000 - 0x3fe6a09e);
        k = (hu >> 20) as i32 - 0x3ff;
        /* correction term ~ log(1+x)-log(u), avoid underflow in c/u */
        if k < 54 {
            let uf = f64::from_bits(ui);
            c = if k >= 2 {
                1.0 - (uf - x)
            } else {
                x - (uf - 1.0)
            };
            c /= uf;
        } else {
            c = 0.0;
        }
        /* reduce u into [sqrt(2)/2, sqrt(2)] */
        hu = (hu & 0x000fffff) + 0x3fe6a09e;
        ui = ((hu as u64) << 32) | (ui & 0xffffffff);
        f = f64::from_bits(ui) - 1.0;
    }
    let hfsq = 0.5 * f * f;
    let s = f / (2.0 + f);
    let z = s * s;
    let w = z * z;
    let t1 = w * (LG2 + w * (LG4 + w * LG6));
    let t2 = z * (LG1 + w * (LG3 + w * (LG5 + w * LG7)));
    let r = t2 + t1;
    let dk = k as f64;
    s * (hfsq + r) + (dk * LN2_LO + c) - hfsq + f + dk * LN2_HI
}

#[cfg(test)]
// ULP is 0 on the musl targets by design; keep one cross-target `<=` assert.
#[allow(clippy::absurd_extreme_comparisons)]
mod tests {
    use crate::testing::{check1, ulp_diff, XorShift64};

    // On the qemu-musl targets the oracle is musl itself: bit-exact.
    // On glibc hosts: musl's log1p is the Sun-derived code (error < 1
    // ulp by its own analysis); measured bit-exact against this glibc
    // host over 180k samples, budget 1 for glibc-version variance.
    const ULP: u64 = if cfg!(target_env = "musl") { 0 } else { 1 };

    #[test]
    fn differential() {
        check1("log1p", super::log1p, f64::ln_1p, ULP, 100_000);
        let mut rng = XorShift64(0x11b);
        for _ in 0..20_000 {
            let x = rng.next_f64_range(-1.0, 1e10);
            let (got, want) = (super::log1p(x), x.ln_1p());
            assert!(
                ulp_diff(got, want) <= ULP,
                "log1p({x:e}): got {got:e}, host {want:e}"
            );
        }
    }
}
