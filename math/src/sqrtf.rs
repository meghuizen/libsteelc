//! sqrtf: hardware instruction with musl's src/math/sqrtf.c integer
//! algorithm as fallback and cross-check (see sqrt.rs for the
//! derivation comments).

use crate::sqrt::RSQRT_TAB;
use crate::support::math_invalidf;

/// sqrtf(3): the hardware instruction where we have one.
pub fn sqrtf(x: f32) -> f32 {
    #[cfg(target_arch = "x86_64")]
    {
        let mut v = x;
        // SAFETY: register-only instruction, no memory or flags contract.
        unsafe {
            core::arch::asm!("sqrtss {v}, {v}", v = inout(xmm_reg) v, options(pure, nomem, nostack));
        }
        v
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut v = x;
        // SAFETY: register-only instruction, no memory or flags contract.
        unsafe {
            core::arch::asm!("fsqrt {v:s}, {v:s}", v = inout(vreg) v, options(pure, nomem, nostack));
        }
        v
    }
    #[cfg(target_arch = "riscv64")]
    {
        let v: f32;
        // SAFETY: register-only instruction (F extension), no memory.
        unsafe {
            core::arch::asm!("fsqrt.s {o}, {i}", o = lateout(freg) v, i = in(freg) x, options(pure, nomem, nostack));
        }
        v
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )))]
    {
        soft_sqrtf(x)
    }
}

#[inline]
#[allow(dead_code)] // soft path: tests + non-asm arches only
fn mul32(a: u32, b: u32) -> u32 {
    ((a as u64 * b as u64) >> 32) as u32
}

/// musl's softfloat sqrtf (see musl src/math/sqrtf.c).
#[allow(dead_code)] // the fallback: tests + non-asm arches only
pub(crate) fn soft_sqrtf(x: f32) -> f32 {
    let mut ix = x.to_bits();
    if ix.wrapping_sub(0x0080_0000) >= 0x7f80_0000 - 0x0080_0000 {
        // x < 0x1p-126 or inf or nan
        if ix.wrapping_mul(2) == 0 {
            return x;
        }
        if ix == 0x7f80_0000 {
            return x;
        }
        if ix > 0x7f80_0000 {
            return math_invalidf(x);
        }
        // x is subnormal, normalize it
        ix = (x * f32::from_bits((0x7f + 23) << 23)).to_bits(); // x * 0x1p23f
                                                                // C wraps ix below 0 here; the exponent add below wraps it back.
        ix = ix.wrapping_sub(23 << 23);
    }

    // x = 4^e m; with int e and m in [1, 4)
    let even = ix & 0x0080_0000;
    let m1 = (ix << 8) | 0x8000_0000;
    let m0 = (ix << 7) & 0x7fff_ffff;
    let m = if even != 0 { m0 } else { m1 };

    // 2^e is the exponent part of the return value
    let mut ey = ix >> 1;
    ey = ey.wrapping_add(0x3f80_0000 >> 1);
    ey &= 0x7f80_0000;

    // compute r ~ 1/sqrt(m), s ~ sqrt(m) with 2 goldschmidt iterations
    const THREE: u32 = 0xc000_0000;
    let i = ((ix >> 17) % 128) as usize;
    let mut r: u32 = (RSQRT_TAB[i] as u32) << 16;
    // |r*sqrt(m) - 1| < 0x1p-8
    let mut s = mul32(m, r);
    // |s/sqrt(m) - 1| < 0x1p-8
    let mut d = mul32(s, r);
    let mut u = THREE.wrapping_sub(d);
    r = mul32(r, u) << 1;
    // |r*sqrt(m) - 1| < 0x1.7bp-16
    s = mul32(s, u) << 1;
    // |s/sqrt(m) - 1| < 0x1.7bp-16
    d = mul32(s, r);
    u = THREE.wrapping_sub(d);
    s = mul32(s, u);
    // -0x1.03p-28 < s/sqrt(m) - 1 < 0x1.fp-31
    s = (s - 1) >> 6;
    // s < sqrt(m) < s + 0x1.08p-23

    // compute nearest rounded result
    let d0 = (m << 16).wrapping_sub(s.wrapping_mul(s));
    let d1 = s.wrapping_sub(d0);
    let d2 = d1.wrapping_add(s).wrapping_add(1);
    s += d1 >> 31;
    s &= 0x007f_ffff;
    s |= ey;
    let y = f32::from_bits(s);
    // handle rounding and inexact exception (FENV_SUPPORT in musl)
    let mut tiny: u32 = if d2 == 0 { 0 } else { 0x0100_0000 };
    tiny |= (d1 ^ d2) & 0x8000_0000;
    let t = f32::from_bits(tiny);
    y + t
}

#[cfg(test)]
mod tests {
    use crate::testing::check1f;

    #[test]
    fn differential() {
        check1f("sqrtf", super::sqrtf, f32::sqrt, 0, 100_000);
        check1f("soft_sqrtf", super::soft_sqrtf, f32::sqrt, 0, 100_000);
        check1f("sqrtf/soft", super::sqrtf, super::soft_sqrtf, 0, 100_000);
    }

    #[test]
    fn exhaustive_positive_normals_sampled() {
        // dense sweep over exponents: every 251st bit pattern
        let mut b = 0u32;
        while b < 0x7f80_0000 {
            let x = f32::from_bits(b);
            let got = super::soft_sqrtf(x);
            let want = x.sqrt();
            assert_eq!(got.to_bits(), want.to_bits(), "soft_sqrtf({x:e})");
            b += 251;
        }
    }
}
