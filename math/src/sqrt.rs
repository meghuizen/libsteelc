//! sqrt: hardware square-root instruction on x86_64/aarch64/riscv64
//! (every target has one; IEEE 754 fully specifies the result, so hw
//! and soft paths are identical bit-for-bit — the tests prove it),
//! with musl's integer Goldschmidt algorithm (src/math/sqrt.c,
//! sqrt_data.c) as the portable fallback and cross-check.

use crate::support::math_invalid;

/// musl sqrt_data.c `__rsqrt_tab`: if x in [1,2): i = (int)(64*x);
/// if x in [2,4): i = (int)(32*x-64); tab[i]*2^-16 estimates 1/sqrt(x)
/// with |tab[i]*0x1p-16*sqrt(x) - 1| < -0x1.fdp-9.
// On asm arches the soft path is compiled for tests only.
#[allow(dead_code)]
pub(crate) const RSQRT_TAB: [u16; 128] = [
    0xb451, 0xb2f0, 0xb196, 0xb044, 0xaef9, 0xadb6, 0xac79, 0xab43, 0xaa14, 0xa8eb, 0xa7c8, 0xa6aa,
    0xa592, 0xa480, 0xa373, 0xa26b, 0xa168, 0xa06a, 0x9f70, 0x9e7b, 0x9d8a, 0x9c9d, 0x9bb5, 0x9ad1,
    0x99f0, 0x9913, 0x983a, 0x9765, 0x9693, 0x95c4, 0x94f8, 0x9430, 0x936b, 0x92a9, 0x91ea, 0x912e,
    0x9075, 0x8fbe, 0x8f0a, 0x8e59, 0x8daa, 0x8cfe, 0x8c54, 0x8bac, 0x8b07, 0x8a64, 0x89c4, 0x8925,
    0x8889, 0x87ee, 0x8756, 0x86c0, 0x862b, 0x8599, 0x8508, 0x8479, 0x83ec, 0x8361, 0x82d8, 0x8250,
    0x81c9, 0x8145, 0x80c2, 0x8040, 0xff02, 0xfd0e, 0xfb25, 0xf947, 0xf773, 0xf5aa, 0xf3ea, 0xf234,
    0xf087, 0xeee3, 0xed47, 0xebb3, 0xea27, 0xe8a3, 0xe727, 0xe5b2, 0xe443, 0xe2dc, 0xe17a, 0xe020,
    0xdecb, 0xdd7d, 0xdc34, 0xdaf1, 0xd9b3, 0xd87b, 0xd748, 0xd61a, 0xd4f1, 0xd3cd, 0xd2ad, 0xd192,
    0xd07b, 0xcf69, 0xce5b, 0xcd51, 0xcc4a, 0xcb48, 0xca4a, 0xc94f, 0xc858, 0xc764, 0xc674, 0xc587,
    0xc49d, 0xc3b7, 0xc2d4, 0xc1f4, 0xc116, 0xc03c, 0xbf65, 0xbe90, 0xbdbe, 0xbcef, 0xbc23, 0xbb59,
    0xba91, 0xb9cc, 0xb90a, 0xb84a, 0xb78c, 0xb6d0, 0xb617, 0xb560,
];

/// sqrt(3): the hardware instruction where we have one.
pub fn sqrt(x: f64) -> f64 {
    #[cfg(target_arch = "x86_64")]
    {
        let mut v = x;
        // SAFETY: register-only instruction, no memory or flags contract.
        unsafe {
            core::arch::asm!("sqrtsd {v}, {v}", v = inout(xmm_reg) v, options(pure, nomem, nostack));
        }
        v
    }
    #[cfg(target_arch = "aarch64")]
    {
        let mut v = x;
        // SAFETY: register-only instruction, no memory or flags contract.
        unsafe {
            core::arch::asm!("fsqrt {v:d}, {v:d}", v = inout(vreg) v, options(pure, nomem, nostack));
        }
        v
    }
    #[cfg(target_arch = "riscv64")]
    {
        let v: f64;
        // SAFETY: register-only instruction (D extension), no memory.
        unsafe {
            core::arch::asm!("fsqrt.d {o}, {i}", o = lateout(freg) v, i = in(freg) x, options(pure, nomem, nostack));
        }
        v
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "riscv64"
    )))]
    {
        soft_sqrt(x)
    }
}

/// returns a*b*2^-32 - e, with error 0 <= e < 1.
#[inline]
#[allow(dead_code)] // soft path: tests + non-asm arches only
fn mul32(a: u32, b: u32) -> u32 {
    ((a as u64 * b as u64) >> 32) as u32
}

/// returns a*b*2^-64 - e, with error 0 <= e < 3.
#[inline]
#[allow(dead_code)] // soft path: tests + non-asm arches only
fn mul64(a: u64, b: u64) -> u64 {
    let ahi = a >> 32;
    let alo = a & 0xffff_ffff;
    let bhi = b >> 32;
    let blo = b & 0xffff_ffff;
    ahi.wrapping_mul(bhi)
        .wrapping_add((ahi * blo) >> 32)
        .wrapping_add((alo * bhi) >> 32)
}

/// musl's softfloat sqrt (bit-exact, correctly rounded): the fallback
/// for arches without an instruction and the differential cross-check
/// for the asm path. See musl src/math/sqrt.c for the full derivation.
#[allow(dead_code)] // the fallback: tests + non-asm arches only
pub(crate) fn soft_sqrt(x: f64) -> f64 {
    let mut ix = x.to_bits();
    let mut top = ix >> 52;
    if top.wrapping_sub(0x001) >= 0x7ff - 0x001 {
        // x < 0x1p-1022 or inf or nan
        if ix.wrapping_mul(2) == 0 {
            return x;
        }
        if ix == 0x7ff0_0000_0000_0000 {
            return x;
        }
        if ix > 0x7ff0_0000_0000_0000 {
            return math_invalid(x);
        }
        // x is subnormal, normalize it
        ix = (x * f64::from_bits((0x3ff + 52) << 52)).to_bits(); // x * 0x1p52
        top = ix >> 52;
        // C wraps top below 0 here and the +0x3ff below wraps it back.
        top = top.wrapping_sub(52);
    }

    // argument reduction: x = 4^e m; with integer e, and m in [1, 4)
    let even = top & 1 != 0;
    let mut m = (ix << 11) | 0x8000_0000_0000_0000;
    if even {
        m >>= 1;
    }
    top = top.wrapping_add(0x3ff) >> 1;

    // approximate r ~ 1/sqrt(m) and s ~ sqrt(m): table lookup, two
    // 32-bit Goldschmidt iterations, one 64-bit iteration.
    const THREE: u64 = 0xc000_0000;
    let i = ((ix >> 46) % 128) as usize;
    let mut r: u64 = (RSQRT_TAB[i] as u64) << 16;
    // |r sqrt(m) - 1| < 0x1.fdp-9
    let mut s: u64 = mul32((m >> 32) as u32, r as u32) as u64;
    // |s/sqrt(m) - 1| < 0x1.fdp-9
    let mut d: u64 = mul32(s as u32, r as u32) as u64;
    let mut u: u64 = THREE - d;
    r = (mul32(r as u32, u as u32) << 1) as u64;
    // |r sqrt(m) - 1| < 0x1.7bp-16
    s = (mul32(s as u32, u as u32) << 1) as u64;
    // |s/sqrt(m) - 1| < 0x1.7bp-16
    d = mul32(s as u32, r as u32) as u64;
    u = THREE - d;
    r = (mul32(r as u32, u as u32) << 1) as u64;
    // |r sqrt(m) - 1| < 0x1.3704p-29 (measured worst-case)
    r <<= 32;
    s = mul64(m, r);
    d = mul64(s, r);
    u = (THREE << 32) - d;
    s = mul64(s, u); // repr: 3.61
                     // -0x1p-57 < s - sqrt(m) < 0x1.8001p-61
    s = (s - 2) >> 9; // repr: 12.52
                      // -0x1.09p-52 < s - sqrt(m) < -0x1.fffcp-63

    // s < sqrt(m) < s + 0x1.09p-52: compute nearest rounded result
    let d0 = (m << 42).wrapping_sub(s.wrapping_mul(s));
    let d1 = s.wrapping_sub(d0);
    let d2 = d1.wrapping_add(s).wrapping_add(1);
    s += d1 >> 63;
    s &= 0x000f_ffff_ffff_ffff;
    s |= top << 52;
    let y = f64::from_bits(s);
    // handle rounding modes and inexact exception: only
    // (s+1)^2 == 2^42 m case is exact, otherwise add a tiny value to
    // cause the fenv effects (FENV_SUPPORT in musl).
    let mut tiny: u64 = if d2 == 0 { 0 } else { 0x0010_0000_0000_0000 };
    tiny |= (d1 ^ d2) & 0x8000_0000_0000_0000;
    let t = f64::from_bits(tiny);
    y + t
}

#[cfg(test)]
mod tests {
    use crate::testing::check1;

    #[test]
    fn differential() {
        check1("sqrt", super::sqrt, f64::sqrt, 0, 100_000);
        check1("soft_sqrt", super::soft_sqrt, f64::sqrt, 0, 100_000);
        // hw path == musl soft path, bit for bit
        check1("sqrt/soft", super::sqrt, super::soft_sqrt, 0, 100_000);
    }
}
