//! modf/modff: port of musl src/math/modf.c, modff.c. Rust-shaped API
//! (fractional, integral); cabi writes the integral part through the C
//! out pointer.

/// modf(3): split x into (fractional, integral), both with x's sign.
pub fn modf(x: f64) -> (f64, f64) {
    let mut u = x.to_bits();
    let e = (u >> 52 & 0x7ff) as i32 - 0x3ff;

    // no fractional part
    if e >= 52 {
        if e == 0x400 && u << 12 != 0 {
            return (x, x); // nan
        }
        u &= 1u64 << 63;
        return (f64::from_bits(u), x);
    }

    // no integral part
    if e < 0 {
        u &= 1u64 << 63;
        return (x, f64::from_bits(u));
    }

    let mask: u64 = u64::MAX >> 12 >> e;
    if u & mask == 0 {
        let i = x;
        u &= 1u64 << 63;
        return (f64::from_bits(u), i);
    }
    u &= !mask;
    let i = f64::from_bits(u);
    (x - i, i)
}

/// modff(3).
pub fn modff(x: f32) -> (f32, f32) {
    let mut u = x.to_bits();
    let e = (u >> 23 & 0xff) as i32 - 0x7f;

    // no fractional part
    if e >= 23 {
        if e == 0x80 && u << 9 != 0 {
            return (x, x); // nan
        }
        u &= 0x8000_0000;
        return (f32::from_bits(u), x);
    }
    // no integral part
    if e < 0 {
        u &= 0x8000_0000;
        return (x, f32::from_bits(u));
    }

    let mask: u32 = 0x007f_ffff >> e;
    if u & mask == 0 {
        let i = x;
        u &= 0x8000_0000;
        return (f32::from_bits(u), i);
    }
    u &= !mask;
    let i = f32::from_bits(u);
    (x - i, i)
}

#[cfg(test)]
mod tests {
    use crate::testing::{edges32, edges64, XorShift64};

    #[test]
    fn differential() {
        let mut xs = edges64();
        let mut rng = XorShift64(21);
        for _ in 0..50_000 {
            xs.push(rng.next_f64_bits());
        }
        for &x in &xs {
            let (f, i) = super::modf(x);
            if x.is_nan() {
                assert!(f.is_nan() && i.is_nan(), "modf({x:e})");
                continue;
            }
            let iw = x.trunc();
            if x.is_infinite() {
                assert_eq!(i.to_bits(), x.to_bits());
                // frac is +-0 with x's sign
                assert_eq!(f.to_bits(), (x.to_bits() & (1 << 63)), "modf({x:e}) frac");
                continue;
            }
            assert_eq!(i.to_bits(), iw.to_bits(), "modf({x:e}) int part");
            // x - trunc(x) is exact in f64; a zero fraction carries x's sign
            let fw = x - iw;
            if fw == 0.0 {
                assert_eq!(
                    f.to_bits(),
                    x.to_bits() & (1 << 63),
                    "modf({x:e}) signed zero frac"
                );
            } else {
                assert_eq!(f.to_bits(), fw.to_bits(), "modf({x:e}) frac");
            }
        }
        let mut xs = edges32();
        let mut rng = XorShift64(22);
        for _ in 0..50_000 {
            xs.push(rng.next_f32_bits());
        }
        for &x in &xs {
            let (f, i) = super::modff(x);
            if x.is_nan() {
                assert!(f.is_nan() && i.is_nan(), "modff({x:e})");
                continue;
            }
            let iw = x.trunc();
            if x.is_infinite() {
                assert_eq!(i.to_bits(), x.to_bits());
                assert_eq!(f.to_bits(), x.to_bits() & (1 << 31), "modff({x:e}) frac");
                continue;
            }
            assert_eq!(i.to_bits(), iw.to_bits(), "modff({x:e}) int part");
            let fw = x - iw;
            if fw == 0.0 {
                assert_eq!(
                    f.to_bits(),
                    x.to_bits() & (1 << 31),
                    "modff({x:e}) zero frac"
                );
            } else {
                assert_eq!(f.to_bits(), fw.to_bits(), "modff({x:e}) frac");
            }
        }
    }
}
