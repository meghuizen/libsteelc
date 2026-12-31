//! frexp/frexpf: port of musl src/math/frexp.c, frexpf.c. Rust-shaped
//! API (value, exponent); cabi writes the exponent through the C out
//! pointer.

/// frexp(3): x = f * 2^e with |f| in [0.5, 1) (0/inf/NaN: e = 0).
pub fn frexp(x: f64) -> (f64, i32) {
    let mut y = x.to_bits();
    let ee = (y >> 52 & 0x7ff) as i32;

    if ee == 0 {
        if x != 0.0 {
            // 0x1p64
            let (f, e) = frexp(x * f64::from_bits((0x3ff + 64) << 52));
            return (f, e - 64);
        }
        return (x, 0);
    } else if ee == 0x7ff {
        return (x, 0);
    }

    let e = ee - 0x3fe;
    y &= 0x800f_ffff_ffff_ffff;
    y |= 0x3fe0_0000_0000_0000;
    (f64::from_bits(y), e)
}

/// frexpf(3).
pub fn frexpf(x: f32) -> (f32, i32) {
    let mut y = x.to_bits();
    let ee = (y >> 23 & 0xff) as i32;

    if ee == 0 {
        if x != 0.0 {
            // 0x1p64f
            let (f, e) = frexpf(x * f32::from_bits((0x7f + 64) << 23));
            return (f, e - 64);
        }
        return (x, 0);
    } else if ee == 0xff {
        return (x, 0);
    }

    let e = ee - 0x7e;
    y &= 0x807f_ffff;
    y |= 0x3f00_0000;
    (f32::from_bits(y), e)
}

#[cfg(test)]
mod tests {
    use crate::testing::{edges32, edges64, ref_scalbn, ref_scalbnf, XorShift64};

    #[test]
    fn differential() {
        let mut xs = edges64();
        let mut rng = XorShift64(11);
        for _ in 0..50_000 {
            xs.push(rng.next_f64_bits());
        }
        for &x in &xs {
            let (f, e) = super::frexp(x);
            if x.is_nan() {
                assert!(f.is_nan());
                continue;
            }
            if x == 0.0 || x.is_infinite() {
                assert_eq!(f.to_bits(), x.to_bits(), "frexp({x:e}) value");
                assert_eq!(e, 0, "frexp({x:e}) exp");
                continue;
            }
            assert!((0.5..1.0).contains(&f.abs()), "frexp({x:e}): f={f:e}");
            // exact reconstruction
            assert_eq!(ref_scalbn(f, e).to_bits(), x.to_bits(), "frexp({x:e})");
        }
        let mut xs = edges32();
        let mut rng = XorShift64(12);
        for _ in 0..50_000 {
            xs.push(rng.next_f32_bits());
        }
        for &x in &xs {
            let (f, e) = super::frexpf(x);
            if x.is_nan() {
                assert!(f.is_nan());
                continue;
            }
            if x == 0.0 || x.is_infinite() {
                assert_eq!(f.to_bits(), x.to_bits());
                assert_eq!(e, 0);
                continue;
            }
            assert!((0.5..1.0).contains(&f.abs()), "frexpf({x:e}): f={f:e}");
            assert_eq!(ref_scalbnf(f, e).to_bits(), x.to_bits(), "frexpf({x:e})");
        }
    }
}
