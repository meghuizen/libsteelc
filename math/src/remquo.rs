//! remquo/remquof + remainder/remainderf: port of musl
//! src/math/remquo.c, remquof.c, remainder.c, remainderf.c.
//! musl also exports drem/dremf as weak aliases of remainder(f).

/// remquo(3): IEEE remainder plus the low 31 bits of the quotient,
/// signed like x/y. Rust-shaped API (remainder, quo); cabi writes quo
/// through the C out pointer.
#[allow(clippy::eq_op)] // musl idiom: (x*y)/(x*y) raises invalid and yields NaN
pub fn remquo(mut x: f64, mut y: f64) -> (f64, i32) {
    let ux = x.to_bits();
    let mut uy = y.to_bits();
    let mut ex = (ux >> 52 & 0x7ff) as i32;
    let mut ey = (uy >> 52 & 0x7ff) as i32;
    let sx = (ux >> 63) as i32;
    let sy = (uy >> 63) as i32;
    let mut uxi = ux;

    if uy << 1 == 0 || y.is_nan() || ex == 0x7ff {
        return ((x * y) / (x * y), 0);
    }
    if ux << 1 == 0 {
        return (x, 0);
    }

    // normalize x and y
    if ex == 0 {
        let mut i = uxi << 12;
        while i >> 63 == 0 {
            ex -= 1;
            i <<= 1;
        }
        uxi <<= -ex + 1;
    } else {
        uxi &= u64::MAX >> 12;
        uxi |= 1u64 << 52;
    }
    if ey == 0 {
        let mut i = uy << 12;
        while i >> 63 == 0 {
            ey -= 1;
            i <<= 1;
        }
        uy <<= -ey + 1;
    } else {
        uy &= u64::MAX >> 12;
        uy |= 1u64 << 52;
    }

    let mut q: u32 = 0;
    'end: {
        if ex < ey {
            if ex + 1 == ey {
                break 'end;
            }
            return (x, 0);
        }

        // x mod y
        while ex > ey {
            let i = uxi.wrapping_sub(uy);
            if i >> 63 == 0 {
                uxi = i;
                q += 1;
            }
            uxi <<= 1;
            q <<= 1;
            ex -= 1;
        }
        let i = uxi.wrapping_sub(uy);
        if i >> 63 == 0 {
            uxi = i;
            q += 1;
        }
        if uxi == 0 {
            ex = -60;
        } else {
            while uxi >> 52 == 0 {
                uxi <<= 1;
                ex -= 1;
            }
        }
    }

    // scale result and decide between |x| and |x|-|y|
    if ex > 0 {
        uxi -= 1u64 << 52;
        uxi |= (ex as u64) << 52;
    } else {
        uxi >>= -ex + 1;
    }
    x = f64::from_bits(uxi);
    if sy != 0 {
        y = -y;
    }
    if ex == ey || (ex + 1 == ey && (2.0 * x > y || (2.0 * x == y && q % 2 != 0))) {
        x -= y;
        q = q.wrapping_add(1);
    }
    q &= 0x7fff_ffff;
    let quo = if sx ^ sy != 0 { -(q as i32) } else { q as i32 };
    (if sx != 0 { -x } else { x }, quo)
}

/// remquof(3).
#[allow(clippy::eq_op)] // musl idiom: (x*y)/(x*y) raises invalid and yields NaN
pub fn remquof(mut x: f32, mut y: f32) -> (f32, i32) {
    let ux = x.to_bits();
    let mut uy = y.to_bits();
    let mut ex = (ux >> 23 & 0xff) as i32;
    let mut ey = (uy >> 23 & 0xff) as i32;
    let sx = (ux >> 31) as i32;
    let sy = (uy >> 31) as i32;
    let mut uxi = ux;

    if uy << 1 == 0 || y.is_nan() || ex == 0xff {
        return ((x * y) / (x * y), 0);
    }
    if ux << 1 == 0 {
        return (x, 0);
    }

    // normalize x and y
    if ex == 0 {
        let mut i = uxi << 9;
        while i >> 31 == 0 {
            ex -= 1;
            i <<= 1;
        }
        uxi <<= -ex + 1;
    } else {
        uxi &= u32::MAX >> 9;
        uxi |= 1u32 << 23;
    }
    if ey == 0 {
        let mut i = uy << 9;
        while i >> 31 == 0 {
            ey -= 1;
            i <<= 1;
        }
        uy <<= -ey + 1;
    } else {
        uy &= u32::MAX >> 9;
        uy |= 1u32 << 23;
    }

    let mut q: u32 = 0;
    'end: {
        if ex < ey {
            if ex + 1 == ey {
                break 'end;
            }
            return (x, 0);
        }

        // x mod y
        while ex > ey {
            let i = uxi.wrapping_sub(uy);
            if i >> 31 == 0 {
                uxi = i;
                q += 1;
            }
            uxi <<= 1;
            q <<= 1;
            ex -= 1;
        }
        let i = uxi.wrapping_sub(uy);
        if i >> 31 == 0 {
            uxi = i;
            q += 1;
        }
        if uxi == 0 {
            ex = -30;
        } else {
            while uxi >> 23 == 0 {
                uxi <<= 1;
                ex -= 1;
            }
        }
    }

    // scale result and decide between |x| and |x|-|y|
    if ex > 0 {
        uxi -= 1u32 << 23;
        uxi |= (ex as u32) << 23;
    } else {
        uxi >>= -ex + 1;
    }
    x = f32::from_bits(uxi);
    if sy != 0 {
        y = -y;
    }
    if ex == ey || (ex + 1 == ey && (2.0 * x > y || (2.0 * x == y && q % 2 != 0))) {
        x -= y;
        q = q.wrapping_add(1);
    }
    q &= 0x7fff_ffff;
    let quo = if sx ^ sy != 0 { -(q as i32) } else { q as i32 };
    (if sx != 0 { -x } else { x }, quo)
}

/// remainder(3) (also musl's drem).
pub fn remainder(x: f64, y: f64) -> f64 {
    remquo(x, y).0
}

/// remainderf(3) (also musl's dremf).
pub fn remainderf(x: f32, y: f32) -> f32 {
    remquof(x, y).0
}

#[cfg(test)]
mod tests {
    use crate::testing::{check2, check2f};

    // Independent IEEE-remainder oracle built on the host's fmod (%,
    // an exact operation): reduce |x| by 2|y| first so the quotient
    // parity is recoverable, then round the last step to nearest/even.
    fn host_rem(x: f64, y: f64) -> f64 {
        if x.is_nan() || y.is_nan() || x.is_infinite() || y == 0.0 {
            return f64::NAN;
        }
        if y.is_infinite() || x == 0.0 {
            return x;
        }
        let ax = x.abs();
        let ay = y.abs();
        let a = if ay <= f64::MAX / 2.0 {
            ax % (2.0 * ay)
        } else if ax >= ay {
            // |x/y| < 2 here, reduce once by hand
            ax - ay
        } else {
            ax
        };
        // a in [0, 2|y|): peel one |y| to get the quotient's low bit
        let (r, qbit) = if a > ay { (a - ay, true) } else { (a, false) };
        // r in [0, |y|]: round to nearest, ties to even quotient.
        // 2*r is exact (doubling), r - ay is exact (Sterbenz: r <= ay).
        let rr = if 2.0 * r > ay || (2.0 * r == ay && qbit) {
            r - ay
        } else {
            r
        };
        if rr == 0.0 {
            return if x.is_sign_negative() { -0.0 } else { 0.0 };
        }
        if x.is_sign_negative() {
            -rr
        } else {
            rr
        }
    }

    fn host_remf(x: f32, y: f32) -> f32 {
        if x.is_nan() || y.is_nan() || x.is_infinite() || y == 0.0 {
            return f32::NAN;
        }
        if y.is_infinite() || x == 0.0 {
            return x;
        }
        let ax = x.abs();
        let ay = y.abs();
        let a = if ay <= f32::MAX / 2.0 {
            ax % (2.0 * ay)
        } else if ax >= ay {
            ax - ay
        } else {
            ax
        };
        let (r, qbit) = if a > ay { (a - ay, true) } else { (a, false) };
        let rr = if 2.0 * r > ay || (2.0 * r == ay && qbit) {
            r - ay
        } else {
            r
        };
        if rr == 0.0 {
            return if x.is_sign_negative() { -0.0 } else { 0.0 };
        }
        if x.is_sign_negative() {
            -rr
        } else {
            rr
        }
    }

    #[test]
    fn differential_remainder() {
        check2("remainder", super::remainder, host_rem, 0, 50_000);
        check2f("remainderf", super::remainderf, host_remf, 0, 50_000);
    }

    #[test]
    fn remquo_quotient_bits() {
        // Exactly constructed cases: x = q*y exact => rem 0, quo == q.
        let ys = [1.0f64, 0.5, 3.0, 1.75, 1e-300, 1e300, 0.1];
        for &y in &ys {
            for q in -1000i32..=1000 {
                let x = y * q as f64;
                // exact-product check via fma: y*q - x == 0 with one rounding
                if y.mul_add(q as f64, -x) != 0.0 || !x.is_finite() {
                    continue; // not exact, skip
                }
                let (r, quo) = super::remquo(x, y);
                assert_eq!(quo, q, "remquo({x:e}, {y:e}) quo");
                assert_eq!(r, 0.0, "remquo({x:e}, {y:e}) rem");
                if x != 0.0 {
                    assert_eq!(
                        r.is_sign_negative(),
                        x.is_sign_negative(),
                        "remquo({x:e}, {y:e}) rem zero sign"
                    );
                }
            }
        }
        // quo sign and remainder agreement on random inputs
        let mut rng = crate::testing::XorShift64(99);
        for _ in 0..50_000 {
            let x = rng.next_f64_bits();
            let y = rng.next_f64_bits();
            let (r, quo) = super::remquo(x, y);
            let want = host_rem(x, y);
            assert!(
                (r.is_nan() && want.is_nan()) || r.to_bits() == want.to_bits(),
                "remquo rem({x:e},{y:e}): got {r:e}, want {want:e}"
            );
            if r.is_nan() {
                continue;
            }
            // remainder of the quotient sign rule
            if quo != 0 {
                assert_eq!(
                    quo < 0,
                    x.is_sign_negative() != y.is_sign_negative(),
                    "remquo quo sign ({x:e},{y:e})"
                );
            }
        }
        // float spot checks
        for q in -100i32..=100 {
            let y = 0.625f32;
            let x = y * q as f32;
            let (r, quo) = super::remquof(x, y);
            assert_eq!(quo, q, "remquof({x:e},{y:e})");
            assert_eq!(r, 0.0);
        }
    }
}
