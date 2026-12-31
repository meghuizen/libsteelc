//! fmod/fmodf: port of musl src/math/fmod.c, fmodf.c (bitwise long
//! division; the loop count is bounded by the exponent range, so a
//! hostile input cannot blow it up).

/// fmod(3).
#[allow(clippy::eq_op)] // musl idiom: (x*y)/(x*y) raises invalid and yields NaN
pub fn fmod(x: f64, y: f64) -> f64 {
    let ux = x.to_bits();
    let mut uy = y.to_bits();
    let mut ex = (ux >> 52 & 0x7ff) as i32;
    let mut ey = (uy >> 52 & 0x7ff) as i32;
    let sx = ux >> 63;
    let mut uxi = ux;

    if uy << 1 == 0 || y.is_nan() || ex == 0x7ff {
        return (x * y) / (x * y);
    }
    if uxi << 1 <= uy << 1 {
        if uxi << 1 == uy << 1 {
            return 0.0 * x;
        }
        return x;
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

    // x mod y
    while ex > ey {
        let i = uxi.wrapping_sub(uy);
        if i >> 63 == 0 {
            if i == 0 {
                return 0.0 * x;
            }
            uxi = i;
        }
        uxi <<= 1;
        ex -= 1;
    }
    let i = uxi.wrapping_sub(uy);
    if i >> 63 == 0 {
        if i == 0 {
            return 0.0 * x;
        }
        uxi = i;
    }
    while uxi >> 52 == 0 {
        uxi <<= 1;
        ex -= 1;
    }

    // scale result
    if ex > 0 {
        uxi -= 1u64 << 52;
        uxi |= (ex as u64) << 52;
    } else {
        uxi >>= -ex + 1;
    }
    uxi |= sx << 63;
    f64::from_bits(uxi)
}

/// fmodf(3).
#[allow(clippy::eq_op)] // musl idiom: (x*y)/(x*y) raises invalid and yields NaN
pub fn fmodf(x: f32, y: f32) -> f32 {
    let ux = x.to_bits();
    let mut uy = y.to_bits();
    let mut ex = (ux >> 23 & 0xff) as i32;
    let mut ey = (uy >> 23 & 0xff) as i32;
    let sx = ux & 0x8000_0000;
    let mut uxi = ux;

    if uy << 1 == 0 || y.is_nan() || ex == 0xff {
        return (x * y) / (x * y);
    }
    if uxi << 1 <= uy << 1 {
        if uxi << 1 == uy << 1 {
            return 0.0 * x;
        }
        return x;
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

    // x mod y
    while ex > ey {
        let i = uxi.wrapping_sub(uy);
        if i >> 31 == 0 {
            if i == 0 {
                return 0.0 * x;
            }
            uxi = i;
        }
        uxi <<= 1;
        ex -= 1;
    }
    let i = uxi.wrapping_sub(uy);
    if i >> 31 == 0 {
        if i == 0 {
            return 0.0 * x;
        }
        uxi = i;
    }
    while uxi >> 23 == 0 {
        uxi <<= 1;
        ex -= 1;
    }

    // scale result up
    if ex > 0 {
        uxi -= 1u32 << 23;
        uxi |= (ex as u32) << 23;
    } else {
        uxi >>= -ex + 1;
    }
    uxi |= sx;
    f32::from_bits(uxi)
}

#[cfg(test)]
mod tests {
    use crate::testing::{check2, check2f};

    #[test]
    fn differential() {
        // Rust's % on floats IS the host libm fmod (exact operation,
        // both correctly "rounded": the result is exact).
        check2("fmod", super::fmod, |x, y| x % y, 0, 50_000);
        check2f("fmodf", super::fmodf, |x, y| x % y, 0, 50_000);
    }
}
