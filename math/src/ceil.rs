//! ceil/ceilf: port of musl src/math/ceil.c, ceilf.c.

use crate::support::{force_eval, force_evalf};

const TOINT: f64 = 1.0 / f64::EPSILON; // 0x1p52

/// ceil(3).
pub fn ceil(x: f64) -> f64 {
    let u = x.to_bits();
    let e = (u >> 52 & 0x7ff) as i32;

    if e >= 0x3ff + 52 || x == 0.0 {
        return x;
    }
    // y = int(x) - x, where int(x) is an integer neighbor of x
    let y = if u >> 63 != 0 {
        x - TOINT + TOINT - x
    } else {
        x + TOINT - TOINT - x
    };
    // special case because of non-nearest rounding modes
    #[allow(clippy::int_plus_one)] // keep musl's exact spelling (e <= 0x3ff-1)
    if e <= 0x3ff - 1 {
        force_eval(y);
        return if u >> 63 != 0 { -0.0 } else { 1.0 };
    }
    if y < 0.0 {
        x + y + 1.0
    } else {
        x + y
    }
}

/// ceilf(3).
pub fn ceilf(x: f32) -> f32 {
    let mut u = x.to_bits();
    let e = (u >> 23 & 0xff) as i32 - 0x7f;

    if e >= 23 {
        return x;
    }
    if e >= 0 {
        let m: u32 = 0x007f_ffff >> e;
        if u & m == 0 {
            return x;
        }
        force_evalf(x + f32::from_bits((0x7f + 120) << 23)); // x + 0x1p120f
        if u >> 31 == 0 {
            u = u.wrapping_add(m);
        }
        u &= !m;
        f32::from_bits(u)
    } else {
        force_evalf(x + f32::from_bits((0x7f + 120) << 23));
        if u >> 31 != 0 {
            -0.0
        } else if u << 1 != 0 {
            1.0
        } else {
            x // +0.0
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::testing::{check1, check1f};

    #[test]
    fn differential() {
        check1("ceil", super::ceil, f64::ceil, 0, 50_000);
        check1f("ceilf", super::ceilf, f32::ceil, 0, 50_000);
    }
}
