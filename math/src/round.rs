//! round/roundf: port of musl src/math/round.c, roundf.c.

use crate::support::{force_eval, force_evalf};

const TOINT: f64 = 1.0 / f64::EPSILON; // 0x1p52
const TOINTF: f32 = 1.0 / f32::EPSILON; // 0x1p23f

/// round(3): round half away from zero.
pub fn round(mut x: f64) -> f64 {
    let u = x.to_bits();
    let e = (u >> 52 & 0x7ff) as i32;

    if e >= 0x3ff + 52 {
        return x;
    }
    if u >> 63 != 0 {
        x = -x;
    }
    if e < 0x3ff - 1 {
        // raise inexact if x!=0
        force_eval(x + TOINT);
        return 0.0 * f64::from_bits(u);
    }
    let mut y = x + TOINT - TOINT - x;
    if y > 0.5 {
        y = y + x - 1.0;
    } else if y <= -0.5 {
        y = y + x + 1.0;
    } else {
        y += x;
    }
    if u >> 63 != 0 {
        -y
    } else {
        y
    }
}

/// roundf(3).
pub fn roundf(mut x: f32) -> f32 {
    let u = x.to_bits();
    let e = (u >> 23 & 0xff) as i32;

    if e >= 0x7f + 23 {
        return x;
    }
    if u >> 31 != 0 {
        x = -x;
    }
    if e < 0x7f - 1 {
        force_evalf(x + TOINTF);
        return 0.0 * f32::from_bits(u);
    }
    let mut y = x + TOINTF - TOINTF - x;
    if y > 0.5 {
        y = y + x - 1.0;
    } else if y <= -0.5 {
        y = y + x + 1.0;
    } else {
        y += x;
    }
    if u >> 31 != 0 {
        -y
    } else {
        y
    }
}

#[cfg(test)]
mod tests {
    use crate::testing::{check1, check1f};

    #[test]
    fn differential() {
        check1("round", super::round, f64::round, 0, 50_000);
        check1f("roundf", super::roundf, f32::round, 0, 50_000);
    }
}
