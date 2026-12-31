//! rint/rintf + nearbyint/nearbyintf: port of musl src/math/rint.c,
//! rintf.c, nearbyint.c, nearbyintf.c.
//!
//! nearbyint is rint without the inexact exception; musl suppresses
//! the flag through fenv. We have no fenv yet (TODO phase 2:
//! save/clear FE_INEXACT around the rint like musl), which matches
//! musl's own build on archs without FE_INEXACT.

const TOINT: f64 = 1.0 / f64::EPSILON; // 0x1p52
const TOINTF: f32 = 1.0 / f32::EPSILON; // 0x1p23f

/// rint(3): round to integer in the current rounding mode.
pub fn rint(x: f64) -> f64 {
    let u = x.to_bits();
    let e = (u >> 52 & 0x7ff) as i32;
    let s = u >> 63 != 0;

    if e >= 0x3ff + 52 {
        return x;
    }
    let y = if s {
        x - TOINT + TOINT
    } else {
        x + TOINT - TOINT
    };
    if y == 0.0 {
        return if s { -0.0 } else { 0.0 };
    }
    y
}

/// rintf(3).
pub fn rintf(x: f32) -> f32 {
    let u = x.to_bits();
    let e = (u >> 23 & 0xff) as i32;
    let s = u >> 31 != 0;

    if e >= 0x7f + 23 {
        return x;
    }
    let y = if s {
        x - TOINTF + TOINTF
    } else {
        x + TOINTF - TOINTF
    };
    if y == 0.0 {
        return if s { -0.0 } else { 0.0 };
    }
    y
}

/// nearbyint(3).
pub fn nearbyint(x: f64) -> f64 {
    rint(x)
}

/// nearbyintf(3).
pub fn nearbyintf(x: f32) -> f32 {
    rintf(x)
}

#[cfg(test)]
mod tests {
    use crate::testing::{check1, check1f};

    #[test]
    fn differential() {
        // Default rounding mode: rint == round-ties-to-even.
        check1("rint", super::rint, f64::round_ties_even, 0, 50_000);
        check1f("rintf", super::rintf, f32::round_ties_even, 0, 50_000);
        check1(
            "nearbyint",
            super::nearbyint,
            f64::round_ties_even,
            0,
            20_000,
        );
        check1f(
            "nearbyintf",
            super::nearbyintf,
            f32::round_ties_even,
            0,
            20_000,
        );
    }
}
