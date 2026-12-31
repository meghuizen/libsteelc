//! trunc/truncf: port of musl src/math/trunc.c, truncf.c.

use crate::support::{force_eval, force_evalf};

/// trunc(3).
pub fn trunc(x: f64) -> f64 {
    let mut u = x.to_bits();
    let mut e = (u >> 52 & 0x7ff) as i32 - 0x3ff + 12;

    if e >= 52 + 12 {
        return x;
    }
    if e < 12 {
        e = 1;
    }
    let m = u64::MAX >> e;
    if u & m == 0 {
        return x;
    }
    force_eval(x + f64::from_bits((0x3ff + 120) << 52)); // x + 0x1p120
    u &= !m;
    f64::from_bits(u)
}

/// truncf(3).
pub fn truncf(x: f32) -> f32 {
    let mut u = x.to_bits();
    let mut e = (u >> 23 & 0xff) as i32 - 0x7f + 9;

    if e >= 23 + 9 {
        return x;
    }
    if e < 9 {
        e = 1;
    }
    let m = u32::MAX >> e;
    if u & m == 0 {
        return x;
    }
    force_evalf(x + f32::from_bits((0x7f + 120) << 23)); // x + 0x1p120f
    u &= !m;
    f32::from_bits(u)
}

#[cfg(test)]
mod tests {
    use crate::testing::{check1, check1f};

    #[test]
    fn differential() {
        check1("trunc", super::trunc, f64::trunc, 0, 50_000);
        check1f("truncf", super::truncf, f32::trunc, 0, 50_000);
    }
}
