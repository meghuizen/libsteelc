//! nextafter/nextafterf: port of musl src/math/nextafter.c,
//! nextafterf.c.

use crate::support::{force_eval, force_evalf};

/// nextafter(3).
pub fn nextafter(x: f64, y: f64) -> f64 {
    let mut ux = x.to_bits();
    let uy = y.to_bits();

    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if ux == uy {
        return y;
    }
    let ax = ux & (u64::MAX / 2);
    let ay = uy & (u64::MAX / 2);
    if ax == 0 {
        if ay == 0 {
            return y;
        }
        ux = (uy & (1u64 << 63)) | 1;
    } else if ax > ay || ((ux ^ uy) & (1u64 << 63)) != 0 {
        ux = ux.wrapping_sub(1);
    } else {
        ux = ux.wrapping_add(1);
    }
    let e = (ux >> 52 & 0x7ff) as i32;
    let r = f64::from_bits(ux);
    // raise overflow if ux.f is infinite and x is finite
    if e == 0x7ff {
        force_eval(x + x);
    }
    // raise underflow if ux.f is subnormal or zero
    if e == 0 {
        force_eval(x * x + r * r);
    }
    r
}

/// nextafterf(3).
pub fn nextafterf(x: f32, y: f32) -> f32 {
    let mut ux = x.to_bits();
    let uy = y.to_bits();

    if x.is_nan() || y.is_nan() {
        return x + y;
    }
    if ux == uy {
        return y;
    }
    let ax = ux & 0x7fff_ffff;
    let ay = uy & 0x7fff_ffff;
    if ax == 0 {
        if ay == 0 {
            return y;
        }
        ux = (uy & 0x8000_0000) | 1;
    } else if ax > ay || ((ux ^ uy) & 0x8000_0000) != 0 {
        ux = ux.wrapping_sub(1);
    } else {
        ux = ux.wrapping_add(1);
    }
    let e = ux & 0x7f80_0000;
    let r = f32::from_bits(ux);
    if e == 0x7f80_0000 {
        force_evalf(x + x);
    }
    if e == 0 {
        force_evalf(x * x + r * r);
    }
    r
}

#[cfg(test)]
mod tests {
    use crate::testing::{check2, check2f};

    // Independent oracle over the monotone bit ordering.
    fn host(x: f64, y: f64) -> f64 {
        if x.is_nan() || y.is_nan() {
            return f64::NAN;
        }
        if x == y {
            return y; // includes +-0 pairs: returns y
        }
        if x == 0.0 {
            return f64::from_bits((y.to_bits() & (1 << 63)) | 1);
        }
        let b = x.to_bits();
        let toward_bigger_mag = (y > x) == (x > 0.0);
        f64::from_bits(if toward_bigger_mag { b + 1 } else { b - 1 })
    }

    fn hostf(x: f32, y: f32) -> f32 {
        if x.is_nan() || y.is_nan() {
            return f32::NAN;
        }
        if x == y {
            return y;
        }
        if x == 0.0 {
            return f32::from_bits((y.to_bits() & (1 << 31)) | 1);
        }
        let b = x.to_bits();
        let toward_bigger_mag = (y > x) == (x > 0.0);
        f32::from_bits(if toward_bigger_mag { b + 1 } else { b - 1 })
    }

    #[test]
    fn differential() {
        check2("nextafter", super::nextafter, host, 0, 50_000);
        check2f("nextafterf", super::nextafterf, hostf, 0, 50_000);
    }
}
