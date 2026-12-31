//! fmin/fmax (+f): port of musl src/math/fmin.c, fmax.c, fminf.c,
//! fmaxf.c — IEEE 754 minNum/maxNum: a quiet NaN loses, signed zeros
//! ordered (C99 Annex F.9.9.2).

/// fmax(3).
pub fn fmax(x: f64, y: f64) -> f64 {
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    // handle signed zeros, see C99 Annex F.9.9.2
    if x.is_sign_negative() != y.is_sign_negative() {
        return if x.is_sign_negative() { y } else { x };
    }
    if x < y {
        y
    } else {
        x
    }
}

/// fmaxf(3).
pub fn fmaxf(x: f32, y: f32) -> f32 {
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    if x.is_sign_negative() != y.is_sign_negative() {
        return if x.is_sign_negative() { y } else { x };
    }
    if x < y {
        y
    } else {
        x
    }
}

/// fmin(3).
pub fn fmin(x: f64, y: f64) -> f64 {
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    if x.is_sign_negative() != y.is_sign_negative() {
        return if x.is_sign_negative() { x } else { y };
    }
    if x < y {
        x
    } else {
        y
    }
}

/// fminf(3).
pub fn fminf(x: f32, y: f32) -> f32 {
    if x.is_nan() {
        return y;
    }
    if y.is_nan() {
        return x;
    }
    if x.is_sign_negative() != y.is_sign_negative() {
        return if x.is_sign_negative() { x } else { y };
    }
    if x < y {
        x
    } else {
        y
    }
}

#[cfg(test)]
mod tests {
    use crate::testing::{check2, check2f};

    // Rust's f64::min/max are IEEE minNum/maxNum except they do not
    // order signed zeros; spell out the C semantics as the oracle.
    fn host_max(x: f64, y: f64) -> f64 {
        if x.is_nan() {
            y
        } else if y.is_nan() {
            x
        } else if x.is_sign_negative() != y.is_sign_negative() {
            if x.is_sign_negative() {
                y
            } else {
                x
            }
        } else if x < y {
            y
        } else {
            x
        }
    }

    fn host_min(x: f64, y: f64) -> f64 {
        if x.is_nan() {
            y
        } else if y.is_nan() {
            x
        } else if x.is_sign_negative() != y.is_sign_negative() {
            if x.is_sign_negative() {
                x
            } else {
                y
            }
        } else if x < y {
            x
        } else {
            y
        }
    }

    #[test]
    fn differential() {
        check2("fmax", super::fmax, host_max, 0, 20_000);
        check2("fmin", super::fmin, host_min, 0, 20_000);
        check2f(
            "fmaxf",
            super::fmaxf,
            |x, y| host_max(x as f64, y as f64) as f32,
            0,
            20_000,
        );
        check2f(
            "fminf",
            super::fminf,
            |x, y| host_min(x as f64, y as f64) as f32,
            0,
            20_000,
        );
    }

    #[test]
    fn against_std_where_agreeing() {
        // On non-zero, non-NaN inputs std's min/max must agree.
        check2(
            "fmax/std",
            |x, y| super::fmax(x.abs() + 1.0, y.abs() + 1.0),
            |x, y| f64::max(x.abs() + 1.0, y.abs() + 1.0),
            0,
            10_000,
        );
    }
}
