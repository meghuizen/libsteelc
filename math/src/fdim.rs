//! fdim/fdimf: port of musl src/math/fdim.c, fdimf.c.

/// fdim(3): positive difference, NaN-propagating.
pub fn fdim(x: f64, y: f64) -> f64 {
    if x.is_nan() {
        return x;
    }
    if y.is_nan() {
        return y;
    }
    if x > y {
        x - y
    } else {
        0.0
    }
}

/// fdimf(3).
pub fn fdimf(x: f32, y: f32) -> f32 {
    if x.is_nan() {
        return x;
    }
    if y.is_nan() {
        return y;
    }
    if x > y {
        x - y
    } else {
        0.0
    }
}

#[cfg(test)]
mod tests {
    use crate::testing::{check2, check2f};

    #[test]
    fn differential() {
        // Host oracle: C fdim semantics expressed over std primitives.
        let host = |x: f64, y: f64| {
            if x.is_nan() {
                x
            } else if y.is_nan() {
                y
            } else if x > y {
                x - y
            } else {
                0.0
            }
        };
        let hostf = |x: f32, y: f32| {
            if x.is_nan() {
                x
            } else if y.is_nan() {
                y
            } else if x > y {
                x - y
            } else {
                0.0
            }
        };
        check2("fdim", super::fdim, host, 0, 20_000);
        check2f("fdimf", super::fdimf, hostf, 0, 20_000);
    }
}
