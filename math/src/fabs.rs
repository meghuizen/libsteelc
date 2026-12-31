//! fabs/fabsf: port of musl src/math/fabs.c, fabsf.c.

/// fabs(3): |x| by clearing the sign bit.
pub fn fabs(x: f64) -> f64 {
    f64::from_bits(x.to_bits() & (u64::MAX / 2))
}

/// fabsf(3).
pub fn fabsf(x: f32) -> f32 {
    f32::from_bits(x.to_bits() & 0x7fff_ffff)
}

#[cfg(test)]
mod tests {
    use crate::testing::{check1, check1f};

    #[test]
    fn differential() {
        check1("fabs", super::fabs, f64::abs, 0, 20_000);
        check1f("fabsf", super::fabsf, f32::abs, 0, 20_000);
    }
}
