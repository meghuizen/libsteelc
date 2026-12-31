//! copysign/copysignf: port of musl src/math/copysign.c, copysignf.c.

/// copysign(3): |x| with the sign of y.
pub fn copysign(x: f64, y: f64) -> f64 {
    f64::from_bits((x.to_bits() & (u64::MAX / 2)) | (y.to_bits() & (1u64 << 63)))
}

/// copysignf(3).
pub fn copysignf(x: f32, y: f32) -> f32 {
    f32::from_bits((x.to_bits() & 0x7fff_ffff) | (y.to_bits() & 0x8000_0000))
}

#[cfg(test)]
mod tests {
    use crate::testing::{check2, check2f};

    #[test]
    fn differential() {
        check2("copysign", super::copysign, f64::copysign, 0, 20_000);
        check2f("copysignf", super::copysignf, f32::copysign, 0, 20_000);
    }
}
