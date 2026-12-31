//! rand/srand/rand_r: musl's exact generators (src/prng, MIT). Not
//! cryptographic — that is getrandom's job and SECURITY.md says so.

use core::sync::atomic::{AtomicU64, Ordering};

/// musl: static uint64_t seed; srand stores s-1.
static SEED: AtomicU64 = AtomicU64::new(0u64.wrapping_sub(1));

/// srand(3).
pub fn srand(s: u32) {
    SEED.store((s as u64).wrapping_sub(1), Ordering::Relaxed);
}

/// rand(3): LCG step, top bits (musl). The atomic keeps concurrent
/// callers memory-safe; sequence interleaving under races is unspecified,
/// as in every libc.
pub fn rand() -> i32 {
    let s = SEED
        .load(Ordering::Relaxed)
        .wrapping_mul(6364136223846793005)
        .wrapping_add(1);
    SEED.store(s, Ordering::Relaxed);
    (s >> 33) as i32
}

/// rand_r(3): musl's tempered 32-bit LCG on the caller's seed.
pub fn rand_r(seed: &mut u32) -> i32 {
    fn temper(mut x: u32) -> u32 {
        x ^= x >> 11;
        x ^= (x << 7) & 0x9D2C5680;
        x ^= (x << 15) & 0xEFC60000;
        x ^= x >> 18;
        x
    }
    *seed = seed.wrapping_mul(1103515245).wrapping_add(12345);
    (temper(*seed) / 2) as i32
}

#[cfg(test)]
mod tests {
    #[test]
    fn musl_sequences() {
        // musl: srand(1) => seed = 0; first rand = (1*6364...005+1)>>33.
        super::srand(1);
        let want0 = (6364136223846793005u64.wrapping_mul(0).wrapping_add(1) >> 33) as i32;
        assert_eq!(super::rand(), want0);
        super::srand(42);
        let s1 = 41u64.wrapping_mul(6364136223846793005).wrapping_add(1);
        assert_eq!(super::rand(), (s1 >> 33) as i32);
        assert_eq!(
            super::rand(),
            (s1.wrapping_mul(6364136223846793005).wrapping_add(1) >> 33) as i32
        );

        let mut seed = 7u32;
        let r1 = super::rand_r(&mut seed);
        assert_eq!(seed, 7u32.wrapping_mul(1103515245).wrapping_add(12345));
        assert!(r1 >= 0);
    }
}
