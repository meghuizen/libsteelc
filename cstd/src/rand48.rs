//! The drand48 family: musl's exact generators (src/prng/*rand48*.c,
//! MIT), same state model — a global 7-short `__seed48` (3 state shorts,
//! 3 multiplier shorts, 1 addend short) that lcong48 can replace whole.
//! Deterministic and seedable; NOT cryptographic (that is getrandom's
//! job, SECURITY.md). A spinlock keeps concurrent callers memory-safe;
//! interleaving under races is unspecified, as in every libc.

use core::sync::atomic::{AtomicU32, Ordering};

static LOCK: AtomicU32 = AtomicU32::new(0);

struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(0, Ordering::Release);
    }
}
fn lock() -> Guard {
    while LOCK
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    Guard
}

/// musl: `unsigned short __seed48[7] = { 0,0,0, 0xe66d,0xdeec,0x5, 0xb }`
/// — x_i, then the multiplier a (0x5deece66d) and addend c (0xb).
static mut SEED48: [u16; 7] = [0, 0, 0, 0xe66d, 0xdeec, 0x5, 0xb];

/// seed48's returned previous-state buffer (musl: `static p[3]`).
static mut PREV: [u16; 3] = [0; 3];

/// musl `__rand48_step`: x = a*x + c mod 2^48 over the 3-short state.
fn step(xi: &mut [u16; 3], lc: &[u16; 4]) -> u64 {
    let x = xi[0] as u64 | (xi[1] as u64) << 16 | (xi[2] as u64) << 32;
    let a = lc[0] as u64 | (lc[1] as u64) << 16 | (lc[2] as u64) << 32;
    let x = a.wrapping_mul(x).wrapping_add(lc[3] as u64);
    xi[0] = x as u16;
    xi[1] = (x >> 16) as u16;
    xi[2] = (x >> 32) as u16;
    x & 0xffff_ffff_ffff
}

/// Step caller-provided state with the global multiplier/addend.
fn step_with_global_lc(xi: &mut [u16; 3]) -> u64 {
    let _g = lock();
    // SAFETY: lock held; SEED48[3..7] is the multiplier/addend.
    let lc = unsafe {
        let s = (&raw const SEED48).cast::<u16>();
        [*s.add(3), *s.add(4), *s.add(5), *s.add(6)]
    };
    step(xi, &lc)
}

/// Step the global state.
fn step_global() -> u64 {
    let _g = lock();
    // SAFETY: lock held.
    unsafe {
        let s = (&raw mut SEED48).cast::<u16>();
        let mut xi = [*s, *s.add(1), *s.add(2)];
        let lc = [*s.add(3), *s.add(4), *s.add(5), *s.add(6)];
        let r = step(&mut xi, &lc);
        *s = xi[0];
        *s.add(1) = xi[1];
        *s.add(2) = xi[2];
        r
    }
}

/// 48-bit step to a double in [0, 1) (musl: 1.0-mantissa trick).
fn to_unit(x: u64) -> f64 {
    f64::from_bits(0x3ff0_0000_0000_0000 | (x << 4)) - 1.0
}

/// erand48(3).
pub fn erand48(xi: &mut [u16; 3]) -> f64 {
    to_unit(step_with_global_lc(xi))
}

/// drand48(3).
pub fn drand48() -> f64 {
    to_unit(step_global())
}

/// nrand48(3): uniform over [0, 2^31).
pub fn nrand48(xi: &mut [u16; 3]) -> i64 {
    (step_with_global_lc(xi) >> 17) as i64
}

/// lrand48(3).
pub fn lrand48() -> i64 {
    (step_global() >> 17) as i64
}

/// jrand48(3): signed 32-bit range.
pub fn jrand48(xi: &mut [u16; 3]) -> i64 {
    (step_with_global_lc(xi) >> 16) as i32 as i64
}

/// mrand48(3).
pub fn mrand48() -> i64 {
    (step_global() >> 16) as i32 as i64
}

/// seed48(3): swap in a new 3-short state, return the previous one
/// (pointer into a static buffer, musl's contract).
pub fn seed48(s: &[u16; 3]) -> *mut u16 {
    let _g = lock();
    // SAFETY: lock held; PREV is only written here.
    unsafe {
        let g = (&raw mut SEED48).cast::<u16>();
        let p = (&raw mut PREV).cast::<u16>();
        for (i, &v) in s.iter().enumerate() {
            *p.add(i) = *g.add(i);
            *g.add(i) = v;
        }
        p
    }
}

/// srand48(3): seed48({0x330e, lo16(seed), hi16(seed)}), musl-exact.
pub fn srand48(seed: i64) {
    let s = seed as u32;
    seed48(&[0x330e, s as u16, (s >> 16) as u16]);
}

/// lcong48(3): replace state, multiplier and addend in one call.
pub fn lcong48(p: &[u16; 7]) {
    let _g = lock();
    // SAFETY: lock held.
    unsafe {
        let g = (&raw mut SEED48).cast::<u16>();
        for (i, &v) in p.iter().enumerate() {
            *g.add(i) = v;
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn posix_sequence() {
        // POSIX pins the LCG exactly; these values hold on any conforming
        // libc: x0 = (1 << 16) | 0x330e after srand48(1).
        srand48(1);
        let x0 = 0x0001_330eu64;
        let a = 0x5_deec_e66du64;
        let x1 = a.wrapping_mul(x0).wrapping_add(0xb) & 0xffff_ffff_ffff;
        assert_eq!(lrand48(), (x1 >> 17) as i64);
        let x2 = a.wrapping_mul(x1).wrapping_add(0xb) & 0xffff_ffff_ffff;
        assert_eq!(mrand48(), (x2 >> 16) as i32 as i64);
        let x3 = a.wrapping_mul(x2).wrapping_add(0xb) & 0xffff_ffff_ffff;
        let d = drand48();
        assert_eq!(
            d.to_bits(),
            (f64::from_bits(0x3ff0_0000_0000_0000 | (x3 << 4)) - 1.0).to_bits()
        );
        assert!((0.0..1.0).contains(&d));

        // erand48/nrand48 drive caller state with the global multiplier.
        let mut xi = [0x330e, 1, 0];
        assert_eq!(nrand48(&mut xi), (x1 >> 17) as i64);

        // seed48 returns the previous state and installs the new one.
        srand48(7);
        let prev = seed48(&[1, 2, 3]);
        // SAFETY: seed48 returns its static 3-short buffer.
        let prev = unsafe { core::slice::from_raw_parts(prev, 3) };
        assert_eq!(prev[0], 0x330e);
        assert_eq!(prev[1], 7);

        // lcong48 replaces multiplier/addend too: with a = 0, c = 5 every
        // step yields 5.
        lcong48(&[0, 0, 0, 0, 0, 0, 5]);
        assert_eq!(lrand48(), 5 >> 17);
        assert_eq!(mrand48(), 5 >> 16);
        // Restore defaults for other tests.
        lcong48(&[0, 0, 0, 0xe66d, 0xdeec, 0x5, 0xb]);
    }
}
