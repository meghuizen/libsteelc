//! random/srandom/initstate/setstate: musl's lagged Fibonacci generator
//! (src/prng/random.c, MIT), ported with the same state layout so
//! initstate/setstate buffers behave identically.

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

/// musl's initial state table (word 0 is the packed n/i/j header slot).
static mut INIT: [u32; 32] = [
    0x00000000, 0x5851f42d, 0xc0b18ccf, 0xcbb5f646, 0xc7033129, 0x30705b04, 0x20fd5db4, 0x9a8b7f78,
    0x502959d8, 0xab894868, 0x6c0356a7, 0x88cdb7ff, 0xb477d43f, 0x70a3a52b, 0xa8e4baf1, 0xfd8341fc,
    0x8ae16fd9, 0x742d2f7a, 0x0d1f0796, 0x76035e09, 0x40f7702c, 0x6fa72ca5, 0xaaa84157, 0x58a0df74,
    0xc74a0364, 0xae533cc4, 0x04185faf, 0x6de3b115, 0x0cab8628, 0xf043bfa4, 0x398150e9, 0x37521657,
];

// Generator state (guarded by LOCK): x points one past the header word.
static mut N: usize = 31;
static mut I: usize = 3;
static mut J: usize = 0;
static mut X: *mut u32 = core::ptr::null_mut();

/// # Safety
/// LOCK held.
unsafe fn x() -> *mut u32 {
    // SAFETY: single-threaded under LOCK; lazily points into INIT.
    unsafe {
        if X.is_null() {
            X = (&raw mut INIT).cast::<u32>().add(1);
        }
        X
    }
}

fn lcg31(x: u32) -> u32 {
    x.wrapping_mul(1103515245).wrapping_add(12345) & 0x7fffffff
}
fn lcg64(x: u64) -> u64 {
    x.wrapping_mul(6364136223846793005).wrapping_add(1)
}

/// # Safety
/// LOCK held.
unsafe fn savestate() -> *mut u8 {
    // SAFETY: under LOCK; header word precedes x.
    unsafe {
        let x = x();
        *x.sub(1) = ((N as u32) << 16) | ((I as u32) << 8) | J as u32;
        x.sub(1).cast()
    }
}

/// # Safety
/// LOCK held; `state` is a valid prior state buffer.
unsafe fn loadstate(state: *mut u32) {
    // SAFETY: under LOCK; caller passes a valid buffer.
    unsafe {
        X = state.add(1);
        let h = *state;
        N = (h >> 16) as usize;
        I = ((h >> 8) & 0xff) as usize;
        J = (h & 0xff) as usize;
    }
}

/// # Safety
/// LOCK held.
unsafe fn srandom_locked(seed: u32) {
    // SAFETY: under LOCK.
    unsafe {
        let x = x();
        let mut s = seed as u64;
        if N == 0 {
            *x = s as u32;
            return;
        }
        I = if N == 31 || N == 7 { 3 } else { 1 };
        J = 0;
        for k in 0..N {
            s = lcg64(s);
            *x.add(k) = (s >> 32) as u32;
        }
        *x |= 1;
    }
}

/// srandom(3).
pub fn srandom(seed: u32) {
    let _g = lock();
    // SAFETY: lock held.
    unsafe { srandom_locked(seed) }
}

/// random(3): 31-bit output, musl/BSD sequence.
pub fn random() -> i64 {
    let _g = lock();
    // SAFETY: lock held.
    unsafe {
        let x = x();
        if N == 0 {
            let k = lcg31(*x);
            *x = k;
            return k as i64;
        }
        let v = (*x.add(I)).wrapping_add(*x.add(J));
        *x.add(I) = v;
        let k = v >> 1;
        I += 1;
        if I == N {
            I = 0;
        }
        J += 1;
        if J == N {
            J = 0;
        }
        k as i64
    }
}

/// initstate(3). Returns the previous state buffer, or null for size < 8.
///
/// # Safety
/// `state` is valid for `size` bytes and 4-aligned, and stays alive while
/// in use (C contract).
pub unsafe fn initstate(seed: u32, state: *mut u8, size: usize) -> *mut u8 {
    if size < 8 {
        return core::ptr::null_mut();
    }
    let _g = lock();
    // SAFETY: lock held; caller contract.
    unsafe {
        let old = savestate();
        N = match size {
            0..=31 => 0,
            32..=63 => 7,
            64..=127 => 15,
            128..=255 => 31,
            _ => 63,
        };
        X = state.cast::<u32>().add(1);
        srandom_locked(seed);
        savestate();
        old
    }
}

/// setstate(3). Returns the previous state buffer.
///
/// # Safety
/// `state` came from initstate/setstate (C contract).
pub unsafe fn setstate(state: *mut u8) -> *mut u8 {
    let _g = lock();
    // SAFETY: lock held; caller contract.
    unsafe {
        let old = savestate();
        loadstate(state.cast());
        old
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn sequence_shape() {
        super::srandom(1);
        let a: Vec<i64> = (0..8).map(|_| super::random()).collect();
        assert!(a.iter().all(|&v| (0..=0x7fffffff).contains(&v)));
        super::srandom(1);
        let b: Vec<i64> = (0..8).map(|_| super::random()).collect();
        assert_eq!(a, b, "deterministic for equal seeds");
        super::srandom(2);
        let c: Vec<i64> = (0..8).map(|_| super::random()).collect();
        assert_ne!(a, c);
        // initstate/setstate roundtrip.
        let mut st = [0u8; 128];
        // SAFETY: valid aligned buffer.
        let old = unsafe { super::initstate(7, st.as_mut_ptr(), 128) };
        assert!(!old.is_null());
        let d1 = super::random();
        // SAFETY: old came from initstate.
        unsafe { super::setstate(old) };
        super::srandom(7);
        // SAFETY: st is the state from initstate(7).
        unsafe { super::setstate(st.as_mut_ptr()) };
        super::srandom(7);
        let d2 = super::random();
        assert_eq!(d1, d2);
    }
}
