//! arc4random/getentropy/getrandom exports. Engine: rt::random (vDSO
//! getrandom with per-thread opaque state; per-thread ChaCha20
//! fast-key-erasure buffer for small reads; getrandom(2) fallback —
//! SECURITY.md, "Randomness"). arc4random is a post-musl-1.2.5
//! extension (glibc 2.36+/BSD surface); the rest is musl-exact.

use crate::errno::err;
use core::ffi::c_void;

/// arc4random(3): 32 uniform random bits, cryptographic, never fails.
#[no_mangle]
pub extern "C" fn steelc_arc4random() -> u32 {
    steelc_rt::random::fast_random_u32()
}

/// arc4random_buf(3).
///
/// # Safety
/// `buf` valid for `n` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_arc4random_buf(buf: *mut c_void, n: usize) {
    if n == 0 {
        return;
    }
    // SAFETY: caller contract.
    let b = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), n) };
    steelc_rt::random::fast_random_bytes(b);
}

/// arc4random_uniform(3): bias-free draw from [0, upper_bound).
#[no_mangle]
pub extern "C" fn steelc_arc4random_uniform(upper_bound: u32) -> u32 {
    steelc_rt::random::uniform_u32(upper_bound)
}

/// getentropy(3): at most 256 bytes, else EIO (POSIX/musl).
///
/// # Safety
/// `buf` valid for `len` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_getentropy(buf: *mut c_void, len: usize) -> i32 {
    if len > 256 {
        steelc_rt::errno::set(err::EIO);
        return -1;
    }
    if len == 0 {
        return 0;
    }
    // SAFETY: caller contract.
    let b = unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), len) };
    steelc_rt::random::getrandom_fill(b);
    0
}

/// getrandom(2) wrapper: GRND flags forwarded; flag-less requests take
/// the vDSO fast path. Returns bytes written (may be short, as the
/// syscall) or -1 with errno.
///
/// # Safety
/// `buf` valid for `buflen` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_getrandom(buf: *mut c_void, buflen: usize, flags: u32) -> isize {
    let b = if buflen == 0 {
        &mut [][..]
    } else {
        // SAFETY: caller contract.
        unsafe { core::slice::from_raw_parts_mut(buf.cast::<u8>(), buflen) }
    };
    let r = steelc_rt::random::getrandom(b, flags);
    if r < 0 {
        steelc_rt::errno::set(-r as i32);
        return -1;
    }
    r
}
