//! stdlib string-to-number family (musl ABI, `steelc_` prefix).
//!
//! strtod/strtof are CORRECTLY ROUNDED for every input (exact big-int
//! halfway comparisons, see stdio/src/strto.rs) — including subnormals,
//! the overflow boundary and hex floats; strtof rounds once, on the f32
//! grid. errno: ERANGE on over/underflow, EINVAL on a bad base, through
//! rt::errno's TCB cell (host-libc threads use the safe fallback cell;
//! see rt/src/errno.rs).

use crate::errno::err::{EINVAL, ERANGE};
use steelc_rt::errno;
use steelc_stdio::strto;

unsafe fn with_cstr<R>(s: *const u8, f: impl FnOnce(&[u8]) -> (R, usize)) -> (R, usize) {
    // SAFETY: caller contract — NUL-terminated.
    let len = unsafe { crate::string::steelc_strlen(s) };
    // SAFETY: as above.
    f(unsafe { core::slice::from_raw_parts(s, len) })
}

unsafe fn set_end(s: *const u8, endptr: *mut *mut u8, consumed: usize) {
    if !endptr.is_null() {
        // SAFETY: caller contract.
        unsafe { *endptr = s.cast_mut().add(consumed) };
    }
}

/// # Safety
/// C contract of strtod.
#[no_mangle]
pub unsafe extern "C" fn steelc_strtod(s: *const u8, endptr: *mut *mut u8) -> f64 {
    // SAFETY: caller contract.
    let ((v, er), used) = unsafe {
        with_cstr(s, |b| {
            let r = strto::strtod(b);
            ((r.value, r.erange), r.len)
        })
    };
    // SAFETY: caller contract.
    unsafe { set_end(s, endptr, used) };
    if used == 0 {
        return 0.0;
    }
    if er {
        errno::set(ERANGE);
    }
    v
}

/// # Safety
/// C contract of strtof.
#[no_mangle]
pub unsafe extern "C" fn steelc_strtof(s: *const u8, endptr: *mut *mut u8) -> f32 {
    // SAFETY: caller contract.
    let ((v, er), used) = unsafe {
        with_cstr(s, |b| {
            let r = strto::strtof(b);
            ((r.value, r.erange), r.len)
        })
    };
    // SAFETY: caller contract.
    unsafe { set_end(s, endptr, used) };
    if used == 0 {
        return 0.0;
    }
    if er {
        errno::set(ERANGE);
    }
    v as f32
}

/// # Safety
/// C contract of atof.
#[no_mangle]
pub unsafe extern "C" fn steelc_atof(s: *const u8) -> f64 {
    // SAFETY: caller contract.
    unsafe { steelc_strtod(s, core::ptr::null_mut()) }
}

fn clamp_signed(v: u64, neg: bool, overflow: bool) -> i64 {
    if overflow || (!neg && v > i64::MAX as u64) || (neg && v > 1 << 63) {
        errno::set(ERANGE);
        if neg {
            i64::MIN
        } else {
            i64::MAX
        }
    } else if neg {
        (v as i64).wrapping_neg()
    } else {
        v as i64
    }
}

fn clamp_unsigned(v: u64, neg: bool, overflow: bool) -> u64 {
    if overflow {
        errno::set(ERANGE);
        u64::MAX
    } else if neg {
        v.wrapping_neg() // C: unsigned conversion of the negated value
    } else {
        v
    }
}

fn base_ok(base: i32) -> bool {
    if base == 0 || (2..=36).contains(&base) {
        true
    } else {
        errno::set(EINVAL);
        false
    }
}

/// # Safety
/// C contract of strtol (long == i64 on all steelc targets).
#[no_mangle]
pub unsafe extern "C" fn steelc_strtol(s: *const u8, endptr: *mut *mut u8, base: i32) -> i64 {
    if !base_ok(base) {
        // SAFETY: caller contract.
        unsafe { set_end(s, endptr, 0) };
        return 0;
    }
    // SAFETY: caller contract.
    let ((v, neg, used, ovf), _) =
        unsafe { with_cstr(s, |b| (strto::strtoint(b, base as u32), 0)) };
    // SAFETY: caller contract.
    unsafe { set_end(s, endptr, used) };
    clamp_signed(v, neg, ovf)
}

/// # Safety
/// C contract of strtoll.
#[no_mangle]
pub unsafe extern "C" fn steelc_strtoll(s: *const u8, endptr: *mut *mut u8, base: i32) -> i64 {
    // SAFETY: caller contract.
    unsafe { steelc_strtol(s, endptr, base) }
}

/// # Safety
/// C contract of strtoul.
#[no_mangle]
pub unsafe extern "C" fn steelc_strtoul(s: *const u8, endptr: *mut *mut u8, base: i32) -> u64 {
    if !base_ok(base) {
        // SAFETY: caller contract.
        unsafe { set_end(s, endptr, 0) };
        return 0;
    }
    // SAFETY: caller contract.
    let ((v, neg, used, ovf), _) =
        unsafe { with_cstr(s, |b| (strto::strtoint(b, base as u32), 0)) };
    // SAFETY: caller contract.
    unsafe { set_end(s, endptr, used) };
    clamp_unsigned(v, neg, ovf)
}

/// # Safety
/// C contract of strtoull.
#[no_mangle]
pub unsafe extern "C" fn steelc_strtoull(s: *const u8, endptr: *mut *mut u8, base: i32) -> u64 {
    // SAFETY: caller contract.
    unsafe { steelc_strtoul(s, endptr, base) }
}

/// # Safety
/// C contract of atoi.
#[no_mangle]
pub unsafe extern "C" fn steelc_atoi(s: *const u8) -> i32 {
    // SAFETY: caller contract.
    unsafe { steelc_strtol(s, core::ptr::null_mut(), 10) as i32 }
}

/// # Safety
/// C contract of atol.
#[no_mangle]
pub unsafe extern "C" fn steelc_atol(s: *const u8) -> i64 {
    // SAFETY: caller contract.
    unsafe { steelc_strtol(s, core::ptr::null_mut(), 10) }
}

/// # Safety
/// C contract of atoll.
#[no_mangle]
pub unsafe extern "C" fn steelc_atoll(s: *const u8) -> i64 {
    // SAFETY: caller contract.
    unsafe { steelc_strtol(s, core::ptr::null_mut(), 10) }
}
