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

pub(crate) fn clamp_signed(v: u64, neg: bool, overflow: bool) -> i64 {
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

pub(crate) fn clamp_unsigned(v: u64, neg: bool, overflow: bool) -> u64 {
    if overflow {
        errno::set(ERANGE);
        u64::MAX
    } else if neg {
        v.wrapping_neg() // C: unsigned conversion of the negated value
    } else {
        v
    }
}

pub(crate) fn base_ok(base: i32) -> bool {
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

use crate::errno::err;
use core::ffi::{c_char, c_void};

// The C `environ` cell. In take-charge builds the REAL exported symbol
// (cabi/src/take_charge.rs) is the cell; hosted test builds use an
// internal one, initialized via steelc_env_init.
#[cfg(not(feature = "take-charge"))]
static mut HOSTED_ENVIRON: *mut *mut c_char = core::ptr::null_mut();

pub(crate) fn env_cell() -> *mut *mut *mut c_char {
    #[cfg(feature = "take-charge")]
    {
        crate::take_charge::environ_cell()
    }
    #[cfg(not(feature = "take-charge"))]
    {
        &raw mut HOSTED_ENVIRON
    }
}

/// Hosted-test hook: point the environment at an existing envp array.
///
/// # Safety
/// `envp` is a valid NULL-terminated environment array (or NULL).
#[no_mangle]
pub unsafe extern "C" fn steelc_env_init(envp: *mut *mut c_char) {
    // SAFETY: the cell is always valid; caller owns envp's validity.
    unsafe { *env_cell() = envp };
}

/// # Safety
/// C contract of getenv.
#[no_mangle]
pub unsafe extern "C" fn steelc_getenv(name: *const c_char) -> *mut c_char {
    // SAFETY: caller contract; cell is live.
    unsafe { steelc_cstd::env::getenv(env_cell(), name) }
}

/// # Safety
/// C contract of setenv.
#[no_mangle]
pub unsafe extern "C" fn steelc_setenv(
    name: *const c_char,
    value: *const c_char,
    overwrite: i32,
) -> i32 {
    // SAFETY: caller contract; cell is live.
    match unsafe { steelc_cstd::env::setenv(env_cell(), name, value, overwrite != 0) } {
        0 => 0,
        -2 => {
            steelc_rt::errno::set(err::EINVAL);
            -1
        }
        _ => {
            steelc_rt::errno::set(err::ENOMEM);
            -1
        }
    }
}

/// # Safety
/// C contract of putenv.
#[no_mangle]
pub unsafe extern "C" fn steelc_putenv(entry: *mut c_char) -> i32 {
    // SAFETY: caller contract; cell is live.
    match unsafe { steelc_cstd::env::putenv(env_cell(), entry) } {
        0 => 0,
        -2 => {
            steelc_rt::errno::set(err::EINVAL);
            -1
        }
        _ => {
            steelc_rt::errno::set(err::ENOMEM);
            -1
        }
    }
}

/// # Safety
/// C contract of unsetenv.
#[no_mangle]
pub unsafe extern "C" fn steelc_unsetenv(name: *const c_char) -> i32 {
    // SAFETY: caller contract; cell is live.
    match unsafe { steelc_cstd::env::unsetenv(env_cell(), name) } {
        0 => 0,
        _ => {
            steelc_rt::errno::set(err::EINVAL);
            -1
        }
    }
}

/// # Safety
/// C contract of qsort.
#[no_mangle]
pub unsafe extern "C" fn steelc_qsort(
    base: *mut c_void,
    n: usize,
    es: usize,
    cmp: steelc_cstd::qsort::CmpFn,
) {
    // SAFETY: caller contract.
    unsafe { steelc_cstd::qsort::qsort(base, n, es, cmp) }
}

/// # Safety
/// C contract of qsort_r (GNU).
#[no_mangle]
pub unsafe extern "C" fn steelc_qsort_r(
    base: *mut c_void,
    n: usize,
    es: usize,
    cmp: steelc_cstd::qsort::CmpRFn,
    arg: *mut c_void,
) {
    // SAFETY: caller contract.
    unsafe { steelc_cstd::qsort::qsort_r(base, n, es, cmp, arg) }
}

/// # Safety
/// C contract of bsearch.
#[no_mangle]
pub unsafe extern "C" fn steelc_bsearch(
    key: *const c_void,
    base: *const c_void,
    n: usize,
    es: usize,
    cmp: steelc_cstd::qsort::CmpFn,
) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { steelc_cstd::qsort::bsearch(key, base, n, es, cmp) }
}

/// rand(3).
#[no_mangle]
pub extern "C" fn steelc_rand() -> i32 {
    steelc_cstd::rand::rand()
}

/// srand(3).
#[no_mangle]
pub extern "C" fn steelc_srand(s: u32) {
    steelc_cstd::rand::srand(s)
}

/// # Safety
/// `seed` is a valid pointer.
#[no_mangle]
pub unsafe extern "C" fn steelc_rand_r(seed: *mut u32) -> i32 {
    // SAFETY: caller contract.
    steelc_cstd::rand::rand_r(unsafe { &mut *seed })
}

/// random(3).
#[no_mangle]
pub extern "C" fn steelc_random() -> i64 {
    steelc_cstd::random::random()
}

/// srandom(3).
#[no_mangle]
pub extern "C" fn steelc_srandom(seed: u32) {
    steelc_cstd::random::srandom(seed)
}

/// # Safety
/// C contract of initstate.
#[no_mangle]
pub unsafe extern "C" fn steelc_initstate(seed: u32, state: *mut u8, size: usize) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe { steelc_cstd::random::initstate(seed, state, size) }
}

/// # Safety
/// C contract of setstate.
#[no_mangle]
pub unsafe extern "C" fn steelc_setstate(state: *mut u8) -> *mut u8 {
    if state.is_null() {
        steelc_rt::errno::set(err::EINVAL);
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    unsafe { steelc_cstd::random::setstate(state) }
}

/// drand48(3).
#[no_mangle]
pub extern "C" fn steelc_drand48() -> f64 {
    steelc_cstd::rand48::drand48()
}

/// # Safety
/// `xi` points at 3 writable unsigned shorts (C contract of erand48).
#[no_mangle]
pub unsafe extern "C" fn steelc_erand48(xi: *mut u16) -> f64 {
    // SAFETY: caller contract.
    steelc_cstd::rand48::erand48(unsafe { &mut *xi.cast::<[u16; 3]>() })
}

/// lrand48(3).
#[no_mangle]
pub extern "C" fn steelc_lrand48() -> i64 {
    steelc_cstd::rand48::lrand48()
}

/// # Safety
/// C contract of nrand48 (3 writable shorts).
#[no_mangle]
pub unsafe extern "C" fn steelc_nrand48(xi: *mut u16) -> i64 {
    // SAFETY: caller contract.
    steelc_cstd::rand48::nrand48(unsafe { &mut *xi.cast::<[u16; 3]>() })
}

/// mrand48(3).
#[no_mangle]
pub extern "C" fn steelc_mrand48() -> i64 {
    steelc_cstd::rand48::mrand48()
}

/// # Safety
/// C contract of jrand48 (3 writable shorts).
#[no_mangle]
pub unsafe extern "C" fn steelc_jrand48(xi: *mut u16) -> i64 {
    // SAFETY: caller contract.
    steelc_cstd::rand48::jrand48(unsafe { &mut *xi.cast::<[u16; 3]>() })
}

/// srand48(3).
#[no_mangle]
pub extern "C" fn steelc_srand48(seed: i64) {
    steelc_cstd::rand48::srand48(seed)
}

/// # Safety
/// C contract of seed48 (3 readable shorts; returns a static buffer).
#[no_mangle]
pub unsafe extern "C" fn steelc_seed48(s: *mut u16) -> *mut u16 {
    // SAFETY: caller contract.
    steelc_cstd::rand48::seed48(unsafe { &*s.cast::<[u16; 3]>() })
}

/// # Safety
/// C contract of lcong48 (7 readable shorts).
#[no_mangle]
pub unsafe extern "C" fn steelc_lcong48(p: *mut u16) {
    // SAFETY: caller contract.
    steelc_cstd::rand48::lcong48(unsafe { &*p.cast::<[u16; 7]>() })
}
