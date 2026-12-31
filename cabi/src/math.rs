//! math.h surface: delegation to steelc_math (musl's libm ported).
//! Out-parameter shapes (frexp/modf/remquo/sincos) unpack the Rust
//! tuple into the C pointer — data movement only, no logic.

use core::ffi::{c_int, c_long};
use steelc_math as m;

/// One-argument double functions.
macro_rules! d1 {
    ($($name:ident => $f:ident;)*) => {$(
        #[doc = concat!(stringify!($f), "(3): delegates to steelc_math::", stringify!($f), ".")]
        #[no_mangle]
        pub extern "C" fn $name(x: f64) -> f64 {
            m::$f(x)
        }
    )*};
}

/// One-argument float functions.
macro_rules! f1 {
    ($($name:ident => $f:ident;)*) => {$(
        #[doc = concat!(stringify!($f), "(3): delegates to steelc_math::", stringify!($f), ".")]
        #[no_mangle]
        pub extern "C" fn $name(x: f32) -> f32 {
            m::$f(x)
        }
    )*};
}

/// Two-argument double functions.
macro_rules! d2 {
    ($($name:ident => $f:ident;)*) => {$(
        #[doc = concat!(stringify!($f), "(3): delegates to steelc_math::", stringify!($f), ".")]
        #[no_mangle]
        pub extern "C" fn $name(x: f64, y: f64) -> f64 {
            m::$f(x, y)
        }
    )*};
}

/// Two-argument float functions.
macro_rules! f2 {
    ($($name:ident => $f:ident;)*) => {$(
        #[doc = concat!(stringify!($f), "(3): delegates to steelc_math::", stringify!($f), ".")]
        #[no_mangle]
        pub extern "C" fn $name(x: f32, y: f32) -> f32 {
            m::$f(x, y)
        }
    )*};
}

d1! {
    steelc_fabs => fabs;
    steelc_sqrt => sqrt;
    steelc_floor => floor;
    steelc_ceil => ceil;
    steelc_trunc => trunc;
    steelc_round => round;
    steelc_rint => rint;
    steelc_nearbyint => nearbyint;
    steelc_logb => logb;
    steelc_exp => exp;
    steelc_exp2 => exp2;
    steelc_expm1 => expm1;
    steelc_log => log;
    steelc_log2 => log2;
    steelc_log10 => log10;
    steelc_log1p => log1p;
    steelc_sin => sin;
    steelc_cos => cos;
    steelc_tan => tan;
    steelc_asin => asin;
    steelc_acos => acos;
    steelc_atan => atan;
    steelc_sinh => sinh;
    steelc_cosh => cosh;
    steelc_tanh => tanh;
    steelc_asinh => asinh;
    steelc_acosh => acosh;
    steelc_atanh => atanh;
    steelc_cbrt => cbrt;
}

f1! {
    steelc_fabsf => fabsf;
    steelc_sqrtf => sqrtf;
    steelc_floorf => floorf;
    steelc_ceilf => ceilf;
    steelc_truncf => truncf;
    steelc_roundf => roundf;
    steelc_rintf => rintf;
    steelc_nearbyintf => nearbyintf;
    steelc_logbf => logbf;
    steelc_expf => expf;
    steelc_exp2f => exp2f;
    steelc_expm1f => expm1f;
    steelc_logf => logf;
    steelc_log2f => log2f;
    steelc_log10f => log10f;
    steelc_log1pf => log1pf;
    steelc_sinf => sinf;
    steelc_cosf => cosf;
    steelc_tanf => tanf;
    steelc_asinf => asinf;
    steelc_acosf => acosf;
    steelc_atanf => atanf;
    steelc_sinhf => sinhf;
    steelc_coshf => coshf;
    steelc_tanhf => tanhf;
    steelc_asinhf => asinhf;
    steelc_acoshf => acoshf;
    steelc_atanhf => atanhf;
    steelc_cbrtf => cbrtf;
}

d2! {
    steelc_copysign => copysign;
    steelc_fdim => fdim;
    steelc_fmin => fmin;
    steelc_fmax => fmax;
    steelc_fmod => fmod;
    steelc_remainder => remainder;
    steelc_drem => remainder;
    steelc_pow => pow;
    steelc_hypot => hypot;
    steelc_nextafter => nextafter;
}

f2! {
    steelc_copysignf => copysignf;
    steelc_fdimf => fdimf;
    steelc_fminf => fminf;
    steelc_fmaxf => fmaxf;
    steelc_fmodf => fmodf;
    steelc_remainderf => remainderf;
    steelc_dremf => remainderf;
    steelc_powf => powf;
    steelc_hypotf => hypotf;
    steelc_nextafterf => nextafterf;
}

/// atan2(3) (argument order y, x as in C).
#[no_mangle]
pub extern "C" fn steelc_atan2(y: f64, x: f64) -> f64 {
    m::atan2(y, x)
}

/// atan2f(3).
#[no_mangle]
pub extern "C" fn steelc_atan2f(y: f32, x: f32) -> f32 {
    m::atan2f(y, x)
}

/// ldexp(3).
#[no_mangle]
pub extern "C" fn steelc_ldexp(x: f64, n: c_int) -> f64 {
    m::ldexp(x, n)
}

/// ldexpf(3).
#[no_mangle]
pub extern "C" fn steelc_ldexpf(x: f32, n: c_int) -> f32 {
    m::ldexpf(x, n)
}

/// scalbn(3).
#[no_mangle]
pub extern "C" fn steelc_scalbn(x: f64, n: c_int) -> f64 {
    m::scalbn(x, n)
}

/// scalbnf(3).
#[no_mangle]
pub extern "C" fn steelc_scalbnf(x: f32, n: c_int) -> f32 {
    m::scalbnf(x, n)
}

/// scalbln(3).
#[no_mangle]
pub extern "C" fn steelc_scalbln(x: f64, n: c_long) -> f64 {
    m::scalbln(x, n)
}

/// scalblnf(3).
#[no_mangle]
pub extern "C" fn steelc_scalblnf(x: f32, n: c_long) -> f32 {
    m::scalblnf(x, n)
}

/// ilogb(3).
#[no_mangle]
pub extern "C" fn steelc_ilogb(x: f64) -> c_int {
    m::ilogb(x)
}

/// ilogbf(3).
#[no_mangle]
pub extern "C" fn steelc_ilogbf(x: f32) -> c_int {
    m::ilogbf(x)
}

/// frexp(3).
///
/// # Safety
/// C contract of frexp: `e` points to writable int storage.
#[no_mangle]
pub unsafe extern "C" fn steelc_frexp(x: f64, e: *mut c_int) -> f64 {
    let (f, ee) = m::frexp(x);
    // SAFETY: caller contract.
    unsafe { *e = ee };
    f
}

/// frexpf(3).
///
/// # Safety
/// C contract of frexpf: `e` points to writable int storage.
#[no_mangle]
pub unsafe extern "C" fn steelc_frexpf(x: f32, e: *mut c_int) -> f32 {
    let (f, ee) = m::frexpf(x);
    // SAFETY: caller contract.
    unsafe { *e = ee };
    f
}

/// modf(3).
///
/// # Safety
/// C contract of modf: `iptr` points to writable double storage.
#[no_mangle]
pub unsafe extern "C" fn steelc_modf(x: f64, iptr: *mut f64) -> f64 {
    let (f, i) = m::modf(x);
    // SAFETY: caller contract.
    unsafe { *iptr = i };
    f
}

/// modff(3).
///
/// # Safety
/// C contract of modff: `iptr` points to writable float storage.
#[no_mangle]
pub unsafe extern "C" fn steelc_modff(x: f32, iptr: *mut f32) -> f32 {
    let (f, i) = m::modff(x);
    // SAFETY: caller contract.
    unsafe { *iptr = i };
    f
}

/// remquo(3).
///
/// # Safety
/// C contract of remquo: `quo` points to writable int storage.
#[no_mangle]
pub unsafe extern "C" fn steelc_remquo(x: f64, y: f64, quo: *mut c_int) -> f64 {
    let (r, q) = m::remquo(x, y);
    // SAFETY: caller contract.
    unsafe { *quo = q };
    r
}

/// remquof(3).
///
/// # Safety
/// C contract of remquof: `quo` points to writable int storage.
#[no_mangle]
pub unsafe extern "C" fn steelc_remquof(x: f32, y: f32, quo: *mut c_int) -> f32 {
    let (r, q) = m::remquof(x, y);
    // SAFETY: caller contract.
    unsafe { *quo = q };
    r
}

/// sincos(3) (GNU extension, a musl export).
///
/// # Safety
/// C contract of sincos: both pointers writable.
#[no_mangle]
pub unsafe extern "C" fn steelc_sincos(x: f64, s: *mut f64, c: *mut f64) {
    let (sv, cv) = m::sincos(x);
    // SAFETY: caller contract.
    unsafe {
        *s = sv;
        *c = cv;
    }
}

/// sincosf(3).
///
/// # Safety
/// C contract of sincosf: both pointers writable.
#[no_mangle]
pub unsafe extern "C" fn steelc_sincosf(x: f32, s: *mut f32, c: *mut f32) {
    let (sv, cv) = m::sincosf(x);
    // SAFETY: caller contract.
    unsafe {
        *s = sv;
        *c = cv;
    }
}

/// __fpclassify: the real musl symbol behind the fpclassify() macro.
#[no_mangle]
pub extern "C" fn steelc_fpclassify(x: f64) -> c_int {
    m::fpclassify(x)
}

/// __fpclassifyf.
#[no_mangle]
pub extern "C" fn steelc_fpclassifyf(x: f32) -> c_int {
    m::fpclassifyf(x)
}

/// __signbit: the real musl symbol behind the signbit() macro.
#[no_mangle]
pub extern "C" fn steelc_signbit(x: f64) -> c_int {
    m::signbit(x)
}

/// __signbitf.
#[no_mangle]
pub extern "C" fn steelc_signbitf(x: f32) -> c_int {
    m::signbitf(x)
}
