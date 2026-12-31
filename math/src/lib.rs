//! steelc-math: the libm core, ported function-by-function from musl
//! 1.2.5 `src/math/` (MIT; `headers/musl` is the pinned oracle).
//!
//! Layering: pure computation only — no syscalls, no allocation, no
//! other steelc crates. cabi delegates the C symbols here.
//!
//! errno: musl's libm never sets errno (its `math_errhandling` is
//! `MATH_ERREXCEPT` only) and neither do we. Exception FLAGS are
//! raised by really executing the offending arithmetic (see
//! `support`); fenv.h access is TODO phase 2.
//!
//! Proof: every function carries a differential test against the host
//! libm (hosted run: glibc; qemu musl targets: musl itself, where a
//! ported path must be bit-exact). Documented ulp budgets live with
//! the few tests that need them.
#![cfg_attr(not(test), no_std)]
// LLVM rewrites recognizable float loops/idioms into libm libcalls;
// in the crate that IS libm that's self-recursion (CLAUDE.md).
#![no_builtins]
#![deny(missing_docs)]
#![warn(clippy::undocumented_unsafe_blocks)]

mod support;
#[cfg(test)]
pub(crate) mod testing;

mod ceil;
mod copysign;
mod fabs;
mod fdim;
mod floor;
mod fminmax;
mod fmod;
mod fpclassify;
mod frexp;
mod ilogb;
mod logb;
mod modf;
mod nextafter;
mod remquo;
mod rint;
mod round;
mod scalbn;
mod sqrt;
mod sqrtf;
mod trunc;

pub use ceil::{ceil, ceilf};
pub use copysign::{copysign, copysignf};
pub use fabs::{fabs, fabsf};
pub use fdim::{fdim, fdimf};
pub use floor::{floor, floorf};
pub use fminmax::{fmax, fmaxf, fmin, fminf};
pub use fmod::{fmod, fmodf};
pub use fpclassify::{fpclassify, fpclassifyf, signbit, signbitf};
pub use frexp::{frexp, frexpf};
pub use ilogb::{ilogb, ilogbf, FP_ILOGB0, FP_ILOGBNAN};
pub use logb::{logb, logbf};
pub use modf::{modf, modff};
pub use nextafter::{nextafter, nextafterf};
pub use remquo::{remainder, remainderf, remquo, remquof};
pub use rint::{nearbyint, nearbyintf, rint, rintf};
pub use round::{round, roundf};
pub use scalbn::{ldexp, ldexpf, scalbln, scalblnf, scalbn, scalbnf};
pub use sqrt::sqrt;
pub use sqrtf::sqrtf;
pub use trunc::{trunc, truncf};

// family: exp/log/pow double
mod exp;
mod exp2;
mod exp_data;
mod expm1;
mod log;
mod log10;
mod log1p;
mod log2;
mod log2_data;
mod log_data;
mod pow;
mod pow_data;
pub use exp::exp;
pub use exp2::exp2;
pub use expm1::expm1;
pub use log::log;
pub use log10::log10;
pub use log1p::log1p;
pub use log2::log2;
pub use pow::pow;

// family: exp/log/pow float
mod exp2f;
mod exp2f_data;
mod expf;
mod expm1f;
mod log10f;
mod log1pf;
mod log2f;
mod log2f_data;
mod logf;
mod logf_data;
mod powf;
mod powf_data;
pub use exp2f::exp2f;
pub use expf::expf;
pub use expm1f::expm1f;
pub use log10f::log10f;
pub use log1pf::log1pf;
pub use log2f::log2f;
pub use logf::logf;
pub use powf::powf;

// family: trig
mod cos;
mod cosf;
mod k_cos;
mod k_sin;
mod k_tan;
mod k_trigf;
mod rem_pio2;
mod rem_pio2_large;
mod rem_pio2f;
mod sin;
mod sincos;
mod sincosf;
mod sinf;
mod tan;
mod tanf;
pub use cos::cos;
pub use cosf::cosf;
pub use sin::sin;
pub use sincos::sincos;
pub use sincosf::sincosf;
pub use sinf::sinf;
pub use tan::tan;
pub use tanf::tanf;

// family: inverse trig
mod acos;
mod acosf;
mod asin;
mod asinf;
mod atan;
mod atan2;
mod atan2f;
mod atanf;
pub use acos::acos;
pub use acosf::acosf;
pub use asin::asin;
pub use asinf::asinf;
pub use atan::atan;
pub use atan2::atan2;
pub use atan2f::atan2f;
pub use atanf::atanf;

// family: hyperbolic + hypot + cbrt
mod acosh;
mod acoshf;
mod asinh;
mod asinhf;
mod atanh;
mod atanhf;
mod cbrt;
mod cbrtf;
mod cosh;
mod coshf;
mod expo2;
mod hypot;
mod hypotf;
mod sinh;
mod sinhf;
mod tanh;
mod tanhf;
pub use acosh::acosh;
pub use acoshf::acoshf;
pub use asinh::asinh;
pub use asinhf::asinhf;
pub use atanh::atanh;
pub use atanhf::atanhf;
pub use cbrt::cbrt;
pub use cbrtf::cbrtf;
pub use cosh::cosh;
pub use coshf::coshf;
pub use hypot::hypot;
pub use hypotf::hypotf;
pub use sinh::sinh;
pub use sinhf::sinhf;
pub use tanh::tanh;
pub use tanhf::tanhf;

// TODO phase 2: fma/fmaf, lgamma/tgamma, erf/erfc, exp10, j0/y0
// Bessel, lrint/llrint/lround/llround, long double (
// *l symbols alias the double versions on our targets' musl? no:
// LDBL_MANT_DIG==113 on aarch64 — real quad ports), fenv.h.
