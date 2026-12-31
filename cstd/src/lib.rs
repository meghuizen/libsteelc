//! C stdlib / ctype / multibyte / locale logic for libsteelc.
//!
//! This crate holds the LOGIC the cabi layer delegates to for the
//! non-string-kernel parts of the breadth surface (docs/string-design.md):
//! ctype classification, qsort/bsearch, the environment, rand, the
//! strict-UTF-8 multibyte engine with musl's state encoding, the C/C.UTF-8
//! locale model, and the signal-name table. Byte/wide scanning kernels
//! live in steelc-simdstr; syscalls in steelc-sys; cabi stays logic-free.
#![cfg_attr(not(test), no_std)]
// This crate defines no libcall-named symbols itself, but it is linked
// into the staticlib that does; keep the same discipline (CLAUDE.md).
#![no_builtins]
#![deny(missing_docs)]
#![warn(clippy::undocumented_unsafe_blocks)]

pub mod crypt;
pub mod ctype;
pub mod env;
pub mod exec;
pub mod fnmatch;
pub mod fs;
pub mod getopt;
pub mod glob;
pub mod iconv;
pub mod inet;
pub mod locale;
pub mod mb;
pub mod pwd;
pub mod qsort;
pub mod rand;
pub mod rand48;
pub mod random;
pub mod search;
pub mod sigstr;
pub mod time;
pub mod tz;
pub(crate) mod wctables;
pub mod wctype;
pub mod wcwidth;
