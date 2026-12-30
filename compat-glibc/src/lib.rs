//! gcompat-like shim: __libc_start_main, __isoc99_* aliases, symbol-versioning
//! stubs. Behavior reconstructed from documentation and observed test behavior
//! -- NEVER from glibc source (LGPL).
#![no_std]
