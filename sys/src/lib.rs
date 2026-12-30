//! Raw syscalls. The only crate with syscall asm. No errno translation here:
//! raw return values; the components above translate.
#![no_std]

/// TODO phase 1: syscall! macro per arch + numbered wrappers.
/// Policy: getrandom(2) is the only entropy source in the entire libc.
pub mod raw {}
