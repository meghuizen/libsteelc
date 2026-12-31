//! The C-ABI export layer. Every function is a thin wrapper around a
//! component; NO logic here, so the C surface is mechanically auditable
//! against `abi`.
#![no_std]
// The compiler_mem exports delegate to (and inline) the simdstr kernels;
// without no_builtins a loop idiom in them can lower to a self-call.
#![no_builtins]

extern crate alloc as rust_alloc;
// The steelc allocator backs Rust's `alloc` in this staticlib.
use steelc_galloc as _;

mod alloc;
pub mod crypt;
mod ctype;
mod dirent;
mod errno;
mod event;
mod fd;
mod fs;
mod getopt;
mod glob;
mod iconv;
mod ifaddrs;
mod locale;
mod math;
pub mod mqueue;
mod netdb;
pub mod posix;
mod process;
mod pthread;
mod pwd;
mod random;
mod regex;
mod search;
mod semaphore;
pub mod setjmp;
mod signal;
mod socket;
mod stdio;
mod stdlib;
mod string;
pub mod sysvipc;
#[cfg(feature = "take-charge")]
mod take_charge;
mod time;
mod unistd;
mod wchar;
mod wctype;
mod wstdio;

/// Compiler-contract mem symbols (freestanding only): rustc/LLVM codegen
/// emits calls to unprefixed memcpy/memset/memmove/memcmp; hosted links
/// get them from the host libc, the -nostdlib world gets them here. These
/// become the real exports when the steelc_ prefix drops (phase 1).
#[cfg(feature = "freestanding")]
mod compiler_mem {
    use core::ffi::c_void;
    use steelc_simdstr::dispatch;

    /// # Safety
    /// C contract of memcpy.
    #[no_mangle]
    unsafe extern "C" fn memcpy(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
        unsafe { dispatch::memcpy(dst.cast(), src.cast(), n) };
        dst
    }

    /// # Safety
    /// C contract of memset.
    #[no_mangle]
    unsafe extern "C" fn memset(dst: *mut c_void, c: i32, n: usize) -> *mut c_void {
        unsafe { dispatch::memset(dst.cast(), c as u8, n) };
        dst
    }

    /// # Safety
    /// C contract of memcmp.
    /// LLVM loop-idiom recognition emits strlen calls.
    #[no_mangle]
    unsafe extern "C" fn strlen(s: *const u8) -> usize {
        // SAFETY: C contract (NUL-terminated).
        unsafe { crate::string::steelc_strlen(s) }
    }

    #[no_mangle]
    unsafe extern "C" fn memcmp(a: *const c_void, b: *const c_void, n: usize) -> i32 {
        unsafe { dispatch::memcmp(a.cast(), b.cast(), n) }
    }

    /// # Safety
    /// bcmp: memcmp without ordering (LLVM emits it for pure equality).
    #[no_mangle]
    unsafe extern "C" fn bcmp(a: *const c_void, b: *const c_void, n: usize) -> i32 {
        unsafe { dispatch::memcmp(a.cast(), b.cast(), n) }
    }

    /// # Safety
    /// C contract of memmove (overlap-safe).
    #[no_mangle]
    unsafe extern "C" fn memmove(dst: *mut c_void, src: *const c_void, n: usize) -> *mut c_void {
        // SAFETY: C contract; regions may overlap.
        unsafe { dispatch::memmove(dst.cast(), src.cast(), n) };
        dst
    }
}

/// For the standalone staticlib (`cargo xtask dist`): a panic is a bug in
/// this library; die loudly, never unwind through C.
#[cfg(feature = "freestanding")]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    steelc_sys::trap()
}

/// The prebuilt core carries unwind-table references to this symbol even
/// under -Cpanic=abort; it is never called (panics trap above). Goes away
/// when dist moves to build-std (TODO phase 1).
#[cfg(feature = "freestanding")]
#[no_mangle]
extern "C" fn rust_eh_personality() {}

/// Same story for the prebuilt `alloc` rlib: its cold error paths carry
/// `_Unwind_Resume` references that are unreachable under panic=abort.
/// Goes away when dist moves to build-std (TODO phase 1).
#[cfg(feature = "freestanding")]
#[no_mangle]
extern "C" fn _Unwind_Resume() -> ! {
    steelc_sys::trap()
}
