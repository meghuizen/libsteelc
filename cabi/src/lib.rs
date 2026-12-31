//! The C-ABI export layer. Every function is a thin wrapper around a
//! component; NO logic here, so the C surface is mechanically auditable
//! against `abi`.
#![no_std]

mod alloc;
mod string;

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
