//! errno ABI: `__errno_location` contract (interim steelc_ prefix; the
//! real symbol name arrives with the take-charge build). The cell lives
//! in the TCB on rt-owned threads and in a process-global fallback on
//! host-libc threads (see rt::errno).

/// Linux errno values used by this crate's wrappers.
pub mod err {
    /// Out of memory.
    pub const ENOMEM: i32 = 12;
    /// Invalid argument.
    pub const EINVAL: i32 = 22;
    /// Result out of range.
    pub const ERANGE: i32 = 34;
}

/// # Safety
/// Always safe; `unsafe extern "C"` only for ABI uniformity.
#[no_mangle]
pub unsafe extern "C" fn steelc_errno_location() -> *mut i32 {
    steelc_rt::errno::location()
}
