//! errno ABI: `__errno_location` contract (interim steelc_ prefix; the
//! real symbol name arrives with the take-charge build). The cell lives
//! in the TCB on rt-owned threads and in a process-global fallback on
//! host-libc threads (see rt::errno).

/// Linux errno values used by this crate's wrappers.
pub mod err {
    /// Argument list too long / no room in the iconv output buffer.
    pub const E2BIG: i32 = 7;
    /// Permission denied.
    pub const EACCES: i32 = 13;
    /// Out of memory.
    pub const ENOMEM: i32 = 12;
    /// Invalid argument.
    /// Device or resource busy.
    pub const EBUSY: i32 = 16;
    /// I/O error (getentropy's over-256-bytes refusal, POSIX).
    pub const EIO: i32 = 5;
    /// File exists.
    pub const EEXIST: i32 = 17;
    pub const EINVAL: i32 = 22;
    /// Inappropriate ioctl for device.
    pub const ENOTTY: i32 = 25;
    /// Result out of range.
    pub const ERANGE: i32 = 34;
    /// File name too long.
    pub const ENAMETOOLONG: i32 = 36;
    /// Function not implemented (syscall missing on this kernel).
    pub const ENOSYS: i32 = 38;
    /// Operation not supported.
    pub const EOPNOTSUPP: i32 = 95;
    /// Illegal byte sequence.
    pub const EILSEQ: i32 = 84;
}

/// # Safety
/// Always safe; `unsafe extern "C"` only for ABI uniformity.
#[no_mangle]
pub unsafe extern "C" fn steelc_errno_location() -> *mut i32 {
    steelc_rt::errno::location()
}

/// Fold a raw syscall return into errno: negative means -errno — store
/// it and return -1; otherwise pass the value through.
pub fn set_errno_neg(r: isize) -> isize {
    if r < 0 {
        steelc_rt::errno::set((-r) as i32);
        return -1;
    }
    r
}
