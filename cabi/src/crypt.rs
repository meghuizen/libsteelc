//! crypt(3)/crypt_r(3): delegation to cstd::crypt. musl's contract is
//! kept: crypt uses a static 128-byte buffer, crypt_r treats the
//! caller's struct crypt_data purely as a char buffer (musl crypt_r.c
//! does the same), and every failure returns the "*" token — never NULL
//! — so a naive strcmp against a stored hash can't be confused.
//! DES/MD5-crypt are deliberately absent (SECURITY.md).

use core::ffi::c_char;
use steelc_cstd::crypt;

/// The failure token (musl: a one-char "*" string).
static FAIL: &[u8; 2] = b"*\0";

/// strnlen over a C string.
///
/// # Safety
/// `p` NUL-terminated or valid for at least `cap` bytes.
unsafe fn strnlen(p: *const u8, cap: usize) -> usize {
    let mut n = 0;
    // SAFETY: caller contract.
    while n < cap && unsafe { *p.add(n) } != 0 {
        n += 1;
    }
    n
}

/// Shared engine: hash into `out` (>= crypt::OUTPUT_MAX bytes) or return
/// the failure token.
///
/// # Safety
/// `key`/`setting` NUL-terminated.
unsafe fn crypt_into(key: *const c_char, setting: *const c_char, out: *mut u8) -> *mut c_char {
    if key.is_null() || setting.is_null() {
        return FAIL.as_ptr() as *mut c_char;
    }
    // Keys longer than the engines' 256-byte DoS cap are rejected inside;
    // scanning one byte past the cap is enough to detect that. bcrypt
    // reads at most the first 72 bytes.
    // SAFETY: caller contract.
    let klen = unsafe { strnlen(key.cast(), 257) };
    // SAFETY: caller contract (settings are short; 256 covers the ABI).
    let slen = unsafe { strnlen(setting.cast(), 256) };
    // SAFETY: lengths measured above.
    let (key, setting) = unsafe {
        (
            core::slice::from_raw_parts(key.cast::<u8>(), klen),
            core::slice::from_raw_parts(setting.cast::<u8>(), slen),
        )
    };
    // SAFETY: out is OUTPUT_MAX bytes per the internal contract.
    let outbuf = unsafe { core::slice::from_raw_parts_mut(out, crypt::OUTPUT_MAX) };
    if crypt::crypt(key, setting, outbuf) {
        out as *mut c_char
    } else {
        FAIL.as_ptr() as *mut c_char
    }
}

/// crypt(3): static buffer, as musl (128 bytes covers every supported
/// scheme's output).
///
/// # Safety
/// `key`/`setting` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_crypt(key: *const c_char, setting: *const c_char) -> *mut c_char {
    static mut BUF: [u8; crypt::OUTPUT_MAX] = [0; crypt::OUTPUT_MAX];
    // SAFETY: the static is only touched through this non-reentrant API
    // (POSIX: crypt need not be thread-safe; crypt_r is).
    unsafe { crypt_into(key, setting, (&raw mut BUF).cast()) }
}

/// crypt_r(3): the caller's struct crypt_data (260 bytes in the musl
/// ABI: int initialized + char __buf[256]) is used purely as the output
/// char buffer, exactly like musl's crypt_r.
///
/// # Safety
/// `key`/`setting` NUL-terminated; `data` a valid struct crypt_data.
#[no_mangle]
pub unsafe extern "C" fn steelc_crypt_r(
    key: *const c_char,
    setting: *const c_char,
    data: *mut u8,
) -> *mut c_char {
    if data.is_null() {
        return FAIL.as_ptr() as *mut c_char;
    }
    // SAFETY: caller contract; sizeof(struct crypt_data) == 260 >= 128.
    unsafe { crypt_into(key, setting, data) }
}
