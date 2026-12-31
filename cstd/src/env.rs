//! The environment: getenv/setenv/unsetenv/putenv over the program's
//! `environ` variable (musl's model, src/env, MIT). The caller (cabi)
//! owns the actual `environ` cell and passes its address, so direct
//! assignments to `environ` by the program keep working.
//!
//! Allocation policy (musl's): strings WE allocated are tracked and
//! freed when replaced/removed; caller strings (putenv, original envp)
//! are never freed. The pointer array is reallocated on growth; the
//! original kernel-provided array is never freed. Env is a
//! process-lifetime arena, not a heap-churn surface (SECURITY.md).

use core::ffi::c_char;
use core::sync::atomic::{AtomicU32, Ordering};

type EnvCell = *mut *mut *mut c_char;

/// Spinlock guarding modifications (getenv is lock-free, as in musl —
/// concurrent getenv/setenv is UB by POSIX; we only keep it memory-safe
/// for the straightforward cases).
static LOCK: AtomicU32 = AtomicU32::new(0);

struct Guard;
impl Drop for Guard {
    fn drop(&mut self) {
        LOCK.store(0, Ordering::Release);
    }
}
fn lock() -> Guard {
    while LOCK
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
    Guard
}

/// Allocations we own: the tracked `NAME=value` strings (so a replaced
/// value can be freed) and the current owned array, if any.
static mut OWNED_STRINGS: *mut *mut c_char = core::ptr::null_mut();
static mut OWNED_LEN: usize = 0;
static mut OWNED_CAP: usize = 0;
static mut OWNED_ARRAY: *mut *mut c_char = core::ptr::null_mut();

/// strlen for C strings.
///
/// # Safety
/// `s` NUL-terminated.
unsafe fn slen(s: *const c_char) -> usize {
    // SAFETY: caller contract.
    unsafe {
        steelc_simdstr::kernels::strlen::strlen::<steelc_simdstr::lanes::swar::Swar>(s.cast())
    }
}

/// Does entry `e` start with `name=` (name of length `nl`)?
///
/// # Safety
/// Both NUL-terminated; name contains no '='.
unsafe fn matches(e: *const c_char, name: *const c_char, nl: usize) -> bool {
    // SAFETY: caller contract; comparison stops inside both strings.
    unsafe {
        for i in 0..nl {
            if *e.add(i) == 0 || *e.add(i) != *name.add(i) {
                return false;
            }
        }
        *e.add(nl) == b'=' as c_char
    }
}

/// getenv(3): scan `environ` (read through the cell each call, so
/// program assignments to environ are honored). Lock-free like musl.
///
/// # Safety
/// `cell` points at the live environ variable; `name` NUL-terminated.
pub unsafe fn getenv(cell: EnvCell, name: *const c_char) -> *mut c_char {
    // SAFETY: caller contract.
    unsafe {
        let env = *cell;
        if env.is_null() || name.is_null() {
            return core::ptr::null_mut();
        }
        let nl = slen(name);
        if nl == 0
            || !core::slice::from_raw_parts(name.cast::<u8>(), nl)
                .iter()
                .all(|&b| b != b'=')
        {
            return core::ptr::null_mut();
        }
        let mut i = 0;
        while !(*env.add(i)).is_null() {
            let e = *env.add(i);
            if matches(e, name, nl) {
                return e.add(nl + 1);
            }
            i += 1;
        }
        core::ptr::null_mut()
    }
}

/// Track an allocation of ours.
///
/// # Safety
/// Caller holds the lock; `s` was malloc'd by us.
unsafe fn own_push(s: *mut c_char) {
    // SAFETY: single-threaded under the lock.
    unsafe {
        if OWNED_LEN == OWNED_CAP {
            let ncap = if OWNED_CAP == 0 { 8 } else { OWNED_CAP * 2 };
            let nb = steelc_alloc::malloc(ncap * size_of::<*mut c_char>()).cast::<*mut c_char>();
            if nb.is_null() {
                return; // tracking is best-effort; worst case a leak
            }
            for i in 0..OWNED_LEN {
                *nb.add(i) = *OWNED_STRINGS.add(i);
            }
            if !OWNED_STRINGS.is_null() {
                steelc_alloc::free(OWNED_STRINGS.cast());
            }
            OWNED_STRINGS = nb;
            OWNED_CAP = ncap;
        }
        *OWNED_STRINGS.add(OWNED_LEN) = s;
        OWNED_LEN += 1;
    }
}

/// If `s` is ours, untrack and free it.
///
/// # Safety
/// Caller holds the lock.
unsafe fn own_release(s: *mut c_char) {
    // SAFETY: single-threaded under the lock.
    unsafe {
        for i in 0..OWNED_LEN {
            if *OWNED_STRINGS.add(i) == s {
                *OWNED_STRINGS.add(i) = *OWNED_STRINGS.add(OWNED_LEN - 1);
                OWNED_LEN -= 1;
                steelc_alloc::free(s.cast());
                return;
            }
        }
    }
}

/// Insert or replace `entry` ("NAME=value"); `owned` says we malloc'd it.
/// Core of putenv and setenv. Returns 0 or -1 (ENOMEM handled by caller
/// via return).
///
/// # Safety
/// `cell` points at the live environ variable; `entry` NUL-terminated
/// and contains an '='.
unsafe fn put(cell: EnvCell, entry: *mut c_char, owned: bool) -> i32 {
    let _g = lock();
    // SAFETY: caller contract; lock held.
    unsafe {
        let eq = {
            let mut i = 0;
            while *entry.add(i) != b'=' as c_char {
                i += 1;
            }
            i
        };
        let env = *cell;
        let mut n = 0;
        if !env.is_null() {
            while !(*env.add(n)).is_null() {
                let e = *env.add(n);
                if matches(e, entry, eq) {
                    // Replace in place.
                    *env.add(n) = entry;
                    own_release(e);
                    if owned {
                        own_push(entry);
                    }
                    return 0;
                }
                n += 1;
            }
        }
        // Append: build a new array of n+2 slots.
        let na = steelc_alloc::malloc((n + 2) * size_of::<*mut c_char>()).cast::<*mut c_char>();
        if na.is_null() {
            if owned {
                steelc_alloc::free(entry.cast());
            }
            return -1;
        }
        for i in 0..n {
            *na.add(i) = *env.add(i);
        }
        *na.add(n) = entry;
        *na.add(n + 1) = core::ptr::null_mut();
        let old = *cell;
        *cell = na;
        if old == OWNED_ARRAY && !old.is_null() {
            steelc_alloc::free(old.cast());
        }
        OWNED_ARRAY = na;
        if owned {
            own_push(entry);
        }
        0
    }
}

/// setenv(3). Returns 0, or -1 with `einval`/ENOMEM semantics left to
/// the cabi layer (-1 + which errno via the i32 code: -2 = EINVAL).
///
/// # Safety
/// `cell` live environ variable; `name`/`value` NUL-terminated.
pub unsafe fn setenv(
    cell: EnvCell,
    name: *const c_char,
    value: *const c_char,
    overwrite: bool,
) -> i32 {
    // SAFETY: caller contract.
    unsafe {
        if name.is_null() || value.is_null() {
            return -2;
        }
        let nl = slen(name);
        if nl == 0
            || !core::slice::from_raw_parts(name.cast::<u8>(), nl)
                .iter()
                .all(|&b| b != b'=')
        {
            return -2;
        }
        if !overwrite && !getenv(cell, name).is_null() {
            return 0;
        }
        let vl = slen(value);
        let s = steelc_alloc::malloc(nl + vl + 2).cast::<c_char>();
        if s.is_null() {
            return -1;
        }
        core::ptr::copy_nonoverlapping(name, s, nl);
        *s.add(nl) = b'=' as c_char;
        core::ptr::copy_nonoverlapping(value, s.add(nl + 1), vl);
        *s.add(nl + vl + 1) = 0;
        put(cell, s, true)
    }
}

/// putenv(3): the caller's string becomes part of the environment.
///
/// # Safety
/// `cell` live environ variable; `entry` NUL-terminated with '='.
pub unsafe fn putenv(cell: EnvCell, entry: *mut c_char) -> i32 {
    // SAFETY: caller contract.
    unsafe {
        if entry.is_null() {
            return -2;
        }
        let l = slen(entry);
        let has_eq = core::slice::from_raw_parts(entry.cast::<u8>(), l).contains(&b'=');
        if !has_eq {
            // glibc/musl: putenv("NAME") removes NAME.
            return unsetenv(cell, entry);
        }
        put(cell, entry, false)
    }
}

/// unsetenv(3).
///
/// # Safety
/// `cell` live environ variable; `name` NUL-terminated.
pub unsafe fn unsetenv(cell: EnvCell, name: *const c_char) -> i32 {
    // SAFETY: caller contract.
    unsafe {
        if name.is_null() {
            return -2;
        }
        let nl = slen(name);
        if nl == 0
            || !core::slice::from_raw_parts(name.cast::<u8>(), nl)
                .iter()
                .all(|&b| b != b'=')
        {
            return -2;
        }
        let _g = lock();
        let env = *cell;
        if env.is_null() {
            return 0;
        }
        let (mut r, mut w) = (0usize, 0usize);
        while !(*env.add(r)).is_null() {
            let e = *env.add(r);
            if matches(e, name, nl) {
                own_release(e);
            } else {
                *env.add(w) = e;
                w += 1;
            }
            r += 1;
        }
        *env.add(w) = core::ptr::null_mut();
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn c(s: &std::ffi::CStr) -> *const c_char {
        s.as_ptr()
    }

    #[test]
    fn env_lifecycle() {
        // A fake initial environ (as the kernel would give us).
        let e0 = std::ffi::CString::new("HOME=/root").unwrap();
        let e1 = std::ffi::CString::new("TERM=dumb").unwrap();
        let mut arr = vec![
            e0.as_ptr().cast_mut(),
            e1.as_ptr().cast_mut(),
            core::ptr::null_mut(),
        ];
        let mut environ: *mut *mut c_char = arr.as_mut_ptr();
        let cell: EnvCell = &mut environ;

        let home = std::ffi::CString::new("HOME").unwrap();
        let term = std::ffi::CString::new("TERM").unwrap();
        let path = std::ffi::CString::new("PATH").unwrap();
        // SAFETY: all strings NUL-terminated; cell live.
        unsafe {
            let v = getenv(cell, c(&home));
            assert_eq!(std::ffi::CStr::from_ptr(v).to_str().unwrap(), "/root");
            assert!(getenv(cell, c(&path)).is_null());

            // setenv new -> array grows (reallocated).
            let bin = std::ffi::CString::new("/bin").unwrap();
            assert_eq!(setenv(cell, c(&path), c(&bin), true), 0);
            let v = getenv(cell, c(&path));
            assert_eq!(std::ffi::CStr::from_ptr(v).to_str().unwrap(), "/bin");

            // overwrite = false keeps the old value.
            let usr = std::ffi::CString::new("/usr").unwrap();
            assert_eq!(setenv(cell, c(&path), c(&usr), false), 0);
            assert_eq!(
                std::ffi::CStr::from_ptr(getenv(cell, c(&path)))
                    .to_str()
                    .unwrap(),
                "/bin"
            );
            // overwrite = true replaces and frees our old string.
            assert_eq!(setenv(cell, c(&path), c(&usr), true), 0);
            assert_eq!(
                std::ffi::CStr::from_ptr(getenv(cell, c(&path)))
                    .to_str()
                    .unwrap(),
                "/usr"
            );

            // putenv: caller's string, verbatim.
            let mine = std::ffi::CString::new("TERM=xterm").unwrap();
            assert_eq!(putenv(cell, mine.as_ptr().cast_mut()), 0);
            assert_eq!(
                std::ffi::CStr::from_ptr(getenv(cell, c(&term)))
                    .to_str()
                    .unwrap(),
                "xterm"
            );

            // unsetenv removes; EINVAL on bad names.
            assert_eq!(unsetenv(cell, c(&home)), 0);
            assert!(getenv(cell, c(&home)).is_null());
            let bad = std::ffi::CString::new("A=B").unwrap();
            assert_eq!(unsetenv(cell, c(&bad)), -2);
            assert_eq!(setenv(cell, c(&bad), c(&bin), true), -2);

            // environ still NULL-terminated and consistent.
            let mut n = 0;
            while !(*environ.add(n)).is_null() {
                n += 1;
            }
            assert_eq!(n, 2); // TERM=xterm, PATH=/usr
        }
    }
}
