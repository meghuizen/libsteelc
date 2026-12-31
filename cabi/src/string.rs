use core::ffi::c_void;
use steelc_simdstr::{kernels, lanes::swar::Swar};

// Pattern for every export: #[no_mangle] extern "C", delegate, done.
// Phase 2: dispatch table (hwcaps) instead of the fixed Swar instantiation.
// TODO phase 1: drop the steelc_ prefix once we build take-charge; prefixed for
// now so the scaffolding compiles and tests next to a host libc.

/// # Safety
/// C contract of memcpy: no overlap, `n` bytes valid on both sides.
#[no_mangle]
pub unsafe extern "C" fn steelc_memcpy(
    dst: *mut c_void,
    src: *const c_void,
    n: usize,
) -> *mut c_void {
    unsafe { kernels::memcpy::memcpy::<Swar>(dst.cast(), src.cast(), n) };
    dst
}

/// # Safety
/// C contract of memset: `n` writable bytes at `dst`.
#[no_mangle]
pub unsafe extern "C" fn steelc_memset(dst: *mut c_void, c: i32, n: usize) -> *mut c_void {
    unsafe { kernels::memset::memset::<Swar>(dst.cast(), c as u8, n) };
    dst
}

/// # Safety
/// C contract of memcmp: `n` readable bytes at both pointers.
#[no_mangle]
pub unsafe extern "C" fn steelc_memcmp(a: *const c_void, b: *const c_void, n: usize) -> i32 {
    unsafe { kernels::memcmp::memcmp::<Swar>(a.cast(), b.cast(), n) }
}

/// # Safety
/// C contract of strlen: `s` is NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_strlen(s: *const u8) -> usize {
    unsafe { kernels::strlen::strlen::<Swar>(s) }
}

/// # Safety
/// C contract of memchr: `n` readable bytes at `s`.
#[no_mangle]
pub unsafe extern "C" fn steelc_memchr(s: *const c_void, c: i32, n: usize) -> *mut c_void {
    match unsafe { kernels::memchr::memchr::<Swar>(s.cast(), c as u8, n) } {
        Some(i) => unsafe { s.cast::<u8>().add(i).cast_mut().cast() },
        None => core::ptr::null_mut(),
    }
}

/// # Safety
/// C contract of strcmp (both NUL-terminated).
#[no_mangle]
pub unsafe extern "C" fn steelc_strcmp(a: *const u8, b: *const u8) -> i32 {
    // SAFETY: caller contract.
    unsafe { kernels::strcmp::strcmp::<Swar>(a, b) }
}

/// # Safety
/// C contract of strcpy (dst large enough, no overlap).
#[no_mangle]
pub unsafe extern "C" fn steelc_strcpy(dst: *mut u8, src: *const u8) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe { kernels::strcmp::strcpy::<Swar>(dst, src) }
}

/// strerror(3): musl's message table (static storage, never freed).
#[no_mangle]
pub extern "C" fn steelc_strerror(e: i32) -> *const u8 {
    steelc_stdio::errstr::strerror(e).as_ptr()
}

/// # Safety
/// C contract of memmove (overlap allowed).
#[no_mangle]
pub unsafe extern "C" fn steelc_memmove(
    dst: *mut c_void,
    src: *const c_void,
    n: usize,
) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { kernels::memmove::memmove::<Swar>(dst.cast(), src.cast(), n) };
    dst
}

/// # Safety
/// C contract of mempcpy (GNU): memcpy returning dst + n.
#[no_mangle]
pub unsafe extern "C" fn steelc_mempcpy(
    dst: *mut c_void,
    src: *const c_void,
    n: usize,
) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe {
        kernels::memcpy::memcpy::<Swar>(dst.cast(), src.cast(), n);
        dst.cast::<u8>().add(n).cast()
    }
}

/// # Safety
/// C contract of strncmp.
#[no_mangle]
pub unsafe extern "C" fn steelc_strncmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    // SAFETY: caller contract.
    unsafe { kernels::strcmp::strncmp(a, b, n) }
}

/// # Safety
/// C contract of strcasecmp.
#[no_mangle]
pub unsafe extern "C" fn steelc_strcasecmp(a: *const u8, b: *const u8) -> i32 {
    // SAFETY: caller contract.
    unsafe { kernels::strcmp::strcasecmp(a, b) }
}

/// # Safety
/// C contract of strncasecmp.
#[no_mangle]
pub unsafe extern "C" fn steelc_strncasecmp(a: *const u8, b: *const u8, n: usize) -> i32 {
    // SAFETY: caller contract.
    unsafe { kernels::strcmp::strncasecmp(a, b, n) }
}

/// # Safety
/// C contract of strchr.
#[no_mangle]
pub unsafe extern "C" fn steelc_strchr(s: *const u8, c: i32) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe {
        let i = kernels::strchr::strchrnul::<Swar>(s, c as u8);
        if *s.add(i) == c as u8 {
            s.add(i).cast_mut()
        } else {
            core::ptr::null_mut()
        }
    }
}

/// # Safety
/// C contract of strchrnul (GNU).
#[no_mangle]
pub unsafe extern "C" fn steelc_strchrnul(s: *const u8, c: i32) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe {
        s.add(kernels::strchr::strchrnul::<Swar>(s, c as u8))
            .cast_mut()
    }
}

/// # Safety
/// C contract of strrchr.
#[no_mangle]
pub unsafe extern "C" fn steelc_strrchr(s: *const u8, c: i32) -> *mut u8 {
    // SAFETY: caller contract.
    match unsafe { kernels::strchr::strrchr::<Swar>(s, c as u8) } {
        // SAFETY: offset inside the string.
        Some(i) => unsafe { s.add(i).cast_mut() },
        None => core::ptr::null_mut(),
    }
}

/// # Safety
/// C contract of memrchr (GNU).
#[no_mangle]
pub unsafe extern "C" fn steelc_memrchr(s: *const c_void, c: i32, n: usize) -> *mut c_void {
    // SAFETY: caller contract.
    match unsafe { kernels::strchr::memrchr::<Swar>(s.cast(), c as u8, n) } {
        // SAFETY: offset < n.
        Some(i) => unsafe { s.cast::<u8>().add(i).cast_mut().cast() },
        None => core::ptr::null_mut(),
    }
}

/// # Safety
/// C contract of strspn.
#[no_mangle]
pub unsafe extern "C" fn steelc_strspn(s: *const u8, accept: *const u8) -> usize {
    // SAFETY: caller contract.
    unsafe { kernels::strspn::strspn(s, accept) }
}

/// # Safety
/// C contract of strcspn.
#[no_mangle]
pub unsafe extern "C" fn steelc_strcspn(s: *const u8, reject: *const u8) -> usize {
    // SAFETY: caller contract.
    unsafe { kernels::strspn::strcspn::<Swar>(s, reject) }
}

/// # Safety
/// C contract of strpbrk.
#[no_mangle]
pub unsafe extern "C" fn steelc_strpbrk(s: *const u8, set: *const u8) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe {
        let i = kernels::strspn::strcspn::<Swar>(s, set);
        if *s.add(i) != 0 {
            s.add(i).cast_mut()
        } else {
            core::ptr::null_mut()
        }
    }
}

/// # Safety
/// C contract of stpcpy.
#[no_mangle]
pub unsafe extern "C" fn steelc_stpcpy(dst: *mut u8, src: *const u8) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe { dst.add(kernels::strcpy::stpcpy::<Swar>(dst, src)) }
}

/// # Safety
/// C contract of stpncpy.
#[no_mangle]
pub unsafe extern "C" fn steelc_stpncpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe { dst.add(kernels::strcpy::stpncpy::<Swar>(dst, src, n)) }
}

/// # Safety
/// C contract of strncpy.
#[no_mangle]
pub unsafe extern "C" fn steelc_strncpy(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe { kernels::strcpy::stpncpy::<Swar>(dst, src, n) };
    dst
}

/// # Safety
/// C contract of strcat.
#[no_mangle]
pub unsafe extern "C" fn steelc_strcat(dst: *mut u8, src: *const u8) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe {
        let dl = kernels::strlen::strlen::<Swar>(dst);
        kernels::strcpy::stpcpy::<Swar>(dst.add(dl), src);
    }
    dst
}

/// # Safety
/// C contract of strncat.
#[no_mangle]
pub unsafe extern "C" fn steelc_strncat(dst: *mut u8, src: *const u8, n: usize) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe { kernels::strcpy::strncat::<Swar>(dst, src, n) }
}

/// # Safety
/// C contract of strstr.
#[no_mangle]
pub unsafe extern "C" fn steelc_strstr(hay: *const u8, needle: *const u8) -> *mut u8 {
    // SAFETY: caller contract.
    match unsafe { kernels::twoway::strstr::<Swar>(hay, needle) } {
        // SAFETY: offset inside the string.
        Some(i) => unsafe { hay.add(i).cast_mut() },
        None => core::ptr::null_mut(),
    }
}

/// # Safety
/// C contract of memmem (GNU).
#[no_mangle]
pub unsafe extern "C" fn steelc_memmem(
    hay: *const c_void,
    hn: usize,
    needle: *const c_void,
    nn: usize,
) -> *mut c_void {
    // SAFETY: caller contract.
    match unsafe { kernels::twoway::memmem::<Swar>(hay.cast(), hn, needle.cast(), nn) } {
        // SAFETY: offset < hn.
        Some(i) => unsafe { hay.cast::<u8>().add(i).cast_mut().cast() },
        None => core::ptr::null_mut(),
    }
}

/// # Safety
/// C contract of strtok_r.
#[no_mangle]
pub unsafe extern "C" fn steelc_strtok_r(
    s: *mut u8,
    sep: *const u8,
    state: *mut *mut u8,
) -> *mut u8 {
    // SAFETY: caller contract (musl's shape: resume from *state when s
    // is NULL, skip leading separators, cut the token).
    unsafe {
        let mut p = if s.is_null() { *state } else { s };
        if p.is_null() {
            return core::ptr::null_mut();
        }
        p = p.add(kernels::strspn::strspn(p, sep));
        if *p == 0 {
            *state = core::ptr::null_mut();
            return core::ptr::null_mut();
        }
        let end = p.add(kernels::strspn::strcspn::<Swar>(p, sep));
        if *end != 0 {
            *end = 0;
            *state = end.add(1);
        } else {
            *state = core::ptr::null_mut();
        }
        p
    }
}

/// strtok(3): the static-state wrapper around strtok_r.
///
/// # Safety
/// C contract of strtok (inherently not thread-safe, as specified).
#[no_mangle]
pub unsafe extern "C" fn steelc_strtok(s: *mut u8, sep: *const u8) -> *mut u8 {
    static mut STATE: *mut u8 = core::ptr::null_mut();
    // SAFETY: C contract: strtok is documented single-threaded state.
    unsafe { steelc_strtok_r(s, sep, &raw mut STATE) }
}

/// # Safety
/// C contract of explicit_bzero.
#[no_mangle]
pub unsafe extern "C" fn steelc_explicit_bzero(s: *mut c_void, n: usize) {
    // SAFETY: caller contract.
    unsafe { kernels::memset::explicit_bzero(s.cast(), n) }
}

/// # Safety
/// C contract of strdup.
#[no_mangle]
pub unsafe extern "C" fn steelc_strdup(s: *const u8) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe {
        let n = kernels::strlen::strlen::<Swar>(s);
        let p = steelc_alloc::malloc(n + 1);
        if p.is_null() {
            steelc_rt::errno::set(crate::errno::err::ENOMEM);
            return core::ptr::null_mut();
        }
        kernels::memcpy::memcpy::<Swar>(p, s, n + 1);
        p
    }
}

/// # Safety
/// C contract of strndup.
#[no_mangle]
pub unsafe extern "C" fn steelc_strndup(s: *const u8, n: usize) -> *mut u8 {
    // SAFETY: caller contract: readable to NUL or n.
    unsafe {
        let mut l = 0;
        while l < n && *s.add(l) != 0 {
            l += 1;
        }
        let p = steelc_alloc::malloc(l + 1);
        if p.is_null() {
            steelc_rt::errno::set(crate::errno::err::ENOMEM);
            return core::ptr::null_mut();
        }
        kernels::memcpy::memcpy::<Swar>(p, s, l);
        *p.add(l) = 0;
        p
    }
}

/// strerror_r(3), XSI form (musl's).
///
/// # Safety
/// `buf` valid for `n` writable bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_strerror_r(e: i32, buf: *mut u8, n: usize) -> i32 {
    if buf.is_null() && n != 0 {
        return crate::errno::err::EINVAL;
    }
    // SAFETY: caller contract.
    let b = unsafe { core::slice::from_raw_parts_mut(buf, n) };
    steelc_stdio::errstr::strerror_r(e, b)
}

/// strsignal(3).
#[no_mangle]
pub extern "C" fn steelc_strsignal(sig: i32) -> *const u8 {
    steelc_cstd::sigstr::strsignal(sig).as_ptr()
}

/// # Safety
/// C contract of bzero (legacy strings.h).
#[no_mangle]
pub unsafe extern "C" fn steelc_bzero(s: *mut c_void, n: usize) {
    // SAFETY: caller contract.
    unsafe { kernels::memset::memset::<Swar>(s.cast(), 0, n) }
}

/// # Safety
/// C contract of bcopy (legacy; overlap allowed).
#[no_mangle]
pub unsafe extern "C" fn steelc_bcopy(src: *const c_void, dst: *mut c_void, n: usize) {
    // SAFETY: caller contract.
    unsafe { kernels::memmove::memmove::<Swar>(dst.cast(), src.cast(), n) }
}

/// # Safety
/// C contract of index (legacy alias of strchr).
#[no_mangle]
pub unsafe extern "C" fn steelc_index(s: *const u8, c: i32) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe { steelc_strchr(s, c) }
}

/// # Safety
/// C contract of rindex (legacy alias of strrchr).
#[no_mangle]
pub unsafe extern "C" fn steelc_rindex(s: *const u8, c: i32) -> *mut u8 {
    // SAFETY: caller contract.
    unsafe { steelc_strrchr(s, c) }
}

/// # Safety
/// C contract of swab.
#[no_mangle]
pub unsafe extern "C" fn steelc_swab(src: *const c_void, dst: *mut c_void, n: isize) {
    // SAFETY: caller contract.
    unsafe { kernels::strcpy::swab(src.cast(), dst.cast(), n) }
}

/// # Safety
/// C contract of strlcpy (BSD).
#[no_mangle]
pub unsafe extern "C" fn steelc_strlcpy(dst: *mut u8, src: *const u8, n: usize) -> usize {
    // SAFETY: caller contract.
    unsafe { kernels::strcpy::strlcpy::<Swar>(dst, src, n) }
}

/// # Safety
/// C contract of strlcat (BSD).
#[no_mangle]
pub unsafe extern "C" fn steelc_strlcat(dst: *mut u8, src: *const u8, n: usize) -> usize {
    // SAFETY: caller contract.
    unsafe { kernels::strcpy::strlcat::<Swar>(dst, src, n) }
}

/// # Safety
/// C contract of strcoll (C locale: byte order = strcmp).
#[no_mangle]
pub unsafe extern "C" fn steelc_strcoll(a: *const u8, b: *const u8) -> i32 {
    // SAFETY: caller contract.
    unsafe { steelc_strcmp(a, b) }
}

/// # Safety
/// C contract of strxfrm (C locale: the transform is the identity —
/// copy when it fits, always return the untruncated length).
#[no_mangle]
pub unsafe extern "C" fn steelc_strxfrm(dst: *mut u8, src: *const u8, n: usize) -> usize {
    // SAFETY: caller contract.
    let l = unsafe { steelc_strlen(src) };
    if l < n {
        // SAFETY: caller contract — dst has room for n bytes.
        unsafe { core::ptr::copy_nonoverlapping(src, dst, l + 1) };
    }
    l
}
