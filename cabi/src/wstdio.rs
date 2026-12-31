//! Wide-character stdio surface (wchar.h stream functions): delegation
//! onto steelc-stdio::wide. Streams stay byte-buffered (musl model);
//! the wprintf family reuses the ONE printf core through the wide
//! sinks (fmt::Sink's payload methods).

use crate::errno::err;
use crate::stdio::{ensure, to_c_count, VaArgs};
use core::ffi::VaList;
use steelc_stdio::fmt as sfmt;
use steelc_stdio::wide::{self, FileWideSink, WideBufSink, WEOF};
use steelc_stdio::File;

/// # Safety
/// C contract of fwide.
#[no_mangle]
pub unsafe extern "C" fn steelc_fwide(f: *mut File, mode: i32) -> i32 {
    ensure();
    // SAFETY: caller contract.
    let f = unsafe { &mut *f };
    f.lock.lock();
    let r = f.fwide(mode, crate::locale::cur_utf8());
    f.lock.unlock();
    r
}

/// # Safety
/// C contract of fputwc.
#[no_mangle]
pub unsafe extern "C" fn steelc_fputwc(wc: u32, f: *mut File) -> u32 {
    ensure();
    // SAFETY: caller contract.
    let f = unsafe { &mut *f };
    f.lock.lock();
    let (r, ilseq) = wide::fputwc(f, wc, crate::locale::cur_utf8());
    f.lock.unlock();
    if ilseq {
        steelc_rt::errno::set(err::EILSEQ);
    }
    r
}

/// # Safety
/// C contract of putwchar.
#[no_mangle]
pub unsafe extern "C" fn steelc_putwchar(wc: u32) -> u32 {
    // SAFETY: stdout is open.
    unsafe { steelc_fputwc(wc, crate::stdio::steelc_stdout.0) }
}

/// # Safety
/// C contract of fgetwc.
#[no_mangle]
pub unsafe extern "C" fn steelc_fgetwc(f: *mut File) -> u32 {
    ensure();
    // SAFETY: caller contract.
    let f = unsafe { &mut *f };
    f.lock.lock();
    let (r, ilseq) = wide::fgetwc(f, crate::locale::cur_utf8());
    f.lock.unlock();
    if ilseq {
        steelc_rt::errno::set(err::EILSEQ);
    }
    r
}

/// # Safety
/// C contract of getwchar.
#[no_mangle]
pub unsafe extern "C" fn steelc_getwchar() -> u32 {
    // SAFETY: stdin is open.
    unsafe { steelc_fgetwc(crate::stdio::steelc_stdin.0) }
}

/// # Safety
/// C contract of ungetwc.
#[no_mangle]
pub unsafe extern "C" fn steelc_ungetwc(wc: u32, f: *mut File) -> u32 {
    ensure();
    if wc == WEOF {
        return WEOF;
    }
    // SAFETY: caller contract.
    let f = unsafe { &mut *f };
    f.lock.lock();
    let r = wide::ungetwc(f, wc, crate::locale::cur_utf8());
    f.lock.unlock();
    r
}

/// # Safety
/// C contract of fputws.
#[no_mangle]
pub unsafe extern "C" fn steelc_fputws(ws: *const u32, f: *mut File) -> i32 {
    ensure();
    // SAFETY: caller contract.
    let f = unsafe { &mut *f };
    f.lock.lock();
    // SAFETY: caller contract — ws NUL-terminated.
    let r = unsafe { wide::fputws(f, ws, crate::locale::cur_utf8()) };
    f.lock.unlock();
    r
}

/// # Safety
/// C contract of fgetws: `s` has room for `n` wide chars.
#[no_mangle]
pub unsafe extern "C" fn steelc_fgetws(s: *mut u32, n: i32, f: *mut File) -> *mut u32 {
    ensure();
    // SAFETY: caller contract.
    let f = unsafe { &mut *f };
    f.lock.lock();
    // SAFETY: caller contract.
    let ok = unsafe { wide::fgetws(f, s, n, crate::locale::cur_utf8()) };
    f.lock.unlock();
    if ok {
        s
    } else {
        core::ptr::null_mut()
    }
}

// ---- wprintf family ----

/// A wide format string converted to multibyte for the shared printf
/// core: a small stack buffer, falling back to the heap.
struct WFmt {
    ptr: *const u8,
    len: usize,
    heap: bool,
}

impl Drop for WFmt {
    fn drop(&mut self) {
        if self.heap {
            steelc_alloc::free(self.ptr.cast_mut());
        }
    }
}

/// Encode the wide format with the given LC_CTYPE. None = EILSEQ
/// (musl's vfwprintf fails on unencodable wchars in the format).
///
/// # Safety
/// `ws` is NUL-terminated.
unsafe fn wfmt_to_mb(ws: *const u32, utf8: bool, stack: &mut [u8; 512]) -> Option<WFmt> {
    use steelc_cstd::mb;
    // Pass 1: exact byte length.
    let mut len = 0usize;
    let mut i = 0usize;
    loop {
        // SAFETY: caller contract.
        let wc = unsafe { *ws.add(i) };
        if wc == 0 {
            break;
        }
        let mut buf = [0u8; 4];
        let n = mb::wcrtomb(&mut buf, wc, utf8);
        if n == mb::ILSEQ {
            return None;
        }
        len += n;
        i += 1;
    }
    let (dst, heap): (*mut u8, bool) = if len <= stack.len() {
        (stack.as_mut_ptr(), false)
    } else {
        let p = steelc_alloc::malloc(len);
        if p.is_null() {
            return None;
        }
        (p, true)
    };
    // Pass 2: encode.
    let mut at = 0usize;
    let mut i = 0usize;
    loop {
        // SAFETY: caller contract (the string is stable under the C
        // contract; a racing mutation is UB there, not here).
        let wc = unsafe { *ws.add(i) };
        if wc == 0 {
            break;
        }
        let mut buf = [0u8; 4];
        let n = mb::wcrtomb(&mut buf, wc, utf8);
        if n == mb::ILSEQ || at + n > len {
            if heap {
                steelc_alloc::free(dst);
            }
            return None;
        }
        // SAFETY: at + n <= len <= allocation size.
        unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), dst.add(at), n) };
        at += n;
        i += 1;
    }
    Some(WFmt {
        ptr: dst,
        len: at,
        heap,
    })
}

/// # Safety
/// C contract of vfwprintf.
#[no_mangle]
pub unsafe extern "C" fn steelc_vfwprintf(f: *mut File, fmt: *const u32, mut ap: VaList) -> i32 {
    ensure();
    // SAFETY: caller contract.
    let f = unsafe { &mut *f };
    f.lock.lock();
    let utf8 = f.wide_pin(crate::locale::cur_utf8());
    let mut stack = [0u8; 512];
    // SAFETY: caller contract — fmt NUL-terminated.
    let Some(mbfmt) = (unsafe { wfmt_to_mb(fmt, utf8, &mut stack) }) else {
        f.lock.unlock();
        steelc_rt::errno::set(err::EILSEQ);
        return -1;
    };
    // SAFETY: mbfmt holds len readable bytes.
    let bytes = unsafe { core::slice::from_raw_parts(mbfmt.ptr, mbfmt.len) };
    let r = sfmt::format(
        bytes,
        &mut VaArgs(&mut ap),
        &mut FileWideSink { f, utf8 },
        utf8,
    );
    f.lock.unlock();
    to_c_count(r)
}

/// # Safety
/// C contract of fwprintf.
#[no_mangle]
pub unsafe extern "C" fn steelc_fwprintf(f: *mut File, fmt: *const u32, ap: ...) -> i32 {
    // SAFETY: caller contract.
    unsafe { steelc_vfwprintf(f, fmt, ap) }
}

/// # Safety
/// C contract of wprintf.
#[no_mangle]
pub unsafe extern "C" fn steelc_wprintf(fmt: *const u32, ap: ...) -> i32 {
    // SAFETY: caller contract; stdout is open.
    unsafe { steelc_vfwprintf(crate::stdio::steelc_stdout.0, fmt, ap) }
}

/// # Safety
/// C contract of vwprintf.
#[no_mangle]
pub unsafe extern "C" fn steelc_vwprintf(fmt: *const u32, ap: VaList) -> i32 {
    // SAFETY: caller contract; stdout is open.
    unsafe { steelc_vfwprintf(crate::stdio::steelc_stdout.0, fmt, ap) }
}

/// # Safety
/// C contract of vswprintf: `s` has room for `n` wide chars.
#[no_mangle]
pub unsafe extern "C" fn steelc_vswprintf(
    s: *mut u32,
    n: usize,
    fmt: *const u32,
    mut ap: VaList,
) -> i32 {
    if n == 0 {
        return -1; // not even the terminator fits (musl)
    }
    let utf8 = crate::locale::cur_utf8();
    let mut stack = [0u8; 512];
    // SAFETY: caller contract — fmt NUL-terminated.
    let Some(mbfmt) = (unsafe { wfmt_to_mb(fmt, utf8, &mut stack) }) else {
        steelc_rt::errno::set(err::EILSEQ);
        return -1;
    };
    // SAFETY: mbfmt holds len readable bytes.
    let bytes = unsafe { core::slice::from_raw_parts(mbfmt.ptr, mbfmt.len) };
    let mut sink = WideBufSink::new(s, n, utf8);
    let r = sfmt::format(bytes, &mut VaArgs(&mut ap), &mut sink, utf8);
    // SAFETY: sink.len() <= n - 1 by construction.
    unsafe { s.add(sink.len()).write(0) };
    to_c_count(r)
}

/// # Safety
/// C contract of swprintf.
#[no_mangle]
pub unsafe extern "C" fn steelc_swprintf(s: *mut u32, n: usize, fmt: *const u32, ap: ...) -> i32 {
    // SAFETY: caller contract.
    unsafe { steelc_vswprintf(s, n, fmt, ap) }
}

// wscanf family: TODO phase W2 — generify scan::Source for wide input
// like ByteSrc/WideSrc on the strto side (fwscanf, wscanf, swscanf,
// vfwscanf, vwscanf, vswscanf).
