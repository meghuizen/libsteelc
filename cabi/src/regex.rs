//! POSIX regex ABI (musl regex.h layout): regcomp/regexec/regerror/
//! regfree. Delegation only; the engine lives in steelc-regex.

use core::ffi::{c_char, c_void};
use steelc_regex::Regex;

/// musl's regex_t: we own __opaque (a Box<Regex>); size and re_nsub
/// placement are ABI.
#[repr(C)]
pub struct RegexT {
    re_nsub: usize,
    __opaque: *mut c_void,
    __padding: [*mut c_void; 4],
    __nsub2: usize,
    __padding2: c_char,
}

/// musl's regmatch_t (regoff_t = long on all steelc targets).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct RegmatchT {
    rm_so: i64,
    rm_eo: i64,
}

const _: () = {
    assert!(core::mem::size_of::<RegexT>() == 64);
    assert!(core::mem::offset_of!(RegexT, re_nsub) == 0);
    assert!(core::mem::size_of::<RegmatchT>() == 16);
};

const REG_NOMATCH: i32 = 1;
const REG_ESPACE: i32 = 12;

/// # Safety
/// C contract of regcomp: `preg` writable, `pattern` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_regcomp(preg: *mut RegexT, pattern: *const u8, cflags: i32) -> i32 {
    if preg.is_null() || pattern.is_null() {
        return REG_ESPACE;
    }
    // SAFETY: caller contract.
    let len = unsafe { crate::string::steelc_strlen(pattern) };
    // SAFETY: as above.
    let pat = unsafe { core::slice::from_raw_parts(pattern, len) };
    match Regex::compile(pat, cflags) {
        Ok(re) => {
            let nsub = re.nsub();
            let boxed = rust_alloc::boxed::Box::new(re);
            // SAFETY: preg is writable per contract.
            unsafe {
                (*preg).re_nsub = nsub;
                (*preg).__opaque = rust_alloc::boxed::Box::into_raw(boxed).cast();
                (*preg).__padding = [core::ptr::null_mut(); 4];
                (*preg).__nsub2 = 0;
                (*preg).__padding2 = 0;
            }
            0
        }
        Err(e) => e,
    }
}

/// # Safety
/// C contract of regexec.
#[no_mangle]
pub unsafe extern "C" fn steelc_regexec(
    preg: *const RegexT,
    string: *const u8,
    nmatch: usize,
    pmatch: *mut RegmatchT,
    eflags: i32,
) -> i32 {
    if preg.is_null() || string.is_null() {
        return REG_NOMATCH;
    }
    // SAFETY: caller contract; __opaque was set by regcomp.
    let re = unsafe { &*(*preg).__opaque.cast::<Regex>() };
    // SAFETY: caller contract.
    let len = unsafe { crate::string::steelc_strlen(string) };
    // SAFETY: as above.
    let input = unsafe { core::slice::from_raw_parts(string, len) };
    // Stack scratch for the common case; spill for many groups.
    let want = re.nsub() + 1;
    let mut small = [(-1i64, -1i64); 16];
    let mut big;
    let out: &mut [(i64, i64)] = if want <= 16 {
        &mut small[..want]
    } else {
        big = rust_alloc::vec![(-1i64, -1i64); want];
        &mut big[..]
    };
    match re.exec(input, eflags, out) {
        Ok(true) => {
            if nmatch > 0 && !pmatch.is_null() && !re_nosub(re) {
                for k in 0..nmatch {
                    let (so, eo) = out.get(k).copied().unwrap_or((-1, -1));
                    // SAFETY: pmatch has nmatch entries per contract.
                    unsafe {
                        pmatch.add(k).write(RegmatchT {
                            rm_so: so,
                            rm_eo: eo,
                        })
                    };
                }
            }
            0
        }
        Ok(false) => REG_NOMATCH,
        Err(e) => e,
    }
}

fn re_nosub(re: &Regex) -> bool {
    re.nosub()
}

/// # Safety
/// C contract of regfree (only a regex_t set up by regcomp).
#[no_mangle]
pub unsafe extern "C" fn steelc_regfree(preg: *mut RegexT) {
    if preg.is_null() {
        return;
    }
    // SAFETY: caller contract — __opaque came from Box::into_raw.
    unsafe {
        let p = (*preg).__opaque.cast::<Regex>();
        if !p.is_null() {
            drop(rust_alloc::boxed::Box::from_raw(p));
            (*preg).__opaque = core::ptr::null_mut();
        }
    }
}

static MSGS: [&[u8]; 15] = [
    b"No error\0",
    b"No match\0",
    b"Invalid regexp\0",
    b"Unknown collating element\0",
    b"Unknown character class name\0",
    b"Trailing backslash\0",
    b"Invalid back reference\0",
    b"Missing ']'\0",
    b"Missing ')'\0",
    b"Missing '}'\0",
    b"Invalid contents of {}\0",
    b"Invalid character range\0",
    b"Out of memory\0",
    b"Repetition not preceded by valid expression\0",
    b"Unknown error\0",
];

/// # Safety
/// C contract of regerror: `buf` has `size` writable bytes (size may be
/// 0). Returns the full message length + 1.
#[no_mangle]
pub unsafe extern "C" fn steelc_regerror(
    errcode: i32,
    _preg: *const RegexT,
    buf: *mut u8,
    size: usize,
) -> usize {
    let msg = MSGS
        .get(if (0..14).contains(&errcode) {
            errcode as usize
        } else {
            14
        })
        .unwrap();
    if size > 0 && !buf.is_null() {
        let n = (msg.len()).min(size); // incl. NUL when it fits
                                       // SAFETY: caller contract.
        unsafe {
            core::ptr::copy_nonoverlapping(msg.as_ptr(), buf, n);
            *buf.add(n - 1) = 0;
        }
    }
    msg.len()
}
