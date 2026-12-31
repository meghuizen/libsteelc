//! getopt(3) ABI: the four public data symbols plus the entry point;
//! the state machine is cstd::getopt.

use core::ffi::{c_char, c_int};
use steelc_cstd::getopt::{getopt_step, State};

/// Public optind (musl initial value 1).
#[no_mangle]
pub static mut optind: c_int = 1;
/// Public opterr: print diagnostics by default.
#[no_mangle]
pub static mut opterr: c_int = 1;
/// Public optopt.
#[no_mangle]
pub static mut optopt: c_int = 0;
/// Public optarg.
#[no_mangle]
pub static mut optarg: *mut c_char = core::ptr::null_mut();

static mut OPTPOS: usize = 0;

/// getopt(3).
///
/// # Safety
/// argv/optstring per the C contract; not thread-safe (per POSIX).
#[no_mangle]
pub unsafe extern "C" fn steelc_getopt(
    argc: c_int,
    argv: *const *mut c_char,
    optstring: *const c_char,
) -> c_int {
    if optstring.is_null() {
        return -1;
    }
    // SAFETY: single-threaded contract of getopt.
    let (ind, pos) = unsafe { (optind, OPTPOS) };
    // musl: optind reset to re-scan also resets position.
    let mut st = State {
        optind: if ind < 1 { 1 } else { ind },
        optpos: if ind < 1 { 0 } else { pos },
        optarg: core::ptr::null_mut(),
        optopt: 0,
    };
    // SAFETY: optstring NUL-terminated.
    let os_len = unsafe { crate::string::steelc_strlen(optstring.cast()) };
    // SAFETY: os_len bytes exist.
    let os = unsafe { core::slice::from_raw_parts(optstring.cast::<u8>(), os_len) };
    // SAFETY: argv per contract.
    let (c, diag) = unsafe { getopt_step(&mut st, argc, argv, os) };
    // SAFETY: single-threaded contract.
    unsafe {
        optind = st.optind;
        OPTPOS = st.optpos;
        optarg = st.optarg;
        if st.optopt != 0 {
            optopt = st.optopt;
        }
        if opterr != 0 {
            if let Some((ch, colon)) = diag {
                if !colon {
                    let mut msg = *b": unrecognized option: -?\n\0";
                    let n = msg.len();
                    msg[n - 3] = ch;
                    if !argv.is_null() && !(*argv).is_null() {
                        crate::stdio::steelc_fputs((*argv).cast(), crate::stdio::steelc_stderr.0);
                    }
                    crate::stdio::steelc_fputs(msg.as_ptr(), crate::stdio::steelc_stderr.0);
                }
            }
        }
    }
    c
}
