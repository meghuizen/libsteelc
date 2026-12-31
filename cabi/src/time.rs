//! time.h ABI: time/gmtime/localtime/mktime/strftime. Calendar logic
//! lives in cstd::time; the locale model is UTC-only (musl without
//! /etc/localtime; TODO phase 2: TZ parsing).

use core::ffi::{c_char, c_long};
use steelc_cstd::time::{secs_to_tm, strftime as strftime_core, tm_to_secs, Tm};

/// time(2) via CLOCK_REALTIME.
///
/// # Safety
/// `t` NULL or a valid time_t.
#[no_mangle]
pub unsafe extern "C" fn steelc_time(t: *mut i64) -> i64 {
    let ns = steelc_sys::clock_gettime_ns(0);
    let sec = ns.div_euclid(1_000_000_000);
    if !t.is_null() {
        // SAFETY: caller contract.
        unsafe { *t = sec };
    }
    sec
}

/// clock_gettime(3): thin syscall delegation.
///
/// # Safety
/// `ts` points at timespec storage.
#[no_mangle]
pub unsafe extern "C" fn steelc_clock_gettime(clock: i32, ts: *mut u8) -> i32 {
    // SAFETY: caller contract.
    crate::errno::set_errno_neg(unsafe { steelc_sys::clock_gettime(clock as usize, ts) }) as i32
}

/// nanosleep(2): thin syscall delegation (kernel fills `rem` on EINTR).
///
/// # Safety
/// `req` is a valid timespec; `rem` is null or timespec storage.
#[no_mangle]
pub unsafe extern "C" fn steelc_nanosleep(req: *const u8, rem: *mut u8) -> i32 {
    // SAFETY: caller contract.
    crate::errno::set_errno_neg(unsafe { steelc_sys::nanosleep_ts(req, rem) }) as i32
}

/// Static tm for gmtime/localtime (per musl: one shared object).
static mut STATIC_TM: Tm = Tm {
    tm_sec: 0,
    tm_min: 0,
    tm_hour: 0,
    tm_mday: 0,
    tm_mon: 0,
    tm_year: 0,
    tm_wday: 0,
    tm_yday: 0,
    tm_isdst: 0,
    tm_gmtoff: 0,
    tm_zone: core::ptr::null(),
};

/// gmtime_r(3).
///
/// # Safety
/// `t` and `out` valid.
#[no_mangle]
pub unsafe extern "C" fn steelc_gmtime_r(t: *const i64, out: *mut Tm) -> *mut Tm {
    // SAFETY: caller contract.
    let secs = unsafe { *t };
    match secs_to_tm(secs) {
        Some(tm) => {
            // SAFETY: out valid per contract.
            unsafe { *out = tm };
            out
        }
        None => {
            steelc_rt::errno::set(75); // EOVERFLOW
            core::ptr::null_mut()
        }
    }
}

/// gmtime(3): static storage.
///
/// # Safety
/// `t` valid; result shared (not thread-safe, per C).
#[no_mangle]
pub unsafe extern "C" fn steelc_gmtime(t: *const i64) -> *mut Tm {
    // SAFETY: single static, C contract accepts the race.
    unsafe { steelc_gmtime_r(t, core::ptr::addr_of_mut!(STATIC_TM)) }
}

/// localtime_r(3): UTC (no tzdata).
///
/// # Safety
/// As gmtime_r.
#[no_mangle]
pub unsafe extern "C" fn steelc_localtime_r(t: *const i64, out: *mut Tm) -> *mut Tm {
    // SAFETY: caller contract.
    unsafe { steelc_gmtime_r(t, out) }
}

/// localtime(3).
///
/// # Safety
/// As gmtime.
#[no_mangle]
pub unsafe extern "C" fn steelc_localtime(t: *const i64) -> *mut Tm {
    // SAFETY: caller contract.
    unsafe { steelc_gmtime(t) }
}

/// mktime(3) == timegm in the UTC model. Normalizes `tm`.
///
/// # Safety
/// `tm` valid.
#[no_mangle]
pub unsafe extern "C" fn steelc_mktime(tm: *mut Tm) -> i64 {
    // SAFETY: caller contract.
    let t = tm_to_secs(unsafe { &*tm });
    if let Some(norm) = secs_to_tm(t) {
        // SAFETY: caller contract.
        unsafe { *tm = norm };
    }
    t
}

/// timegm(3).
///
/// # Safety
/// `tm` valid.
#[no_mangle]
pub unsafe extern "C" fn steelc_timegm(tm: *mut Tm) -> i64 {
    // SAFETY: caller contract.
    unsafe { steelc_mktime(tm) }
}

/// strftime(3).
///
/// # Safety
/// `buf` valid for `n`; `fmt` NUL-terminated; `tm` valid.
#[no_mangle]
pub unsafe extern "C" fn steelc_strftime(
    buf: *mut c_char,
    n: usize,
    fmt: *const c_char,
    tm: *const Tm,
) -> usize {
    if buf.is_null() || n == 0 || fmt.is_null() || tm.is_null() {
        return 0;
    }
    // SAFETY: caller contract.
    let fmt_len = unsafe { crate::string::steelc_strlen(fmt.cast()) };
    // SAFETY: caller contract.
    unsafe {
        strftime_core(
            core::slice::from_raw_parts_mut(buf.cast(), n),
            core::slice::from_raw_parts(fmt.cast(), fmt_len),
            &*tm,
        )
    }
}

/// clock(3): process CPU time in CLOCKS_PER_SEC (1e6) units.
#[no_mangle]
pub extern "C" fn steelc_clock() -> c_long {
    const CLOCK_PROCESS_CPUTIME_ID: usize = 2;
    let ns = steelc_sys::clock_gettime_ns(CLOCK_PROCESS_CPUTIME_ID);
    (ns / 1000) as c_long
}

/// tzname[2]: "UTC"/"UTC" in our UTC-only model.
#[no_mangle]
pub static mut tzname: [*const c_char; 2] = [UTC_NAME.as_ptr().cast(), UTC_NAME.as_ptr().cast()];
/// timezone: seconds west of UTC (0).
#[no_mangle]
pub static mut timezone: c_long = 0;
/// daylight: DST flag (0).
#[no_mangle]
pub static mut daylight: core::ffi::c_int = 0;

static UTC_NAME: &[u8; 4] = b"UTC\0";

/// tzset(3): no-op in the UTC-only model (TODO phase 2: TZ parsing).
#[no_mangle]
pub extern "C" fn steelc_tzset() {}
