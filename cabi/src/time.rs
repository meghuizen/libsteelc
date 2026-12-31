//! time.h ABI: time/gmtime/localtime/mktime/strftime/tzset. Calendar
//! logic lives in cstd::time, time zones (TZif + POSIX TZ parsing, the
//! seqlock zone cache) in cstd::tz; this layer only wires the TZ env
//! value, AT_SECURE and errno, and keeps the tzname/timezone/daylight
//! data symbols in sync after every zone-touching call (musl updates
//! its globals inside do_tzset; same observable behavior).

use core::ffi::{c_char, c_long};
use steelc_cstd::time::{secs_to_tm, strftime as strftime_core, tm_to_secs, Tm};
use steelc_cstd::tz;

/// The current TZ environment value (NULL when unset).
fn tz_env() -> *const c_char {
    // SAFETY: literal is NUL-terminated; env_cell is the live environ.
    unsafe { steelc_cstd::env::getenv(crate::stdlib::env_cell(), c"TZ".as_ptr()) }
}

/// Refresh the tzname/timezone/daylight data symbols from the active
/// zone (call after any entry point that may have (re)loaded it).
fn sync_tz_globals() {
    let (n0, n1, tzv, dl) = tz::globals();
    // SAFETY: plain stores into the ABI data symbols; concurrent reads
    // from C are the same C-contract race musl has.
    unsafe {
        *core::ptr::addr_of_mut!(tzname) = [n0.cast(), n1.cast()];
        *core::ptr::addr_of_mut!(timezone) = tzv as c_long;
        *core::ptr::addr_of_mut!(daylight) = dl;
    }
}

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

/// localtime_r(3): the active zone (TZ env > /etc/localtime > UTC).
///
/// # Safety
/// As gmtime_r.
#[no_mangle]
pub unsafe extern "C" fn steelc_localtime_r(t: *const i64, out: *mut Tm) -> *mut Tm {
    // SAFETY: caller contract.
    let secs = unsafe { *t };
    // SAFETY: tz_env() is NULL or NUL-terminated.
    match unsafe { tz::localtime(secs, tz_env(), steelc_rt::secure()) } {
        Some(tm) => {
            // SAFETY: out valid per contract.
            unsafe { *out = tm };
            sync_tz_globals();
            out
        }
        None => {
            steelc_rt::errno::set(75); // EOVERFLOW
            core::ptr::null_mut()
        }
    }
}

/// localtime(3): static storage.
///
/// # Safety
/// As gmtime.
#[no_mangle]
pub unsafe extern "C" fn steelc_localtime(t: *const i64) -> *mut Tm {
    // SAFETY: single static, C contract accepts the race.
    unsafe { steelc_localtime_r(t, core::ptr::addr_of_mut!(STATIC_TM)) }
}

/// mktime(3): local wall time -> epoch, honoring the tm_isdst hint
/// (musl mktime.c semantics for DST gaps/overlaps). Normalizes `tm`.
///
/// # Safety
/// `tm` valid.
#[no_mangle]
pub unsafe extern "C" fn steelc_mktime(tm: *mut Tm) -> i64 {
    // SAFETY: caller contract; tz_env() NULL or NUL-terminated.
    match unsafe { tz::mktime(&*tm, tz_env(), steelc_rt::secure()) } {
        Some((t, norm)) => {
            // SAFETY: caller contract.
            unsafe { *tm = norm };
            sync_tz_globals();
            t
        }
        None => {
            steelc_rt::errno::set(75); // EOVERFLOW
            -1
        }
    }
}

/// timegm(3): pure UTC (never consults the zone). Normalizes `tm`.
///
/// # Safety
/// `tm` valid.
#[no_mangle]
pub unsafe extern "C" fn steelc_timegm(tm: *mut Tm) -> i64 {
    // SAFETY: caller contract.
    let t = tm_to_secs(unsafe { &*tm });
    match secs_to_tm(t) {
        Some(norm) => {
            // SAFETY: caller contract.
            unsafe { *tm = norm };
            t
        }
        None => {
            steelc_rt::errno::set(75); // EOVERFLOW
            -1
        }
    }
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

/// tzname[2]: std/DST names of the active zone ("UTC"/"UTC" until the
/// first zone load).
#[no_mangle]
pub static mut tzname: [*const c_char; 2] = [UTC_NAME.as_ptr().cast(), UTC_NAME.as_ptr().cast()];
/// timezone: seconds west of UTC for standard time.
#[no_mangle]
pub static mut timezone: c_long = 0;
/// daylight: nonzero when the zone has DST rules.
#[no_mangle]
pub static mut daylight: core::ffi::c_int = 0;

static UTC_NAME: &[u8; 4] = b"UTC\0";

/// tzset(3): (re)load the zone from TZ / /etc/localtime and publish
/// tzname/timezone/daylight.
#[no_mangle]
pub extern "C" fn steelc_tzset() {
    // SAFETY: tz_env() is NULL or NUL-terminated.
    unsafe { tz::tzset(tz_env(), steelc_rt::secure()) };
    sync_tz_globals();
}
