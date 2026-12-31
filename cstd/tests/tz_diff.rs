//! Differential test: our localtime_r (cstd::tz) against the HOST
//! libc, for the zone in /etc/localtime and three fixed POSIX TZ
//! strings, over random instants in 1900..2100. Hosted-only: the test
//! binary links the host libc, so `localtime_r` here is glibc's (or
//! qemu-target glibc under cross test). Skips politely when
//! /etc/localtime or the zoneinfo database is absent.

#![cfg(target_os = "linux")]

use std::ffi::{c_char, c_int, CStr, CString};
use steelc_cstd::time::Tm;
use steelc_cstd::tz;

/// Host libc struct tm (glibc/musl 64-bit layout, identical to ours).
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct CTm {
    tm_sec: c_int,
    tm_min: c_int,
    tm_hour: c_int,
    tm_mday: c_int,
    tm_mon: c_int,
    tm_year: c_int,
    tm_wday: c_int,
    tm_yday: c_int,
    tm_isdst: c_int,
    tm_gmtoff: i64,
    tm_zone: *const c_char,
}

extern "C" {
    fn localtime_r(t: *const i64, tm: *mut CTm) -> *mut CTm;
    fn setenv(name: *const c_char, value: *const c_char, overwrite: c_int) -> c_int;
    fn unsetenv(name: *const c_char) -> c_int;
    fn tzset();
}

fn host_localtime(t: i64) -> Option<CTm> {
    let mut tm = CTm {
        tm_zone: std::ptr::null(),
        ..Default::default()
    };
    // SAFETY: valid pointers; host contract.
    let r = unsafe { localtime_r(&t, &mut tm) };
    if r.is_null() {
        None
    } else {
        Some(tm)
    }
}

fn name_of(p: *const u8) -> String {
    if p.is_null() {
        return String::new();
    }
    // SAFETY: both libcs hand out NUL-terminated zone names.
    unsafe { CStr::from_ptr(p.cast()) }
        .to_string_lossy()
        .into_owned()
}

/// Compare for one instant; returns a description on mismatch.
fn compare(t: i64, label: &str, tzptr: *const c_char) -> Option<String> {
    let host = host_localtime(t);
    // SAFETY: tzptr is NULL or NUL-terminated.
    let ours: Option<Tm> = unsafe { tz::localtime(t, tzptr, false) };
    match (host, ours) {
        (None, None) => None,
        (Some(h), Some(o)) => {
            let hn = name_of(h.tm_zone.cast());
            let on = name_of(o.tm_zone);
            let same = h.tm_sec == o.tm_sec
                && h.tm_min == o.tm_min
                && h.tm_hour == o.tm_hour
                && h.tm_mday == o.tm_mday
                && h.tm_mon == o.tm_mon
                && h.tm_year == o.tm_year
                && h.tm_wday == o.tm_wday
                && h.tm_yday == o.tm_yday
                && (h.tm_isdst != 0) == (o.tm_isdst != 0)
                && h.tm_gmtoff == o.tm_gmtoff
                && hn == on;
            if same {
                None
            } else {
                Some(format!(
                    "{label} t={t}: host {}-{:02}-{:02} {:02}:{:02}:{:02} off={} dst={} zone={hn} \
                     vs ours {}-{:02}-{:02} {:02}:{:02}:{:02} off={} dst={} zone={on}",
                    h.tm_year + 1900,
                    h.tm_mon + 1,
                    h.tm_mday,
                    h.tm_hour,
                    h.tm_min,
                    h.tm_sec,
                    h.tm_gmtoff,
                    h.tm_isdst,
                    o.tm_year + 1900,
                    o.tm_mon + 1,
                    o.tm_mday,
                    o.tm_hour,
                    o.tm_min,
                    o.tm_sec,
                    o.tm_gmtoff,
                    o.tm_isdst,
                ))
            }
        }
        (h, o) => Some(format!(
            "{label} t={t}: host some={} ours some={}",
            h.is_some(),
            o.is_some()
        )),
    }
}

/// Deterministic xorshift over 1900-01-01..2100-01-01.
fn instants() -> Vec<i64> {
    let mut v = Vec::new();
    let mut x = 0x9E3779B97F4A7C15u64;
    for _ in 0..200 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let span = 4_102_444_800i64 - (-2_208_988_800i64);
        v.push(-2_208_988_800i64 + (x % span as u64) as i64);
    }
    // Known-delicate instants: DST edges and the epoch.
    v.extend_from_slice(&[
        0,
        1_774_746_000 - 1,
        1_774_746_000,
        1_792_890_000 - 1,
        1_792_890_000,
    ]);
    v
}

/// Host TZ env and our zone cache are process-global: serialize.
static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

#[test]
fn differential_fixed_tz_strings() {
    let _g = ENV_LOCK.lock().unwrap();
    let mut bad = Vec::new();
    for tzs in [
        "UTC0",
        "CET-1CEST,M3.5.0,M10.5.0/3",
        "EST5EDT,M3.2.0,M11.1.0",
    ] {
        let c = CString::new(tzs).unwrap();
        let name = CString::new("TZ").unwrap();
        // SAFETY: NUL-terminated strings; single-threaded test binary.
        unsafe {
            setenv(name.as_ptr(), c.as_ptr(), 1);
            tzset();
        }
        // Pre-1970 instants are excluded for plain POSIX TZ strings:
        // glibc does not apply the DST rules before 1970 there, musl
        // applies them to every year (no year clamp in __secs_to_zone)
        // — we follow musl (verified: all host mismatches on the full
        // range were exactly the pre-1970 DST summers).
        for t in instants().into_iter().filter(|&t| t >= 0) {
            if let Some(msg) = compare(t, tzs, c.as_ptr()) {
                bad.push(msg);
            }
        }
    }
    assert!(
        bad.is_empty(),
        "{} mismatches:\n{}",
        bad.len(),
        bad.join("\n")
    );
}

#[test]
fn differential_etc_localtime() {
    let _g = ENV_LOCK.lock().unwrap();
    if !std::path::Path::new("/etc/localtime").exists() {
        eprintln!("skipped: no /etc/localtime");
        return;
    }
    let name = CString::new("TZ").unwrap();
    // SAFETY: NUL-terminated; single-threaded test binary.
    unsafe {
        unsetenv(name.as_ptr());
        tzset();
    }
    let mut bad = Vec::new();
    for t in instants() {
        if let Some(msg) = compare(t, "/etc/localtime", std::ptr::null()) {
            bad.push(msg);
        }
    }
    assert!(
        bad.is_empty(),
        "{} mismatches:\n{}",
        bad.len(),
        bad.join("\n")
    );
}
