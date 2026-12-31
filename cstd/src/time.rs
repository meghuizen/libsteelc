//! Calendar math: musl's __secs_to_tm / __tm_to_secs (ported, MIT) and
//! a C-locale strftime. No timezone database: the locale model is
//! UTC-only, matching musl without /etc/localtime (TODO phase 2: TZ
//! env parsing + zoneinfo).

/// Broken-down time, musl `struct tm` field order (libc ABI layout is
/// applied in cabi; this is the logic-side mirror, same offsets).
#[repr(C)]
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Tm {
    /// Seconds 0-60.
    pub tm_sec: i32,
    /// Minutes 0-59.
    pub tm_min: i32,
    /// Hours 0-23.
    pub tm_hour: i32,
    /// Day of month 1-31.
    pub tm_mday: i32,
    /// Month 0-11.
    pub tm_mon: i32,
    /// Years since 1900.
    pub tm_year: i32,
    /// Day of week 0-6, Sunday = 0.
    pub tm_wday: i32,
    /// Day of year 0-365.
    pub tm_yday: i32,
    /// DST flag (always 0: UTC).
    pub tm_isdst: i32,
    /// Offset from UTC in seconds (always 0).
    pub tm_gmtoff: i64,
    /// Zone name (always "UTC").
    pub tm_zone: *const u8,
}

/// NUL-terminated zone name for tm_zone.
pub static UTC: &[u8; 4] = b"UTC\0";

/// 2000-03-01 (mod-400-year cycle point), musl's LEAPOCH.
const LEAPOCH: i64 = 946_684_800 + 86400 * (31 + 29);
const DAYS_PER_400Y: i64 = 365 * 400 + 97;
const DAYS_PER_100Y: i64 = 365 * 100 + 24;
const DAYS_PER_4Y: i64 = 365 * 4 + 1;
/// Month lengths starting from March (musl).
const DAYS_IN_MONTH: [i64; 12] = [31, 30, 31, 30, 31, 31, 30, 31, 30, 31, 31, 29];

/// musl __secs_to_tm: UTC broken-down time. None on overflow
/// (year outside i32).
pub fn secs_to_tm(t: i64) -> Option<Tm> {
    // Reject out-of-int32-year times, as musl does.
    if !(-8_467_712_985_600_000..=8_467_714_612_828_799).contains(&t) {
        return None;
    }
    let secs = t - LEAPOCH;
    let mut days = secs.div_euclid(86400);
    let remsecs = secs.rem_euclid(86400);
    let wday = (3 + days).rem_euclid(7);

    let mut qc_cycles = days.div_euclid(DAYS_PER_400Y);
    days = days.rem_euclid(DAYS_PER_400Y);

    let mut c_cycles = days / DAYS_PER_100Y;
    if c_cycles == 4 {
        c_cycles -= 1;
    }
    days -= c_cycles * DAYS_PER_100Y;

    let mut q_cycles = days / DAYS_PER_4Y;
    if q_cycles == 25 {
        q_cycles -= 1;
    }
    days -= q_cycles * DAYS_PER_4Y;

    let mut remyears = days / 365;
    if remyears == 4 {
        remyears -= 1;
    }
    days -= remyears * 365;

    let leap = i64::from(remyears == 0 && (q_cycles != 0 || c_cycles == 0));
    let mut yday = days + 31 + 28 + leap;
    if yday >= 365 + leap {
        yday -= 365 + leap;
    }

    let mut years = remyears + 4 * q_cycles + 100 * c_cycles + 400 * qc_cycles;
    let mut months = 0i64;
    while DAYS_IN_MONTH[months as usize] <= days {
        days -= DAYS_IN_MONTH[months as usize];
        months += 1;
    }
    if months >= 10 {
        months -= 12;
        years += 1;
    }
    qc_cycles = 0; // silence unused reuse
    let _ = qc_cycles;

    let year100 = years + 100; // tm_year is years-1900; LEAPOCH year is 2000.
    if year100 > i64::from(i32::MAX) || year100 < i64::from(i32::MIN) {
        return None;
    }
    Some(Tm {
        tm_year: year100 as i32,
        tm_mon: (months + 2) as i32,
        tm_mday: (days + 1) as i32,
        tm_wday: wday as i32,
        tm_yday: yday as i32,
        tm_hour: (remsecs / 3600) as i32,
        tm_min: (remsecs / 60 % 60) as i32,
        tm_sec: (remsecs % 60) as i32,
        tm_isdst: 0,
        tm_gmtoff: 0,
        tm_zone: UTC.as_ptr(),
    })
}

fn is_leap(y: i64) -> bool {
    // y is years since 1900.
    let y = y + 1900;
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

/// musl __month_to_secs.
fn month_to_secs(month: i32, leap: bool) -> i64 {
    const SECS_THROUGH_MONTH: [i64; 12] = [
        0,
        31 * 86400,
        59 * 86400,
        90 * 86400,
        120 * 86400,
        151 * 86400,
        181 * 86400,
        212 * 86400,
        243 * 86400,
        273 * 86400,
        304 * 86400,
        334 * 86400,
    ];
    let mut t = SECS_THROUGH_MONTH[month as usize];
    if leap && month >= 2 {
        t += 86400;
    }
    t
}

/// musl __year_to_secs (years since 1900, Gregorian).
fn year_to_secs(year: i64) -> i64 {
    // Days from 1970-01-01 to year-01-01: 365 per year plus the leap
    // days of the Gregorian years strictly before `year`.
    let y = year + 1900;
    let leaps = |n: i64| n.div_euclid(4) - n.div_euclid(100) + n.div_euclid(400);
    let days = 365 * (y - 1970) + leaps(y - 1) - leaps(1969);
    days * 86400
}

/// mktime/timegm core: normalize `tm` and return seconds since epoch
/// (UTC; mktime == timegm in our locale model).
pub fn tm_to_secs(tm: &Tm) -> i64 {
    let mut year = i64::from(tm.tm_year);
    let mut month = tm.tm_mon;
    if !(0..12).contains(&month) {
        let adj = month.div_euclid(12);
        month = month.rem_euclid(12);
        year += i64::from(adj);
    }
    let mut t = year_to_secs(year);
    t += month_to_secs(month, is_leap(year));
    t += 86400 * (i64::from(tm.tm_mday) - 1);
    t += 3600 * i64::from(tm.tm_hour);
    t += 60 * i64::from(tm.tm_min);
    t += i64::from(tm.tm_sec);
    t
}

const WDAY_SHORT: [&[u8]; 7] = [b"Sun", b"Mon", b"Tue", b"Wed", b"Thu", b"Fri", b"Sat"];
const WDAY_LONG: [&[u8]; 7] = [
    b"Sunday",
    b"Monday",
    b"Tuesday",
    b"Wednesday",
    b"Thursday",
    b"Friday",
    b"Saturday",
];
const MON_SHORT: [&[u8]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];
const MON_LONG: [&[u8]; 12] = [
    b"January",
    b"February",
    b"March",
    b"April",
    b"May",
    b"June",
    b"July",
    b"August",
    b"September",
    b"October",
    b"November",
    b"December",
];

struct Out<'a> {
    buf: &'a mut [u8],
    pos: usize,
    overflow: bool,
}

impl Out<'_> {
    fn push(&mut self, s: &[u8]) {
        for &b in s {
            if self.pos < self.buf.len() {
                self.buf[self.pos] = b;
                self.pos += 1;
            } else {
                self.overflow = true;
            }
        }
    }
    fn num(&mut self, v: i64, width: usize, pad: u8) {
        let mut tmp = [0u8; 20];
        let neg = v < 0;
        let mut u = v.unsigned_abs();
        let mut i = tmp.len();
        loop {
            i -= 1;
            tmp[i] = b'0' + (u % 10) as u8;
            u /= 10;
            if u == 0 {
                break;
            }
        }
        let digits = tmp.len() - i;
        if neg {
            self.push(b"-");
        }
        for _ in digits..width {
            self.push(&[pad]);
        }
        self.push(&tmp[i..]);
    }
}

/// strftime(3), C locale, UTC zone. Returns bytes written (excl. NUL),
/// or 0 when the buffer is too small (POSIX).
pub fn strftime(buf: &mut [u8], fmt: &[u8], tm: &Tm) -> usize {
    if buf.is_empty() {
        return 0;
    }
    let (maxlen, w) = {
        let len = buf.len() - 1; // room for NUL
        (len, buf)
    };
    let mut out = Out {
        buf: &mut w[..maxlen],
        pos: 0,
        overflow: false,
    };
    let wd = tm.tm_wday.rem_euclid(7) as usize;
    let mo = tm.tm_mon.rem_euclid(12) as usize;
    let mut i = 0;
    while i < fmt.len() {
        if fmt[i] != b'%' {
            out.push(&fmt[i..=i]);
            i += 1;
            continue;
        }
        i += 1;
        // Skip E/O modifiers (C locale: no effect).
        if matches!(fmt.get(i), Some(b'E') | Some(b'O')) {
            i += 1;
        }
        let Some(&spec) = fmt.get(i) else { break };
        i += 1;
        match spec {
            b'a' => out.push(WDAY_SHORT[wd]),
            b'A' => out.push(WDAY_LONG[wd]),
            b'b' | b'h' => out.push(MON_SHORT[mo]),
            b'B' => out.push(MON_LONG[mo]),
            b'c' => {
                // "%a %b %e %H:%M:%S %Y"
                out.push(WDAY_SHORT[wd]);
                out.push(b" ");
                out.push(MON_SHORT[mo]);
                out.push(b" ");
                out.num(i64::from(tm.tm_mday), 2, b' ');
                out.push(b" ");
                out.num(i64::from(tm.tm_hour), 2, b'0');
                out.push(b":");
                out.num(i64::from(tm.tm_min), 2, b'0');
                out.push(b":");
                out.num(i64::from(tm.tm_sec), 2, b'0');
                out.push(b" ");
                out.num(i64::from(tm.tm_year) + 1900, 4, b'0');
            }
            b'C' => out.num((i64::from(tm.tm_year) + 1900).div_euclid(100), 2, b'0'),
            b'd' => out.num(i64::from(tm.tm_mday), 2, b'0'),
            b'D' => {
                out.num(i64::from(tm.tm_mon) + 1, 2, b'0');
                out.push(b"/");
                out.num(i64::from(tm.tm_mday), 2, b'0');
                out.push(b"/");
                out.num((i64::from(tm.tm_year) + 1900).rem_euclid(100), 2, b'0');
            }
            b'e' => out.num(i64::from(tm.tm_mday), 2, b' '),
            b'F' => {
                out.num(i64::from(tm.tm_year) + 1900, 4, b'0');
                out.push(b"-");
                out.num(i64::from(tm.tm_mon) + 1, 2, b'0');
                out.push(b"-");
                out.num(i64::from(tm.tm_mday), 2, b'0');
            }
            b'H' => out.num(i64::from(tm.tm_hour), 2, b'0'),
            b'I' => {
                let h = tm.tm_hour % 12;
                out.num(i64::from(if h == 0 { 12 } else { h }), 2, b'0');
            }
            b'j' => out.num(i64::from(tm.tm_yday) + 1, 3, b'0'),
            b'k' => out.num(i64::from(tm.tm_hour), 2, b' '),
            b'l' => {
                let h = tm.tm_hour % 12;
                out.num(i64::from(if h == 0 { 12 } else { h }), 2, b' ');
            }
            b'm' => out.num(i64::from(tm.tm_mon) + 1, 2, b'0'),
            b'M' => out.num(i64::from(tm.tm_min), 2, b'0'),
            b'n' => out.push(b"\n"),
            b'p' => out.push(if tm.tm_hour < 12 { b"AM" } else { b"PM" }),
            b'P' => out.push(if tm.tm_hour < 12 { b"am" } else { b"pm" }),
            b'r' => {
                let h = tm.tm_hour % 12;
                out.num(i64::from(if h == 0 { 12 } else { h }), 2, b'0');
                out.push(b":");
                out.num(i64::from(tm.tm_min), 2, b'0');
                out.push(b":");
                out.num(i64::from(tm.tm_sec), 2, b'0');
                out.push(if tm.tm_hour < 12 { b" AM" } else { b" PM" });
            }
            b'R' => {
                out.num(i64::from(tm.tm_hour), 2, b'0');
                out.push(b":");
                out.num(i64::from(tm.tm_min), 2, b'0');
            }
            b's' => out.num(tm_to_secs(tm), 1, b'0'),
            b'S' => out.num(i64::from(tm.tm_sec), 2, b'0'),
            b't' => out.push(b"\t"),
            b'T' => {
                out.num(i64::from(tm.tm_hour), 2, b'0');
                out.push(b":");
                out.num(i64::from(tm.tm_min), 2, b'0');
                out.push(b":");
                out.num(i64::from(tm.tm_sec), 2, b'0');
            }
            b'u' => out.num(
                i64::from(if tm.tm_wday == 0 { 7 } else { tm.tm_wday }),
                1,
                b'0',
            ),
            b'w' => out.num(i64::from(tm.tm_wday), 1, b'0'),
            b'x' => {
                out.num(i64::from(tm.tm_mon) + 1, 2, b'0');
                out.push(b"/");
                out.num(i64::from(tm.tm_mday), 2, b'0');
                out.push(b"/");
                out.num((i64::from(tm.tm_year) + 1900).rem_euclid(100), 2, b'0');
            }
            b'X' => {
                out.num(i64::from(tm.tm_hour), 2, b'0');
                out.push(b":");
                out.num(i64::from(tm.tm_min), 2, b'0');
                out.push(b":");
                out.num(i64::from(tm.tm_sec), 2, b'0');
            }
            b'y' => out.num((i64::from(tm.tm_year) + 1900).rem_euclid(100), 2, b'0'),
            b'Y' => out.num(i64::from(tm.tm_year) + 1900, 1, b'0'),
            b'z' => out.push(b"+0000"),
            b'Z' => out.push(b"UTC"),
            b'%' => out.push(b"%"),
            // Unknown spec: emit verbatim (glibc/musl behavior).
            other => {
                out.push(b"%");
                out.push(&[other]);
            }
        }
    }
    if out.overflow {
        return 0;
    }
    let n = out.pos;
    w[n] = 0;
    n
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_vs_known() {
        // 2026-12-31 13:45:07 UTC = 1798724707.
        let t = 1_798_724_707i64;
        let tm = secs_to_tm(t).unwrap();
        assert_eq!(
            (tm.tm_year, tm.tm_mon, tm.tm_mday, tm.tm_hour, tm.tm_min, tm.tm_sec),
            (126, 11, 31, 13, 45, 7)
        );
        assert_eq!(tm.tm_wday, 4); // Thursday
        assert_eq!(tm_to_secs(&tm), t);
        // Epoch.
        let e = secs_to_tm(0).unwrap();
        assert_eq!((e.tm_year, e.tm_mon, e.tm_mday, e.tm_wday), (70, 0, 1, 4));
        // Random roundtrip across 1900..2200.
        let mut x = 0x2545F4914F6CDD1Du64;
        for _ in 0..20000 {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            let t = (x % 9_000_000_000) as i64 - 2_000_000_000;
            let tm = secs_to_tm(t).unwrap();
            assert_eq!(tm_to_secs(&tm), t, "t={t}");
            assert!((0..12).contains(&tm.tm_mon));
            assert!((1..=31).contains(&tm.tm_mday));
        }
    }

    #[test]
    fn strftime_formats() {
        let tm = secs_to_tm(1_798_724_707).unwrap();
        let mut buf = [0u8; 128];
        let n = strftime(&mut buf, b"%Y-%m-%d %H:%M:%S %a %b %Z", &tm);
        assert_eq!(&buf[..n], b"2026-12-31 13:45:07 Thu Dec UTC");
        let n = strftime(&mut buf, b"%F %T%%", &tm);
        assert_eq!(&buf[..n], b"2026-12-31 13:45:07%");
        let n = strftime(&mut buf, b"%s", &tm);
        assert_eq!(&buf[..n], b"1798724707");
        let n = strftime(&mut buf, b"%I %p %j %u", &tm);
        assert_eq!(&buf[..n], b"01 PM 365 4");
        // Too-small buffer: 0.
        let mut small = [0u8; 4];
        assert_eq!(strftime(&mut small, b"%Y-%m-%d", &tm), 0);
    }
}
