//! Calendar math: musl's __secs_to_tm / __tm_to_secs (ported, MIT) and
//! a C-locale strftime (full musl engine: pad/width/+ flags, ISO week
//! numbers, %z/%Z from the broken-down time). Time zones live in
//! [`crate::tz`]; gmtime/timegm stay pure UTC here.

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

pub(crate) fn is_leap(y: i64) -> bool {
    // y is years since 1900.
    let y = y + 1900;
    y % 4 == 0 && (y % 100 != 0 || y % 400 == 0)
}

/// musl __month_to_secs.
pub(crate) fn month_to_secs(month: i32, leap: bool) -> i64 {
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
pub(crate) fn year_to_secs(year: i64) -> i64 {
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

/// ISO 8601 week number (musl week_num, strftime.c).
fn week_num(tm: &Tm) -> i64 {
    let yday = i64::from(tm.tm_yday);
    let wday = i64::from(tm.tm_wday);
    let mut val = (yday + 7 - (wday + 6).rem_euclid(7)) / 7;
    // If 1 Jan is just 1-3 days past Monday, the previous week is also
    // in this year.
    if (wday + 371 - yday - 2).rem_euclid(7) <= 2 {
        val += 1;
    }
    if val == 0 {
        val = 52;
        // If 31 December of prev year a Thursday, or Friday of a leap
        // year, then the prev year has 53 weeks.
        let dec31 = (wday + 7 - yday - 1).rem_euclid(7);
        if dec31 == 4 || (dec31 == 5 && is_leap(i64::from(tm.tm_year).rem_euclid(400) - 1)) {
            val += 1;
        }
    } else if val == 53 {
        // If 1 January is not a Thursday, and not a Wednesday of a leap
        // year, then this year has only 52 weeks.
        let jan1 = (wday + 371 - yday).rem_euclid(7);
        if jan1 != 4 && (jan1 != 3 || !is_leap(i64::from(tm.tm_year))) {
            val = 1;
        }
    }
    val
}

/// One formatted piece: bytes in the caller's scratch buffer, or a
/// static string.
enum Piece {
    /// `tmp[..len]`.
    Buf(usize),
    /// A static byte string.
    St(&'static [u8]),
}

/// Format `val` into `tmp` like musl's number label: pad mode b'-'
/// (none), b'_' (spaces to width) or b'0' (zeros to width, sign
/// counted inside the width like printf %0*lld). Returns the length.
fn num_into(tmp: &mut [u8; 100], val: i64, width: usize, pad: u8) -> usize {
    let mut digits = [0u8; 20];
    let neg = val < 0;
    let mut u = val.unsigned_abs();
    let mut i = digits.len();
    loop {
        i -= 1;
        digits[i] = b'0' + (u % 10) as u8;
        u /= 10;
        if u == 0 {
            break;
        }
    }
    let d = &digits[i..];
    let body = d.len() + usize::from(neg);
    let width = width.min(tmp.len());
    let mut l = 0usize;
    match pad {
        b'-' => {}
        b'_' => {
            for _ in body..width {
                tmp[l] = b' ';
                l += 1;
            }
        }
        _ => {
            if neg {
                tmp[l] = b'-';
                l += 1;
            }
            for _ in body..width {
                tmp[l] = b'0';
                l += 1;
            }
            tmp[l..l + d.len()].copy_from_slice(d);
            return l + d.len();
        }
    }
    if neg {
        tmp[l] = b'-';
        l += 1;
    }
    tmp[l..l + d.len()].copy_from_slice(d);
    l + d.len()
}

/// musl __strftime_fmt_1 (C locale): one conversion into `tmp`.
/// None = unknown specifier (strftime stops and returns 0, as musl).
fn fmt_1(tmp: &mut [u8; 100], spec: u8, tm: &Tm, pad: u8) -> Option<Piece> {
    // C-locale nl_langinfo items.
    const D_T_FMT: &[u8] = b"%a %b %e %H:%M:%S %Y";
    const D_FMT: &[u8] = b"%m/%d/%y";
    const T_FMT: &[u8] = b"%H:%M:%S";
    const T_FMT_AMPM: &[u8] = b"%I:%M:%S %p";
    let wd = tm.tm_wday;
    let mo = tm.tm_mon;
    let mut width = 2usize;
    let mut def_pad = b'0';
    let val: i64;
    match spec {
        b'a' => {
            return Some(if (0..7).contains(&wd) {
                Piece::St(WDAY_SHORT[wd as usize])
            } else {
                Piece::St(b"-")
            })
        }
        b'A' => {
            return Some(if (0..7).contains(&wd) {
                Piece::St(WDAY_LONG[wd as usize])
            } else {
                Piece::St(b"-")
            })
        }
        b'b' | b'h' => {
            return Some(if (0..12).contains(&mo) {
                Piece::St(MON_SHORT[mo as usize])
            } else {
                Piece::St(b"-")
            })
        }
        b'B' => {
            return Some(if (0..12).contains(&mo) {
                Piece::St(MON_LONG[mo as usize])
            } else {
                Piece::St(b"-")
            })
        }
        b'c' => return recurse(tmp, D_T_FMT, tm),
        b'C' => val = (1900 + i64::from(tm.tm_year)) / 100,
        b'e' | b'd' => {
            if spec == b'e' {
                def_pad = b'_';
            }
            val = i64::from(tm.tm_mday);
        }
        b'D' => return recurse(tmp, b"%m/%d/%y", tm),
        b'F' => return recurse(tmp, b"%Y-%m-%d", tm),
        b'g' | b'G' => {
            let mut v = i64::from(tm.tm_year) + 1900;
            if tm.tm_yday < 3 && week_num(tm) != 1 {
                v -= 1;
            } else if tm.tm_yday > 360 && week_num(tm) == 1 {
                v += 1;
            }
            if spec == b'g' {
                val = v % 100;
            } else {
                val = v;
                width = 4;
            }
        }
        b'H' => val = i64::from(tm.tm_hour),
        b'I' => {
            let mut v = i64::from(tm.tm_hour);
            if v == 0 {
                v = 12;
            } else if v > 12 {
                v -= 12;
            }
            val = v;
        }
        b'j' => {
            val = i64::from(tm.tm_yday) + 1;
            width = 3;
        }
        b'm' => val = i64::from(tm.tm_mon) + 1,
        b'M' => val = i64::from(tm.tm_min),
        b'n' => return Some(Piece::St(b"\n")),
        b'p' => return Some(Piece::St(if tm.tm_hour >= 12 { b"PM" } else { b"AM" })),
        b'r' => return recurse(tmp, T_FMT_AMPM, tm),
        b'R' => return recurse(tmp, b"%H:%M", tm),
        b's' => {
            val = tm_to_secs(tm) - tm.tm_gmtoff;
            width = 1;
        }
        b'S' => val = i64::from(tm.tm_sec),
        b't' => return Some(Piece::St(b"\t")),
        b'T' => return recurse(tmp, T_FMT, tm),
        b'u' => {
            val = i64::from(if tm.tm_wday == 0 { 7 } else { tm.tm_wday });
            width = 1;
        }
        b'U' => val = (i64::from(tm.tm_yday) + 7 - i64::from(tm.tm_wday)) / 7,
        b'W' => {
            val = (i64::from(tm.tm_yday) + 7 - (i64::from(tm.tm_wday) + 6).rem_euclid(7)) / 7;
        }
        b'V' => val = week_num(tm),
        b'w' => {
            val = i64::from(tm.tm_wday);
            width = 1;
        }
        b'x' => return recurse(tmp, D_FMT, tm),
        b'X' => return recurse(tmp, T_FMT, tm),
        b'y' => val = (i64::from(tm.tm_year) + 1900).rem_euclid(100),
        b'Y' => {
            let v = i64::from(tm.tm_year) + 1900;
            if v >= 10000 {
                tmp[0] = b'+';
                let n = num_into_at(tmp, 1, v);
                return Some(Piece::Buf(n));
            }
            val = v;
            width = 4;
        }
        b'z' => {
            if tm.tm_isdst < 0 {
                return Some(Piece::St(b""));
            }
            let v = tm.tm_gmtoff / 3600 * 100 + tm.tm_gmtoff % 3600 / 60;
            tmp[0] = if v < 0 { b'-' } else { b'+' };
            let mut u = v.unsigned_abs().min(9999) as u32;
            for i in (1..5).rev() {
                tmp[i] = b'0' + (u % 10) as u8;
                u /= 10;
            }
            return Some(Piece::Buf(5));
        }
        b'Z' => {
            if tm.tm_isdst < 0 {
                return Some(Piece::St(b""));
            }
            let p = crate::tz::tm_to_tzname(tm.tm_zone);
            let mut n = 0usize;
            // SAFETY: tm_to_tzname only returns pointers into
            // NUL-terminated zone storage we own (or "").
            while n < tmp.len() && unsafe { *p.add(n) } != 0 {
                // SAFETY: as above; bounded by the NUL.
                tmp[n] = unsafe { *p.add(n) };
                n += 1;
            }
            return Some(Piece::Buf(n));
        }
        b'%' => return Some(Piece::St(b"%")),
        _ => return None,
    }
    let p = if pad != 0 { pad } else { def_pad };
    Some(Piece::Buf(num_into(tmp, val, width, p)))
}

/// Append `val`'s decimal digits at `tmp[at..]`; returns the new length.
fn num_into_at(tmp: &mut [u8; 100], at: usize, val: i64) -> usize {
    let mut sub = [0u8; 100];
    let n = num_into(&mut sub, val, 1, b'-');
    let n = n.min(tmp.len() - at);
    tmp[at..at + n].copy_from_slice(&sub[..n]);
    at + n
}

/// Recursive sub-format (musl recu_strftime).
fn recurse(tmp: &mut [u8; 100], fmt: &[u8], tm: &Tm) -> Option<Piece> {
    let n = strftime(tmp, fmt, tm);
    if n == 0 {
        return None;
    }
    Some(Piece::Buf(n))
}

/// strftime(3), C locale (musl __strftime_l port: pad/width/+ flags,
/// E/O accepted and ignored). Returns bytes written (excl. NUL), or 0
/// when the buffer is too small or the format has an unknown
/// conversion (musl behavior).
pub fn strftime(buf: &mut [u8], fmt: &[u8], tm: &Tm) -> usize {
    let n = buf.len();
    let mut l = 0usize;
    let mut i = 0usize;
    while l < n {
        let Some(&ch) = fmt.get(i) else {
            buf[l] = 0;
            return l;
        };
        if ch != b'%' {
            buf[l] = ch;
            l += 1;
            i += 1;
            continue;
        }
        i += 1;
        let mut pad = 0u8;
        if matches!(fmt.get(i), Some(b'-') | Some(b'_') | Some(b'0')) {
            pad = fmt[i];
            i += 1;
        }
        let plus = fmt.get(i) == Some(&b'+');
        if plus {
            i += 1;
        }
        let digit_start = i;
        let mut width = 0usize;
        while fmt.get(i).is_some_and(u8::is_ascii_digit) {
            width = width
                .saturating_mul(10)
                .saturating_add(usize::from(fmt[i] - b'0'))
                .min(100_000);
            i += 1;
        }
        // Width only applies to C/F/G/Y, checked before the E/O skip
        // (musl); an explicit zero width with digits means width 1.
        let wspec = fmt.get(i).copied().unwrap_or(0);
        if matches!(wspec, b'C' | b'F' | b'G' | b'Y') {
            if width == 0 && i != digit_start {
                width = 1;
            }
        } else {
            width = 0;
        }
        if matches!(fmt.get(i), Some(b'E') | Some(b'O')) {
            i += 1;
        }
        let Some(&spec) = fmt.get(i) else { break };
        i += 1;
        let mut tmp = [0u8; 100];
        let Some(piece) = fmt_1(&mut tmp, spec, tm, pad) else {
            break;
        };
        let mut src: &[u8] = match piece {
            Piece::Buf(len) => &tmp[..len],
            Piece::St(s) => s,
        };
        if width > 0 {
            // Trim sign and leading zeros, then zero-pad to the field
            // width, with the '+' flag and pre-1900 sign handling.
            if matches!(src.first(), Some(b'+') | Some(b'-')) {
                src = &src[1..];
            }
            while src.len() >= 2 && src[0] == b'0' && src[1].is_ascii_digit() {
                src = &src[1..];
            }
            let k = src.len();
            let width_k = width.max(k);
            let d = src.iter().take_while(|b| b.is_ascii_digit()).count();
            let mut width = width_k;
            if tm.tm_year < -1900 {
                buf[l] = b'-';
                l += 1;
                width -= 1;
            } else if plus && d + (width - k) >= (if wspec == b'C' { 3 } else { 5 }) {
                buf[l] = b'+';
                l += 1;
                width -= 1;
            }
            while width > k && l < n {
                buf[l] = b'0';
                l += 1;
                width -= 1;
            }
        }
        let k = src.len().min(n - l);
        buf[l..l + k].copy_from_slice(&src[..k]);
        l += k;
    }
    if n > 0 {
        if l >= n {
            l = n - 1;
        }
        buf[l] = 0;
    }
    0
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
