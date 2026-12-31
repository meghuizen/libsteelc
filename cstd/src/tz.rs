//! Time zones: TZif v1/v2/v3 parser, POSIX TZ-string parser and the
//! process-wide active-zone cache.
//!
//! Semantics are a port of musl src/time/__tz.c (MIT) — zone selection
//! (TZ env > /etc/localtime > UTC), scan_trans binary search including
//! the before-first/after-last special cases, POSIX rule evaluation and
//! the DST-mismatch oppoff contract — with two deliberate hardening
//! deltas (both stricter, documented in SECURITY.md):
//!
//! * The TZif parser is a bounded cursor over the mapped bytes: every
//!   count and offset from the file is validated (counts capped, type
//!   indexes < typecnt, abbreviation indexes < charcnt, NUL-terminated
//!   abbreviations, strictly increasing transitions). musl trusts the
//!   file layout and indexes it raw. A file that fails validation falls
//!   back to UTC instead of being read out of bounds.
//! * Relative TZ names are validated before the zoneinfo search:
//!   components of `[A-Za-z0-9_+-]+` separated by '/' only (no '.', so
//!   no "..", matching the modern distro patches recorded in
//!   docs/distro-patch-lessons.md). musl only rejects names containing
//!   any '.'; we also pin the alphabet. Absolute paths (and ":"-prefix
//!   paths) stay musl-exact: honored only when not AT_SECURE, except
//!   /etc/localtime which is always allowed.
//!
//! Concurrency follows the DNS-cache discipline (dns/src/cache.rs): the
//! parsed zone lives in one static arena behind a sequence counter.
//! Readers are lock-free — volatile element reads validated against the
//! sequence, bounded retries, then a locked fallback — while tzset()
//! takes the writer spinlock, bumps the sequence to odd, republishes
//! and bumps back to even. After the first load, localtime_r performs
//! no syscalls: the TZ-change check is a bounded byte compare against
//! the cached TZ value.
//!
//! TODO phase 2: TZ and TZDIR belong on the AT_SECURE env scrub list
//! (the getenv phase-2 track, SECURITY.md); until then secure mode is
//! enforced here at use time, exactly like musl. TZDIR itself is not
//! honored (musl-exact: fixed search list).

use crate::time::{is_leap, month_to_secs, secs_to_tm, tm_to_secs, year_to_secs, Tm, UTC};
use core::cell::UnsafeCell;
use core::ffi::c_char;
use core::ptr::{addr_of, read_volatile};
use core::sync::atomic::{AtomicU32, Ordering};

/// TZNAME_MAX (musl limits.h): POSIX-string zone names are capped here.
pub const TZNAME_MAX: usize = 6;
/// Max transitions accepted from a TZif file (fat tzdata peaks ~300;
/// musl has no cap beyond the mapping — ours is stricter).
pub const MAX_TRANS: usize = 4096;
/// Max local time types (the transition index is a u8, so 256 is the
/// format's own ceiling).
pub const MAX_TYPES: usize = 256;
/// Max abbreviation bytes (tzdata uses < 60; stricter than musl).
pub const MAX_CHARS: usize = 512;
/// Mapped-file size cap: /etc/localtime larger than this is rejected.
pub const MAX_FILE: usize = 1 << 20;

const PATH_MAX: usize = 4096;
const NAME_MAX: usize = 255;

/// One POSIX DST rule, musl's `int rule[5]`: `[kind, a, b, c, time]`
/// where kind is 0 (plain day), b'J' (Julian day) or b'M' (month.week.day).
pub type Rule = [i32; 5];

/// A parsed POSIX TZ string (also the footer of a v2+ TZif file).
#[derive(Clone, Copy)]
pub struct PosixTz {
    /// Standard-time name, NUL-terminated.
    pub std_name: [u8; TZNAME_MAX + 1],
    /// DST name, NUL-terminated (empty: no DST).
    pub dst_name: [u8; TZNAME_MAX + 1],
    /// Seconds west of UTC for standard time (musl `__timezone`).
    pub timezone: i64,
    /// Seconds west of UTC during DST.
    pub dst_off: i64,
    /// Whether a DST name was given (musl `__daylight`).
    pub daylight: bool,
    /// DST start rule.
    pub r0: Rule,
    /// DST end rule.
    pub r1: Rule,
}

impl PosixTz {
    /// The UTC0 zone.
    pub const fn utc() -> Self {
        PosixTz {
            std_name: *b"UTC\0\0\0\0",
            dst_name: [0; TZNAME_MAX + 1],
            timezone: 0,
            dst_off: 0,
            daylight: false,
            r0: [0; 5],
            r1: [0; 5],
        }
    }
}

/// Where a tzname pointer resolves inside [`ZoneData`].
#[derive(Clone, Copy, PartialEq, Eq)]
enum NameRef {
    /// `posix.std_name`.
    Std,
    /// `posix.dst_name`.
    Dst,
    /// Offset into `abbrs`.
    Abbr(u16),
    /// The static "UTC".
    Utc,
}

/// A fully parsed zone: transition table (TZif) plus POSIX rules
/// (footer or plain TZ string). Fixed arrays only — this is the static
/// arena published behind the seqlock.
pub struct ZoneData {
    /// Transition count.
    trans_cnt: u32,
    /// Local-time-type count.
    type_cnt: u32,
    /// Abbreviation byte count.
    char_cnt: u32,
    /// Whether a TZif table is loaded (otherwise POSIX rules only).
    use_table: bool,
    /// Whether the TZif footer / TZ string supplied DST rules.
    has_dst_rules: bool,
    /// Transition times (seconds since epoch, strictly increasing).
    trans: [i64; MAX_TRANS],
    /// Per-transition type index (< type_cnt).
    idx: [u8; MAX_TRANS],
    /// Per-type UT offset (seconds east of UTC).
    type_off: [i32; MAX_TYPES],
    /// Per-type DST flag.
    type_dst: [u8; MAX_TYPES],
    /// Per-type abbreviation offset (< char_cnt).
    type_abbr: [u8; MAX_TYPES],
    /// Abbreviation bytes, NUL-terminated strings.
    abbrs: [u8; MAX_CHARS],
    /// POSIX rules (footer or TZ string); also carries tzname/timezone/
    /// daylight for the POSIX path.
    posix: PosixTz,
    /// tzname[0]/tzname[1] sources.
    name: [NameRef; 2],
}

impl ZoneData {
    /// Empty (UTC) zone.
    pub const fn utc() -> Self {
        ZoneData {
            trans_cnt: 0,
            type_cnt: 0,
            char_cnt: 0,
            use_table: false,
            has_dst_rules: false,
            trans: [0; MAX_TRANS],
            idx: [0; MAX_TRANS],
            type_off: [0; MAX_TYPES],
            type_dst: [0; MAX_TYPES],
            type_abbr: [0; MAX_TYPES],
            abbrs: [0; MAX_CHARS],
            posix: PosixTz::utc(),
            name: [NameRef::Utc; 2],
        }
    }
}

// ---------------------------------------------------------------------
// POSIX TZ-string parser (musl getint/getoff/getrule/getname, bounded).
// ---------------------------------------------------------------------

/// musl getint, saturated: musl accumulates into an unsigned with silent
/// wrap (UB-adjacent for absurd strings); we cap the value instead.
fn getint(s: &[u8], p: &mut usize) -> i64 {
    let mut x: i64 = 0;
    while *p < s.len() && s[*p].is_ascii_digit() {
        if x < 10_000_000 {
            x = x * 10 + i64::from(s[*p] - b'0');
        }
        *p += 1;
    }
    x
}

/// musl getoff: `[+-]hh[:mm[:ss]]` in seconds.
fn getoff(s: &[u8], p: &mut usize) -> i64 {
    let mut neg = false;
    match s.get(*p) {
        Some(b'-') => {
            neg = true;
            *p += 1;
        }
        Some(b'+') => *p += 1,
        _ => {}
    }
    let mut off = 3600 * getint(s, p);
    if s.get(*p) == Some(&b':') {
        *p += 1;
        off += 60 * getint(s, p);
        if s.get(*p) == Some(&b':') {
            *p += 1;
            off += getint(s, p);
        }
    }
    if neg {
        -off
    } else {
        off
    }
}

/// Clamp a second count into musl's `int` rule/offset fields.
fn clamp_i32(v: i64) -> i32 {
    v.clamp(i64::from(i32::MIN), i64::from(i32::MAX)) as i32
}

/// musl getrule: `Jn`, `n` or `Mm.w.d`, optional `/time`.
fn getrule(s: &[u8], p: &mut usize, rule: &mut Rule) {
    let r = s.get(*p).copied().unwrap_or(0);
    rule[0] = i32::from(r);
    if r != b'M' {
        if r == b'J' {
            *p += 1;
        } else {
            rule[0] = 0;
        }
        rule[1] = clamp_i32(getint(s, p));
    } else {
        *p += 1;
        rule[1] = clamp_i32(getint(s, p));
        *p += 1;
        rule[2] = clamp_i32(getint(s, p));
        *p += 1;
        rule[3] = clamp_i32(getint(s, p));
    }
    if s.get(*p) == Some(&b'/') {
        *p += 1;
        rule[4] = clamp_i32(getoff(s, p));
    } else {
        rule[4] = 7200;
    }
}

/// musl getname: alphabetic run, or `<...>` quoted; truncated to
/// TZNAME_MAX, always NUL-terminated.
fn getname(d: &mut [u8; TZNAME_MAX + 1], s: &[u8], p: &mut usize) {
    let mut i = 0usize;
    if s.get(*p) == Some(&b'<') {
        *p += 1;
        while *p + i < s.len() && s[*p + i] != b'>' {
            if i < TZNAME_MAX {
                d[i] = s[*p + i];
            }
            i += 1;
        }
        if *p + i < s.len() {
            *p += 1; // consume '>'
        }
    } else {
        while *p + i < s.len() && s[*p + i].is_ascii_alphabetic() {
            if i < TZNAME_MAX {
                d[i] = s[*p + i];
            }
            i += 1;
        }
    }
    *p += i;
    d[i.min(TZNAME_MAX)] = 0;
}

/// Parse a POSIX TZ string (lenient, musl's do_tzset tail): never
/// fails; missing pieces default like musl (offset 0, DST = std-1h,
/// rules zeroed). Bounded by the input slice; panic-free on any bytes.
pub fn parse_posix(s: &[u8]) -> PosixTz {
    let mut z = PosixTz::utc();
    z.std_name = [0; TZNAME_MAX + 1];
    let mut p = 0usize;
    getname(&mut z.std_name, s, &mut p);
    z.timezone = getoff(s, &mut p);
    getname(&mut z.dst_name, s, &mut p);
    if z.dst_name[0] != 0 {
        z.daylight = true;
        match s.get(p) {
            Some(b'+') | Some(b'-') => z.dst_off = getoff(s, &mut p),
            Some(c) if c.is_ascii_digit() => z.dst_off = getoff(s, &mut p),
            _ => z.dst_off = z.timezone - 3600,
        }
    } else {
        z.daylight = false;
        z.dst_off = z.timezone;
    }
    z.r0 = [0; 5];
    z.r1 = [0; 5];
    if s.get(p) == Some(&b',') {
        p += 1;
        getrule(s, &mut p, &mut z.r0);
    }
    if s.get(p) == Some(&b',') {
        p += 1;
        getrule(s, &mut p, &mut z.r1);
    }
    z
}

/// musl's posix-form sniff: a leading name followed by '+', '-' or a
/// digit, or the name "UTC"/"GMT", means a POSIX string rather than a
/// zoneinfo path.
pub fn is_posix_form(s: &[u8]) -> bool {
    if s.first() == Some(&b':') {
        return false;
    }
    let mut name = [0u8; TZNAME_MAX + 1];
    let mut p = 0usize;
    getname(&mut name, s, &mut p);
    if p == 0 {
        return false;
    }
    matches!(s.get(p), Some(b'+') | Some(b'-'))
        || s.get(p).is_some_and(u8::is_ascii_digit)
        || &name[..4] == b"UTC\0"
        || &name[..4] == b"GMT\0"
}

// ---------------------------------------------------------------------
// TZif parser: bounded cursor over the mapped bytes.
// ---------------------------------------------------------------------

/// Bounded big-endian cursor; every read is checked against the slice.
struct Cur<'a> {
    b: &'a [u8],
    pos: usize,
}

impl<'a> Cur<'a> {
    fn take(&mut self, n: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(n)?;
        let s = self.b.get(self.pos..end)?;
        self.pos = end;
        Some(s)
    }
    fn u32(&mut self) -> Option<u32> {
        let s = self.take(4)?;
        Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
    }
    fn i32(&mut self) -> Option<i32> {
        self.u32().map(|v| v as i32)
    }
    fn i64(&mut self) -> Option<i64> {
        let s = self.take(8)?;
        Some(i64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    }
    fn byte(&mut self) -> Option<u8> {
        self.take(1).map(|s| s[0])
    }
}

struct Counts {
    isutcnt: usize,
    isstdcnt: usize,
    leapcnt: usize,
    timecnt: usize,
    typecnt: usize,
    charcnt: usize,
}

/// Parse one TZif header (after the shared magic check): version byte
/// plus the six counts, each validated against our caps.
fn parse_header(c: &mut Cur) -> Option<(u8, Counts)> {
    if c.take(4)? != b"TZif" {
        return None;
    }
    let ver = c.byte()?;
    c.take(15)?; // reserved
    let isutcnt = c.u32()? as usize;
    let isstdcnt = c.u32()? as usize;
    let leapcnt = c.u32()? as usize;
    let timecnt = c.u32()? as usize;
    let typecnt = c.u32()? as usize;
    let charcnt = c.u32()? as usize;
    if timecnt > MAX_TRANS
        || typecnt == 0
        || typecnt > MAX_TYPES
        || charcnt == 0
        || charcnt > MAX_CHARS
        || leapcnt > 1000
        || isstdcnt > MAX_TYPES
        || isutcnt > MAX_TYPES
    {
        return None;
    }
    Some((
        ver,
        Counts {
            isutcnt,
            isstdcnt,
            leapcnt,
            timecnt,
            typecnt,
            charcnt,
        },
    ))
}

/// Size in bytes of one data block (time_size = 4 for v1, 8 for v2+).
fn block_size(n: &Counts, time_size: usize) -> usize {
    n.timecnt * (time_size + 1)
        + n.typecnt * 6
        + n.charcnt
        + n.leapcnt * (time_size + 4)
        + n.isstdcnt
        + n.isutcnt
}

/// Parse one data block into `z` (transitions, types, abbreviations),
/// validating every index the file supplies.
fn parse_block(c: &mut Cur, n: &Counts, time_size: usize, z: &mut ZoneData) -> Option<()> {
    let mut prev = i64::MIN;
    for slot in z.trans.iter_mut().take(n.timecnt) {
        let t = if time_size == 8 {
            c.i64()?
        } else {
            i64::from(c.i32()?)
        };
        // RFC 8536: strictly increasing (musl trusts; we reject).
        if t <= prev {
            return None;
        }
        prev = t;
        *slot = t;
    }
    for slot in z.idx.iter_mut().take(n.timecnt) {
        let x = c.byte()?;
        if usize::from(x) >= n.typecnt {
            return None;
        }
        *slot = x;
    }
    for i in 0..n.typecnt {
        let off = c.i32()?;
        let isdst = c.byte()?;
        let abbr = c.byte()?;
        if isdst > 1 || usize::from(abbr) >= n.charcnt {
            return None;
        }
        z.type_off[i] = off;
        z.type_dst[i] = isdst;
        z.type_abbr[i] = abbr;
    }
    let ab = c.take(n.charcnt)?;
    // Abbreviations must be NUL-terminated inside the block.
    if ab[n.charcnt - 1] != 0 {
        return None;
    }
    z.abbrs[..n.charcnt].copy_from_slice(ab);
    // Leap seconds and std/wall + ut/local indicators: validated for
    // size, otherwise ignored (musl ignores them too).
    c.take(n.leapcnt * (time_size + 4) + n.isstdcnt + n.isutcnt)?;
    z.trans_cnt = n.timecnt as u32;
    z.type_cnt = n.typecnt as u32;
    z.char_cnt = n.charcnt as u32;
    Some(())
}

/// Derive tzname/timezone/daylight from the type table (musl's path for
/// a TZif file without a footer TZ string).
fn globals_from_types(z: &mut ZoneData) {
    let mut name0: Option<NameRef> = None;
    let mut name1: Option<NameRef> = None;
    z.posix.daylight = false;
    z.posix.timezone = 0;
    z.posix.dst_off = 0;
    for i in 0..z.type_cnt as usize {
        if z.type_dst[i] == 0 && name0.is_none() {
            name0 = Some(NameRef::Abbr(u16::from(z.type_abbr[i])));
            z.posix.timezone = -i64::from(z.type_off[i]);
        }
        if z.type_dst[i] != 0 && name1.is_none() {
            name1 = Some(NameRef::Abbr(u16::from(z.type_abbr[i])));
            z.posix.dst_off = -i64::from(z.type_off[i]);
            z.posix.daylight = true;
        }
    }
    let n0 = name0.or(name1).unwrap_or(NameRef::Utc);
    let n1 = if z.posix.daylight {
        name1.unwrap_or(n0)
    } else {
        z.posix.dst_off = z.posix.timezone;
        n0
    };
    z.name = [n0, n1];
}

/// Parse a whole TZif v1/v2/v3 file into `z`. Returns false (leaving
/// `z` unspecified — the caller resets to UTC) on any validation
/// failure. Never reads outside `data`; never panics.
pub fn parse_tzif(data: &[u8], z: &mut ZoneData) -> bool {
    parse_tzif_inner(data, z).is_some()
}

fn parse_tzif_inner(data: &[u8], z: &mut ZoneData) -> Option<()> {
    if data.len() > MAX_FILE {
        return None;
    }
    let mut c = Cur { b: data, pos: 0 };
    let (ver, n1) = parse_header(&mut c)?;
    let footer: Option<&[u8]>;
    if ver >= b'2' {
        // Skip the legacy v1 block, then parse the v2+ header + block.
        c.pos = c.pos.checked_add(block_size(&n1, 4))?;
        let (_, n2) = parse_header(&mut c)?;
        parse_block(&mut c, &n2, 8, z)?;
        // Footer: '\n' TZ-string '\n' to end of file (musl scans the
        // trailing line; we require the canonical layout).
        if c.pos + 1 < data.len() && data[c.pos] == b'\n' && data[data.len() - 1] == b'\n' {
            let f = &data[c.pos + 1..data.len() - 1];
            footer = if f.len() <= PATH_MAX && !f.contains(&b'\n') {
                Some(f)
            } else {
                None
            };
        } else {
            footer = None;
        }
    } else {
        parse_block(&mut c, &n1, 4, z)?;
        footer = None;
    }
    z.use_table = true;
    match footer {
        Some(f) if !f.is_empty() => {
            z.posix = parse_posix(f);
            z.has_dst_rules = z.posix.daylight;
            z.name = [
                if z.posix.std_name[0] != 0 {
                    NameRef::Std
                } else {
                    NameRef::Utc
                },
                if z.posix.dst_name[0] != 0 {
                    NameRef::Dst
                } else {
                    NameRef::Std
                },
            ];
        }
        _ => {
            z.has_dst_rules = false;
            globals_from_types(z);
        }
    }
    Some(())
}

// ---------------------------------------------------------------------
// Zone evaluation (musl scan_trans / rule_to_secs / __secs_to_zone).
// All reads of the shared arena go through volatile element accessors
// with clamped indexes, so a torn concurrent republish can produce a
// stale/mixed answer (discarded by the sequence re-check) but never an
// out-of-bounds access or unbounded loop.
// ---------------------------------------------------------------------

/// Volatile accessor over a (possibly shared) `ZoneData`.
#[derive(Clone, Copy)]
struct Z(*const ZoneData);

impl Z {
    fn trans_cnt(self) -> usize {
        // SAFETY: self.0 points at a live ZoneData (static arena or
        // caller-owned); element reads are volatile + clamped.
        (unsafe { read_volatile(addr_of!((*self.0).trans_cnt)) } as usize).min(MAX_TRANS)
    }
    fn type_cnt(self) -> usize {
        // SAFETY: as above.
        (unsafe { read_volatile(addr_of!((*self.0).type_cnt)) } as usize).min(MAX_TYPES)
    }
    fn use_table(self) -> bool {
        // SAFETY: as above.
        unsafe { read_volatile(addr_of!((*self.0).use_table)) }
    }
    fn trans(self, i: usize) -> i64 {
        // SAFETY: index clamped to the array.
        unsafe {
            read_volatile(
                addr_of!((*self.0).trans)
                    .cast::<i64>()
                    .add(i.min(MAX_TRANS - 1)),
            )
        }
    }
    fn idx(self, i: usize) -> usize {
        // SAFETY: index clamped to the array; the value is a u8 and is
        // used to index 256-sized type arrays (always in bounds).
        usize::from(unsafe {
            read_volatile(
                addr_of!((*self.0).idx)
                    .cast::<u8>()
                    .add(i.min(MAX_TRANS - 1)),
            )
        })
    }
    fn type_off(self, i: usize) -> i64 {
        // SAFETY: index clamped.
        i64::from(unsafe {
            read_volatile(
                addr_of!((*self.0).type_off)
                    .cast::<i32>()
                    .add(i.min(MAX_TYPES - 1)),
            )
        })
    }
    fn type_dst(self, i: usize) -> i32 {
        // SAFETY: index clamped.
        i32::from(unsafe {
            read_volatile(
                addr_of!((*self.0).type_dst)
                    .cast::<u8>()
                    .add(i.min(MAX_TYPES - 1)),
            )
        })
    }
    fn type_abbr(self, i: usize) -> u16 {
        // SAFETY: index clamped.
        u16::from(unsafe {
            read_volatile(
                addr_of!((*self.0).type_abbr)
                    .cast::<u8>()
                    .add(i.min(MAX_TYPES - 1)),
            )
        })
    }
    fn posix(self) -> PosixTz {
        // SAFETY: PosixTz is plain-old-data; torn values are discarded
        // by the caller's sequence re-check.
        unsafe { read_volatile(addr_of!((*self.0).posix)) }
    }
    fn name(self, i: usize) -> NameRef {
        // SAFETY: as above.
        unsafe { read_volatile(addr_of!((*self.0).name).cast::<NameRef>().add(i & 1)) }
    }
    /// Resolve a NameRef to a stable pointer (into the arena `self`
    /// points at, or the static "UTC").
    fn name_ptr(self, r: NameRef) -> *const u8 {
        // SAFETY: all derived pointers stay inside ZoneData's arrays
        // (offsets clamped); the buffers are NUL-terminated by
        // construction (last array byte is kept 0 by the parser caps).
        unsafe {
            match r {
                NameRef::Utc => UTC.as_ptr(),
                NameRef::Std => addr_of!((*self.0).posix.std_name).cast::<u8>(),
                NameRef::Dst => addr_of!((*self.0).posix.dst_name).cast::<u8>(),
                NameRef::Abbr(o) => addr_of!((*self.0).abbrs)
                    .cast::<u8>()
                    .add(usize::from(o).min(MAX_CHARS - 1)),
            }
        }
    }
}

/// musl days_in_month.
fn days_in_month(m: i32, leap: bool) -> i32 {
    if m == 2 {
        28 + i32::from(leap)
    } else {
        30 + ((0xad5 >> (m - 1)) & 1)
    }
}

/// musl rule_to_secs: a POSIX DST rule + year -> seconds since epoch
/// (interpreted as local wall time by the caller).
fn rule_to_secs(rule: &Rule, year: i64) -> i64 {
    let leap = is_leap(year);
    let mut t = year_to_secs(year);
    if rule[0] != i32::from(b'M') {
        let mut x = i64::from(rule[1]);
        if rule[0] == i32::from(b'J') && (x < 60 || !leap) {
            x -= 1;
        }
        t += 86400 * x;
    } else {
        let m = rule[1].clamp(1, 12);
        let mut n = rule[2];
        let d = rule[3].rem_euclid(7);
        t += month_to_secs(m - 1, leap);
        let wday = ((t + 4 * 86400).rem_euclid(7 * 86400)) / 86400;
        let mut days = i64::from(d) - wday;
        if days < 0 {
            days += 7;
        }
        if n == 5 && days + 28 >= i64::from(days_in_month(m, leap)) {
            n = 4;
        }
        t += 86400 * (days + 7 * (i64::from(n.clamp(1, 5)) - 1));
    }
    t + i64::from(rule[4])
}

/// scan_trans result: a type index, or None for "past the last
/// transition" (POSIX rules apply).
fn scan_trans(z: Z, t: i64, local: bool, alt: &mut usize) -> Option<usize> {
    let n_all = z.trans_cnt();
    if n_all == 0 {
        // musl: a table with no transitions uses type 0 (slim files for
        // fixed-offset zones), never the footer rules.
        *alt = 0;
        return Some(0);
    }
    let mut a = 0usize;
    let mut n = n_all;
    let mut off: i64 = 0;
    while n > 1 {
        let m = a + n / 2;
        let x = z.trans(m);
        if local {
            off = z.type_off(z.idx(m - 1));
        }
        if t - off < x {
            n /= 2;
        } else {
            a = m;
            n -= n / 2;
        }
    }
    if a == n_all - 1 {
        return None; // after the last transition: POSIX rules
    }
    if a == 0 {
        let x = z.trans(0);
        // Lowest non-DST type, or 0 if none.
        let mut j = 0usize;
        let tc = z.type_cnt();
        for i in (0..tc).rev() {
            if z.type_dst(i) == 0 {
                j = i;
            }
        }
        let off0 = if local { z.type_off(j) } else { 0 };
        if t - off0 < x {
            *alt = z.idx(0);
            return Some(j);
        }
    }
    // Neighboring opposite-DST-status rule.
    let cur = z.idx(a);
    if a > 0 && z.type_dst(z.idx(a - 1)) != z.type_dst(cur) {
        *alt = z.idx(a - 1);
    } else if a + 1 < n_all && z.type_dst(z.idx(a + 1)) != z.type_dst(cur) {
        *alt = z.idx(a + 1);
    } else {
        *alt = cur;
    }
    Some(cur)
}

/// Result of a zone query for one instant.
#[derive(Clone, Copy)]
pub struct ZoneInfo {
    /// DST in effect?
    pub isdst: i32,
    /// Seconds east of UTC in effect.
    pub gmtoff: i64,
    /// The offset of the opposite-DST rule (mktime's isdst override).
    pub oppoff: i64,
    /// Zone abbreviation, NUL-terminated, stable storage.
    pub zone: *const u8,
}

/// musl __secs_to_zone over an already-parsed zone (no cache access).
/// `local` selects wall-clock interpretation of `t` (mktime path).
fn eval(z: Z, t: i64, local: bool) -> ZoneInfo {
    if z.use_table() {
        let mut alt = 0usize;
        if let Some(i) = scan_trans(z, t, local, &mut alt) {
            return ZoneInfo {
                isdst: z.type_dst(i),
                gmtoff: z.type_off(i),
                oppoff: z.type_off(alt),
                zone: z.name_ptr(NameRef::Abbr(z.type_abbr(i))),
            };
        }
    }
    let p = z.posix();
    let std = ZoneInfo {
        isdst: 0,
        gmtoff: -p.timezone,
        oppoff: -p.dst_off,
        zone: z.name_ptr(z.name(0)),
    };
    if !p.daylight {
        return std;
    }
    let dst = ZoneInfo {
        isdst: 1,
        gmtoff: -p.dst_off,
        oppoff: -p.timezone,
        zone: z.name_ptr(z.name(1)),
    };
    // Year search (musl: may be off right at a year boundary; ported
    // as-is for semantic equality).
    let mut y = t / 31_556_952 + 70;
    while year_to_secs(y) > t {
        y -= 1;
    }
    while year_to_secs(y + 1) < t {
        y += 1;
    }
    let mut t0 = rule_to_secs(&p.r0, y);
    let mut t1 = rule_to_secs(&p.r1, y);
    if !local {
        t0 += p.timezone;
        t1 += p.dst_off;
    }
    if t0 < t1 {
        if t >= t0 && t < t1 {
            dst
        } else {
            std
        }
    } else if t >= t1 && t < t0 {
        std
    } else {
        dst
    }
}

/// Evaluate an owned/parsed zone directly (tests, fuzzing); the cache
/// path is [`secs_to_zone`]. `t` must stay within the localtime gate
/// (|t| <= i32::MAX * 31622400) — the cabi entry points enforce it.
pub fn eval_zone(z: &ZoneData, t: i64, local: bool) -> ZoneInfo {
    eval(Z(z), t, local)
}

/// Build a zone from a POSIX TZ string (tests, fuzzing).
pub fn zone_from_posix(s: &[u8]) -> ZoneData {
    let mut z = ZoneData::utc();
    z.posix = parse_posix(s);
    finish_posix(&mut z);
    z
}

// ---------------------------------------------------------------------
// The active-zone cache: one static arena + seqlock (DNS-cache
// discipline), plus the cached TZ value for the change check.
// ---------------------------------------------------------------------

struct State {
    zone: ZoneData,
    /// The TZ value the current zone was loaded from (musl old_tz);
    /// length-prefixed, capped at PATH_MAX+1.
    old_tz: [u8; PATH_MAX + 2],
    old_tz_len: usize,
    loaded: bool,
}

struct Shared(UnsafeCell<State>);
// SAFETY: all mutation happens under LOCK inside SEQ-odd windows;
// readers use volatile element reads validated against SEQ (seqlock).
unsafe impl Sync for Shared {}

static STATE: Shared = Shared(UnsafeCell::new(State {
    zone: ZoneData::utc(),
    old_tz: [0; PATH_MAX + 2],
    old_tz_len: 0,
    loaded: false,
}));
/// Seqlock sequence: odd while the writer republishes.
static SEQ: AtomicU32 = AtomicU32::new(0);
static LOCK: AtomicU32 = AtomicU32::new(0);

fn lock() {
    while LOCK
        .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_err()
    {
        core::hint::spin_loop();
    }
}

fn unlock() {
    LOCK.store(0, Ordering::Release);
}

/// Bounded view of the TZ env value: length capped like musl
/// (PATH_MAX+1, longer means UTC).
///
/// # Safety
/// `tz` is NULL or NUL-terminated.
unsafe fn tz_bytes<'a>(tz: *const c_char) -> Option<&'a [u8]> {
    if tz.is_null() {
        return None;
    }
    let mut n = 0usize;
    // SAFETY: caller contract; bounded scan.
    while n <= PATH_MAX + 1 && unsafe { *tz.add(n) } != 0 {
        n += 1;
    }
    if n > PATH_MAX + 1 {
        return Some(b"UTC"); // musl: oversized TZ value means UTC
    }
    // SAFETY: n bytes read above.
    Some(unsafe { core::slice::from_raw_parts(tz.cast::<u8>(), n) })
}

/// Does the loaded state match this TZ value? (Reader fast path: a
/// bounded compare, no copy.) Volatile like all reader-side access.
fn tz_matches(tz: &[u8]) -> bool {
    let st = STATE.0.get();
    // SAFETY: volatile reads of plain data, validated by SEQ outside.
    unsafe {
        if !read_volatile(addr_of!((*st).loaded)) {
            return false;
        }
        let len = read_volatile(addr_of!((*st).old_tz_len)).min(PATH_MAX + 1);
        if len != tz.len() {
            return false;
        }
        let base = addr_of!((*st).old_tz).cast::<u8>();
        for (i, &b) in tz.iter().enumerate() {
            if read_volatile(base.add(i)) != b {
                return false;
            }
        }
        true
    }
}

/// Zoneinfo name validation (stricter than musl, see module docs):
/// components of `[A-Za-z0-9_+-]+` separated by single '/'.
fn valid_zone_name(s: &[u8]) -> bool {
    if s.is_empty() || s.len() > NAME_MAX {
        return false;
    }
    let mut comp_len = 0usize;
    for &b in s {
        if b == b'/' {
            if comp_len == 0 {
                return false; // leading '/', '//' or trailing handled below
            }
            comp_len = 0;
        } else if b.is_ascii_alphanumeric() || matches!(b, b'_' | b'+' | b'-') {
            comp_len += 1;
        } else {
            return false;
        }
    }
    comp_len != 0 // no trailing '/'
}

/// mmap a zoneinfo file read-only; size (0, MAX_FILE]. Returns the
/// mapping (unmapped by the caller via [`unmap_file`]).
///
/// # Safety
/// `path` NUL-terminated.
unsafe fn map_file(path: *const u8) -> Option<(*const u8, usize)> {
    // SAFETY: caller contract.
    let fd = unsafe { steelc_sys::open_ro(path) };
    if fd < 0 {
        return None;
    }
    let mut st = [0u8; 144];
    const AT_EMPTY_PATH: i32 = 0x1000;
    // SAFETY: fd is ours; empty path + AT_EMPTY_PATH = fstat; st is 144B.
    let r = unsafe {
        steelc_sys::fstatat(
            fd as i32,
            c"".as_ptr().cast(),
            st.as_mut_ptr(),
            AT_EMPTY_PATH,
        )
    };
    // st_size: offset 48 on x86_64/aarch64/riscv64 (asm-generic and
    // x86_64 struct stat agree; same assumption as cstd::fs).
    let size = i64::from_ne_bytes(st[48..56].try_into().unwrap_or([0; 8]));
    if r < 0 || size <= 0 || size as usize > MAX_FILE {
        steelc_sys::close(fd);
        return None;
    }
    let len = size as usize;
    // SAFETY: fresh read-only private file mapping.
    let addr = unsafe {
        steelc_sys::mmap(
            core::ptr::null_mut(),
            len,
            steelc_sys::mman::PROT_READ,
            steelc_sys::mman::MAP_PRIVATE,
            fd,
            0,
        )
    };
    steelc_sys::close(fd);
    if addr <= 0 {
        return None;
    }
    Some((addr as *const u8, len))
}

fn unmap_file(m: (*const u8, usize)) {
    // SAFETY: exactly the mapping map_file returned.
    unsafe { steelc_sys::munmap(m.0 as *mut u8, m.1) };
}

/// The zoneinfo search list (musl's).
const SEARCH_DIRS: [&[u8]; 3] = [
    b"/usr/share/zoneinfo/",
    b"/share/zoneinfo/",
    b"/etc/zoneinfo/",
];

/// Reload the zone for TZ value `tz` (writer side; LOCK held, SEQ odd).
///
/// # Safety
/// Caller holds LOCK with SEQ odd; exclusive access to STATE.
unsafe fn do_tzset_locked(tz: Option<&[u8]>, secure: bool) {
    let st = STATE.0.get();
    // SAFETY: exclusive access per contract.
    let state = unsafe { &mut *st };
    // musl: unset TZ means /etc/localtime; empty TZ means UTC.
    let s: &[u8] = match tz {
        None => b"/etc/localtime",
        Some(b"") => b"UTC",
        Some(v) => v,
    };
    state.old_tz_len = tz.map_or(0, <[u8]>::len).min(PATH_MAX + 1);
    state.old_tz[..state.old_tz_len].copy_from_slice(&tz.unwrap_or(b"")[..state.old_tz_len]);
    state.loaded = true;

    state.zone = ZoneData::utc();
    let posix_form = is_posix_form(s);
    let mut mapped: Option<(*const u8, usize)> = None;
    let mut pathbuf = [0u8; PATH_MAX];
    if !posix_form {
        let mut name = s;
        if name.first() == Some(&b':') {
            name = &name[1..];
        }
        if name.first() == Some(&b'/') {
            // Absolute path: musl's secure-mode rule.
            if (!secure || name == b"/etc/localtime") && name.len() < PATH_MAX {
                pathbuf[..name.len()].copy_from_slice(name);
                pathbuf[name.len()] = 0;
                // SAFETY: pathbuf NUL-terminated.
                mapped = unsafe { map_file(pathbuf.as_ptr()) };
            }
        } else if valid_zone_name(name) {
            for dir in SEARCH_DIRS {
                if dir.len() + name.len() + 1 > PATH_MAX {
                    continue;
                }
                pathbuf[..dir.len()].copy_from_slice(dir);
                pathbuf[dir.len()..dir.len() + name.len()].copy_from_slice(name);
                pathbuf[dir.len() + name.len()] = 0;
                // SAFETY: pathbuf NUL-terminated.
                mapped = unsafe { map_file(pathbuf.as_ptr()) };
                if mapped.is_some() {
                    break;
                }
            }
        }
    }
    if let Some((addr, len)) = mapped {
        // SAFETY: a live read-only mapping of len bytes.
        let data = unsafe { core::slice::from_raw_parts(addr, len) };
        let ok = parse_tzif(data, &mut state.zone);
        unmap_file((addr, len));
        if ok {
            return;
        }
        // Invalid file: musl falls back to UTC.
        state.zone = ZoneData::utc();
        state.zone.posix = parse_posix(b"UTC");
        finish_posix(&mut state.zone);
        return;
    }
    // POSIX string (or fallback to UTC when the path failed).
    let src: &[u8] = if posix_form { s } else { b"UTC" };
    state.zone.posix = parse_posix(src);
    finish_posix(&mut state.zone);
}

/// Set name refs for a plain-POSIX zone.
fn finish_posix(z: &mut ZoneData) {
    z.use_table = false;
    z.has_dst_rules = z.posix.daylight;
    // musl: __tzname always points at std_name/dst_name for a POSIX
    // zone (dst falls back to the std name when absent).
    z.name = [
        NameRef::Std,
        if z.posix.dst_name[0] != 0 {
            NameRef::Dst
        } else {
            NameRef::Std
        },
    ];
}

/// Ensure the cache matches `tz`, reloading under the writer lock if
/// not. Returns without syscalls when the zone is current.
///
/// # Safety
/// `tz` NULL or NUL-terminated.
unsafe fn ensure(tz: *const c_char, secure: bool) {
    // SAFETY: caller contract.
    let v = unsafe { tz_bytes(tz) };
    let key: &[u8] = v.unwrap_or(b"");
    // Fast path: unchanged (volatile compare; a racing writer makes us
    // take the slow path, never return a wrong answer).
    if v.is_some() == is_set() && tz_matches(key) {
        return;
    }
    lock();
    // Re-check under the lock.
    if !(same_set(v.is_some()) && tz_matches(key)) {
        SEQ.fetch_add(1, Ordering::AcqRel);
        // SAFETY: LOCK held, SEQ odd.
        unsafe { do_tzset_locked(v, secure) };
        // Record set/unset distinction alongside the bytes.
        set_flag(v.is_some());
        SEQ.fetch_add(1, Ordering::AcqRel);
    }
    unlock();
}

/// TZ-was-set flag (distinguishes unset TZ from TZ=""): kept outside
/// State so the reader check is one atomic load.
static TZ_SET: AtomicU32 = AtomicU32::new(2); // 2: never loaded

fn is_set() -> bool {
    TZ_SET.load(Ordering::Acquire) == 1
}
fn same_set(now: bool) -> bool {
    let v = TZ_SET.load(Ordering::Acquire);
    v != 2 && (v == 1) == now
}
fn set_flag(now: bool) {
    TZ_SET.store(u32::from(now), Ordering::Release);
}

/// tzset(3) core: make the cache match `tz`, republishing through the
/// seqlock when it changed (musl's old_tz early-out when it did not).
///
/// # Safety
/// `tz` NULL or NUL-terminated.
pub unsafe fn tzset(tz: *const c_char, secure: bool) {
    // SAFETY: caller contract.
    unsafe { ensure(tz, secure) };
}

/// __secs_to_zone with the cache: lock-free seqlock read, bounded
/// retries, then a locked fallback. No syscalls after the first load.
///
/// # Safety
/// `tz` NULL or NUL-terminated.
pub unsafe fn secs_to_zone(t: i64, local: bool, tz: *const c_char, secure: bool) -> ZoneInfo {
    // SAFETY: caller contract.
    unsafe { ensure(tz, secure) };
    let st = STATE.0.get();
    // SAFETY: field projection of a live static; no deref.
    let z = Z(unsafe { addr_of!((*st).zone) });
    for _ in 0..16 {
        let s1 = SEQ.load(Ordering::Acquire);
        if s1 & 1 == 1 {
            core::hint::spin_loop();
            continue;
        }
        let r = eval(z, t, local);
        if SEQ.load(Ordering::Acquire) == s1 {
            return r;
        }
    }
    // Contended: read under the writer lock (consistent by exclusion).
    lock();
    let r = eval(z, t, local);
    unlock();
    r
}

/// Current tzname[0], tzname[1], timezone, daylight (for the ABI data
/// symbols; call after any cache-touching entry point).
pub fn globals() -> (*const u8, *const u8, i64, i32) {
    let st = STATE.0.get();
    // SAFETY: field projection of a live static; no deref.
    let z = Z(unsafe { addr_of!((*st).zone) });
    for _ in 0..16 {
        let s1 = SEQ.load(Ordering::Acquire);
        if s1 & 1 == 1 {
            core::hint::spin_loop();
            continue;
        }
        let p = z.posix();
        let r = (
            z.name_ptr(z.name(0)),
            z.name_ptr(z.name(1)),
            p.timezone,
            i32::from(p.daylight),
        );
        if SEQ.load(Ordering::Acquire) == s1 {
            return r;
        }
    }
    lock();
    let p = z.posix();
    let r = (
        z.name_ptr(z.name(0)),
        z.name_ptr(z.name(1)),
        p.timezone,
        i32::from(p.daylight),
    );
    unlock();
    r
}

/// musl __tm_to_tzname for strftime %Z: a tm_zone pointer is honored
/// only when it points into zone storage we own (the static arena or
/// the "UTC" literal); anything else formats as "".
pub fn tm_to_tzname(p: *const u8) -> *const u8 {
    static EMPTY: &[u8; 1] = b"\0";
    if p.is_null() {
        return EMPTY.as_ptr();
    }
    if p == UTC.as_ptr() {
        return p;
    }
    let st = STATE.0.get();
    // SAFETY: field projection of a live static; no deref.
    let base = unsafe { addr_of!((*st).zone) } as usize;
    let a = p as usize;
    // Inside the zone arena (abbrs or the posix name buffers)?
    if a >= base && a < base + core::mem::size_of::<ZoneData>() {
        return p;
    }
    EMPTY.as_ptr()
}

// ---------------------------------------------------------------------
// localtime / mktime cores (musl localtime_r.c, mktime.c).
// ---------------------------------------------------------------------

/// localtime_r core. None means EOVERFLOW.
///
/// # Safety
/// `tz` NULL or NUL-terminated.
pub unsafe fn localtime(t: i64, tz: *const c_char, secure: bool) -> Option<Tm> {
    // musl: reject years that overflow int before zone math.
    if !(i64::from(i32::MIN) * 31_622_400..=i64::from(i32::MAX) * 31_622_400).contains(&t) {
        return None;
    }
    // SAFETY: caller contract.
    let zi = unsafe { secs_to_zone(t, false, tz, secure) };
    let mut tm = secs_to_tm(t + zi.gmtoff)?;
    tm.tm_isdst = zi.isdst;
    tm.tm_gmtoff = zi.gmtoff;
    tm.tm_zone = zi.zone;
    Some(tm)
}

/// mktime core: returns (time, normalized tm); None means EOVERFLOW.
///
/// # Safety
/// `tz` NULL or NUL-terminated.
pub unsafe fn mktime(tm: &Tm, tz: *const c_char, secure: bool) -> Option<(i64, Tm)> {
    let mut t = tm_to_secs(tm);
    // SAFETY: caller contract.
    let zi = unsafe { secs_to_zone(t, true, tz, secure) };
    if tm.tm_isdst >= 0 && zi.isdst != tm.tm_isdst {
        t -= zi.oppoff - zi.gmtoff;
    }
    t = t.checked_sub(zi.gmtoff)?;
    // SAFETY: caller contract.
    let zi = unsafe { secs_to_zone(t, false, tz, secure) };
    let mut new = secs_to_tm(t.checked_add(zi.gmtoff)?)?;
    new.tm_isdst = zi.isdst;
    new.tm_gmtoff = zi.gmtoff;
    new.tm_zone = zi.zone;
    Some((t, new))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::CString;

    /// The zone cache is process-global; tests that touch it must not
    /// interleave (the test harness runs tests on parallel threads).
    static CACHE_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn cstr(s: &str) -> CString {
        CString::new(s).unwrap()
    }

    fn zone_for(tzs: &str) -> ZoneData {
        let mut z = ZoneData::utc();
        z.posix = parse_posix(tzs.as_bytes());
        finish_posix(&mut z);
        z
    }

    fn name_of(p: *const u8) -> String {
        let mut v = Vec::new();
        let mut i = 0;
        // SAFETY: test pointers are into NUL-terminated zone storage.
        unsafe {
            while *p.add(i) != 0 {
                v.push(*p.add(i));
                i += 1;
            }
        }
        String::from_utf8(v).unwrap()
    }

    #[test]
    fn posix_parser_basics() {
        let z = parse_posix(b"CET-1CEST,M3.5.0,M10.5.0/3");
        assert_eq!(&z.std_name[..4], b"CET\0");
        assert_eq!(&z.dst_name[..5], b"CEST\0");
        assert_eq!(z.timezone, -3600);
        assert_eq!(z.dst_off, -7200);
        assert!(z.daylight);
        assert_eq!(z.r0, [i32::from(b'M'), 3, 5, 0, 7200]);
        assert_eq!(z.r1, [i32::from(b'M'), 10, 5, 0, 3 * 3600]);

        let z = parse_posix(b"EST5EDT,M3.2.0,M11.1.0");
        assert_eq!(z.timezone, 5 * 3600);
        assert_eq!(z.dst_off, 4 * 3600);

        let z = parse_posix(b"<+0330>-3:30");
        assert_eq!(&z.std_name[..6], b"+0330\0");
        assert_eq!(z.timezone, -(3 * 3600 + 30 * 60));
        assert!(!z.daylight);

        // Julian + explicit DST offset + /time rules.
        let z = parse_posix(b"AAA4BBB3,J60/1,279/0");
        assert_eq!(z.dst_off, 3 * 3600);
        assert_eq!(z.r0, [i32::from(b'J'), 60, 0, 0, 3600]);
        assert_eq!(z.r1, [0, 279, 0, 0, 0]);

        // Saturating, panic-free on absurd input.
        let _ = parse_posix(b"X999999999999999999999999");
        let _ = parse_posix("랜덤한 바이트들".as_bytes());
    }

    #[test]
    fn posix_form_detection() {
        assert!(is_posix_form(b"UTC"));
        assert!(is_posix_form(b"GMT"));
        assert!(is_posix_form(b"UTC0"));
        assert!(is_posix_form(b"CET-1CEST,M3.5.0,M10.5.0/3"));
        assert!(is_posix_form(b"<+07>-7"));
        assert!(!is_posix_form(b"Europe/Amsterdam"));
        assert!(!is_posix_form(b":/etc/localtime"));
        assert!(!is_posix_form(b"/etc/localtime"));
    }

    #[test]
    fn zone_name_validation() {
        assert!(valid_zone_name(b"UTC"));
        assert!(valid_zone_name(b"Europe/Amsterdam"));
        assert!(valid_zone_name(b"America/Argentina/Buenos_Aires"));
        assert!(valid_zone_name(b"Etc/GMT+5"));
        assert!(!valid_zone_name(b"../etc/passwd"));
        assert!(!valid_zone_name(b"Europe/../../etc/passwd"));
        assert!(!valid_zone_name(b"/etc/passwd"));
        assert!(!valid_zone_name(b"Europe//Amsterdam"));
        assert!(!valid_zone_name(b"Europe/Amsterdam/"));
        assert!(!valid_zone_name(b"posixrules.")); // '.' rejected
        assert!(!valid_zone_name(b""));
        assert!(!valid_zone_name(&[b'a'; 256]));
    }

    #[test]
    fn posix_rule_eval_cet() {
        let z = zone_for("CET-1CEST,M3.5.0,M10.5.0/3");
        // 2026-07-01 12:00 UTC: CEST (+2).
        let zi = eval_zone(&z, 1_782_734_400, false);
        assert_eq!(zi.isdst, 1);
        assert_eq!(zi.gmtoff, 7200);
        assert_eq!(name_of(zi.zone), "CEST");
        // 2026-01-15 12:00 UTC: CET (+1).
        let zi = eval_zone(&z, 1_768_478_400, false);
        assert_eq!(zi.isdst, 0);
        assert_eq!(zi.gmtoff, 3600);
        assert_eq!(name_of(zi.zone), "CET");
        // DST start 2026: last Sunday of March = Mar 29, 01:00 UTC.
        let on = 1_774_746_000; // 2026-03-29 01:00:00 UTC
        let zi = eval_zone(&z, on, false);
        assert_eq!(zi.isdst, 1, "first DST second");
        let zi = eval_zone(&z, on - 1, false);
        assert_eq!(zi.isdst, 0, "last CET second");
        // DST end 2026: last Sunday of October = Oct 25, 01:00 UTC.
        let off = 1_792_890_000;
        let zi = eval_zone(&z, off, false);
        assert_eq!(zi.isdst, 0);
        let zi = eval_zone(&z, off - 1, false);
        assert_eq!(zi.isdst, 1);
    }

    #[test]
    fn southern_hemisphere_rules() {
        // DST wraps the new year (t1 < t0 branch).
        let z = zone_for("NZST-12NZDT,M9.5.0,M4.1.0/3");
        // 2026-01-15: DST.
        assert_eq!(eval_zone(&z, 1_768_478_400, false).isdst, 1);
        // 2026-06-15: standard.
        assert_eq!(eval_zone(&z, 1_781_568_000, false).isdst, 0);
    }

    #[test]
    fn tzif_synthetic_roundtrip() {
        // Minimal v2 file: 1 type, 0 transitions, footer UTC0.
        let mut f = Vec::new();
        let hdr = |timecnt: u32, typecnt: u32, charcnt: u32| {
            let mut h = Vec::new();
            h.extend_from_slice(b"TZif2");
            h.extend_from_slice(&[0u8; 15]);
            for v in [0u32, 0, 0, timecnt, typecnt, charcnt] {
                h.extend_from_slice(&v.to_be_bytes());
            }
            h
        };
        f.extend(hdr(0, 1, 4));
        // v1 block: 1 type (6 bytes) + 4 chars.
        f.extend_from_slice(&0i32.to_be_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(b"UTC\0");
        f.extend(hdr(0, 1, 4));
        f.extend_from_slice(&0i32.to_be_bytes());
        f.extend_from_slice(&[0, 0]);
        f.extend_from_slice(b"UTC\0");
        f.extend_from_slice(b"\nUTC0\n");
        let mut z = ZoneData::utc();
        assert!(parse_tzif(&f, &mut z));
        assert!(z.use_table);
        assert_eq!(z.trans_cnt, 0);
        let zi = eval_zone(&z, 0, false);
        assert_eq!(zi.gmtoff, 0);
        assert_eq!(name_of(zi.zone), "UTC");

        // Truncation anywhere must fail cleanly, never panic.
        for cut in 0..f.len() {
            let mut z = ZoneData::utc();
            let _ = parse_tzif(&f[..cut], &mut z);
        }
        // Corrupt counts must be rejected.
        let mut bad = f.clone();
        bad[32..36].copy_from_slice(&u32::MAX.to_be_bytes()); // v1 timecnt
        let mut z = ZoneData::utc();
        assert!(!parse_tzif(&bad, &mut z));
    }

    #[test]
    fn tzif_real_files_when_present() {
        for (path, want_dst_sometimes) in [
            ("/usr/share/zoneinfo/UTC", false),
            ("/usr/share/zoneinfo/Europe/Amsterdam", true),
        ] {
            let Ok(data) = std::fs::read(path) else {
                continue;
            };
            let mut z = Box::new(ZoneData::utc());
            assert!(parse_tzif(&data, &mut z), "{path} parses");
            // 2026-07-01 12:00 UTC.
            let zi = eval_zone(&z, 1_782_734_400, false);
            if want_dst_sometimes {
                assert_eq!(zi.isdst, 1, "{path} summer");
                assert_eq!(zi.gmtoff, 7200);
                assert_eq!(name_of(zi.zone), "CEST");
                // Historic: 1950-01-01 (table range).
                let zi = eval_zone(&z, -631_152_000, false);
                assert_eq!(zi.gmtoff, 3600, "{path} 1950");
                // Far future: footer rules.
                let zi = eval_zone(&z, 4_102_444_800, false); // 2100-01-01
                assert_eq!(zi.gmtoff, 3600, "{path} 2100 winter");
            } else {
                assert_eq!(zi.gmtoff, 0);
            }
        }
    }

    #[test]
    fn cache_localtime_mktime() {
        let _g = CACHE_LOCK.lock().unwrap();
        // Fixed POSIX zone through the public cached API.
        let tz = cstr("CET-1CEST,M3.5.0,M10.5.0/3");
        // SAFETY: NUL-terminated.
        unsafe {
            tzset(tz.as_ptr(), false);
            let (n0, n1, tzv, dl) = globals();
            assert_eq!(name_of(n0), "CET");
            assert_eq!(name_of(n1), "CEST");
            assert_eq!(tzv, -3600);
            assert_eq!(dl, 1);
            // 2026-07-01 12:00 UTC -> 14:00 CEST.
            let tm = localtime(1_782_734_400, tz.as_ptr(), false).unwrap();
            assert_eq!((tm.tm_hour, tm.tm_isdst, tm.tm_gmtoff), (14, 1, 7200));
            // mktime roundtrip.
            let (t, norm) = mktime(&tm, tz.as_ptr(), false).unwrap();
            assert_eq!(t, 1_782_734_400);
            assert_eq!(norm.tm_hour, 14);
            // mktime with the wrong isdst hint follows musl's
            // opp-offset adjustment.
            let mut hinted = tm;
            hinted.tm_isdst = 0;
            let (t2, _) = mktime(&hinted, tz.as_ptr(), false).unwrap();
            assert_eq!(t2, 1_782_734_400 + 3600);
            // %Z pointer validation.
            assert_eq!(name_of(tm_to_tzname(tm.tm_zone)), "CEST");
            let garbage = b"HACK\0";
            assert_eq!(name_of(tm_to_tzname(garbage.as_ptr())), "");
            // Switching TZ republishes.
            let tz2 = cstr("EST5EDT,M3.2.0,M11.1.0");
            let tm = localtime(1_782_734_400, tz2.as_ptr(), false).unwrap();
            assert_eq!((tm.tm_hour, tm.tm_isdst, tm.tm_gmtoff), (8, 1, -14400));
            let (n0, _, tzv, _) = globals();
            assert_eq!(name_of(n0), "EST");
            assert_eq!(tzv, 5 * 3600);
        }
    }

    #[test]
    fn secure_mode_rejects_private_paths() {
        let _g = CACHE_LOCK.lock().unwrap();
        // SAFETY: NUL-terminated strings.
        unsafe {
            let tz = cstr("/dev/null");
            tzset(tz.as_ptr(), true);
            let (n0, _, tzv, dl) = globals();
            assert_eq!(name_of(n0), "UTC");
            assert_eq!((tzv, dl), (0, 0));
            // Path traversal names never reach the filesystem.
            let tz = cstr("../../etc/passwd");
            let tm = localtime(0, tz.as_ptr(), false).unwrap();
            assert_eq!(tm.tm_gmtoff, 0);
        }
    }

    #[test]
    fn overflow_gates() {
        let _g = CACHE_LOCK.lock().unwrap();
        // SAFETY: NULL tz is allowed.
        unsafe {
            let tz = cstr("UTC0");
            assert!(localtime(i64::MAX, tz.as_ptr(), false).is_none());
            assert!(localtime(i64::MIN, tz.as_ptr(), false).is_none());
            assert!(localtime(0, tz.as_ptr(), false).is_some());
        }
    }
}
