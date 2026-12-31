//! wctype.h classification and case mapping: musl's algorithms and
//! generated Unicode tables, ported verbatim (MIT; musl is the frozen
//! oracle — bit-exact with the pinned musl is the correctness goal, so
//! behavior differences against Rust's own Unicode data are NOT bugs
//! here). Tables live in `crate::wctables`.
//!
//! wint_t is handled as u32 (musl: unsigned); callers in cabi convert.

use crate::wctables::{ALPHA, CASE_EXCEPTIONS, CASE_RULEBASES, CASE_RULES, CASE_TAB, PUNCT};

/// Two-level bitmap probe (musl's table[table[wc>>8]*32+((wc&255)>>3)]).
/// Valid for wc < 0x20000 (the tables' domain).
#[inline]
fn bitmap(table: &[u8], wc: u32) -> bool {
    let block = table[(wc >> 8) as usize] as usize;
    (table[block * 32 + ((wc & 255) >> 3) as usize] >> (wc & 7)) & 1 != 0
}

/// iswalpha(3) — musl's alpha table; planes 2 (CJK ext) report alphabetic.
pub fn iswalpha(wc: u32) -> bool {
    if wc < 0x20000 {
        return bitmap(&ALPHA, wc);
    }
    wc < 0x2fffe
}

/// iswdigit(3) — ASCII digits only (musl).
pub fn iswdigit(wc: u32) -> bool {
    wc.wrapping_sub('0' as u32) < 10
}

/// iswxdigit(3).
pub fn iswxdigit(wc: u32) -> bool {
    wc.wrapping_sub('0' as u32) < 10 || (wc | 32).wrapping_sub('a' as u32) < 6
}

/// iswalnum(3).
pub fn iswalnum(wc: u32) -> bool {
    iswdigit(wc) || iswalpha(wc)
}

/// iswspace(3) — musl's set: Unicode White_Space minus non-breaking
/// spaces (U+00A0, U+2007, U+202F) and non-blank script spaces
/// (U+1680, U+180E).
pub fn iswspace(wc: u32) -> bool {
    const SPACES: &[u32] = &[
        ' ' as u32,
        '\t' as u32,
        '\n' as u32,
        '\r' as u32,
        11,
        12,
        0x0085,
        0x2000,
        0x2001,
        0x2002,
        0x2003,
        0x2004,
        0x2005,
        0x2006,
        0x2008,
        0x2009,
        0x200a,
        0x2028,
        0x2029,
        0x205f,
        0x3000,
    ];
    wc != 0 && SPACES.contains(&wc)
}

/// iswcntrl(3).
pub fn iswcntrl(wc: u32) -> bool {
    wc < 32
        || wc.wrapping_sub(0x7f) < 33
        || wc.wrapping_sub(0x2028) < 2
        || wc.wrapping_sub(0xfff9) < 3
}

/// iswprint(3) — all legal codepoints except C0/C1 controls, U+2028/29,
/// U+FFF9..FFFB, non-characters and out-of-range values (musl).
pub fn iswprint(wc: u32) -> bool {
    if wc < 0xff {
        return (wc.wrapping_add(1) & 0x7f) >= 0x21;
    }
    if wc < 0x2028
        || wc.wrapping_sub(0x202a) < 0xd800 - 0x202a
        || wc.wrapping_sub(0xe000) < 0xfff9 - 0xe000
    {
        return true;
    }
    if wc.wrapping_sub(0xfffc) > 0x10ffff - 0xfffc || (wc & 0xfffe) == 0xfffe {
        return false;
    }
    true
}

/// iswgraph(3) — ISO C definition.
pub fn iswgraph(wc: u32) -> bool {
    !iswspace(wc) && iswprint(wc)
}

/// iswpunct(3) — musl's punct table.
pub fn iswpunct(wc: u32) -> bool {
    if wc < 0x20000 {
        return bitmap(&PUNCT, wc);
    }
    false
}

/// iswblank(3) — delegates to the byte classifier like musl.
pub fn iswblank(wc: u32) -> bool {
    wc == ' ' as u32 || wc == '\t' as u32
}

/// iswupper(3) — musl: anything that lowercases to something else.
pub fn iswupper(wc: u32) -> bool {
    towlower(wc) != wc
}

/// iswlower(3) — musl: anything that uppercases to something else.
pub fn iswlower(wc: u32) -> bool {
    towupper(wc) != wc
}

/// musl's casemap (towctrans.c): two-level base-6 packed table selects a
/// per-block rule; rules 0/1 are lower/upper deltas, others index a
/// binary-searched exception list. dir 0 = tolower, 1 = toupper.
fn casemap(c: u32, dir: i32) -> u32 {
    if c >= 0x20000 {
        return c;
    }
    let c0 = c as i32;
    let b = (c >> 8) as usize;
    let c = c & 255;
    let x = (c / 3) as usize;
    let y = (c % 3) as usize;

    // Lookup entry in the two-level base-6 table.
    let v = CASE_TAB[CASE_TAB[b] as usize * 86 + x] as u32;
    const MT: [u32; 3] = [2048, 342, 57];
    let v = ((v * MT[y]) >> 11) % 6;

    // Decode the block-specific rule into a type and a delta.
    let r = CASE_RULES[CASE_RULEBASES[b] as usize + v as usize];
    let rt = r & 255;
    let rd = r >> 8;

    // Rules 0/1: simple lower/upper with a delta, applied by direction.
    if rt < 2 {
        return (c0 + (rd & -(rt ^ dir))) as u32;
    }

    // Exception rule: binary search; endpoints packed in the delta field.
    let mut xn = (rd & 0xff) as usize;
    let mut xb = ((rd as u32) >> 8) as usize;
    while xn != 0 {
        let cand = CASE_EXCEPTIONS[xb + xn / 2][0] as u32;
        match cand.cmp(&c) {
            core::cmp::Ordering::Equal => {
                let r = CASE_RULES[CASE_EXCEPTIONS[xb + xn / 2][1] as usize];
                let rt = r & 255;
                let rd = r >> 8;
                if rt < 2 {
                    return (c0 + (rd & -(rt ^ dir))) as u32;
                }
                // Hard-coded for the four exceptional titlecase chars.
                return (c0 + if dir != 0 { -1 } else { 1 }) as u32;
            }
            core::cmp::Ordering::Greater => xn /= 2,
            core::cmp::Ordering::Less => {
                xb += xn / 2;
                xn -= xn / 2;
            }
        }
    }
    c0 as u32
}

/// towlower(3).
pub fn towlower(wc: u32) -> u32 {
    casemap(wc, 0)
}

/// towupper(3).
pub fn towupper(wc: u32) -> u32 {
    casemap(wc, 1)
}

/// wctype(3): name -> descriptor 1..=12 (musl's order), 0 for unknown.
pub fn wctype(name: &[u8]) -> usize {
    // Order must match iswctype's dispatch (musl).
    const NAMES: [&[u8]; 12] = [
        b"alnum", b"alpha", b"blank", b"cntrl", b"digit", b"graph", b"lower", b"print", b"punct",
        b"space", b"upper", b"xdigit",
    ];
    for (i, n) in NAMES.iter().enumerate() {
        if *n == name {
            return i + 1;
        }
    }
    0
}

/// iswctype(3): dispatch on a wctype(3) descriptor.
pub fn iswctype(wc: u32, t: usize) -> bool {
    match t {
        1 => iswalnum(wc),
        2 => iswalpha(wc),
        3 => iswblank(wc),
        4 => iswcntrl(wc),
        5 => iswdigit(wc),
        6 => iswgraph(wc),
        7 => iswlower(wc),
        8 => iswprint(wc),
        9 => iswpunct(wc),
        10 => iswspace(wc),
        11 => iswupper(wc),
        12 => iswxdigit(wc),
        _ => false,
    }
}

/// wctrans(3): "toupper" -> 1, "tolower" -> 2, else 0 (musl's encoding).
pub fn wctrans(name: &[u8]) -> usize {
    match name {
        b"toupper" => 1,
        b"tolower" => 2,
        _ => 0,
    }
}

/// towctrans(3).
pub fn towctrans(wc: u32, t: usize) -> u32 {
    match t {
        1 => towupper(wc),
        2 => towlower(wc),
        _ => wc,
    }
}

/// wcsncasecmp(3): musl's loop — compare towlower-folded elements. The
/// C return is the (unsigned) wint_t difference converted to int.
///
/// # Safety
/// Both 0-terminated (or at least `n` elements each); C contract.
pub unsafe fn wcsncasecmp(l: *const u32, r: *const u32, n: usize) -> i32 {
    if n == 0 {
        return 0;
    }
    let mut n = n - 1;
    let mut i = 0;
    // SAFETY: walks both strings, stopping at either terminator or n.
    unsafe {
        while *l.add(i) != 0
            && *r.add(i) != 0
            && n != 0
            && (*l.add(i) == *r.add(i) || towlower(*l.add(i)) == towlower(*r.add(i)))
        {
            i += 1;
            n -= 1;
        }
        towlower(*l.add(i)).wrapping_sub(towlower(*r.add(i))) as i32
    }
}

/// wcscasecmp(3).
///
/// # Safety
/// Both 0-terminated; C contract.
pub unsafe fn wcscasecmp(l: *const u32, r: *const u32) -> i32 {
    // SAFETY: caller contract (musl: wcsncasecmp with n = -1).
    unsafe { wcsncasecmp(l, r, usize::MAX) }
}

/// Leading wide-whitespace length (musl's wcstox prologue: the wide
/// number parsers skip iswspace themselves before the byte-level scan).
///
/// # Safety
/// `s` is a 0-terminated u32 string.
pub unsafe fn wcs_skip_ws(s: *const u32) -> usize {
    let mut i = 0;
    // SAFETY: stops at the terminator (iswspace(0) is false).
    while iswspace(unsafe { *s.add(i) }) {
        i += 1;
    }
    i
}

#[cfg(test)]
mod tests {
    use super::*;

    /// ASCII: every classifier agrees with the byte-level ctype module.
    #[test]
    fn ascii_matches_ctype() {
        for c in 0..128u32 {
            let i = c as i32;
            assert_eq!(iswalpha(c), crate::ctype::isalpha(i), "alpha {c:#x}");
            assert_eq!(iswdigit(c), crate::ctype::isdigit(i), "digit {c:#x}");
            assert_eq!(iswxdigit(c), crate::ctype::isxdigit(i), "xdigit {c:#x}");
            assert_eq!(iswalnum(c), crate::ctype::isalnum(i), "alnum {c:#x}");
            assert_eq!(iswspace(c), crate::ctype::isspace(i), "space {c:#x}");
            assert_eq!(iswcntrl(c), crate::ctype::iscntrl(i), "cntrl {c:#x}");
            assert_eq!(iswprint(c), crate::ctype::isprint(i), "print {c:#x}");
            assert_eq!(iswgraph(c), crate::ctype::isgraph(i), "graph {c:#x}");
            assert_eq!(iswpunct(c), crate::ctype::ispunct(i), "punct {c:#x}");
            assert_eq!(iswblank(c), crate::ctype::isblank(i), "blank {c:#x}");
            assert_eq!(iswupper(c), crate::ctype::isupper(i), "upper {c:#x}");
            assert_eq!(iswlower(c), crate::ctype::islower(i), "lower {c:#x}");
            assert_eq!(
                towlower(c),
                crate::ctype::tolower(i) as u32,
                "tolower {c:#x}"
            );
            assert_eq!(
                towupper(c),
                crate::ctype::toupper(i) as u32,
                "toupper {c:#x}"
            );
        }
    }

    /// Differential vs Rust's Unicode data on version-stable ranges only
    /// (Latin-1, Greek, Cyrillic: unchanged since early Unicode). The
    /// full range is NOT compared: rustc's Unicode tables and the pinned
    /// musl's generated tables are different Unicode versions, and musl
    /// is the oracle (documented deviation, see module doc).
    #[test]
    fn stable_ranges_match_rust() {
        let stable = (0u32..0x180).chain(0x370..0x400).chain(0x400..0x500);
        for c in stable {
            let Some(ch) = char::from_u32(c) else {
                continue;
            };
            assert_eq!(iswalpha(c), ch.is_alphabetic(), "alpha {c:#x}");
            // Case mapping: compare only where Rust's full mapping is a
            // single char (musl implements the simple mapping).
            let mut lo = ch.to_lowercase();
            let (l1, l2) = (lo.next(), lo.next());
            if let (Some(l), None) = (l1, l2) {
                assert_eq!(towlower(c), l as u32, "towlower {c:#x}");
            }
            let mut up = ch.to_uppercase();
            let (u1, u2) = (up.next(), up.next());
            if let (Some(u), None) = (u1, u2) {
                // ß (U+00DF) uppercases to "SS" (two chars) in Rust and
                // stays ß in the C simple mapping — the single-char
                // filter above already skips it.
                assert_eq!(towupper(c), u as u32, "towupper {c:#x}");
            }
        }
    }

    /// Case-mapping spot checks across table tiers: BMP deltas, the
    /// exception list, supplementary-plane scripts (Deseret).
    #[test]
    fn casemap_spots() {
        assert_eq!(towlower(0x0391), 0x03B1); // Greek Alpha
        assert_eq!(towupper(0x03C2), 0x03A3); // final sigma -> Sigma
        assert_eq!(towlower(0x03A3), 0x03C3); // Sigma -> sigma
        assert_eq!(towupper(0x00FF), 0x0178); // y-diaeresis (exception)
        assert_eq!(towlower(0x0130), 0x0069); // I-dot (exception)
        assert_eq!(towupper(0x010400 + 0x28), 0x010400); // Deseret
        assert_eq!(towlower(0x010400), 0x010428);
        // musl maps NO case for circled letters (verified against the
        // pinned musl's own towctrans.c — a documented difference from
        // full Unicode simple mappings).
        assert_eq!(towupper(0x24D0), 0x24D0);
        assert_eq!(towlower(0x2126), 0x03C9); // Ohm sign -> omega
    }

    /// towlower/towupper roundtrip on every codepoint: mapping twice in
    /// the same direction is idempotent (simple case mappings).
    #[test]
    fn case_idempotent() {
        for c in 0..0x110000u32 {
            let l = towlower(c);
            assert_eq!(towlower(l), l, "towlower not idempotent at {c:#x}");
            let u = towupper(c);
            assert_eq!(towupper(u), u, "towupper not idempotent at {c:#x}");
        }
    }

    #[test]
    fn wctype_dispatch() {
        assert_eq!(wctype(b"alpha"), 2);
        assert_eq!(wctype(b"xdigit"), 12);
        assert_eq!(wctype(b"bogus"), 0);
        assert!(iswctype('a' as u32, wctype(b"alpha")));
        assert!(!iswctype('a' as u32, wctype(b"digit")));
        assert_eq!(wctrans(b"toupper"), 1);
        assert_eq!(towctrans('a' as u32, 1), 'A' as u32);
        assert_eq!(towctrans('A' as u32, 2), 'a' as u32);
        assert_eq!(towctrans('A' as u32, 0), 'A' as u32);
    }

    #[test]
    fn casecmp() {
        let a: Vec<u32> = "HeLLo".chars().map(|c| c as u32).chain([0]).collect();
        let b: Vec<u32> = "hello".chars().map(|c| c as u32).chain([0]).collect();
        let c: Vec<u32> = "hellp".chars().map(|c| c as u32).chain([0]).collect();
        // SAFETY: 0-terminated vecs.
        unsafe {
            assert_eq!(wcscasecmp(a.as_ptr(), b.as_ptr()), 0);
            assert!(wcscasecmp(b.as_ptr(), c.as_ptr()) < 0);
            assert_eq!(wcsncasecmp(b.as_ptr(), c.as_ptr(), 4), 0);
            assert_eq!(wcsncasecmp(b.as_ptr(), c.as_ptr(), 0), 0);
        }
    }
}
