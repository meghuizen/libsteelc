//! ctype.h classification: musl's model — locale-independent range
//! checks on the C/POSIX character set, no 256-entry tables. All take
//! the C `int` domain: EOF (-1) and 0..=255 are defined inputs; like
//! musl, values outside the u8 range classify as nothing.

#[inline]
fn b(c: i32) -> Option<u8> {
    u8::try_from(c).ok()
}

/// isdigit(3).
pub fn isdigit(c: i32) -> bool {
    (c as u32).wrapping_sub('0' as u32) < 10
}

/// isupper(3).
pub fn isupper(c: i32) -> bool {
    (c as u32).wrapping_sub('A' as u32) < 26
}

/// islower(3).
pub fn islower(c: i32) -> bool {
    (c as u32).wrapping_sub('a' as u32) < 26
}

/// isalpha(3).
pub fn isalpha(c: i32) -> bool {
    ((c as u32) | 32).wrapping_sub('a' as u32) < 26
}

/// isalnum(3).
pub fn isalnum(c: i32) -> bool {
    isalpha(c) || isdigit(c)
}

/// isxdigit(3).
pub fn isxdigit(c: i32) -> bool {
    isdigit(c) || ((c as u32) | 32).wrapping_sub('a' as u32) < 6
}

/// isspace(3): space and \t \n \v \f \r.
pub fn isspace(c: i32) -> bool {
    c == ' ' as i32 || (c as u32).wrapping_sub('\t' as u32) < 5
}

/// isblank(3).
pub fn isblank(c: i32) -> bool {
    c == ' ' as i32 || c == '\t' as i32
}

/// iscntrl(3).
pub fn iscntrl(c: i32) -> bool {
    matches!(b(c), Some(v) if v < 0x20 || v == 0x7f)
}

/// isprint(3).
pub fn isprint(c: i32) -> bool {
    matches!(b(c), Some(v) if (0x20..0x7f).contains(&v))
}

/// isgraph(3).
pub fn isgraph(c: i32) -> bool {
    matches!(b(c), Some(v) if (0x21..0x7f).contains(&v))
}

/// ispunct(3): printable, not alnum, not space.
pub fn ispunct(c: i32) -> bool {
    isgraph(c) && !isalnum(c)
}

/// Flat case-mapping tables: tolower/toupper are the inner loop of case-
/// folding scans, so they pay for a single bounds check + table load per
/// char instead of compare chains. Semantics identical to musl: only A-Z
/// resp. a-z map, everything else (including EOF and 128..=255) is
/// identity.
const CASE_TABLES: ([u8; 256], [u8; 256]) = {
    let mut lo = [0u8; 256];
    let mut up = [0u8; 256];
    let mut i = 0;
    while i < 256 {
        let b = i as u8;
        lo[i] = if b.is_ascii_uppercase() { b | 32 } else { b };
        up[i] = if b.is_ascii_lowercase() { b & !32 } else { b };
        i += 1;
    }
    (lo, up)
};

/// tolower(3): identity outside A-Z (musl).
pub fn tolower(c: i32) -> i32 {
    if (c as u32) < 256 {
        CASE_TABLES.0[c as usize] as i32
    } else {
        c
    }
}

/// toupper(3): identity outside a-z (musl).
pub fn toupper(c: i32) -> i32 {
    if (c as u32) < 256 {
        CASE_TABLES.1[c as usize] as i32
    } else {
        c
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_reference() {
        for c in -1..=256 {
            let r = u8::try_from(c).ok().map(|v| v as char);
            let is = |f: fn(char) -> bool| r.map(f).unwrap_or(false);
            assert_eq!(isdigit(c), is(|ch| ch.is_ascii_digit()), "{c}");
            assert_eq!(isalpha(c), is(|ch| ch.is_ascii_alphabetic()), "{c}");
            assert_eq!(isalnum(c), is(|ch| ch.is_ascii_alphanumeric()), "{c}");
            assert_eq!(isupper(c), is(|ch| ch.is_ascii_uppercase()), "{c}");
            assert_eq!(islower(c), is(|ch| ch.is_ascii_lowercase()), "{c}");
            assert_eq!(isxdigit(c), is(|ch| ch.is_ascii_hexdigit()), "{c}");
            assert_eq!(
                isspace(c),
                is(|ch| ch.is_ascii_whitespace()) || c == 0x0b,
                "{c}"
            );
            assert_eq!(iscntrl(c), is(|ch| ch.is_ascii_control()), "{c}");
            assert_eq!(isgraph(c), is(|ch| ch.is_ascii_graphic()), "{c}");
            assert_eq!(ispunct(c), is(|ch| ch.is_ascii_punctuation()), "{c}");
        }
        assert_eq!(tolower('A' as i32), 'a' as i32);
        assert_eq!(toupper('z' as i32), 'Z' as i32);
        assert_eq!(tolower('@' as i32), '@' as i32);
        assert_eq!(tolower(-1), -1);
    }
}
