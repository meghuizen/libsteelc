//! The multibyte engine: strict UTF-8 <-> UTF-32/UTF-16, musl's exact
//! state machine (src/multibyte, MIT — musl is the frozen ABI oracle).
//! Strictness is the security boundary: no overlongs, no surrogates,
//! nothing above U+10FFFF; EILSEQ exactly where musl reports it.
//!
//! State lives in the caller's 8-byte mbstate_t cell as a u32 (musl
//! layout): 0 = initial; high bit set = partial UTF-8 character
//! (mbrtowc); positive non-zero = pending UTF-16 low surrogate
//! (mbrtoc16) or pending high surrogate (c16rtomb).

/// Return value meaning "incomplete sequence" ((size_t)-2 in C).
pub const INCOMPLETE: usize = usize::MAX - 1;
/// Return value meaning "encoding error" ((size_t)-1 in C); errno EILSEQ.
pub const ILSEQ: usize = usize::MAX;
/// Return value of mbrtoc16 for "second half of surrogate pair" (-3).
pub const CONTINUED: usize = usize::MAX - 2;

/// musl's CODEUNIT trick for the byte-based C locale: bytes >= 0x80 map
/// into U+DF80..U+DFFF so they survive a wchar round-trip.
pub fn codeunit(b: u8) -> u32 {
    0xdfff & (b as i8 as i32) as u32
}

/// Is `wc` such a code-unit value?
pub fn is_codeunit(wc: u32) -> bool {
    wc.wrapping_sub(0xdf80) < 0x80
}

// --- musl's bittab (src/multibyte/internal.c), ported verbatim. ---

/// Interval [a,b) encoded in the top bits (musl's R macro).
const fn r(a: u32, b: u32) -> u32 {
    (if a == 0x80 {
        0x40u32.wrapping_sub(b)
    } else {
        0u32.wrapping_sub(a)
    }) << 23
}

const fn c(x: u32) -> u32 {
    if x < 2 {
        u32::MAX
    } else {
        r(0x80, 0xc0) | x
    }
}
const fn d(x: u32) -> u32 {
    c(x + 16)
}
const fn e(x: u32) -> u32 {
    (if x == 0 {
        r(0xa0, 0xc0)
    } else if x == 0xd {
        r(0x80, 0xa0)
    } else {
        r(0x80, 0xc0)
    }) | (r(0x80, 0xc0) >> 6)
        | x
}
const fn f(x: u32) -> u32 {
    (if x >= 5 {
        0
    } else if x == 0 {
        r(0x90, 0xc0)
    } else if x == 4 {
        r(0x80, 0x90)
    } else {
        r(0x80, 0xc0)
    }) | (r(0x80, 0xc0) >> 6)
        | (r(0x80, 0xc0) >> 12)
        | x
}

/// First-byte table for 0xC2..=0xF4 (musl's __fsmu8).
const BITTAB: [u32; 51] = {
    let mut t = [0u32; 51];
    let mut i = 0;
    while i < 14 {
        t[i] = c(i as u32 + 2);
        i += 1;
    }
    while i < 30 {
        t[i] = d(i as u32 - 14);
        i += 1;
    }
    while i < 46 {
        t[i] = e(i as u32 - 30);
        i += 1;
    }
    while i < 51 {
        t[i] = f(i as u32 - 46);
        i += 1;
    }
    t
};

const SA: u32 = 0xc2;
const SB: u32 = 0xf4;

/// musl's OOB check: upper 6 state bits bound-check the next byte.
fn oob(c: u32, b: u8) -> bool {
    ((((b as i32) >> 3) - 0x10) | (((b as i32) >> 3) + ((c as i32) >> 26))) & !7 != 0
}

/// mbrtowc(3) core. `utf8`: the active LC_CTYPE is UTF-8 (C.UTF-8,
/// the default) vs the byte-based C locale. Returns (result, wc):
/// result is bytes consumed, 0 for NUL, [`INCOMPLETE`] or [`ILSEQ`].
///
/// # Safety
/// `s` is valid for `n` readable bytes; `st` is a valid state cell.
pub unsafe fn mbrtowc(st: *mut u32, s: *const u8, n: usize, utf8: bool) -> (usize, u32) {
    // SAFETY: caller contract.
    let mut c = unsafe { *st };
    let big_n = n;
    let mut s = s;
    let mut n = n;
    if n == 0 {
        return (INCOMPLETE, 0);
    }
    if c == 0 {
        // SAFETY: n > 0.
        let b0 = unsafe { *s };
        if b0 < 0x80 {
            return (usize::from(b0 != 0), b0 as u32);
        }
        if !utf8 {
            return (1, codeunit(b0));
        }
        if (b0 as u32).wrapping_sub(SA) > SB - SA {
            // SAFETY: caller contract.
            unsafe { *st = 0 };
            return (ILSEQ, 0);
        }
        c = BITTAB[(b0 as u32 - SA) as usize];
        // SAFETY: advancing within n.
        s = unsafe { s.add(1) };
        n -= 1;
    }
    if n > 0 {
        // SAFETY: n > 0.
        if oob(c, unsafe { *s }) {
            // SAFETY: caller contract.
            unsafe { *st = 0 };
            return (ILSEQ, 0);
        }
        loop {
            // SAFETY: n > 0 maintained by the loop.
            c = c << 6 | (unsafe { *s } as u32).wrapping_sub(0x80);
            // SAFETY: advanced only while n > 0 (bytes remain).
            s = unsafe { s.add(1) };
            n -= 1;
            if c & (1 << 31) == 0 {
                // SAFETY: caller contract.
                unsafe { *st = 0 };
                return (big_n - n, c);
            }
            if n == 0 {
                break;
            }
            // SAFETY: n > 0.
            if (unsafe { *s } as u32).wrapping_sub(0x80) >= 0x40 {
                // SAFETY: caller contract.
                unsafe { *st = 0 };
                return (ILSEQ, 0);
            }
        }
    }
    // SAFETY: caller contract.
    unsafe { *st = c };
    (INCOMPLETE, 0)
}

/// wcrtomb(3) core: encode `wc` into `buf`, returning the byte count or
/// [`ILSEQ`] (surrogate, > U+10FFFF). In byte-based C locale only
/// ASCII and CODEUNIT values are encodable (musl).
pub fn wcrtomb(buf: &mut [u8; 4], wc: u32, utf8: bool) -> usize {
    if wc < 0x80 {
        buf[0] = wc as u8;
        return 1;
    }
    if !utf8 {
        if is_codeunit(wc) {
            buf[0] = wc as u8;
            return 1;
        }
        return ILSEQ;
    }
    if wc < 0x800 {
        buf[0] = 0xc0 | (wc >> 6) as u8;
        buf[1] = 0x80 | (wc & 0x3f) as u8;
        return 2;
    }
    if wc < 0xd800 || (0xe000..0x10000).contains(&wc) {
        buf[0] = 0xe0 | (wc >> 12) as u8;
        buf[1] = 0x80 | ((wc >> 6) & 0x3f) as u8;
        buf[2] = 0x80 | (wc & 0x3f) as u8;
        return 3;
    }
    if (0x10000..0x110000).contains(&wc) {
        buf[0] = 0xf0 | (wc >> 18) as u8;
        buf[1] = 0x80 | ((wc >> 12) & 0x3f) as u8;
        buf[2] = 0x80 | ((wc >> 6) & 0x3f) as u8;
        buf[3] = 0x80 | (wc & 0x3f) as u8;
        return 4;
    }
    ILSEQ
}

/// mbrtoc16(3) core (musl's pending-surrogate state encoding).
///
/// # Safety
/// As [`mbrtowc`].
pub unsafe fn mbrtoc16(st: *mut u32, s: *const u8, n: usize, utf8: bool) -> (usize, u16) {
    // SAFETY: caller contract.
    let pending = unsafe { *st };
    if pending != 0 && pending & (1 << 31) == 0 {
        // Deliver the stashed low surrogate.
        // SAFETY: caller contract.
        unsafe { *st = 0 };
        return (CONTINUED, pending as u16);
    }
    // SAFETY: caller contract.
    let (ret, wc) = unsafe { mbrtowc(st, s, n, utf8) };
    if ret <= 4 {
        if wc >= 0x10000 {
            // SAFETY: caller contract.
            unsafe { *st = (wc & 0x3ff) + 0xdc00 };
            return (ret, (0xd7c0 + (wc >> 10)) as u16);
        }
        return (ret, wc as u16);
    }
    (ret, 0)
}

/// c16rtomb(3) core: accumulate a surrogate pair in the state.
/// Returns byte count (0 while waiting for the low half) or [`ILSEQ`].
///
/// # Safety
/// `st` is a valid state cell.
pub unsafe fn c16rtomb(st: *mut u32, buf: &mut [u8; 4], c16: u16, utf8: bool) -> usize {
    // SAFETY: caller contract.
    let pending = unsafe { *st };
    if pending == 0 {
        if (0xd800..0xdc00).contains(&c16) {
            // SAFETY: caller contract.
            unsafe { *st = ((c16 as u32 - 0xd7c0) << 10) | 0x8000_0000 };
            return 0;
        }
        if (0xdc00..0xe000).contains(&c16) {
            return ILSEQ;
        }
        return wcrtomb(buf, c16 as u32, utf8);
    }
    if !(0xdc00..0xe000).contains(&c16) {
        // SAFETY: caller contract.
        unsafe { *st = 0 };
        return ILSEQ;
    }
    let wc = (pending & !0x8000_0000) + (c16 as u32 - 0xdc00);
    // SAFETY: caller contract.
    unsafe { *st = 0 };
    wcrtomb(buf, wc, utf8)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode(bytes: &[u8], utf8: bool) -> Result<Vec<u32>, usize> {
        let mut st = 0u32;
        let mut out = Vec::new();
        let mut i = 0;
        while i < bytes.len() {
            // SAFETY: in bounds.
            let (r, wc) = unsafe { mbrtowc(&mut st, bytes[i..].as_ptr(), bytes.len() - i, utf8) };
            match r {
                ILSEQ => return Err(i),
                INCOMPLETE => return Err(usize::MAX - 1),
                0 => {
                    out.push(0);
                    i += 1;
                }
                k => {
                    out.push(wc);
                    i += k;
                }
            }
        }
        Ok(out)
    }

    #[test]
    fn utf8_strict_differential() {
        // Agreement with Rust's (strict) UTF-8 validation on random bytes.
        let mut rng = 0x1234_5678u64;
        let mut buf = [0u8; 24];
        for _ in 0..200_000 {
            rng ^= rng << 13;
            rng ^= rng >> 7;
            rng ^= rng << 17;
            let n = (rng % 12) as usize + 1;
            for b in buf.iter_mut().take(n) {
                rng = rng.wrapping_mul(6364136223846793005).wrapping_add(1);
                // Bias toward interesting bytes.
                *b = match rng >> 60 {
                    0..=7 => (rng >> 33) as u8,
                    8..=11 => 0x80 | ((rng >> 33) as u8 & 0x3f),
                    _ => [0xc2, 0xdf, 0xe0, 0xed, 0xef, 0xf0, 0xf4, 0x41][(rng >> 33) as usize % 8],
                };
            }
            let s = &buf[..n];
            let ours = decode(s, true);
            match core::str::from_utf8(s) {
                Ok(txt) => {
                    let want: Vec<u32> = txt.chars().map(|c| c as u32).collect();
                    assert_eq!(ours, Ok(want), "{s:x?}");
                }
                Err(e) => {
                    // Rust reports the first invalid offset; incomplete
                    // tails at the end are INCOMPLETE for us.
                    match ours {
                        Err(off) if off == usize::MAX - 1 => {
                            assert!(e.error_len().is_none(), "{s:x?}")
                        }
                        Err(off) => assert_eq!(off, e.valid_up_to(), "{s:x?}"),
                        Ok(_) => panic!("accepted invalid {s:x?}"),
                    }
                }
            }
        }
    }

    #[test]
    fn known_sequences() {
        assert_eq!(
            decode(b"h\xc3\xa9\xe2\x82\xac\xf0\x9f\x98\x80", true),
            Ok(vec![0x68, 0xe9, 0x20ac, 0x1f600])
        );
        // Overlong, surrogate, > U+10FFFF, bad continuation: all EILSEQ.
        assert!(decode(b"\xc0\xaf", true).is_err());
        assert!(decode(b"\xed\xa0\x80", true).is_err());
        assert!(decode(b"\xf4\x90\x80\x80", true).is_err());
        assert!(decode(b"\xe2\x28\xa1", true).is_err());
        // Byte-based C locale: bytes become code units.
        assert_eq!(decode(b"\xff", false), Ok(vec![codeunit(0xff)]));
    }

    #[test]
    fn roundtrip_and_utf16() {
        let mut buf = [0u8; 4];
        for wc in (0..0x110000u32).filter(|w| !(0xd800..0xe000).contains(w)) {
            let n = wcrtomb(&mut buf, wc, true);
            assert!(n <= 4, "{wc:#x}");
            let mut st = 0u32;
            // SAFETY: in bounds.
            let (r, back) = unsafe { mbrtowc(&mut st, buf.as_ptr(), n, true) };
            assert_eq!((r, back), (if wc == 0 { 0 } else { n }, wc), "{wc:#x}");
        }
        assert_eq!(wcrtomb(&mut buf, 0xd800, true), ILSEQ);
        assert_eq!(wcrtomb(&mut buf, 0x110000, true), ILSEQ);

        // UTF-16 pair through mbrtoc16 and back through c16rtomb.
        let emoji = b"\xf0\x9f\x98\x80";
        let mut st = 0u32;
        // SAFETY: in bounds.
        let (r1, hi) = unsafe { mbrtoc16(&mut st, emoji.as_ptr(), 4, true) };
        assert_eq!((r1, hi), (4, 0xd83d));
        // SAFETY: in bounds.
        let (r2, lo) = unsafe { mbrtoc16(&mut st, emoji.as_ptr(), 4, true) };
        assert_eq!((r2, lo), (CONTINUED, 0xde00));
        let mut st2 = 0u32;
        // SAFETY: valid state.
        assert_eq!(unsafe { c16rtomb(&mut st2, &mut buf, hi, true) }, 0);
        // SAFETY: valid state.
        assert_eq!(unsafe { c16rtomb(&mut st2, &mut buf, lo, true) }, 4);
        assert_eq!(&buf, emoji);
        // Lone low surrogate rejected.
        let mut st3 = 0u32;
        // SAFETY: valid state.
        assert_eq!(unsafe { c16rtomb(&mut st3, &mut buf, 0xdc00, true) }, ILSEQ);
    }
}
