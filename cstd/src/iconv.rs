//! iconv(3): charset conversion, musl's semantics (src/locale/iconv.c)
//! restricted to the always-built Unicode set — UTF-8, UTF-16LE/BE,
//! UTF-32LE/BE, UCS-2LE/BE, the BOM-detecting UTF-16/UTF-32/UCS-2,
//! WCHAR_T, US-ASCII and ISO-8859-1 (identity byte map). The legacy
//! 8-bit and CJK tables are NOT built: an unknown charset fails
//! iconv_open with EINVAL (TODO phase 2, cargo feature `iconv-legacy`).
//! That is also the CVE-2025-26519 posture: the vulnerable EUC-KR
//! decoder does not exist here, the open fails closed.
//!
//! Everything is slice-based safe Rust — every table access and every
//! output write is bounds-checked, the conversion loop is bounded by
//! the input (each step consumes >= 1 input byte or returns), and the
//! same core is driven by the fuzz target (fuzz/iconv_conv.rs).
//!
//! musl behaviors kept exactly: the return value counts non-reversible
//! conversions; unencodable characters become '*' (musl's TRANSLIT-by-
//! default); UCS-2 targets turn astral characters into U+FFFD without
//! counting; errors are EILSEQ (bad input), EINVAL (partial input tail)
//! and E2BIG (output full), with in/out advanced past everything
//! already converted. Extension beyond musl (documented): a "//IGNORE"
//! suffix on the target drops unencodable characters instead of
//! substituting '*' ("//TRANSLIT" names the default behavior).

/// An always-built encoding. BOM-detecting variants carry their
/// resolution in [`Conv::state`], musl's stateful_cd model.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Enc {
    /// UTF-8 (also "char", the default for "").
    Utf8,
    /// US-ASCII (bytes < 0x80).
    Ascii,
    /// ISO-8859-1: the identity byte <-> code point map.
    Latin1,
    /// wchar_t: native-endian u32 code points.
    WcharT,
    /// UTF-16 big-endian (no BOM handling).
    Utf16Be,
    /// UTF-16 little-endian.
    Utf16Le,
    /// UTF-32 big-endian.
    Utf32Be,
    /// UTF-32 little-endian.
    Utf32Le,
    /// UCS-2 big-endian (BMP only).
    Ucs2Be,
    /// UCS-2 little-endian.
    Ucs2Le,
    /// UTF-16 with BOM detection (source side; targets write BE).
    Utf16Bom,
    /// UTF-32 with BOM detection.
    Utf32Bom,
    /// UCS-2 with BOM detection.
    Ucs2Bom,
}

impl Enc {
    /// Does this encoding need per-descriptor state (BOM resolution)?
    pub fn stateful(self) -> bool {
        matches!(self, Enc::Utf16Bom | Enc::Utf32Bom | Enc::Ucs2Bom)
    }
}

/// musl's fuzzycmp: compare `name` against a lowercase-alphanumeric
/// alias, skipping every non-alphanumeric byte in `name` and folding
/// case ("ISO_8859-1" matches "iso88591").
fn fuzzy_eq(name: &[u8], alias: &[u8]) -> bool {
    let mut i = 0usize;
    let mut j = 0usize;
    loop {
        // Skip separators in the caller's name (musl's inner while).
        while i < name.len() && !name[i].is_ascii_alphanumeric() {
            i += 1;
        }
        match (i < name.len(), j < alias.len()) {
            (true, true) => {
                if name[i].to_ascii_lowercase() != alias[j] {
                    return false;
                }
                i += 1;
                j += 1;
            }
            (false, false) => return true,
            _ => return false,
        }
    }
}

/// The alias table (musl's charmaps, the always-built subset).
const ALIASES: &[(&[u8], Enc)] = &[
    (b"utf8", Enc::Utf8),
    (b"char", Enc::Utf8),
    (b"wchart", Enc::WcharT),
    (b"ucs2be", Enc::Ucs2Be),
    (b"ucs2le", Enc::Ucs2Le),
    (b"utf16be", Enc::Utf16Be),
    (b"utf16le", Enc::Utf16Le),
    (b"ucs4be", Enc::Utf32Be),
    (b"utf32be", Enc::Utf32Be),
    (b"ucs4le", Enc::Utf32Le),
    (b"utf32le", Enc::Utf32Le),
    (b"ascii", Enc::Ascii),
    (b"usascii", Enc::Ascii),
    (b"iso646", Enc::Ascii),
    (b"iso646us", Enc::Ascii),
    (b"utf16", Enc::Utf16Bom),
    (b"ucs4", Enc::Utf32Bom),
    (b"utf32", Enc::Utf32Bom),
    (b"ucs2", Enc::Ucs2Bom),
    (b"iso88591", Enc::Latin1),
    (b"latin1", Enc::Latin1),
];

/// Parsed charset name: encoding + conversion-flag suffixes.
pub struct Charset {
    /// The encoding.
    pub enc: Enc,
    /// "//IGNORE" suffix: drop unencodable characters (target side).
    pub ignore: bool,
}

/// Parse one charset name with optional "//TRANSLIT"/"//IGNORE"
/// suffixes (case-insensitive, both may appear). "" means UTF-8
/// (musl). None = unknown charset (iconv_open fails with EINVAL) —
/// including every legacy 8-bit/CJK name musl would accept (TODO phase
/// 2: `iconv-legacy`).
pub fn lookup(name: &[u8]) -> Option<Charset> {
    let mut base = name;
    let mut ignore = false;
    // Strip suffixes introduced by "//" (glibc-style; TRANSLIT names
    // musl's default '*' substitution, IGNORE drops instead).
    if let Some(pos) = find_slash2(name) {
        base = &name[..pos];
        let mut rest = &name[pos + 2..];
        loop {
            let end = find_slash2(rest).unwrap_or(rest.len());
            let s = &rest[..end];
            if fuzzy_eq(s, b"translit") {
                // The default behavior already substitutes '*'.
            } else if fuzzy_eq(s, b"ignore") {
                ignore = true;
            } else {
                return None; // unknown suffix: fail closed
            }
            if end == rest.len() {
                break;
            }
            rest = &rest[end + 2..];
        }
    }
    let enc = if base.is_empty() {
        Enc::Utf8
    } else {
        ALIASES
            .iter()
            .find(|(a, _)| fuzzy_eq(base, a))
            .map(|&(_, e)| e)?
    };
    Some(Charset { enc, ignore })
}

fn find_slash2(s: &[u8]) -> Option<usize> {
    s.windows(2).position(|w| w == b"//")
}

/// One conversion descriptor's state (what musl packs into iconv_t or
/// the heap stateful_cd).
pub struct Conv {
    /// Source encoding.
    pub from: Enc,
    /// Target encoding.
    pub to: Enc,
    /// //IGNORE on the target.
    pub ignore: bool,
    /// BOM resolution for a stateful `from` (the resolved Enc), None
    /// until the first unit was seen.
    pub state: Option<Enc>,
}

/// Conversion stop reason (errno values are mapped in cabi).
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Stop {
    /// Invalid input sequence (EILSEQ).
    Ilseq,
    /// Incomplete input at the end of the buffer (EINVAL).
    Starved,
    /// No room in the output buffer (E2BIG).
    TooBig,
}

/// Result of one [`run`]: input bytes consumed, output bytes produced,
/// non-reversible conversions, and why it stopped (None = all input
/// converted).
pub struct Outcome {
    /// Input bytes consumed.
    pub consumed: usize,
    /// Output bytes produced.
    pub produced: usize,
    /// Non-reversible conversions (iconv's return value).
    pub nonrev: usize,
    /// Stop reason, None when the whole input converted.
    pub stop: Option<Stop>,
}

const REPLACEMENT: u32 = 0xfffd;

/// Decode one character at `src[0..]`. Ok((code point, bytes consumed));
/// Err(Ilseq/Starved). `src` is non-empty.
fn decode(enc: Enc, src: &[u8]) -> Result<(u32, usize), Stop> {
    let c0 = src[0] as u32;
    match enc {
        Enc::Utf8 => {
            if c0 < 0x80 {
                return Ok((c0, 1));
            }
            let mut st = 0u32;
            // SAFETY: slice pointer + its length; mbrtowc never reads
            // past `len` bytes.
            let (r, wc) = unsafe { crate::mb::mbrtowc(&mut st, src.as_ptr(), src.len(), true) };
            match r {
                crate::mb::ILSEQ => Err(Stop::Ilseq),
                crate::mb::INCOMPLETE => Err(Stop::Starved),
                n => Ok((wc, n.max(1))),
            }
        }
        Enc::Ascii => {
            if c0 < 0x80 {
                Ok((c0, 1))
            } else {
                Err(Stop::Ilseq)
            }
        }
        Enc::Latin1 => Ok((c0, 1)),
        Enc::WcharT | Enc::Utf32Be | Enc::Utf32Le => {
            let Some(b) = src.get(..4) else {
                return Err(Stop::Starved);
            };
            let b: [u8; 4] = b.try_into().unwrap();
            let c = match enc {
                Enc::WcharT => u32::from_ne_bytes(b),
                Enc::Utf32Be => u32::from_be_bytes(b),
                _ => u32::from_le_bytes(b),
            };
            if c.wrapping_sub(0xd800) < 0x800 || c >= 0x110000 {
                return Err(Stop::Ilseq);
            }
            Ok((c, 4))
        }
        Enc::Utf16Be | Enc::Utf16Le | Enc::Ucs2Be | Enc::Ucs2Le => {
            let be = matches!(enc, Enc::Utf16Be | Enc::Ucs2Be);
            let get16 = |s: &[u8]| -> Option<u32> {
                let b = s.get(..2)?;
                Some(if be {
                    u32::from(b[0]) << 8 | u32::from(b[1])
                } else {
                    u32::from(b[1]) << 8 | u32::from(b[0])
                })
            };
            let Some(c) = get16(src) else {
                return Err(Stop::Starved);
            };
            if c.wrapping_sub(0xdc00) < 0x400 {
                return Err(Stop::Ilseq); // lone low surrogate
            }
            if c.wrapping_sub(0xd800) < 0x400 {
                if matches!(enc, Enc::Ucs2Be | Enc::Ucs2Le) {
                    return Err(Stop::Ilseq); // UCS-2 has no surrogates
                }
                let Some(d) = get16(&src[2..]) else {
                    return Err(Stop::Starved);
                };
                if d.wrapping_sub(0xdc00) >= 0x400 {
                    return Err(Stop::Ilseq);
                }
                return Ok((((c - 0xd7c0) << 10) + (d - 0xdc00), 4));
            }
            Ok((c, 2))
        }
        // Stateful variants are resolved before decode (run()).
        Enc::Utf16Bom | Enc::Utf32Bom | Enc::Ucs2Bom => unreachable!(),
    }
}

/// Encode `c` into `dst`. Ok(bytes) — 0 means "dropped" (//IGNORE);
/// Err(TooBig) when it does not fit. `nonrev` is bumped on
/// substitution.
fn encode(
    enc: Enc,
    ignore: bool,
    c: u32,
    dst: &mut [u8],
    nonrev: &mut usize,
) -> Result<usize, Stop> {
    // Substitution closure: musl writes '*' (and counts); //IGNORE drops.
    macro_rules! subst {
        () => {{
            *nonrev += 1;
            if ignore {
                return Ok(0);
            }
            if dst.is_empty() {
                return Err(Stop::TooBig);
            }
            dst[0] = b'*';
            return Ok(1);
        }};
    }
    match enc {
        Enc::Utf8 => {
            let mut buf = [0u8; 4];
            let n = crate::mb::wcrtomb(&mut buf, c, true);
            // Decoders only produce valid scalar values; n <= 4.
            if dst.len() < n {
                return Err(Stop::TooBig);
            }
            dst[..n].copy_from_slice(&buf[..n]);
            Ok(n)
        }
        Enc::Ascii => {
            if c > 0x7f {
                subst!();
            }
            if dst.is_empty() {
                return Err(Stop::TooBig);
            }
            dst[0] = c as u8;
            Ok(1)
        }
        Enc::Latin1 => {
            if c > 0xff {
                subst!();
            }
            if dst.is_empty() {
                return Err(Stop::TooBig);
            }
            dst[0] = c as u8;
            Ok(1)
        }
        Enc::WcharT => {
            if dst.len() < 4 {
                return Err(Stop::TooBig);
            }
            dst[..4].copy_from_slice(&c.to_ne_bytes());
            Ok(4)
        }
        Enc::Utf32Be | Enc::Utf32Le | Enc::Utf32Bom => {
            // Unresolved UTF-32 targets write BE without a BOM (musl).
            if dst.len() < 4 {
                return Err(Stop::TooBig);
            }
            let b = if enc == Enc::Utf32Le {
                c.to_le_bytes()
            } else {
                c.to_be_bytes()
            };
            dst[..4].copy_from_slice(&b);
            Ok(4)
        }
        Enc::Utf16Be | Enc::Utf16Le | Enc::Ucs2Be | Enc::Ucs2Le | Enc::Utf16Bom | Enc::Ucs2Bom => {
            let le = matches!(enc, Enc::Utf16Le | Enc::Ucs2Le);
            let ucs2 = matches!(enc, Enc::Ucs2Be | Enc::Ucs2Le | Enc::Ucs2Bom);
            let put16 = |d: &mut [u8], v: u32| {
                let v = v as u16;
                let b = if le { v.to_le_bytes() } else { v.to_be_bytes() };
                d[..2].copy_from_slice(&b);
            };
            if c < 0x10000 || ucs2 {
                // musl: astral chars into UCS-2 become U+FFFD (not
                // counted as non-reversible — quirk kept).
                let c = if c >= 0x10000 { REPLACEMENT } else { c };
                if dst.len() < 2 {
                    return Err(Stop::TooBig);
                }
                put16(dst, c);
                return Ok(2);
            }
            if dst.len() < 4 {
                return Err(Stop::TooBig);
            }
            let c = c - 0x10000;
            put16(dst, (c >> 10) | 0xd800);
            put16(&mut dst[2..], (c & 0x3ff) | 0xdc00);
            Ok(4)
        }
    }
}

/// The conversion loop: convert as much of `src` into `dst` as
/// possible, updating `conv.state` (BOM resolution survives across
/// calls — E2BIG/EINVAL resume semantics). Every iteration either
/// consumes input or stops, so the loop is bounded by `src.len()`.
pub fn run(conv: &mut Conv, src: &[u8], dst: &mut [u8]) -> Outcome {
    let mut i = 0usize;
    let mut o = 0usize;
    let mut nonrev = 0usize;
    let mut stop = None;

    while i < src.len() {
        // Resolve a BOM-detecting source on its first unit (musl: BE
        // unless the unit is 0xFFFE byte-swapped; a real BOM is
        // consumed, anything else is data).
        let from = match conv.from {
            Enc::Utf16Bom | Enc::Ucs2Bom => {
                let resolved = match conv.state {
                    Some(e) => e,
                    None => {
                        let Some(b) = src.get(i..i + 2) else {
                            stop = Some(Stop::Starved);
                            break;
                        };
                        let c = u32::from(b[0]) << 8 | u32::from(b[1]);
                        let ucs2 = conv.from == Enc::Ucs2Bom;
                        let e = if c == 0xfffe {
                            if ucs2 {
                                Enc::Ucs2Le
                            } else {
                                Enc::Utf16Le
                            }
                        } else if ucs2 {
                            Enc::Ucs2Be
                        } else {
                            Enc::Utf16Be
                        };
                        conv.state = Some(e);
                        if c == 0xfffe || c == 0xfeff {
                            i += 2; // the BOM itself
                            continue;
                        }
                        e
                    }
                };
                resolved
            }
            Enc::Utf32Bom => match conv.state {
                Some(e) => e,
                None => {
                    let Some(b) = src.get(i..i + 4) else {
                        stop = Some(Stop::Starved);
                        break;
                    };
                    let c = u32::from_be_bytes(b.try_into().unwrap());
                    let e = if c == 0xfffe0000 {
                        Enc::Utf32Le
                    } else {
                        Enc::Utf32Be
                    };
                    conv.state = Some(e);
                    if c == 0xfffe0000 || c == 0xfeff {
                        i += 4;
                        continue;
                    }
                    e
                }
            },
            e => e,
        };

        let (c, l) = match decode(from, &src[i..]) {
            Ok(v) => v,
            Err(e) => {
                stop = Some(e);
                break;
            }
        };
        match encode(conv.to, conv.ignore, c, &mut dst[o..], &mut nonrev) {
            Ok(n) => o += n,
            Err(e) => {
                stop = Some(e);
                break;
            }
        }
        i += l;
    }

    Outcome {
        consumed: i,
        produced: o,
        nonrev,
        stop,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn conv(from: &str, to: &str) -> Conv {
        let f = lookup(from.as_bytes()).unwrap();
        let t = lookup(to.as_bytes()).unwrap();
        Conv {
            from: f.enc,
            to: t.enc,
            ignore: t.ignore,
            state: None,
        }
    }

    fn full(c: &mut Conv, src: &[u8]) -> (Vec<u8>, usize) {
        let mut out = vec![0u8; src.len() * 4 + 16];
        let r = run(c, src, &mut out);
        assert_eq!(r.stop, None, "unexpected stop");
        assert_eq!(r.consumed, src.len());
        out.truncate(r.produced);
        (out, r.nonrev)
    }

    #[test]
    fn aliases_fuzzy() {
        for (name, enc) in [
            ("UTF-8", Enc::Utf8),
            ("utf8", Enc::Utf8),
            ("", Enc::Utf8),
            ("ISO-8859-1", Enc::Latin1),
            ("latin1", Enc::Latin1),
            ("US-ASCII", Enc::Ascii),
            ("ANSI_X3.4-1968", Enc::Ascii), // not in the table
            ("UTF-16LE", Enc::Utf16Le),
            ("UTF-16", Enc::Utf16Bom),
            ("UCS-4BE", Enc::Utf32Be),
            ("UTF-32", Enc::Utf32Bom),
            ("WCHAR_T", Enc::WcharT),
        ] {
            match name {
                "ANSI_X3.4-1968" => assert!(lookup(name.as_bytes()).is_none()),
                _ => assert_eq!(lookup(name.as_bytes()).unwrap().enc, enc, "{name}"),
            }
        }
        // Legacy charsets fail closed (EINVAL at open; CVE-2025-26519:
        // the EUC-KR decoder does not exist here).
        for legacy in [
            "EUC-KR",
            "SHIFT_JIS",
            "GBK",
            "BIG5",
            "EUC-JP",
            "KOI8-R",
            "CP1252",
        ] {
            assert!(lookup(legacy.as_bytes()).is_none(), "{legacy}");
        }
        // Suffixes.
        let t = lookup(b"UTF-8//TRANSLIT").unwrap();
        assert_eq!((t.enc, t.ignore), (Enc::Utf8, false));
        let t = lookup(b"ASCII//IGNORE").unwrap();
        assert_eq!((t.enc, t.ignore), (Enc::Ascii, true));
        let t = lookup(b"ASCII//TRANSLIT//IGNORE").unwrap();
        assert!(t.ignore);
        assert!(lookup(b"UTF-8//BOGUS").is_none());
    }

    #[test]
    fn roundtrips() {
        // Every scalar value through UTF-8 -> X -> UTF-8.
        let sample =
            "h\u{e9}\u{20ac}\u{1f600}\u{7f}\u{80}\u{7ff}\u{800}\u{ffff}\u{10000}\u{10ffff}";
        for mid in ["UTF-16LE", "UTF-16BE", "UTF-32LE", "UTF-32BE", "WCHAR_T"] {
            let (there, x1) = full(&mut conv("UTF-8", mid), sample.as_bytes());
            let (back, x2) = full(&mut conv(mid, "UTF-8"), &there);
            assert_eq!(back, sample.as_bytes(), "{mid}");
            assert_eq!((x1, x2), (0, 0), "{mid}");
        }
        // UCS-2 roundtrip for BMP only.
        let bmp = "h\u{e9}\u{20ac}\u{ffff}";
        let (there, _) = full(&mut conv("UTF-8", "UCS-2BE"), bmp.as_bytes());
        let (back, _) = full(&mut conv("UCS-2BE", "UTF-8"), &there);
        assert_eq!(back, bmp.as_bytes());
    }

    #[test]
    fn bom_detection() {
        // BOM consumed, endianness switched, state survives splits.
        let le = b"\xff\xfeh\0i\0";
        let (out, _) = full(&mut conv("UTF-16", "UTF-8"), le);
        assert_eq!(out, b"hi");
        let be = b"\xfe\xff\0h\0i";
        let (out, _) = full(&mut conv("UTF-16", "UTF-8"), be);
        assert_eq!(out, b"hi");
        // No BOM: BE assumed, nothing consumed (musl).
        let (out, _) = full(&mut conv("UTF-16", "UTF-8"), b"\0h\0i");
        assert_eq!(out, b"hi");
        // UTF-32 LE BOM.
        let (out, _) = full(&mut conv("UTF-32", "UTF-8"), b"\xff\xfe\0\0h\0\0\0");
        assert_eq!(out, b"h");
        // State survives a split after the BOM (resume semantics).
        let mut c = conv("UTF-16", "UTF-8");
        let mut out = [0u8; 8];
        let r = run(&mut c, b"\xff\xfe", &mut out);
        assert_eq!((r.consumed, r.produced, r.stop), (2, 0, None));
        let r = run(&mut c, b"h\0", &mut out);
        assert_eq!((r.consumed, &out[..r.produced]), (2, b"h" as &[u8]));
    }

    #[test]
    fn surrogate_and_ilseq() {
        // Lone surrogates are EILSEQ from every direction.
        let mut out = [0u8; 16];
        for (f, bytes) in [
            ("UTF-16BE", b"\xd8\x00\x00h".as_slice()), // high + non-low
            ("UTF-16BE", b"\xdc\x00".as_slice()),      // lone low
            ("UTF-32LE", b"\x00\xd8\x00\x00".as_slice()),
            ("UTF-32LE", b"\x00\x00\x11\x00".as_slice()), // > 10FFFF
            ("UTF-8", b"\xed\xa0\x80".as_slice()),        // encoded surrogate
            ("UTF-8", b"\xc0\xaf".as_slice()),            // overlong
            ("ASCII", b"\x80".as_slice()),
        ] {
            let r = run(&mut conv(f, "UTF-8"), bytes, &mut out);
            assert_eq!(r.stop, Some(Stop::Ilseq), "{f} {bytes:x?}");
            assert_eq!(r.consumed, 0);
        }
        // UCS-2 source rejects surrogate pairs entirely.
        let r = run(&mut conv("UCS-2BE", "UTF-8"), b"\xd8\x3d\xde\x00", &mut out);
        assert_eq!(r.stop, Some(Stop::Ilseq));
    }

    #[test]
    fn starved_is_einval() {
        let mut out = [0u8; 16];
        for (f, bytes) in [
            ("UTF-8", b"\xe2\x82".as_slice()),
            ("UTF-16BE", b"\xd8\x3d".as_slice()), // pair cut in half
            ("UTF-16BE", b"\x00".as_slice()),
            ("UTF-32LE", b"ab".as_slice()),
        ] {
            let r = run(&mut conv(f, "UTF-8"), bytes, &mut out);
            assert_eq!(r.stop, Some(Stop::Starved), "{f}");
            assert_eq!(r.consumed, 0, "{f}");
        }
        // Converted prefix is kept: consumed reflects progress.
        let r = run(&mut conv("UTF-8", "UTF-8"), b"ok\xe2\x82", &mut out);
        assert_eq!((r.consumed, r.produced), (2, 2));
        assert_eq!(r.stop, Some(Stop::Starved));
    }

    #[test]
    fn e2big_resume() {
        // Continue after E2BIG without losing a character (state and
        // pointer semantics).
        let src = "abc\u{20ac}def".as_bytes();
        let mut c = conv("UTF-8", "UTF-16LE");
        let mut collected = Vec::new();
        let mut at = 0usize;
        let mut rounds = 0;
        while at < src.len() {
            let mut out = [0u8; 3]; // too small for one UTF-16 unit pair
            let r = run(&mut c, &src[at..], &mut out);
            collected.extend_from_slice(&out[..r.produced]);
            at += r.consumed;
            if r.stop.is_some() {
                assert_eq!(r.stop, Some(Stop::TooBig));
                assert!(r.consumed > 0 || r.produced > 0 || rounds == 0);
            }
            rounds += 1;
            assert!(rounds < 64, "no progress");
        }
        let (expect, _) = full(&mut conv("UTF-8", "UTF-16LE"), src);
        assert_eq!(collected, expect);
    }

    #[test]
    fn substitution_and_ignore() {
        // musl: unencodable -> '*', counted in the return value.
        let (out, x) = full(&mut conv("UTF-8", "ASCII"), "a\u{e9}b".as_bytes());
        assert_eq!(out, b"a*b");
        assert_eq!(x, 1);
        let (out, x) = full(
            &mut conv("UTF-8", "ISO-8859-1"),
            "a\u{e9}\u{20ac}".as_bytes(),
        );
        assert_eq!(out, b"a\xe9*");
        assert_eq!(x, 1);
        // //IGNORE drops instead.
        let (out, x) = full(&mut conv("UTF-8", "ASCII//IGNORE"), "a\u{e9}b".as_bytes());
        assert_eq!(out, b"ab");
        assert_eq!(x, 1);
        // UCS-2 target: astral -> U+FFFD, not counted (musl quirk).
        let (out, x) = full(&mut conv("UTF-8", "UCS-2BE"), "\u{1f600}".as_bytes());
        assert_eq!(out, b"\xff\xfd");
        assert_eq!(x, 0);
    }

    #[test]
    fn latin1_identity() {
        let all: Vec<u8> = (0u8..=255).collect();
        let (utf8, x) = full(&mut conv("ISO-8859-1", "UTF-8"), &all);
        assert_eq!(x, 0);
        let (back, x) = full(&mut conv("UTF-8", "ISO-8859-1"), &utf8);
        assert_eq!(back, all);
        assert_eq!(x, 0);
    }
}
