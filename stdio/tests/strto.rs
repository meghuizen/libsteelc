//! strtod/strtof correctness: Rust's std parser is a correctly rounded
//! oracle, so every disagreement on a finite value is a bug on our side.

use steelc_stdio::strto;

fn xorshift(x: &mut u64) -> u64 {
    *x ^= *x << 13;
    *x ^= *x >> 7;
    *x ^= *x << 17;
    *x
}

fn check_f64(s: &str) {
    let ours = strto::strtod(s.as_bytes());
    let std: f64 = s.parse().expect("oracle parse");
    assert_eq!(ours.len, s.len(), "consumed length for {s:?}");
    assert_eq!(
        ours.value.to_bits(),
        std.to_bits(),
        "strtod({s:?}): ours {:e} vs std {:e}",
        ours.value,
        std
    );
}

fn check_f32(s: &str) {
    let ours = strto::strtof(s.as_bytes());
    let std: f32 = s.parse().expect("oracle parse");
    assert_eq!(
        (ours.value as f32).to_bits(),
        std.to_bits(),
        "strtof({s:?}): ours {:e} vs std {:e}",
        ours.value as f32,
        std
    );
}

#[test]
fn known_hard_cases() {
    // The classics: PHP/Java hang value, subnormal boundaries, halfway
    // cases, max/min, long digit strings crossing the 19-digit cut.
    for s in [
        "2.2250738585072011e-308",
        "2.2250738585072014e-308",
        "0.00000000000000000000000000000000000000000000000000000000000001",
        "1.7976931348623157e308",
        "1.7976931348623159e308", // overflow -> inf (oracle agrees)
        "4.9406564584124654e-324",
        "2.4703282292062327e-324", // just below half the least subnormal -> 0
        "2.4703282292062328e-324", // just above -> min subnormal
        "9007199254740993",        // 2^53 + 1: halfway, ties to even
        "9007199254740993.00000000000000000000000000001", // sticky breaks the tie
        "0.1",
        "0.3",
        "1e23",
        "8.98846567431158e307",
        "123456789012345678901234567890123456789",
        "0.000000000000000000000000000000000000000000001e45",
        "1.00000000000000011102230246251565404236316680908203125", // exactly 1 + 2^-53 (tie)
        "5708990770823839207320493820740630171355185152001e-3",
        "1e-325",
        "1e309",
        "0e999999",
        "17976931348623157081452742373170435679807056752584499659891747680315726078002853876058955863276687817154045895351438246423432132688946418276846754670353751698604991057655128207624549009038932894407586850845513394230458323690322294816580855933212334827479782620414472316873817718091929988125040402618412485836.0e-308",
    ] {
        check_f64(s);
    }
    // Hex floats (std's parse does not take hex: assert exact bits directly).
    assert_eq!(strto::strtod(b"0x1.8p+1").value, 3.0);
    assert_eq!(strto::strtod(b"0x1p-1074").value, f64::from_bits(1));
    assert_eq!(strto::strtod(b"-0x1.fffffffffffffp+1023").value, f64::MIN);
    assert_eq!(
        strto::strtod(b"0x1.fffffffffffff7p+1023").value, // rounds to max, not inf
        f64::MAX
    );
    assert_eq!(
        strto::strtod(b"0x1.fffffffffffff8p+1023").value,
        f64::INFINITY
    ); // tie up (odd)
    assert_eq!(
        strto::strtod(b"0xcafe.babep0").value.to_bits(),
        0x40e9_5fd7_57c0_0000 // 51966.729461... exact from the hex digits
    );
    assert_eq!(strto::strtof(b"0x1p-149").value as f32, f32::from_bits(1));
}

#[test]
fn syntax_and_endptr() {
    // (value, consumed) edge cases per C.
    let r = strto::strtod(b"  +3.5xyz");
    assert_eq!((r.value, r.len), (3.5, 6));
    let r = strto::strtod(b"1e");
    assert_eq!((r.value, r.len), (1.0, 1), "dangling exponent not consumed");
    let r = strto::strtod(b"1e+");
    assert_eq!((r.value, r.len), (1.0, 1));
    let r = strto::strtod(b".5");
    assert_eq!((r.value, r.len), (0.5, 2));
    let r = strto::strtod(b"-.5e1");
    assert_eq!((r.value, r.len), (-5.0, 5));
    let r = strto::strtod(b"abc");
    assert_eq!(r.len, 0, "no conversion");
    let r = strto::strtod(b"+");
    assert_eq!(r.len, 0);
    let r = strto::strtod(b"INFINITY!");
    assert_eq!((r.value, r.len), (f64::INFINITY, 8));
    let r = strto::strtod(b"-inf");
    assert_eq!((r.value, r.len), (f64::NEG_INFINITY, 4));
    let r = strto::strtod(b"nanx");
    assert!(r.value.is_nan());
    assert_eq!(r.len, 3);
}

#[test]
fn differential_random_decimal() {
    // Random digit strings across the whole interesting exponent range.
    // Lengths beyond 19 digits force the truncation/sticky machinery.
    let mut x = 0x1234_5678_9abc_def0u64;
    let mut s = String::new();
    for i in 0..200_000 {
        s.clear();
        let ndig = 1 + (xorshift(&mut x) % 25) as usize;
        for _ in 0..ndig {
            s.push((b'0' + (xorshift(&mut x) % 10) as u8) as char);
        }
        let point = (xorshift(&mut x) as usize) % (ndig + 1);
        if point < ndig {
            s.insert(point + 1, '.');
        }
        let e = (xorshift(&mut x) % 700) as i64 - 350;
        s.push('e');
        s.push_str(&e.to_string());
        if i % 2 == 0 {
            check_f64(&s);
        } else {
            check_f32(&s);
        }
    }
}

#[test]
fn differential_roundtrip_bits() {
    // Random f64 bit patterns, printed by std with 17 significant
    // digits, must parse back bit-identically (incl. subnormals).
    let mut x = 0xfeed_f00d_dead_beefu64;
    for _ in 0..50_000 {
        let bits = xorshift(&mut x);
        let v = f64::from_bits(bits);
        if !v.is_finite() {
            continue;
        }
        let s = format!("{v:.16e}");
        let ours = strto::strtod(s.as_bytes());
        assert_eq!(
            ours.value.to_bits(),
            v.to_bits(),
            "roundtrip {s} (bits {bits:#x})"
        );
    }
}

#[test]
fn strtoint_family() {
    type Case = (&'static [u8], u32, (u64, bool, usize, bool));
    let cases: &[Case] = &[
        (b"42", 10, (42, false, 2, false)),
        (b"  -42rest", 10, (42, true, 5, false)),
        (b"0x1F", 0, (31, false, 4, false)),
        (b"0x1F", 16, (31, false, 4, false)),
        (b"1F", 16, (31, false, 2, false)),
        (b"0755", 0, (493, false, 4, false)),
        (b"0755", 10, (755, false, 4, false)),
        (b"zz", 36, (35 * 36 + 35, false, 2, false)),
        (b"18446744073709551615", 10, (u64::MAX, false, 20, false)),
        (b"18446744073709551616", 10, (0, false, 20, true)), // overflow flagged
        (b"0x", 16, (0, false, 1, false)),                   // C: just the "0"
        (b"junk", 10, (0, false, 0, false)),
        (b"+99", 1, (0, false, 0, false)), // invalid base
    ];
    for &(s, base, want) in cases {
        let got = strto::strtoint(s, base);
        assert_eq!(
            got,
            want,
            "strtoint({:?}, {base})",
            core::str::from_utf8(s).unwrap()
        );
    }
}

/// Wide-encode an ASCII/Unicode string, 0-terminated.
fn wides(s: &str) -> Vec<u32> {
    s.chars().map(|c| c as u32).chain([0]).collect()
}

/// The WideSrc adapter sees exactly what the byte parser sees on ASCII:
/// value, consumed length and erange must be identical to the slice path.
#[test]
fn widesrc_matches_slice_on_ascii() {
    let cases = [
        "0",
        "  42xyz",
        "-0x1p-3",
        "+inf",
        "nan",
        "1e308",
        "1e-400",
        "0x",
        "0x.8p1",
        "   .5e2",
        "123456789012345678901234567890",
        "0777",
        "0xffmore",
        " -9223372036854775809",
        "18446744073709551616",
        "",
        "   ",
        "+-3",
        "e5",
        ".e5",
    ];
    for s in cases {
        let wide = wides(s);
        // SAFETY: 0-terminated vec.
        let src = unsafe { strto::WideSrc::new(wide.as_ptr()) };
        let a = strto::strtod(s.as_bytes());
        let b = strto::strtod(&src);
        assert_eq!(a.value.to_bits(), b.value.to_bits(), "{s:?}");
        assert_eq!((a.len, a.erange), (b.len, b.erange), "{s:?}");
        // SAFETY: 0-terminated vec.
        let src = unsafe { strto::WideSrc::new(wide.as_ptr()) };
        for base in [0u32, 8, 10, 16, 36] {
            // SAFETY: 0-terminated vec.
            let src2 = unsafe { strto::WideSrc::new(wide.as_ptr()) };
            assert_eq!(
                strto::strtoint(s.as_bytes(), base),
                strto::strtoint(&src2, base),
                "{s:?} base {base}"
            );
        }
        let _ = src;
    }
}

/// Non-ASCII wide chars terminate the token exactly like musl's '@'.
#[test]
fn widesrc_non_ascii_terminates() {
    let w = wides("12\u{0663}4"); // 12 + ARABIC-INDIC THREE + 4
                                  // SAFETY: 0-terminated vec.
    let src = unsafe { strto::WideSrc::new(w.as_ptr()) };
    let (v, neg, used, ovf) = strto::strtoint(&src, 10);
    assert_eq!((v, neg, used, ovf), (12, false, 2, false));

    let w = wides("\u{0663}99"); // leading non-ASCII: no conversion
                                 // SAFETY: 0-terminated vec.
    let src = unsafe { strto::WideSrc::new(w.as_ptr()) };
    assert_eq!(strto::strtoint(&src, 10).2, 0);
    // SAFETY: 0-terminated vec.
    let src = unsafe { strto::WideSrc::new(w.as_ptr()) };
    assert_eq!(strto::strtod(&src).len, 0);
}

/// Arbitrarily long wide digit runs: no buffering, exact consumed count.
#[test]
fn widesrc_long_digits() {
    let mut s: Vec<u32> = Vec::new();
    s.extend("1".chars().map(|c| c as u32));
    s.extend(std::iter::repeat_n('0' as u32, 20_000));
    s.extend([0x4e2d, 0]); // non-ASCII tail, then NUL
                           // SAFETY: 0-terminated vec.
    let src = unsafe { strto::WideSrc::new(s.as_ptr()) };
    let r = strto::strtod(&src);
    assert_eq!(r.len, 20_001);
    assert!(r.value.is_infinite() && r.erange);
    // SAFETY: 0-terminated vec.
    let src = unsafe { strto::WideSrc::new(s.as_ptr()) };
    let (_, _, used, ovf) = strto::strtoint(&src, 10);
    assert_eq!(used, 20_001);
    assert!(ovf);
}
