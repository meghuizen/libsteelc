//! printf engine tests: explicit C-semantics cases plus a differential
//! battery for %f/%e against Rust's formatter (both are correctly
//! rounded, half-even, so they must agree digit for digit).

use steelc_stdio::fmt::{format, Args, Sink};

struct VecSink(Vec<u8>);
impl Sink for VecSink {
    fn put(&mut self, s: &[u8]) -> bool {
        self.0.extend_from_slice(s);
        true
    }
}

#[derive(Clone, Copy)]
enum V {
    I(u64),
    F(f64),
    P(usize),
}

struct Script(Vec<V>, usize);
impl Args for Script {
    fn int(&mut self) -> u64 {
        let i = self.1;
        self.1 += 1;
        match self.0[i] {
            V::I(v) => v,
            _ => panic!("arg {i} is not an int"),
        }
    }
    fn float(&mut self) -> f64 {
        let i = self.1;
        self.1 += 1;
        match self.0[i] {
            V::F(v) => v,
            _ => panic!("arg {i} is not a float"),
        }
    }
    fn ptr(&mut self) -> usize {
        let i = self.1;
        self.1 += 1;
        match self.0[i] {
            V::P(v) => v,
            V::I(v) => v as usize,
            _ => panic!("arg {i} is not a ptr"),
        }
    }
}

fn fmt(f: &str, args: Vec<V>) -> Option<String> {
    let mut sink = VecSink(Vec::new());
    let n = format(f.as_bytes(), &mut Script(args, 0), &mut sink, true)?;
    assert_eq!(n, sink.0.len());
    Some(String::from_utf8(sink.0).unwrap())
}

fn ok(f: &str, args: Vec<V>, want: &str) {
    assert_eq!(fmt(f, args).as_deref(), Some(want), "format {f:?}");
}

#[test]
fn integers_and_flags() {
    ok("%d", vec![V::I(42)], "42");
    ok("%d", vec![V::I(-42i64 as u64)], "-42");
    ok("%5d", vec![V::I(42)], "   42");
    ok("%-5d|", vec![V::I(42)], "42   |");
    ok("%05d", vec![V::I(42)], "00042");
    ok("%+d %+d", vec![V::I(7), V::I(-7i64 as u64)], "+7 -7");
    ok("% d", vec![V::I(7)], " 7");
    ok("%.5d", vec![V::I(42)], "00042");
    ok("%8.5d", vec![V::I(42)], "   00042");
    ok("%-8.5d|", vec![V::I(42)], "00042   |");
    ok("%.0d|", vec![V::I(0)], "|");
    ok("%u", vec![V::I(u32::MAX as u64)], "4294967295");
    ok("%lu", vec![V::I(u64::MAX)], "18446744073709551615");
    ok("%lld", vec![V::I(i64::MIN as u64)], "-9223372036854775808");
    ok(
        "%x %X %#x %#X",
        vec![V::I(0xbeef); 4],
        "beef BEEF 0xbeef 0XBEEF",
    );
    ok("%o %#o", vec![V::I(8), V::I(8)], "10 010");
    ok("%hhd", vec![V::I(0x1_80)], "-128");
    ok("%hd", vec![V::I(0xffff)], "-1");
    ok("%*d", vec![V::I(6), V::I(42)], "    42");
    ok("%-*d|", vec![V::I(6), V::I(42)], "42    |");
    ok("%.*d", vec![V::I(4), V::I(42)], "0042");
}

#[test]
fn strings_chars_pointers() {
    let s = b"hello\0";
    ok("%s", vec![V::P(s.as_ptr() as usize)], "hello");
    ok("%8s", vec![V::P(s.as_ptr() as usize)], "   hello");
    ok("%-8s|", vec![V::P(s.as_ptr() as usize)], "hello   |");
    ok("%.3s", vec![V::P(s.as_ptr() as usize)], "hel");
    ok("%s", vec![V::P(0)], "(null)");
    ok("%c%c", vec![V::I(b'h' as u64), V::I(b'i' as u64)], "hi");
    ok("%p", vec![V::P(0x1a2b)], "0x1a2b");
    ok("%p", vec![V::P(0)], "(nil)");
    ok("100%% sure", vec![], "100% sure");
}

#[test]
fn rejected_formats() {
    assert_eq!(fmt("%n", vec![V::P(0)]), None, "%n is rejected by design");
    assert_eq!(fmt("%q", vec![]), None, "unknown conversion");
    assert_eq!(fmt("%", vec![]), None, "dangling %");
    assert_eq!(fmt("%999999999d", vec![V::I(1)]), None, "width bomb");
    assert_eq!(fmt("%Lf", vec![V::F(1.0)]), None, "long double TODO");
}

#[test]
fn floats_explicit() {
    ok("%f", vec![V::F(0.0)], "0.000000");
    ok("%f", vec![V::F(-0.0)], "-0.000000");
    ok("%f", vec![V::F(1.5)], "1.500000");
    ok("%.0f", vec![V::F(0.5)], "0");
    ok("%.0f", vec![V::F(1.5)], "2");
    ok("%.0f", vec![V::F(2.5)], "2");
    ok("%.2f", vec![V::F(8.12659)], "8.13");
    ok("%.10f", vec![V::F(0.1)], "0.1000000000");
    ok("%.20f", vec![V::F(0.1)], "0.10000000000000000555");
    ok("%f", vec![V::F(1e20)], "100000000000000000000.000000");
    ok("%.3e", vec![V::F(1234.5678)], "1.235e+03");
    ok("%.0e", vec![V::F(9.99)], "1e+01");
    ok("%e", vec![V::F(0.0)], "0.000000e+00");
    ok("%.2e", vec![V::F(-0.00456)], "-4.56e-03");
    ok("%E", vec![V::F(12345.0)], "1.234500E+04");
    ok("%g", vec![V::F(0.0001)], "0.0001");
    ok("%g", vec![V::F(0.00001)], "1e-05");
    ok("%g", vec![V::F(123456.0)], "123456");
    ok("%g", vec![V::F(1234567.0)], "1.23457e+06");
    ok("%g", vec![V::F(100.0)], "100");
    ok("%.3g", vec![V::F(0.0001234567)], "0.000123");
    ok("%#g", vec![V::F(100.0)], "100.000");
    ok(
        "%f %f",
        vec![V::F(f64::INFINITY), V::F(f64::NEG_INFINITY)],
        "inf -inf",
    );
    ok("%F", vec![V::F(f64::NAN)], "NAN");
    ok("%a", vec![V::F(1.0)], "0x1p+0");
    ok("%a", vec![V::F(0.5)], "0x1p-1");
    ok("%a", vec![V::F(1.5)], "0x1.8p+0");
    ok("%A", vec![V::F(255.5)], "0X1.FFP+7");
    ok("%.1a", vec![V::F(1.0 + 1.0 / 32.0)], "0x1.0p+0"); // half-below rounds down
    ok("%08.2f", vec![V::F(-1.5)], "-0001.50");
    ok("%10.2f|", vec![V::F(1.5)], "      1.50|");
    ok("%-10.2f|", vec![V::F(1.5)], "1.50      |");
}

#[test]
fn floats_differential_fixed() {
    // %f must agree with Rust's correctly rounded fixed formatter.
    let mut x: u64 = 0x2545F4914F6CDD1D;
    for _ in 0..4000 {
        // xorshift64
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let v = f64::from_bits(x);
        if !v.is_finite() {
            continue;
        }
        // Keep magnitudes printable in reasonable space.
        let v = if v.abs() > 1e18 { v % 1e18 } else { v };
        for p in [0usize, 1, 2, 6, 12] {
            let want = std::format!("{v:.p$}");
            let got = fmt("%.*f", vec![V::I(p as u64), V::F(v)]).unwrap();
            assert_eq!(got, want, "value {v:?} ({:#x}) prec {p}", v.to_bits());
        }
    }
}

#[test]
fn floats_differential_sci() {
    let mut x: u64 = 0x9E3779B97F4A7C15;
    for _ in 0..4000 {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let v = f64::from_bits(x);
        if !v.is_finite() {
            continue;
        }
        for p in [0usize, 3, 8, 16] {
            // Rust: 1.5e3 / 1.5e-3; C: 1.5e+03. Normalize Rust's form.
            let r = std::format!("{v:.p$e}");
            let (mant, exp) = r.split_once('e').unwrap();
            let (sign, digits) = match exp.strip_prefix('-') {
                Some(d) => ('-', d),
                None => ('+', exp),
            };
            let want = std::format!("{mant}e{sign}{digits:0>2}");
            let got = fmt("%.*e", vec![V::I(p as u64), V::F(v)]).unwrap();
            assert_eq!(got, want, "value {v:?} ({:#x}) prec {p}", v.to_bits());
        }
    }
}

#[test]
fn random_formats_never_panic() {
    // The fuzz target's logic as a deterministic smoke: random bytes as
    // format strings; the engine must return, never panic or overflow.
    struct Null(usize);
    impl Sink for Null {
        fn put(&mut self, s: &[u8]) -> bool {
            self.0 += s.len();
            self.0 < 1 << 22
        }
    }
    struct Fake;
    impl Args for Fake {
        fn int(&mut self) -> u64 {
            0x0123_4567_89ab_cdef
        }
        fn float(&mut self) -> f64 {
            -12345.6789e-3
        }
        fn ptr(&mut self) -> usize {
            static S: &[u8] = b"payload\0";
            S.as_ptr() as usize
        }
    }
    let mut x: u64 = 0xDEADBEEFCAFEF00D;
    let mut buf = [0u8; 48];
    for _ in 0..20_000 {
        for b in buf.iter_mut() {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            // Bias toward format machinery.
            *b = match x % 24 {
                0..=11 => b"%dioxXufeEgGaAcspn.*-+ #0123456789hlzjtLq"[(x >> 8) as usize % 41],
                _ => (x >> 16) as u8,
            };
        }
        let _ = format(&buf, &mut Fake, &mut Null(0), true);
    }
}
