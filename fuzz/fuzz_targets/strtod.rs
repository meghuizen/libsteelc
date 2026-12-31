#![no_main]
use libfuzzer_sys::fuzz_target;
use steelc_stdio::strto;

fuzz_target!(|data: &[u8]| {
    // Must never panic and must consume a sane prefix.
    let r = strto::strtod(data);
    assert!(r.len <= data.len());
    let f = strto::strtof(data);
    assert!(f.len <= data.len());
    // Round-trip property: a finite value printed exactly and reparsed
    // is bit-identical (printf expansion and strtod comparison are both
    // exact, so disagreement = bug in one of them).
    if r.len > 0 && r.value.is_finite() && r.value != 0.0 {
        let mut buf = [0u8; 64];
        let n = fmt_e17(r.value, &mut buf);
        let back = strto::strtod(&buf[..n]);
        assert_eq!(back.value.to_bits(), r.value.to_bits());
        assert_eq!(back.len, n);
    }
    let _ = strto::strtoint(data, 0);
    let _ = strto::strtoint(data, 16);
});

/// %.17e via the stdio fmt engine (17 significant digits round-trip f64).
fn fmt_e17(v: f64, out: &mut [u8]) -> usize {
    use steelc_stdio::fmt::{format, Args, Sink};
    struct A(f64);
    impl Args for A {
        fn int(&mut self) -> u64 { 0 }
        fn float(&mut self) -> f64 { self.0 }
        fn ptr(&mut self) -> usize { 0 }
    }
    struct S<'a>(&'a mut [u8], usize);
    impl Sink for S<'_> {
        fn put(&mut self, s: &[u8]) -> bool {
            if self.1 + s.len() > self.0.len() { return false; }
            self.0[self.1..self.1 + s.len()].copy_from_slice(s);
            self.1 += s.len();
            true
        }
    }
    let mut s = S(out, 0);
    format(b"%.16e", &mut A(v), &mut s).unwrap_or(0)
}
