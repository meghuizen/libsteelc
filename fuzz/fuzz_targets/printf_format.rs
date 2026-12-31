#![no_main]
use libfuzzer_sys::fuzz_target;
use steelc_stdio::fmt::{format, Args, Sink};

/// Benign values for whatever the format asks; the parser and the
/// formatter are under test, not the va ABI.
struct Fake {
    s: &'static [u8],
}
impl Args for Fake {
    fn int(&mut self) -> u64 {
        0x0123_4567_89ab_cdef
    }
    fn float(&mut self) -> f64 {
        -12345.6789e-3
    }
    fn ptr(&mut self) -> usize {
        self.s.as_ptr() as usize
    }
}

/// Count, cap: a hostile format may ask for big (capped) padding, but
/// the fuzzer should not spend time materializing megabytes.
struct Cap(usize);
impl Sink for Cap {
    fn put(&mut self, s: &[u8]) -> bool {
        self.0 += s.len();
        self.0 < 1 << 22
    }
}

fuzz_target!(|data: &[u8]| {
    static S: &[u8] = b"payload\0";
    let _ = format(data, &mut Fake { s: S }, &mut Cap(0));
});
