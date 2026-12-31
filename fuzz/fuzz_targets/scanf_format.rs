#![no_main]
use libfuzzer_sys::fuzz_target;
use steelc_stdio::scan::{scan, ScanArgs, Source};

struct SliceSource<'a> {
    s: &'a [u8],
    at: usize,
}
impl Source for SliceSource<'_> {
    fn next(&mut self) -> Option<u8> {
        let b = *self.s.get(self.at)?;
        self.at += 1;
        Some(b)
    }
    fn unget(&mut self, _b: u8) {
        self.at -= 1;
    }
}

/// Arena-backed destinations: every conversion gets a buffer at least
/// input-sized + slack, so %s/%[ writes stay in bounds by construction.
struct Arena {
    bufs: Vec<Vec<u8>>,
    size: usize,
}
impl ScanArgs for Arena {
    fn ptr(&mut self) -> Option<*mut u8> {
        if self.bufs.len() >= 64 {
            return None; // starve instead of unbounded growth
        }
        self.bufs.push(vec![0u8; self.size]);
        Some(self.bufs.last_mut().unwrap().as_mut_ptr())
    }
}

fuzz_target!(|data: &[u8]| {
    // First NUL splits format from input.
    let Some(nul) = data.iter().position(|&b| b == 0) else {
        return;
    };
    let (fmt, input) = (&data[..nul], &data[nul + 1..]);
    let mut arena = Arena {
        bufs: Vec::new(),
        size: input.len() + 16,
    };
    let mut src = SliceSource { s: input, at: 0 };
    let _ = scan(fmt, &mut src, &mut arena);
});
