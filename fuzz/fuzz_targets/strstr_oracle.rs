#![no_main]
//! Two-way strstr/memmem fuzz: agreement with the naive oracle, and the
//! strstr lazy-NUL path agrees with memmem over the same bounds.
use libfuzzer_sys::fuzz_target;
use steelc_simdstr::kernels::twoway;
use steelc_simdstr::lanes::swar::Swar;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let nl = (data[0] as usize) % 24;
    if data.len() < 1 + nl {
        return;
    }
    let needle = &data[1..1 + nl];
    let hay = &data[1 + nl..];

    let want = if nl == 0 {
        Some(0)
    } else {
        hay.windows(nl).position(|w| w == needle)
    };
    // SAFETY: slices in bounds.
    let got = unsafe { twoway::memmem::<Swar>(hay.as_ptr(), hay.len(), needle.as_ptr(), nl) };
    assert_eq!(got, want);

    // strstr path: NUL-terminate both at their first NUL (C semantics).
    let mut h = hay.to_vec();
    h.push(0);
    let mut n = needle.to_vec();
    n.push(0);
    let h0 = h.iter().position(|&b| b == 0).unwrap();
    let n0 = n.iter().position(|&b| b == 0).unwrap();
    let swant = if n0 == 0 {
        Some(0)
    } else {
        h[..h0].windows(n0).position(|w| w == &n[..n0])
    };
    // SAFETY: NUL-terminated.
    let sgot = unsafe { twoway::strstr::<Swar>(h.as_ptr(), n.as_ptr()) };
    assert_eq!(sgot, swant);
});
