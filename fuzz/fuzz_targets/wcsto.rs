#![no_main]
//! wcstod/wcstol adapter differential: parsing a wide string through
//! WideSrc must agree EXACTLY with the byte parser run on musl's
//! narrowing of that string (wc < 128 passes through, anything else
//! becomes '@' and ends the token). Equal by construction, so any
//! divergence, OOB read past the wide terminator, or panic is a bug in
//! the adapter.
use libfuzzer_sys::fuzz_target;
use steelc_stdio::strto;

fuzz_target!(|data: &[u8]| {
    // Input = little-endian u32 wide chars; NULs stripped (they would
    // only shorten the string), capped, then terminated.
    let mut wide: Vec<u32> = data
        .chunks_exact(4)
        .map(|c| u32::from_le_bytes(c.try_into().unwrap()))
        .filter(|&v| v != 0)
        .take(4096)
        .collect();
    wide.push(0);
    let narrowed: Vec<u8> = wide[..wide.len() - 1]
        .iter()
        .map(|&v| if v < 128 { v as u8 } else { b'@' })
        .collect();

    // SAFETY: wide is 0-terminated and outlives the source.
    let src = unsafe { strto::WideSrc::new(wide.as_ptr()) };
    let a = strto::strtod(&src);
    let b = strto::strtod(narrowed.as_slice());
    assert_eq!(a.value.to_bits(), b.value.to_bits());
    assert_eq!((a.len, a.erange), (b.len, b.erange));
    assert!(a.len < wide.len());

    // SAFETY: as above.
    let src = unsafe { strto::WideSrc::new(wide.as_ptr()) };
    let f = strto::strtof(&src);
    let g = strto::strtof(narrowed.as_slice());
    assert_eq!(f.value.to_bits(), g.value.to_bits());
    assert_eq!((f.len, f.erange), (g.len, g.erange));

    for base in [0u32, 2, 8, 10, 16, 36, 37] {
        // SAFETY: as above.
        let src = unsafe { strto::WideSrc::new(wide.as_ptr()) };
        assert_eq!(
            strto::strtoint(&src, base),
            strto::strtoint(narrowed.as_slice(), base),
            "base {base}"
        );
    }
});
