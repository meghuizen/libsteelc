#![no_main]
//! UTF-8 engine fuzz: agreement with Rust's strict validator, state-machine
//! sanity under arbitrary split points, and encode/decode bit-exactness.
use libfuzzer_sys::fuzz_target;
use steelc_cstd::mb;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    // Byte 0 picks a chunking pattern for incremental feeding.
    let chunk = (data[0] as usize % 4) + 1;
    let bytes = &data[1..];

    // 1. One-shot decode agrees with core::str::from_utf8.
    let mut st = 0u32;
    let mut i = 0;
    let mut decoded: Vec<u32> = Vec::new();
    let mut err_at = None;
    while i < bytes.len() {
        // SAFETY: in bounds.
        let (r, wc) = unsafe { mb::mbrtowc(&mut st, bytes[i..].as_ptr(), bytes.len() - i, true) };
        match r {
            mb::ILSEQ => {
                err_at = Some(i);
                break;
            }
            mb::INCOMPLETE => {
                err_at = Some(usize::MAX);
                break;
            }
            0 => {
                decoded.push(0);
                i += 1;
            }
            k => {
                assert!(k <= 4 && i + k <= bytes.len());
                decoded.push(wc);
                i += k;
            }
        }
    }
    match core::str::from_utf8(bytes) {
        Ok(s) => {
            assert_eq!(err_at, None);
            assert!(decoded.iter().copied().eq(s.chars().map(|c| c as u32)));
        }
        Err(e) => match err_at {
            Some(usize::MAX) => assert!(e.error_len().is_none()),
            Some(off) => assert_eq!(off, e.valid_up_to()),
            None => panic!("accepted invalid input"),
        },
    }

    // 2. Incremental (split) decode produces the same scalar sequence.
    let mut st2 = 0u32;
    let mut pos = 0;
    let mut decoded2: Vec<u32> = Vec::new();
    'outer: while pos < bytes.len() {
        let end = (pos + chunk).min(bytes.len());
        let mut k = pos;
        while k < end {
            // SAFETY: in bounds.
            let (r, wc) = unsafe { mb::mbrtowc(&mut st2, bytes[k..].as_ptr(), end - k, true) };
            match r {
                mb::ILSEQ => break 'outer,
                mb::INCOMPLETE => {
                    k = end;
                }
                0 => {
                    decoded2.push(0);
                    k += 1;
                }
                n => {
                    decoded2.push(wc);
                    k += n;
                }
            }
        }
        pos = end;
    }
    // The incremental run can only be a prefix cut at the error point.
    assert!(decoded2.len() <= decoded.len());
    assert_eq!(&decoded[..decoded2.len()], &decoded2[..]);

    // 3. Every decoded scalar re-encodes to canonical bytes and back.
    let mut buf = [0u8; 4];
    for &wc in &decoded {
        let n = mb::wcrtomb(&mut buf, wc, true);
        assert!(n <= 4, "encode of decoded scalar failed: {wc:#x}");
        let mut st3 = 0u32;
        // SAFETY: in bounds.
        let (r, back) = unsafe { mb::mbrtowc(&mut st3, buf.as_ptr(), n, true) };
        assert_eq!((r, back), (if wc == 0 { 0 } else { n }, wc));
    }
});
