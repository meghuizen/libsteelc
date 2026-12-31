//! Fuzz the DNS wire parser: header/question/RR walking, bounded name
//! decompression (backwards-only pointers, 128-jump budget) and the
//! public dn_expand must never panic, never read OOB and never emit a
//! name longer than the RFC 1035 bound.

#![no_main]

use libfuzzer_sys::fuzz_target;
use steelc_dns::wire;

fuzz_target!(|data: &[u8]| {
    if data.len() > 0x10000 {
        return;
    }
    let _ = wire::header(data);
    let _ = wire::question_end(data);
    let _ = wire::question_matches(data, data, true);
    let _ = wire::question_matches(data, data, false);
    let mut out = [0u8; 256];
    // Walk the answer section; decompress every rdata as a name too
    // (CNAME/PTR shaped) — bounded and panic-free by contract.
    wire::for_each_answer(data, |rr| {
        if let Some((l, _)) = wire::expand_name(data, rr.rdata_pos, &mut out) {
            assert!(l <= wire::MAX_NAME);
        }
        true
    });
    for start in [0usize, 12] {
        if let Some((l, wl)) = wire::expand_name(data, start, &mut out) {
            assert!(l <= wire::MAX_NAME);
            assert!(wl >= 1);
        }
        let mut dest = [0u8; 256];
        let r = wire::dn_expand(data, start, &mut dest);
        assert!(r >= -1);
        let _ = wire::skip_name(data, start);
    }
});
