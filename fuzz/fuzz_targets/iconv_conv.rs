#![no_main]
//! iconv engine fuzz: (from, to, bytes) with arbitrary charset names,
//! flags and payload. Invariants under fuzz:
//! - lookup never panics; unknown names fail closed.
//! - run() never panics, never reads/writes out of bounds (slice-safe
//!   by construction; asan under cargo-fuzz would catch the rest).
//! - progress: every call consumes input, produces output, resolves
//!   BOM state, or reports a stop — no livelock under E2BIG resume.
//! - chunked conversion with tiny output windows agrees with one-shot.
use libfuzzer_sys::fuzz_target;
use steelc_cstd::iconv::{lookup, run, Conv, Stop};

fuzz_target!(|data: &[u8]| {
    if data.len() < 4 {
        return;
    }
    // Layout: name lengths (bounded), then names, then payload.
    let fl = (data[0] as usize) % 24;
    let tl = (data[1] as usize) % 24;
    let outcap = (data[2] as usize % 16) + 1;
    let rest = &data[3..];
    if rest.len() < fl + tl {
        return;
    }
    let (fname, rest) = rest.split_at(fl);
    let (tname, payload) = rest.split_at(tl);

    let (Some(f), Some(t)) = (lookup(fname), lookup(tname)) else {
        return;
    };
    let fresh = || Conv {
        from: f.enc,
        to: t.enc,
        ignore: t.ignore,
        state: None,
    };

    // One-shot with ample output.
    let mut big = vec![0u8; payload.len() * 4 + 8];
    let mut c1 = fresh();
    let r1 = run(&mut c1, payload, &mut big);
    assert!(r1.consumed <= payload.len());
    assert!(r1.produced <= big.len());
    if r1.stop.is_none() {
        assert_eq!(r1.consumed, payload.len());
    }

    // Chunked with a tiny output window must agree byte-for-byte and
    // always make progress.
    let mut c2 = fresh();
    let mut collected = Vec::new();
    let mut at = 0usize;
    let mut idle = 0;
    loop {
        let mut out = vec![0u8; outcap];
        let r = run(&mut c2, &payload[at..], &mut out);
        collected.extend_from_slice(&out[..r.produced]);
        at += r.consumed;
        match r.stop {
            None => break,
            Some(Stop::TooBig) => {
                if r.consumed == 0 && r.produced == 0 {
                    // No room for even one unit and nothing moved:
                    // only legal when the window is smaller than the
                    // widest single character (4 bytes + slack).
                    idle += 1;
                    assert!(outcap < 8, "livelock with room");
                    if idle > 2 {
                        break;
                    }
                } else {
                    idle = 0;
                }
            }
            Some(_) => break, // Ilseq/Starved: same point as one-shot
        }
        if at >= payload.len() {
            break;
        }
    }
    if r1.stop.is_none() && idle == 0 {
        assert_eq!(collected, big[..r1.produced]);
    }
});
