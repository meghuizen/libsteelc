//! TZif v1/v2/v3 parser fuzz: arbitrary bytes through the bounded
//! cursor, then zone evaluation across the localtime-gated range —
//! must never panic, hang or read out of bounds (ASan).
#![no_main]

use libfuzzer_sys::fuzz_target;
use steelc_cstd::tz::{eval_zone, parse_tzif, ZoneData};

fuzz_target!(|data: &[u8]| {
    let mut z = Box::new(ZoneData::utc());
    if parse_tzif(data, &mut z) {
        // The cabi localtime gate: |t| <= i32::MAX * 31622400.
        const GATE: i64 = i32::MAX as i64 * 31_622_400;
        for t in [-GATE, -1, 0, 1_700_000_000, 4_102_444_800, GATE] {
            for local in [false, true] {
                let zi = eval_zone(&z, t, local);
                // The zone name must be NUL-terminated in-bounds.
                let mut n = 0usize;
                // SAFETY: eval_zone only hands out pointers into the
                // zone's own NUL-terminated buffers (or "UTC").
                while unsafe { *zi.zone.add(n) } != 0 {
                    n += 1;
                    assert!(n <= 512);
                }
            }
        }
    }
});
