//! POSIX TZ-string parser fuzz: the lenient musl grammar over
//! arbitrary bytes (saturating getint/getoff), the posix-form sniff,
//! and rule evaluation — must never panic or overflow.
#![no_main]

use libfuzzer_sys::fuzz_target;
use steelc_cstd::tz::{eval_zone, is_posix_form, parse_posix, zone_from_posix};

fuzz_target!(|data: &[u8]| {
    let _ = is_posix_form(data);
    let _ = parse_posix(data);
    let z = zone_from_posix(data);
    const GATE: i64 = i32::MAX as i64 * 31_622_400;
    for t in [-GATE, -1, 0, 1_700_000_000, GATE] {
        for local in [false, true] {
            let _ = eval_zone(&z, t, local);
        }
    }
});
