//! Fuzz the crypt(3) setting-string parsers ($id$rounds=N$salt$... and
//! the bcrypt $2?$NN$salt22 shape), plus the full dispatch on inputs
//! whose work factor is small enough to execute per-iteration (the
//! parsers alone are pure and cheap; the engines run only below a cost
//! cap so the fuzzer measures parsing, not key stretching).

#![no_main]
use libfuzzer_sys::fuzz_target;
use steelc_cstd::crypt;

fuzz_target!(|data: &[u8]| {
    // Parsers on the raw input: must never panic or scan out of bounds.
    let _ = crypt::sha_crypt::parse_setting(data);
    let _ = crypt::bcrypt::parse_setting(data);
    if data.len() >= 3 && data[0] == b'$' {
        let _ = crypt::sha_crypt::parse_setting(&data[3..]);
    }

    // Full dispatch, bounded: sha-crypt at its minimum (1000 rounds)
    // only when no explicit rounds= raises it; bcrypt only at cost <= 6.
    let mut out = [0u8; crypt::OUTPUT_MAX];
    let cheap = match data {
        [b'$', b'2', ..] => crypt::bcrypt::parse_setting(data)
            .is_none_or(|(_, count, _)| count <= 64),
        [b'$', b'5', b'$', rest @ ..] | [b'$', b'6', b'$', rest @ ..] => {
            crypt::sha_crypt::parse_setting(rest).is_none_or(|s| s.rounds <= 2000)
        }
        _ => true,
    };
    if cheap {
        let _ = crypt::crypt(b"fuzzkey", data, &mut out);
    }
});
