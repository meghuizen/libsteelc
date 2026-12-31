//! Fuzz the inet text-address parsers: pton4/pton6/aton never panic,
//! never read OOB, and every accepted address roundtrips through ntop
//! to a canonical form that re-parses to the same bytes.

#![no_main]

use libfuzzer_sys::fuzz_target;
use steelc_cstd::inet::{aton, ntop4, ntop6, pton4, pton6};

fuzz_target!(|data: &[u8]| {
    if data.len() > 256 {
        return;
    }
    if let Some(a) = pton4(data) {
        let mut buf = [0u8; 16];
        let n = ntop4(&a, &mut buf).expect("ntop4 fits");
        let again = pton4(&buf[..n]).expect("canonical v4 reparses");
        assert_eq!(a, again);
    }
    if let Some(a) = pton6(data) {
        let mut buf = [0u8; 46];
        let n = ntop6(&a, &mut buf).expect("ntop6 fits");
        let again = pton6(&buf[..n]).expect("canonical v6 reparses");
        assert_eq!(a, again, "canon {:?}", core::str::from_utf8(&buf[..n]));
    }
    let _ = aton(data);
});
