//! Fuzz the resolv.conf and nsswitch.conf parsers: never panic, and
//! every parsed configuration respects its documented bounds.

#![no_main]

use libfuzzer_sys::fuzz_target;
use steelc_dns::config;

fuzz_target!(|data: &[u8]| {
    if data.len() > 0x10000 {
        return;
    }
    let conf = config::parse_resolv_conf(data);
    assert!(conf.nns >= 1 && conf.nns <= steelc_dns::MAXNS);
    assert!(conf.ndots <= 15);
    assert!((1..=10).contains(&conf.attempts));
    assert!(conf.timeout_ms <= 60_000);
    for ns in &conf.ns[..conf.nns] {
        assert!(ns.family == steelc_dns::AF_INET || ns.family == steelc_dns::AF_INET6);
    }
    let order = config::parse_nsswitch(data);
    assert!(order.n >= 1 && order.n <= 2);
});
