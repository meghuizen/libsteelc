//! Fuzz the /etc/hosts and /etc/services line parsers (forward and
//! reverse) through the same pure entry points the resolver uses.

#![no_main]

use libfuzzer_sys::fuzz_target;
use steelc_dns::{config, lookup, nameinfo, Address, AF_UNSPEC, MAXADDRS};

fuzz_target!(|data: &[u8]| {
    if data.len() > 0x10000 {
        return;
    }
    let mut buf = [Address::default(); MAXADDRS];
    let mut canon = [0u8; 256];
    for name in [b"localhost".as_slice(), b"a", b"example.com"] {
        let n = lookup::name_from_hosts_buf(data, name, AF_UNSPEC, &mut buf, &mut canon);
        assert!(n <= MAXADDRS as i32);
    }
    let mut out = [0u8; 256];
    let mut a = [0u8; 16];
    a[10] = 0xff;
    a[11] = 0xff;
    a[12] = 127;
    a[15] = 1;
    let n = nameinfo::reverse_hosts_buf(data, &a, 0, &mut out);
    assert!(n < 256);
    config::for_each_line(data, |line| {
        let _ = config::hosts_line(line);
        let _ = config::services_line(line, b"http", 0);
        let _ = config::services_line_reverse(line, 80, false);
        let _ = config::nsswitch_hosts_line(line);
        true
    });
});
