//! Fuzz the rtnetlink parsers and the getifaddrs/if_nameindex builders:
//! the wire iterators must terminate within bounds, the size pass must
//! be an upper bound the fill pass never exceeds, and every pointer the
//! builders hand out must lie inside the planned block.

#![no_main]

use libfuzzer_sys::fuzz_target;
use steelc_net::{ifaddrs, ifindex, netlink};

/// Walk a built ifaddrs chain, checking every pointer stays inside the
/// block and names are NUL-terminated in bounds.
fn check_chain(head: *mut ifaddrs::Ifaddrs, block: &[u64]) {
    let lo = block.as_ptr() as usize;
    let hi = lo + block.len() * 8;
    let inside = |p: *mut u8, need: usize| {
        let p = p as usize;
        assert!(p >= lo && p + need <= hi, "pointer escapes the block");
    };
    let mut p = head;
    let mut n = 0usize;
    while !p.is_null() {
        n += 1;
        assert!(n <= block.len() * 8 / 56 + 1, "more records than planned");
        inside(p.cast(), core::mem::size_of::<ifaddrs::Ifaddrs>());
        let ifa = unsafe { &*p };
        // Names are NUL-terminated within IFNAMSIZ+1 bytes.
        inside(ifa.ifa_name, steelc_net::IFNAMSIZ + 1);
        let name = unsafe { core::slice::from_raw_parts(ifa.ifa_name, steelc_net::IFNAMSIZ + 1) };
        assert!(name.contains(&0));
        for sa in [ifa.ifa_addr, ifa.ifa_netmask, ifa.ifa_ifu] {
            if !sa.is_null() {
                inside(sa, 28); // sockaddr_in6 is the largest readable view
            }
        }
        if !ifa.ifa_data.is_null() {
            inside(ifa.ifa_data, 1);
        }
        p = ifa.ifa_next;
    }
}

fuzz_target!(|data: &[u8]| {
    if data.len() > 0x20000 {
        return;
    }
    // Wire iterators: bounded, terminating, in-bounds.
    for msg in netlink::messages(data) {
        if let Some((_, at)) = netlink::ifinfo(msg.payload) {
            for a in at {
                core::hint::black_box(a.data.len());
            }
        }
        if let Some((_, at)) = netlink::ifaddr(msg.payload) {
            for a in at {
                core::hint::black_box(a.data.len());
            }
        }
    }

    // getifaddrs builders: plan is a sane bound, fill never overflows.
    let need = ifaddrs::plan(data);
    assert!(need <= 16 * data.len() + 256, "plan blew up");
    let mut block = vec![0u64; need / 8 + 1];
    let head = unsafe { ifaddrs::fill(data, block.as_mut_ptr().cast(), need) };
    check_chain(head, &block);

    // if_nameindex builders: dedupe stays inside the planned block.
    let (ncand, strbytes) = ifindex::nameindex_plan(data);
    assert!(ncand <= data.len() / 24 + 1);
    assert!(strbytes <= data.len() + 32);
    let size = (ncand + 1) * core::mem::size_of::<ifindex::IfNameindex>() + strbytes;
    let mut nblock = vec![0u64; size / 8 + 1];
    let n = unsafe { ifindex::nameindex_fill(data, nblock.as_mut_ptr().cast(), ncand) };
    assert!(n <= ncand);
    let lo = nblock.as_ptr() as usize;
    let hi = lo + nblock.len() * 8;
    let entries = nblock.as_ptr() as *const ifindex::IfNameindex;
    for i in 0..n {
        let e = unsafe { &*entries.add(i) };
        let p = e.if_name as usize;
        assert!(p >= lo && p < hi, "name pointer escapes the block");
        // The name is NUL-terminated within IFNAMSIZ+1 bytes AND the block.
        let avail = (hi - p).min(steelc_net::IFNAMSIZ + 1);
        let s = unsafe { core::slice::from_raw_parts(e.if_name, avail) };
        assert!(s.contains(&0), "unterminated if_nameindex name");
    }
});
