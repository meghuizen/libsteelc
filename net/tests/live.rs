//! Live interface-enumeration tests: every Linux system — qemu-user
//! included, which translates NETLINK_ROUTE and the SIOCGIF* ioctls —
//! has a loopback interface with 127.0.0.1 and ::1.

use steelc_net::{ifaddrs, ifindex, AF_INET, AF_INET6, AF_PACKET, IFNAMSIZ};

/// IFF_LOOPBACK.
const IFF_LOOPBACK: u32 = 0x8;

fn name_of(p: *mut u8) -> Vec<u8> {
    let mut v = Vec::new();
    let mut q = p;
    // SAFETY: getifaddrs names are NUL-terminated within IFNAMSIZ+1.
    unsafe {
        while !q.is_null() && *q != 0 && v.len() <= IFNAMSIZ {
            v.push(*q);
            q = q.add(1);
        }
    }
    v
}

fn sa_family(p: *mut u8) -> i32 {
    if p.is_null() {
        return -1;
    }
    // SAFETY: a non-null sockaddr from getifaddrs holds >= 2 bytes.
    unsafe { i32::from(u16::from_ne_bytes([*p, *p.add(1)])) }
}

#[test]
fn getifaddrs_finds_loopback() {
    let mut ifap: *mut ifaddrs::Ifaddrs = core::ptr::null_mut();
    // SAFETY: valid out-pointer.
    let r = unsafe { ifaddrs::getifaddrs(&mut ifap) };
    assert_eq!(r, 0, "getifaddrs failed: errno {}", -r);
    let (mut lo_link, mut lo_v4, mut lo_v6) = (false, false, false);
    let mut p = ifap;
    let mut guard = 0;
    while !p.is_null() {
        guard += 1;
        assert!(guard < 4096, "unterminated chain");
        // SAFETY: records come from getifaddrs' live list.
        let ifa = unsafe { &*p };
        if name_of(ifa.ifa_name) == b"lo" {
            assert_ne!(ifa.ifa_flags & IFF_LOOPBACK, 0);
            match sa_family(ifa.ifa_addr) {
                f if f == AF_PACKET => lo_link = true,
                f if f == AF_INET => {
                    // SAFETY: an AF_INET record holds a sockaddr_in.
                    let ip = unsafe { core::slice::from_raw_parts(ifa.ifa_addr.add(4), 4) };
                    if ip == [127, 0, 0, 1] {
                        lo_v4 = true;
                        assert_eq!(sa_family(ifa.ifa_netmask), AF_INET);
                        // SAFETY: netmask is a sockaddr_in too.
                        let nm = unsafe { core::slice::from_raw_parts(ifa.ifa_netmask.add(4), 4) };
                        assert_eq!(nm, [255, 0, 0, 0]); // 127.0.0.1/8
                    }
                }
                f if f == AF_INET6 => {
                    // SAFETY: an AF_INET6 record holds a sockaddr_in6.
                    let ip = unsafe { core::slice::from_raw_parts(ifa.ifa_addr.add(8), 16) };
                    let mut lo = [0u8; 16];
                    lo[15] = 1;
                    if ip == lo {
                        lo_v6 = true;
                    }
                }
                _ => {}
            }
        }
        p = ifa.ifa_next;
    }
    // SAFETY: the exact head from getifaddrs.
    unsafe { ifaddrs::freeifaddrs(ifap) };
    assert!(lo_link, "no AF_PACKET record for lo");
    assert!(lo_v4, "no 127.0.0.1 on lo");
    assert!(lo_v6, "no ::1 on lo");
}

#[test]
fn nametoindex_roundtrip() {
    let idx = ifindex::nametoindex(b"lo").expect("if_nametoindex(lo)");
    assert!(idx >= 1);
    let mut name = [0u8; IFNAMSIZ];
    let n = ifindex::indextoname(idx, &mut name).expect("if_indextoname");
    assert_eq!(&name[..n], b"lo");
    // Nonexistent name: 0/err, never a bogus index.
    assert!(ifindex::nametoindex(b"steelc-no-such-if0").is_err());
    // Nonexistent index maps the kernel's ENODEV to ENXIO (POSIX).
    let mut buf = [0u8; IFNAMSIZ];
    assert_eq!(
        ifindex::indextoname(0x7fff_fff0, &mut buf),
        Err(-steelc_net::ENXIO)
    );
}

#[test]
fn nameindex_contains_loopback() {
    let arr = ifindex::nameindex().expect("if_nameindex");
    assert!(!arr.is_null());
    let mut found = false;
    let mut i = 0usize;
    loop {
        // SAFETY: the array is terminated by a zero entry.
        let e = unsafe { &*arr.add(i) };
        if e.if_index == 0 && e.if_name.is_null() {
            break;
        }
        assert!(!e.if_name.is_null());
        if name_of(e.if_name) == b"lo" {
            assert!(e.if_index >= 1);
            found = true;
        }
        i += 1;
        assert!(i < 4096, "unterminated if_nameindex array");
    }
    // SAFETY: the exact pointer from nameindex.
    unsafe { ifindex::freenameindex(arr) };
    assert!(found, "lo not in if_nameindex");
}
