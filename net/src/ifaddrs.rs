//! getifaddrs/freeifaddrs over the rtnetlink dump (musl's
//! src/network/getifaddrs.c model, rebuilt as a two-pass size+fill over
//! an immutable dump buffer).
//!
//! Memory model: musl callocs one `ifaddrs_storage` per record and
//! freeifaddrs walks the chain freeing each node. Here the WHOLE list
//! lives in one zeroed allocation — [`plan`] sizes it from the dump,
//! [`fill`] lays the records out sequentially (dump order: links first)
//! — and freeifaddrs is a single exact free of the head pointer
//! getifaddrs returned (the first record sits at the start of the
//! block). POSIX only allows passing getifaddrs' own result, so the
//! per-node frees musl happens to tolerate are out of contract.
//!
//! Both passes parse the same bytes with the same bounds-checked
//! iterators, so they agree; `fill` still re-checks every write against
//! the block size and stops instead of overflowing (fuzzed in
//! fuzz/netlink_parse together with the wire parser).

use crate::netlink::{
    self, IFA_ADDRESS, IFA_BROADCAST, IFA_LABEL, IFA_LOCAL, IFLA_ADDRESS, IFLA_BROADCAST,
    IFLA_IFNAME, IFLA_STATS, RTM_NEWADDR, RTM_NEWLINK,
};
use crate::{rtnl, AF_INET, AF_INET6, AF_PACKET, ENOMEM, IFNAMSIZ};

/// struct ifaddrs (musl ifaddrs.h layout). The C union member
/// (ifu_broadaddr/ifu_dstaddr) is a single pointer field here.
#[repr(C)]
pub struct Ifaddrs {
    /// Next entry in the list.
    pub ifa_next: *mut Ifaddrs,
    /// Interface name.
    pub ifa_name: *mut u8,
    /// IFF_* flags (SIOCGIFFLAGS format, from ifi_flags).
    pub ifa_flags: u32,
    /// Interface address (may be NULL).
    pub ifa_addr: *mut u8,
    /// Netmask (may be NULL).
    pub ifa_netmask: *mut u8,
    /// Broadcast address OR point-to-point destination (the C union).
    pub ifa_ifu: *mut u8,
    /// Address-family specific data (link statistics; may be NULL).
    pub ifa_data: *mut u8,
}

/// Socket-address scratch: holds sockaddr_in (16), sockaddr_in6 (28)
/// and musl's extended sockaddr_ll (36: sll_addr widened to 24 bytes
/// for e.g. Infiniband hardware addresses).
#[repr(C, align(8))]
struct SockBuf([u8; 40]);

/// One record: the public ifaddrs view plus its backing storage
/// (musl's ifaddrs_storage). Link statistics, when present, follow the
/// record immediately (8-aligned tail accounted by [`plan`]).
#[repr(C, align(8))]
struct Storage {
    ifa: Ifaddrs,
    addr: SockBuf,
    netmask: SockBuf,
    ifu: SockBuf,
    index: u32,
    is_link: u8,
    name: [u8; IFNAMSIZ + 1],
}

const STORAGE: usize = core::mem::size_of::<Storage>();

#[inline]
const fn align8(n: usize) -> usize {
    (n + 7) & !7
}

/// Scan a link message's attributes: is the record kept (IFLA_IFNAME
/// present and at most IFNAMSIZ bytes, musl's rule) and how long is its
/// first IFLA_STATS blob.
fn link_shape(at: netlink::AttrIter<'_>) -> (bool, usize) {
    let mut named = false;
    let mut stats = 0usize;
    for a in at {
        match a.ty {
            IFLA_IFNAME if a.data.len() <= IFNAMSIZ => named = true,
            // First IFLA_STATS only (musl's counting loop breaks there).
            IFLA_STATS if stats == 0 => stats = a.data.len(),
            _ => {}
        }
    }
    (named, stats)
}

/// Size pass: bytes needed for the record block of `dump`. Address
/// records whose link is missing from the dump are counted anyway (a
/// small upper bound) and skipped by [`fill`].
pub fn plan(dump: &[u8]) -> usize {
    let mut bytes = 0usize;
    for msg in netlink::messages(dump) {
        match msg.ty {
            RTM_NEWLINK => {
                if let Some((_, at)) = netlink::ifinfo(msg.payload) {
                    let (named, stats) = link_shape(at);
                    if named {
                        bytes = bytes.saturating_add(STORAGE + align8(stats));
                    }
                }
            }
            RTM_NEWADDR if netlink::ifaddr(msg.payload).is_some() => {
                bytes = bytes.saturating_add(STORAGE);
            }
            _ => {}
        }
    }
    bytes
}

/// Write an AF_INET/AF_INET6 sockaddr for `data` into `sab` (musl's
/// copy_addr): link-local v6 addresses get `ifindex` as the scope id.
/// False (nothing written) for other families or short data.
fn write_sockaddr(sab: &mut SockBuf, family: u8, data: &[u8], ifindex: u32) -> bool {
    let b = &mut sab.0;
    match i32::from(family) {
        AF_INET => {
            if data.len() < 4 {
                return false;
            }
            b[0..2].copy_from_slice(&(AF_INET as u16).to_ne_bytes());
            b[4..8].copy_from_slice(&data[..4]);
            true
        }
        AF_INET6 => {
            if data.len() < 16 {
                return false;
            }
            b[0..2].copy_from_slice(&(AF_INET6 as u16).to_ne_bytes());
            b[8..24].copy_from_slice(&data[..16]);
            let linklocal = (data[0] == 0xfe && data[1] & 0xc0 == 0x80)
                || (data[0] == 0xff && data[1] & 0x0f == 2);
            if linklocal {
                b[24..28].copy_from_slice(&ifindex.to_ne_bytes());
            }
            true
        }
        _ => false,
    }
}

/// Write a sockaddr_ll (musl's widened variant) for a link-level
/// address. False when the hardware address does not fit.
fn write_lladdr(sab: &mut SockBuf, data: &[u8], ifindex: i32, hatype: u16) -> bool {
    if data.len() > 24 {
        return false;
    }
    let b = &mut sab.0;
    b[0..2].copy_from_slice(&(AF_PACKET as u16).to_ne_bytes());
    // sll_protocol (2..4) stays 0.
    b[4..8].copy_from_slice(&ifindex.to_ne_bytes());
    b[8..10].copy_from_slice(&hatype.to_ne_bytes());
    // sll_pkttype (10) stays 0.
    b[11] = data.len() as u8;
    b[12..12 + data.len()].copy_from_slice(data);
    true
}

/// The netmask for `prefixlen` bits (musl's gen_netmask).
fn write_netmask(sab: &mut SockBuf, family: u8, prefixlen: u8) -> bool {
    let mut mask = [0u8; 16];
    let plen = (prefixlen as usize).min(128);
    let full = plen / 8;
    for m in mask.iter_mut().take(full) {
        *m = 0xff;
    }
    if full < 16 && plen % 8 != 0 {
        mask[full] = 0xffu8 << (8 - plen % 8);
    }
    write_sockaddr(sab, family, &mask, 0)
}

/// Fill pass: lay the records for `dump` out in `block` (zeroed,
/// `cap` = `plan(dump)` bytes) and chain them. Returns the list head
/// (the block start) or null when the dump yields no records.
///
/// # Safety
/// `block` must point to at least `cap` ZEROED writable bytes, 8-byte
/// aligned, not overlapping `dump`.
pub unsafe fn fill(dump: &[u8], block: *mut u8, cap: usize) -> *mut Ifaddrs {
    let mut off = 0usize;
    let mut head: *mut Storage = core::ptr::null_mut();
    let mut tail: *mut Storage = core::ptr::null_mut();
    let mut last_link: *mut Storage = core::ptr::null_mut();

    for msg in netlink::messages(dump) {
        match msg.ty {
            RTM_NEWLINK => {
                let Some((ifi, at)) = netlink::ifinfo(msg.payload) else {
                    continue;
                };
                let (named, stats_len) = link_shape(at.clone());
                if !named {
                    continue;
                }
                let stride = STORAGE + align8(stats_len);
                if stride > cap - off {
                    break; // defensive: plan() sized link records exactly
                }
                // SAFETY: off+stride <= cap, so the Storage (and its
                // stats tail) lies inside the zeroed block.
                let st = unsafe { &mut *block.add(off).cast::<Storage>() };
                st.index = ifi.index as u32;
                st.is_link = 1;
                st.ifa.ifa_flags = ifi.flags;
                let mut stats_done = false;
                for a in at {
                    match a.ty {
                        IFLA_IFNAME if a.data.len() <= IFNAMSIZ => {
                            st.name[..a.data.len()].copy_from_slice(a.data);
                            st.name[a.data.len()..].fill(0);
                            st.ifa.ifa_name = st.name.as_mut_ptr();
                        }
                        IFLA_ADDRESS => {
                            if write_lladdr(&mut st.addr, a.data, ifi.index, ifi.hw_type) {
                                st.ifa.ifa_addr = st.addr.0.as_mut_ptr();
                            }
                        }
                        IFLA_BROADCAST => {
                            if write_lladdr(&mut st.ifu, a.data, ifi.index, ifi.hw_type) {
                                st.ifa.ifa_ifu = st.ifu.0.as_mut_ptr();
                            }
                        }
                        // The first IFLA_STATS, whose length the stride
                        // accounts for (a repeated attr with another
                        // length must not be copied; an empty one gets
                        // no data pointer).
                        IFLA_STATS if !stats_done && stats_len > 0 && a.data.len() == stats_len => {
                            stats_done = true;
                            // SAFETY: align8(stats_len) tail bytes at
                            // off+STORAGE are inside the block per the
                            // stride check above.
                            unsafe {
                                let d = block.add(off + STORAGE);
                                core::ptr::copy_nonoverlapping(a.data.as_ptr(), d, stats_len);
                                st.ifa.ifa_data = d;
                            }
                        }
                        _ => {}
                    }
                }
                last_link = st;
                if head.is_null() {
                    head = st;
                } else {
                    // SAFETY: tail points at a previously filled record.
                    unsafe { (*tail).ifa.ifa_next = &mut st.ifa };
                }
                tail = st;
                off += stride;
            }
            RTM_NEWADDR => {
                let Some((ifa, at)) = netlink::ifaddr(msg.payload) else {
                    continue;
                };
                // Find the owning link. Addresses for one interface come
                // consecutively, so the last match is checked first; the
                // fallback walks the chain (links precede addresses).
                let mut link = last_link;
                // SAFETY: last_link is null or a filled link record.
                if !link.is_null() && unsafe { (*link).index } != ifa.index {
                    link = head;
                    while !link.is_null() {
                        // SAFETY: the chain holds filled records.
                        let s = unsafe { &*link };
                        if s.is_link != 0 && s.index == ifa.index {
                            break;
                        }
                        link = s.ifa.ifa_next.cast();
                    }
                }
                if link.is_null() {
                    continue; // address for an unknown link: skip (musl)
                }
                if STORAGE > cap - off {
                    break; // defensive: plan() counted every addr message
                }
                last_link = link;
                // SAFETY: off+STORAGE <= cap (zeroed region); link is a
                // filled record that stays alive in the same block.
                let (st, lnk) = unsafe { (&mut *block.add(off).cast::<Storage>(), &*link) };
                st.index = ifa.index;
                st.ifa.ifa_name = lnk.ifa.ifa_name; // shared with the link
                st.ifa.ifa_flags = lnk.ifa.ifa_flags;
                for a in at {
                    match a.ty {
                        IFA_ADDRESS => {
                            // An IFA_LOCAL came first: this is the
                            // point-to-point destination (musl).
                            if st.ifa.ifa_addr.is_null() {
                                if write_sockaddr(&mut st.addr, ifa.family, a.data, ifa.index) {
                                    st.ifa.ifa_addr = st.addr.0.as_mut_ptr();
                                }
                            } else if write_sockaddr(&mut st.ifu, ifa.family, a.data, ifa.index) {
                                st.ifa.ifa_ifu = st.ifu.0.as_mut_ptr();
                            }
                        }
                        IFA_LOCAL => {
                            // ifa_addr already set (IFA_ADDRESS first):
                            // point-to-point — move it to the
                            // destination slot (musl).
                            if !st.ifa.ifa_addr.is_null() {
                                st.ifu.0 = st.addr.0;
                                st.ifa.ifa_ifu = st.ifu.0.as_mut_ptr();
                                st.addr.0 = [0; 40];
                            }
                            if write_sockaddr(&mut st.addr, ifa.family, a.data, ifa.index) {
                                st.ifa.ifa_addr = st.addr.0.as_mut_ptr();
                            }
                        }
                        IFA_BROADCAST => {
                            if write_sockaddr(&mut st.ifu, ifa.family, a.data, ifa.index) {
                                st.ifa.ifa_ifu = st.ifu.0.as_mut_ptr();
                            }
                        }
                        IFA_LABEL if a.data.len() <= IFNAMSIZ => {
                            st.name[..a.data.len()].copy_from_slice(a.data);
                            st.name[a.data.len()..].fill(0);
                            st.ifa.ifa_name = st.name.as_mut_ptr();
                        }
                        _ => {}
                    }
                }
                if !st.ifa.ifa_addr.is_null()
                    && write_netmask(&mut st.netmask, ifa.family, ifa.prefixlen)
                {
                    st.ifa.ifa_netmask = st.netmask.0.as_mut_ptr();
                }
                if head.is_null() {
                    head = st;
                } else {
                    // SAFETY: tail points at a previously filled record.
                    unsafe { (*tail).ifa.ifa_next = &mut st.ifa };
                }
                tail = st;
                off += STORAGE;
            }
            _ => {}
        }
    }
    head.cast()
}

/// getifaddrs(3): enumerate interfaces and addresses via rtnetlink.
/// Returns 0 (list head in `*ifap`, possibly NULL) or -errno.
///
/// # Safety
/// `ifap` must be a valid out-pointer.
pub unsafe fn getifaddrs(ifap: *mut *mut Ifaddrs) -> i32 {
    let dump = match rtnl::collect(0, 0) {
        Ok(d) => d,
        Err(e) => return e,
    };
    let need = plan(dump.bytes());
    if need == 0 {
        // SAFETY: caller contract.
        unsafe { *ifap = core::ptr::null_mut() };
        return 0;
    }
    let block = steelc_alloc::calloc(1, need);
    if block.is_null() {
        return -ENOMEM;
    }
    // SAFETY: block is a zeroed, 16-aligned allocation of `need` bytes,
    // disjoint from the dump buffer.
    let head = unsafe { fill(dump.bytes(), block, need) };
    if head.is_null() {
        steelc_alloc::free(block);
    }
    // SAFETY: caller contract.
    unsafe { *ifap = head };
    0
}

/// freeifaddrs(3): the whole list is one allocation whose start is the
/// head record, so this is one exact free.
///
/// # Safety
/// `p` must be the exact pointer returned in `*ifap` by [`getifaddrs`]
/// (or NULL), not yet freed.
pub unsafe fn freeifaddrs(p: *mut Ifaddrs) {
    if !p.is_null() {
        steelc_alloc::free(p.cast());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::{NLMSG_DONE, NLMSG_HDRLEN};

    fn mk_msg(ty: u16, payload: &[u8]) -> Vec<u8> {
        let len = NLMSG_HDRLEN + payload.len();
        let mut b = Vec::new();
        b.extend_from_slice(&(len as u32).to_ne_bytes());
        b.extend_from_slice(&ty.to_ne_bytes());
        b.extend_from_slice(&2u16.to_ne_bytes());
        b.extend_from_slice(&1u32.to_ne_bytes());
        b.extend_from_slice(&0u32.to_ne_bytes());
        b.extend_from_slice(payload);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b
    }

    fn mk_attr(ty: u16, data: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        b.extend_from_slice(&ty.to_ne_bytes());
        b.extend_from_slice(data);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b
    }

    fn link_msg(index: i32, flags: u32, name: &[u8], stats: Option<&[u8]>) -> Vec<u8> {
        let mut p = vec![0u8; 16];
        p[4..8].copy_from_slice(&index.to_ne_bytes());
        p[8..12].copy_from_slice(&flags.to_ne_bytes());
        p.extend_from_slice(&mk_attr(IFLA_IFNAME, name));
        p.extend_from_slice(&mk_attr(IFLA_ADDRESS, &[0, 0, 0, 0, 0, 0]));
        if let Some(s) = stats {
            p.extend_from_slice(&mk_attr(IFLA_STATS, s));
        }
        mk_msg(RTM_NEWLINK, &p)
    }

    fn addr_msg(index: u32, family: u8, prefix: u8, attrs: &[(u16, &[u8])]) -> Vec<u8> {
        let mut p = vec![family, prefix, 0, 0, 0, 0, 0, 0];
        p[4..8].copy_from_slice(&index.to_ne_bytes());
        for (ty, data) in attrs {
            p.extend_from_slice(&mk_attr(*ty, data));
        }
        mk_msg(RTM_NEWADDR, &p)
    }

    /// Run plan+fill over a handmade dump; the block is a boxed slice of
    /// u64 so it is 8-aligned and zeroed.
    fn build(dump: &[u8]) -> (Vec<u64>, *mut Ifaddrs) {
        let need = plan(dump);
        let mut block = vec![0u64; need / 8 + 1];
        // SAFETY: block is zeroed, 8-aligned and >= need bytes.
        let head = unsafe { fill(dump, block.as_mut_ptr().cast(), need) };
        (block, head)
    }

    fn chain(head: *mut Ifaddrs) -> Vec<*mut Ifaddrs> {
        let mut v = Vec::new();
        let mut p = head;
        while !p.is_null() && v.len() < 64 {
            v.push(p);
            // SAFETY: fill chains only records inside the live block.
            p = unsafe { (*p).ifa_next };
        }
        v
    }

    #[test]
    fn layout_matches_musl() {
        assert_eq!(core::mem::offset_of!(Ifaddrs, ifa_next), 0);
        assert_eq!(core::mem::offset_of!(Ifaddrs, ifa_name), 8);
        assert_eq!(core::mem::offset_of!(Ifaddrs, ifa_flags), 16);
        assert_eq!(core::mem::offset_of!(Ifaddrs, ifa_addr), 24);
        assert_eq!(core::mem::offset_of!(Ifaddrs, ifa_netmask), 32);
        assert_eq!(core::mem::offset_of!(Ifaddrs, ifa_ifu), 40);
        assert_eq!(core::mem::offset_of!(Ifaddrs, ifa_data), 48);
        assert_eq!(core::mem::size_of::<Ifaddrs>(), 56);
    }

    #[test]
    fn loopback_dump_builds() {
        let mut dump = link_msg(1, 0x49, b"lo\0", Some(&[7u8; 96]));
        dump.extend_from_slice(&mk_msg(NLMSG_DONE, &0u32.to_ne_bytes()));
        dump.extend_from_slice(&addr_msg(
            1,
            AF_INET as u8,
            8,
            &[
                (IFA_ADDRESS, &[127, 0, 0, 1]),
                (IFA_LOCAL, &[127, 0, 0, 1]),
                (IFA_LABEL, b"lo\0"),
            ],
        ));
        let mut v6 = [0u8; 16];
        v6[15] = 1;
        dump.extend_from_slice(&addr_msg(1, AF_INET6 as u8, 128, &[(IFA_ADDRESS, &v6)]));
        // Address for an unknown interface: must be skipped.
        dump.extend_from_slice(&addr_msg(
            9,
            AF_INET as u8,
            24,
            &[(IFA_ADDRESS, &[10, 0, 0, 1])],
        ));
        dump.extend_from_slice(&mk_msg(NLMSG_DONE, &0u32.to_ne_bytes()));

        let (block, head) = build(&dump);
        let nodes = chain(head);
        assert_eq!(nodes.len(), 3);
        assert_eq!(head.cast::<u64>(), block.as_ptr().cast_mut());

        // SAFETY: nodes come from fill on the live block.
        unsafe {
            // Link record: name, flags, AF_PACKET address, stats data.
            let l = &*nodes[0];
            assert_eq!(core::slice::from_raw_parts(l.ifa_name, 3), b"lo\0");
            assert_eq!(l.ifa_flags, 0x49);
            assert!(!l.ifa_addr.is_null());
            assert_eq!(
                u16::from_ne_bytes([*l.ifa_addr, *l.ifa_addr.add(1)]),
                AF_PACKET as u16
            );
            assert!(!l.ifa_data.is_null());
            assert_eq!(*l.ifa_data, 7);

            // v4 record: 127.0.0.1 with netmask 255.0.0.0; IFA_ADDRESS
            // came first so IFA_LOCAL moved it to the dstaddr slot, and
            // the IFA_LABEL gave the record its own name copy (musl).
            let a4 = &*nodes[1];
            assert_ne!(a4.ifa_name, l.ifa_name);
            assert_eq!(core::slice::from_raw_parts(a4.ifa_name, 3), b"lo\0");
            assert_eq!(
                u16::from_ne_bytes([*a4.ifa_addr, *a4.ifa_addr.add(1)]) as i32,
                AF_INET
            );
            assert_eq!(
                core::slice::from_raw_parts(a4.ifa_addr.add(4), 4),
                &[127, 0, 0, 1]
            );
            assert_eq!(
                core::slice::from_raw_parts(a4.ifa_netmask.add(4), 4),
                &[255, 0, 0, 0]
            );
            assert!(!a4.ifa_ifu.is_null());

            // v6 record: ::1/128.
            let a6 = &*nodes[2];
            assert_eq!(
                u16::from_ne_bytes([*a6.ifa_addr, *a6.ifa_addr.add(1)]) as i32,
                AF_INET6
            );
            assert_eq!(*a6.ifa_addr.add(8 + 15), 1);
            assert_eq!(
                core::slice::from_raw_parts(a6.ifa_netmask.add(8), 16),
                &[0xff; 16]
            );
        }
        drop(block);
    }

    #[test]
    fn linklocal_scope_id_is_set() {
        let mut dump = link_msg(3, 0x1043, b"eth0\0", None);
        let mut ll = [0u8; 16];
        ll[0] = 0xfe;
        ll[1] = 0x80;
        ll[15] = 1;
        dump.extend_from_slice(&addr_msg(3, AF_INET6 as u8, 64, &[(IFA_ADDRESS, &ll)]));
        let (block, head) = build(&dump);
        let nodes = chain(head);
        assert_eq!(nodes.len(), 2);
        // SAFETY: record from fill on the live block.
        unsafe {
            let a = &*nodes[1];
            let mut scope = [0u8; 4];
            scope.copy_from_slice(core::slice::from_raw_parts(a.ifa_addr.add(24), 4));
            assert_eq!(u32::from_ne_bytes(scope), 3);
        }
        drop(block);
    }

    #[test]
    fn truncation_and_garbage_are_safe() {
        let full = {
            let mut d = link_msg(1, 0x49, b"lo\0", Some(&[1u8; 96]));
            d.extend_from_slice(&addr_msg(
                1,
                AF_INET as u8,
                8,
                &[(IFA_ADDRESS, &[127, 0, 0, 1])],
            ));
            d
        };
        for cut in 0..full.len() {
            let (block, head) = build(&full[..cut]);
            let _ = chain(head);
            drop(block);
        }
        // Oversized name: the link is dropped, and the address (plan
        // counts it as an upper bound) finds no link — empty list.
        let mut d = link_msg(1, 0, b"a-name-that-is-way-too-long\0", None);
        d.extend_from_slice(&addr_msg(1, AF_INET as u8, 8, &[(IFA_ADDRESS, &[127])]));
        let (_block, head) = build(&d);
        assert!(head.is_null());
    }

    #[test]
    fn many_interfaces_round_trip() {
        let mut dump = Vec::new();
        for i in 1..6i32 {
            dump.extend_from_slice(&link_msg(i, 1, b"ifx\0", Some(&[0u8; 96])));
            dump.extend_from_slice(&addr_msg(
                i as u32,
                AF_INET as u8,
                24,
                &[(IFA_ADDRESS, &[10, 0, 0, i as u8])],
            ));
        }
        assert!(plan(&dump) > 0);
        let (block, head) = build(&dump);
        assert_eq!(chain(head).len(), 10);
        drop(block);
    }
}
