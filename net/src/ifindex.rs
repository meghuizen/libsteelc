//! if_nametoindex/if_indextoname via SIOCGIFINDEX/SIOCGIFNAME on a
//! dummy AF_UNIX datagram socket (musl's approach: these two ioctls are
//! generic device ioctls that work on any socket fd), and
//! if_nameindex/if_freenameindex over the rtnetlink dump.

use crate::netlink::{self, IFA_LABEL, IFLA_IFNAME, RTM_NEWADDR, RTM_NEWLINK};
use crate::{rtnl, AF_INET, AF_UNIX, ENODEV, ENOMEM, ENXIO, IFNAMSIZ};

/// SIOCGIFINDEX: name -> interface index.
const SIOCGIFINDEX: usize = 0x8933;
/// SIOCGIFNAME: interface index -> name.
const SIOCGIFNAME: usize = 0x8910;

/// sizeof(struct ifreq): 16 name bytes + a 24-byte union (the largest
/// member is struct ifmap).
const IFREQ_LEN: usize = 40;
/// ifr_ifindex lives in the union, right after the name.
const IFR_IFINDEX: usize = 16;

const SOCK_DGRAM: i32 = 2;

/// An ifreq-sized, int-aligned ioctl argument.
#[repr(C, align(8))]
struct Ifreq([u8; IFREQ_LEN]);

/// Run `req` against a throwaway AF_UNIX datagram socket. Returns 0 or
/// -errno.
fn ifreq_ioctl(req: usize, ifr: &mut Ifreq) -> i32 {
    let fd = steelc_sys::socket(AF_UNIX, SOCK_DGRAM | steelc_sys::netlink::SOCK_CLOEXEC, 0);
    if fd < 0 {
        return fd as i32;
    }
    // SAFETY: ifr is a valid, aligned ifreq for the duration of the call.
    let r = unsafe { steelc_sys::ioctl(fd as i32, req, ifr.0.as_mut_ptr() as usize) };
    steelc_sys::close(fd);
    r as i32
}

/// if_nametoindex(3) core: the interface index for `name`, or -errno
/// (callers map every failure to the C result 0).
pub fn nametoindex(name: &[u8]) -> Result<u32, i32> {
    let mut ifr = Ifreq([0; IFREQ_LEN]);
    // strncpy semantics: a too-long name is truncated without a NUL;
    // the kernel terminates ifr_name itself (musl does the same).
    let n = name.len().min(IFNAMSIZ);
    ifr.0[..n].copy_from_slice(&name[..n]);
    let r = ifreq_ioctl(SIOCGIFINDEX, &mut ifr);
    if r < 0 {
        return Err(r);
    }
    let idx = i32::from_ne_bytes(
        ifr.0[IFR_IFINDEX..IFR_IFINDEX + 4]
            .try_into()
            .unwrap_or([0; 4]),
    );
    Ok(idx as u32)
}

/// if_indextoname(3) core: writes the (NUL-terminated) name for `index`
/// into `out` and returns its length, or -errno (-ENXIO when the index
/// does not exist, per POSIX; the kernel reports ENODEV).
pub fn indextoname(index: u32, out: &mut [u8; IFNAMSIZ]) -> Result<usize, i32> {
    let mut ifr = Ifreq([0; IFREQ_LEN]);
    ifr.0[IFR_IFINDEX..IFR_IFINDEX + 4].copy_from_slice(&(index as i32).to_ne_bytes());
    let r = ifreq_ioctl(SIOCGIFNAME, &mut ifr);
    if r < 0 {
        return Err(if r == -ENODEV { -ENXIO } else { r });
    }
    out.copy_from_slice(&ifr.0[..IFNAMSIZ]);
    out[IFNAMSIZ - 1] = 0;
    let len = out.iter().position(|&b| b == 0).unwrap_or(IFNAMSIZ - 1);
    Ok(len)
}

/// struct if_nameindex (musl net/if.h layout).
#[repr(C)]
pub struct IfNameindex {
    /// 1-based interface index; 0 terminates the array.
    pub if_index: u32,
    /// Interface name; NULL terminates the array.
    pub if_name: *mut u8,
}

/// One name candidate in the dump: its index and name bytes (without a
/// trailing NUL). RTM_NEWLINK contributes IFLA_IFNAME, RTM_NEWADDR
/// contributes IFA_LABEL (IPv4 alias labels), musl's rule: at most one
/// candidate per message, names longer than IFNAMSIZ skip the message.
fn candidate<'a>(msg: &netlink::NlMsg<'a>) -> Option<(u32, &'a [u8])> {
    let (index, want, at) = match msg.ty {
        RTM_NEWLINK => {
            let (ifi, at) = netlink::ifinfo(msg.payload)?;
            (ifi.index as u32, IFLA_IFNAME, at)
        }
        RTM_NEWADDR => {
            let (ifa, at) = netlink::ifaddr(msg.payload)?;
            (ifa.index, IFA_LABEL, at)
        }
        _ => return None,
    };
    for a in at {
        if a.ty != want {
            continue;
        }
        // Attribute data carries a trailing NUL; drop it.
        let name = match a.data.split_last() {
            Some((0, rest)) => rest,
            _ => a.data,
        };
        if name.is_empty() || name.len() > IFNAMSIZ {
            return None;
        }
        return Some((index, name));
    }
    None
}

/// Size pass for if_nameindex: candidate count and their name bytes
/// (upper bounds; duplicates are dropped by [`nameindex_fill`]).
pub fn nameindex_plan(dump: &[u8]) -> (usize, usize) {
    let mut n = 0usize;
    let mut strbytes = 0usize;
    for msg in netlink::messages(dump) {
        if let Some((_, name)) = candidate(&msg) {
            n += 1;
            strbytes = strbytes.saturating_add(name.len() + 1);
        }
    }
    (n, strbytes)
}

/// Fill pass for if_nameindex: writes the entry array (`ncand`+1 slots)
/// followed by the name strings into `block` and returns the number of
/// (deduplicated) entries. The terminator entry is zero.
///
/// # Safety
/// `block` must point to at least
/// `(ncand+1) * size_of::<IfNameindex>() + strbytes` ZEROED writable
/// bytes, pointer-aligned, where `(ncand, strbytes) = nameindex_plan(dump)`.
pub unsafe fn nameindex_fill(dump: &[u8], block: *mut u8, ncand: usize) -> usize {
    let entries = block.cast::<IfNameindex>();
    let mut nameoff = (ncand + 1) * core::mem::size_of::<IfNameindex>();
    let mut n = 0usize;
    'msgs: for msg in netlink::messages(dump) {
        let Some((index, name)) = candidate(&msg) else {
            continue;
        };
        if n >= ncand {
            break; // defensive: plan counted every candidate
        }
        // Suppress duplicates (musl): same index and name already listed.
        for i in 0..n {
            // SAFETY: entry i was written below; its name is NUL-
            // terminated at the stored pointer inside the block.
            let e = unsafe { &*entries.add(i) };
            if e.if_index == index {
                // SAFETY: e.if_name points at a NUL-terminated copy of a
                // candidate name (<= IFNAMSIZ bytes) inside the block.
                let prev = unsafe { core::slice::from_raw_parts(e.if_name, name.len() + 1) };
                if prev[..name.len()] == *name && prev[name.len()] == 0 {
                    continue 'msgs;
                }
            }
        }
        // SAFETY: the block holds (ncand+1) entries plus the summed name
        // bytes; n < ncand and nameoff advances by exactly name.len()+1
        // per kept candidate, both within the planned sizes.
        unsafe {
            let dst = block.add(nameoff);
            core::ptr::copy_nonoverlapping(name.as_ptr(), dst, name.len());
            *dst.add(name.len()) = 0;
            *entries.add(n) = IfNameindex {
                if_index: index,
                if_name: dst,
            };
        }
        nameoff += name.len() + 1;
        n += 1;
    }
    // The zeroed block already terminates the array ({0, NULL}).
    n
}

/// if_nameindex(3) core: one allocation holding the entry array and the
/// names (musl's layout). Returns the array or -errno.
pub fn nameindex() -> Result<*mut IfNameindex, i32> {
    // musl enumerates links (AF_UNSPEC) plus IPv4 addresses, whose
    // IFA_LABEL attributes name legacy eth0:0-style aliases.
    let dump = rtnl::collect(0, AF_INET as u8)?;
    let (ncand, strbytes) = nameindex_plan(dump.bytes());
    let size = (ncand + 1) * core::mem::size_of::<IfNameindex>() + strbytes;
    let block = steelc_alloc::calloc(1, size);
    if block.is_null() {
        return Err(-ENOMEM);
    }
    // SAFETY: block is zeroed, 16-aligned and sized per nameindex_plan.
    unsafe { nameindex_fill(dump.bytes(), block, ncand) };
    Ok(block.cast())
}

/// if_freenameindex(3): the array and its strings are one allocation.
///
/// # Safety
/// `p` must come from [`nameindex`] (or be NULL), not yet freed.
pub unsafe fn freenameindex(p: *mut IfNameindex) {
    if !p.is_null() {
        steelc_alloc::free(p.cast());
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::netlink::NLMSG_HDRLEN;

    fn mk_msg(ty: u16, payload: &[u8]) -> Vec<u8> {
        let len = NLMSG_HDRLEN + payload.len();
        let mut b = Vec::new();
        b.extend_from_slice(&(len as u32).to_ne_bytes());
        b.extend_from_slice(&ty.to_ne_bytes());
        b.extend_from_slice(&[0; 2]);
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

    fn link_named(index: i32, name: &[u8]) -> Vec<u8> {
        let mut p = vec![0u8; 16];
        p[4..8].copy_from_slice(&index.to_ne_bytes());
        p.extend_from_slice(&mk_attr(IFLA_IFNAME, name));
        mk_msg(RTM_NEWLINK, &p)
    }

    fn addr_labeled(index: u32, label: &[u8]) -> Vec<u8> {
        let mut p = vec![2u8, 24, 0, 0, 0, 0, 0, 0];
        p[4..8].copy_from_slice(&index.to_ne_bytes());
        p.extend_from_slice(&mk_attr(IFA_LABEL, label));
        mk_msg(RTM_NEWADDR, &p)
    }

    fn run(dump: &[u8]) -> Vec<(u32, Vec<u8>)> {
        let (ncand, strbytes) = nameindex_plan(dump);
        let size = (ncand + 1) * core::mem::size_of::<IfNameindex>() + strbytes;
        let mut block = vec![0u64; size / 8 + 1];
        // SAFETY: zeroed, 8-aligned, sized per nameindex_plan.
        let n = unsafe { nameindex_fill(dump, block.as_mut_ptr().cast(), ncand) };
        let entries = block.as_ptr().cast::<IfNameindex>();
        let mut out = Vec::new();
        for i in 0..n {
            // SAFETY: entry i was written by nameindex_fill.
            let e = unsafe { &*entries.add(i) };
            let mut name = Vec::new();
            let mut p = e.if_name;
            // SAFETY: names are NUL-terminated inside the block.
            unsafe {
                while *p != 0 {
                    name.push(*p);
                    p = p.add(1);
                }
            }
            out.push((e.if_index, name));
        }
        out
    }

    #[test]
    fn dedupe_and_labels() {
        let mut dump = link_named(1, b"lo\0");
        dump.extend_from_slice(&link_named(2, b"eth0\0"));
        dump.extend_from_slice(&addr_labeled(1, b"lo\0")); // duplicate
        dump.extend_from_slice(&addr_labeled(2, b"eth0:0\0")); // alias
        let got = run(&dump);
        assert_eq!(
            got,
            vec![
                (1, b"lo".to_vec()),
                (2, b"eth0".to_vec()),
                (2, b"eth0:0".to_vec()),
            ]
        );
    }

    #[test]
    fn long_names_skip_and_truncation_safe() {
        let mut dump = link_named(1, b"name-that-is-too-long\0");
        dump.extend_from_slice(&link_named(2, b"ok\0"));
        assert_eq!(run(&dump), vec![(2, b"ok".to_vec())]);
        for cut in 0..dump.len() {
            let _ = run(&dump[..cut]);
        }
    }

    #[test]
    fn ifreq_layout() {
        assert_eq!(core::mem::size_of::<Ifreq>(), 40);
        assert_eq!(core::mem::size_of::<IfNameindex>(), 16);
        assert_eq!(core::mem::offset_of!(IfNameindex, if_name), 8);
    }
}
