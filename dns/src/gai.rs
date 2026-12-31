//! getaddrinfo/freeaddrinfo and the hostent fill logic: the C-ABI data
//! structures (musl layouts) and the single-allocation addrinfo chain.
//!
//! Memory model (musl's): one calloc covers the whole result — an
//! array of `AiBuf` (addrinfo + sockaddr storage + slot/ref bookkeeping)
//! followed by the canonical name. freeaddrinfo() walks the remaining
//! chain, finds the block start via the slot index and frees the block
//! exactly once when the reference count drops to zero, so partial
//! frees of the chain work exactly as in musl.

use crate::lookup::{lookup_name, lookup_serv};
use crate::{ai, eai, Address, Opts, Service, AF_INET, AF_INET6, AF_UNSPEC};
use crate::{MAXADDRS, MAXSERVS, SOCK_DGRAM};
use core::sync::atomic::{AtomicI32, Ordering};

/// struct addrinfo (musl netdb.h layout).
#[repr(C)]
pub struct Addrinfo {
    /// AI_* flags.
    pub ai_flags: i32,
    /// AF_*.
    pub ai_family: i32,
    /// SOCK_*.
    pub ai_socktype: i32,
    /// IPPROTO_*.
    pub ai_protocol: i32,
    /// Size of ai_addr.
    pub ai_addrlen: u32,
    /// The socket address.
    pub ai_addr: *mut u8,
    /// Canonical name (first node only, when known).
    pub ai_canonname: *mut u8,
    /// Next entry.
    pub ai_next: *mut Addrinfo,
}

/// One result slot: addrinfo + its sockaddr + free bookkeeping.
/// `refcnt` lives in slot 0 and counts not-yet-freed nodes.
#[repr(C)]
struct AiBuf {
    ai: Addrinfo,
    /// sockaddr_in (16) or sockaddr_in6 (28).
    sa: [u8; 28],
    slot: u16,
    _pad: u16,
    refcnt: i32,
}

const SIZEOF_SOCKADDR_IN: u32 = 16;
const SIZEOF_SOCKADDR_IN6: u32 = 28;

/// All flag bits getaddrinfo accepts (musl's mask).
const FLAG_MASK: i32 = ai::PASSIVE
    | ai::CANONNAME
    | ai::NUMERICHOST
    | ai::V4MAPPED
    | ai::ALL
    | ai::ADDRCONFIG
    | ai::NUMERICSERV;

/// AI_ADDRCONFIG probe (musl's definition: a family is configured when
/// a datagram socket can be created for it AND the loopback address is
/// routable). Narrows `family`; returns Err(eai) on hard failure, and
/// Ok(true) in `no_family` position when the requested family is down.
fn addrconfig(family: &mut i32) -> Result<bool, i32> {
    const SOCK_CLOEXEC: i32 = 0x80000;
    let mut no_family = false;
    let tf = [AF_INET, AF_INET6];
    for i in 0..2 {
        if *family == tf[1 - i] {
            continue;
        }
        let mut sa = [0u8; 28];
        sa[2..4].copy_from_slice(&65535u16.to_be_bytes());
        let salen: usize = if tf[i] == AF_INET {
            sa[0] = AF_INET as u8;
            sa[4..8].copy_from_slice(&[127, 0, 0, 1]);
            16
        } else {
            sa[0] = AF_INET6 as u8;
            sa[23] = 1; // ::1
            28
        };
        let s = steelc_sys::socket(tf[i], SOCK_DGRAM | SOCK_CLOEXEC, crate::IPPROTO_UDP);
        let err = if s >= 0 {
            // SAFETY: sa holds a valid sockaddr of salen bytes.
            let r = unsafe { steelc_sys::connect(s as i32, sa.as_ptr(), salen) };
            steelc_sys::close(s);
            if r == 0 {
                continue;
            }
            r
        } else {
            s
        };
        match -err {
            99 | 97 | 113 | 100 | 101 => {} // EADDRNOTAVAIL/EAFNOSUPPORT/EHOSTUNREACH/ENETDOWN/ENETUNREACH
            _ => return Err(err as i32),
        }
        if *family == tf[i] {
            no_family = true;
        }
        *family = tf[1 - i];
    }
    Ok(no_family)
}

/// The getaddrinfo core. `host`/`serv` are the C strings as slices;
/// the result chain is written to `*res`. Returns 0 or a negative EAI
/// code; for EAI_SYSTEM the negative errno is in the second tuple slot.
///
/// # Safety
/// `res` must be a valid out-pointer.
pub unsafe fn getaddrinfo(
    host: Option<&[u8]>,
    serv: Option<&[u8]>,
    hint: Option<&Addrinfo>,
    res: *mut *mut Addrinfo,
    opts: &Opts,
) -> (i32, i32) {
    if host.is_none() && serv.is_none() {
        return (eai::NONAME, 0);
    }
    let (mut family, flags, proto, socktype) = match hint {
        Some(h) => (h.ai_family, h.ai_flags, h.ai_protocol, h.ai_socktype),
        None => (AF_UNSPEC, 0, 0, 0),
    };
    if flags & FLAG_MASK != flags {
        return (eai::BADFLAGS, 0);
    }
    match family {
        AF_INET | AF_INET6 | AF_UNSPEC => {}
        _ => return (eai::FAMILY, 0),
    }

    let mut no_family = false;
    if flags & ai::ADDRCONFIG != 0 {
        match addrconfig(&mut family) {
            Ok(nf) => no_family = nf,
            Err(e) => return (eai::SYSTEM, e),
        }
    }

    let mut ports = [Service::default(); MAXSERVS];
    let nservs = lookup_serv(&mut ports, serv, proto, socktype, flags);
    if nservs < 0 {
        return (nservs, 0);
    }
    let nservs = nservs as usize;

    let mut addrs = [Address::default(); MAXADDRS];
    let mut canon = [0u8; 256];
    let naddrs = lookup_name(&mut addrs, &mut canon, host, family, flags, opts);
    if naddrs < 0 {
        return (naddrs, 0);
    }
    let naddrs = naddrs as usize;
    if no_family {
        return (eai::NODATA, 0);
    }

    let nais = nservs * naddrs;
    let canon_len = canon.iter().position(|&b| b == 0).unwrap_or(0);
    let out = steelc_alloc::calloc(1, nais * core::mem::size_of::<AiBuf>() + canon_len + 1);
    if out.is_null() {
        return (eai::MEMORY, 0);
    }
    let bufs = out.cast::<AiBuf>();
    let outcanon = if canon_len > 0 {
        // SAFETY: the allocation holds canon_len+1 bytes past the bufs.
        unsafe {
            let p = out.add(nais * core::mem::size_of::<AiBuf>());
            core::ptr::copy_nonoverlapping(canon.as_ptr(), p, canon_len + 1);
            p
        }
    } else {
        core::ptr::null_mut()
    };

    let mut k = 0usize;
    for a in addrs.iter().take(naddrs) {
        for s in ports.iter().take(nservs) {
            // SAFETY: k < nais slots exist in the allocation.
            let b = unsafe { &mut *bufs.add(k) };
            b.slot = k as u16;
            b.ai = Addrinfo {
                ai_flags: 0,
                ai_family: a.family,
                ai_socktype: i32::from(s.socktype),
                ai_protocol: i32::from(s.proto),
                ai_addrlen: if a.family == AF_INET {
                    SIZEOF_SOCKADDR_IN
                } else {
                    SIZEOF_SOCKADDR_IN6
                },
                ai_addr: b.sa.as_mut_ptr(),
                ai_canonname: outcanon,
                ai_next: core::ptr::null_mut(),
            };
            if a.family == AF_INET {
                b.sa[0] = AF_INET as u8;
                b.sa[1] = 0;
                b.sa[2..4].copy_from_slice(&s.port.to_be_bytes());
                b.sa[4..8].copy_from_slice(&a.addr[..4]);
            } else {
                b.sa[0] = AF_INET6 as u8;
                b.sa[1] = 0;
                b.sa[2..4].copy_from_slice(&s.port.to_be_bytes());
                b.sa[8..24].copy_from_slice(&a.addr);
                b.sa[24..28].copy_from_slice(&a.scopeid.to_ne_bytes());
            }
            if k > 0 {
                // SAFETY: slot k-1 was initialized in the previous turn.
                unsafe { (*bufs.add(k - 1)).ai.ai_next = &mut b.ai };
            }
            k += 1;
        }
    }
    // SAFETY: nais >= 1 here (naddrs and nservs are >= 1).
    unsafe {
        (*bufs).refcnt = nais as i32;
        *res = &mut (*bufs).ai;
    }
    (0, 0)
}

/// freeaddrinfo (musl's slot/ref model: the chain may be freed in
/// pieces; the block goes away when the last piece is freed).
///
/// # Safety
/// `p` must be a node of a chain produced by [`getaddrinfo`].
pub unsafe fn freeaddrinfo(p: *mut Addrinfo) {
    if p.is_null() {
        return;
    }
    // Count the remaining chain from p.
    let mut cnt = 1i32;
    // SAFETY: caller contract; the chain is NULL-terminated.
    let mut last = p;
    // SAFETY: nodes come from our allocation.
    while !unsafe { (*last).ai_next }.is_null() {
        // SAFETY: just checked non-null.
        last = unsafe { (*last).ai_next };
        cnt += 1;
    }
    // SAFETY: every Addrinfo given out is the first field of an AiBuf.
    let b = p.cast::<AiBuf>();
    // SAFETY: slot says how many AiBufs precede this one in the block.
    let base = unsafe { b.sub(usize::from((*b).slot)) };
    // SAFETY: refcnt lives in slot 0 for the lifetime of the block;
    // concurrent partial frees synchronize on this atomic.
    let refcnt = unsafe { AtomicI32::from_ptr(core::ptr::addr_of_mut!((*base).refcnt)) };
    if refcnt.fetch_sub(cnt, Ordering::AcqRel) - cnt == 0 {
        steelc_alloc::free(base.cast());
    }
}

/// gai_strerror message (NUL-terminated; musl's strings).
pub fn gai_strerror_bytes(ecode: i32) -> &'static [u8] {
    match ecode {
        -1 => b"Invalid flags\0",
        -2 => b"Name does not resolve\0",
        -3 => b"Try again\0",
        -4 => b"Non-recoverable error\0",
        -5 => b"Name has no usable address\0",
        -6 => b"Unrecognized address family or invalid length\0",
        -7 => b"Unrecognized socket type\0",
        -8 => b"Unrecognized service\0",
        -10 => b"Out of memory\0",
        -11 => b"System error\0",
        -12 => b"Overflow\0",
        _ => b"Unknown error\0",
    }
}

/// hstrerror message (NUL-terminated; musl's strings).
pub fn hstrerror_bytes(ecode: i32) -> &'static [u8] {
    match ecode {
        1 => b"Host not found\0",
        2 => b"Try again\0",
        3 => b"Non-recoverable error\0",
        4 => b"Address not available\0",
        _ => b"Unknown error\0",
    }
}

/// struct hostent (musl netdb.h layout).
#[repr(C)]
pub struct Hostent {
    /// Official name.
    pub h_name: *mut u8,
    /// Alias list (NULL terminated).
    pub h_aliases: *mut *mut u8,
    /// AF_INET or AF_INET6.
    pub h_addrtype: i32,
    /// 4 or 16.
    pub h_length: i32,
    /// Address list (NULL terminated).
    pub h_addr_list: *mut *mut u8,
}

/// gethostbyaddr_r core (musl's layout: addr_list + aliases arrays,
/// the address copy, then the name via reverse lookup). Returns
/// (errno-style result, h_errno); `*res` set on success.
///
/// # Safety
/// `h` and `res` valid; `buf` valid for `buflen` bytes; `a` holds `l`
/// address bytes.
#[allow(clippy::too_many_arguments)] // the C API's own parameter list
pub unsafe fn gethostbyaddr_fill(
    a: *const u8,
    l: u32,
    af: i32,
    h: *mut Hostent,
    buf: *mut u8,
    mut buflen: usize,
    res: *mut *mut Hostent,
    opts: &Opts,
) -> (i32, i32) {
    const EINVAL: i32 = 22;
    const ERANGE: i32 = 34;
    const EAGAIN_E: i32 = 11;
    const EBADMSG: i32 = 74;
    // SAFETY: res valid per contract.
    unsafe { *res = core::ptr::null_mut() };
    let l = l as usize;
    let mut sa = [0u8; 28];
    let sl: usize = match (af, l) {
        (AF_INET, 4) => {
            sa[0] = AF_INET as u8;
            // SAFETY: a holds l=4 bytes per contract.
            unsafe { core::ptr::copy_nonoverlapping(a, sa[4..].as_mut_ptr(), 4) };
            16
        }
        (AF_INET6, 16) => {
            sa[0] = AF_INET6 as u8;
            // SAFETY: a holds l=16 bytes per contract.
            unsafe { core::ptr::copy_nonoverlapping(a, sa[8..].as_mut_ptr(), 16) };
            28
        }
        _ => return (EINVAL, crate::herr::NO_RECOVERY),
    };
    let ptr_sz = core::mem::size_of::<*mut u8>();
    let align = buf.align_offset(ptr_sz);
    if buflen < align + 4 * ptr_sz + l + 1 {
        return (ERANGE, 0);
    }
    // SAFETY: (whole block) bounded by the buflen check above; the
    // name buffer gets everything that remains.
    unsafe {
        let mut p = buf.add(align);
        buflen -= align + 4 * ptr_sz + l;
        (*h).h_addr_list = p.cast();
        p = p.add(2 * ptr_sz);
        (*h).h_aliases = p.cast();
        p = p.add(2 * ptr_sz);
        *(*h).h_addr_list = p;
        core::ptr::copy_nonoverlapping(a, p, l);
        p = p.add(l);
        *(*h).h_addr_list.add(1) = core::ptr::null_mut();
        *(*h).h_aliases = p;
        *(*h).h_aliases.add(1) = core::ptr::null_mut();
        let name = core::slice::from_raw_parts_mut(p, buflen);
        match crate::nameinfo::getnameinfo(&sa[..sl], Some(name), None, 0, opts) {
            0 => {}
            eai::AGAIN => return (EAGAIN_E, crate::herr::TRY_AGAIN),
            eai::OVERFLOW => return (ERANGE, 0),
            eai::SYSTEM => return (EBADMSG, crate::herr::NO_RECOVERY),
            _ => return (EBADMSG, crate::herr::NO_RECOVERY),
        }
        (*h).h_addrtype = af;
        (*h).h_length = l as i32;
        (*h).h_name = *(*h).h_aliases;
        *res = h;
    }
    (0, 0)
}

/// gethostbyname2_r core (musl's exact buffer layout). Returns
/// (errno-style result, h_errno value); `*res` set on success.
///
/// # Safety
/// `h` and `res` valid; `buf` valid for `buflen` bytes.
pub unsafe fn gethostbyname2_fill(
    name: &[u8],
    af: i32,
    h: *mut Hostent,
    buf: *mut u8,
    buflen: usize,
    res: *mut *mut Hostent,
    opts: &Opts,
) -> (i32, i32) {
    const ERANGE: i32 = 34;
    const EAGAIN_E: i32 = 11;
    const EBADMSG: i32 = 74;
    // SAFETY: res is valid per contract.
    unsafe { *res = core::ptr::null_mut() };
    let mut addrs = [Address::default(); MAXADDRS];
    let mut canon = [0u8; 256];
    let cnt = lookup_name(&mut addrs, &mut canon, Some(name), af, ai::CANONNAME, opts);
    if cnt < 0 {
        return match cnt {
            eai::NONAME => (0, crate::herr::HOST_NOT_FOUND),
            eai::NODATA => (0, crate::herr::NO_DATA),
            eai::AGAIN => (EAGAIN_E, crate::herr::TRY_AGAIN),
            _ => (EBADMSG, crate::herr::NO_RECOVERY),
        };
    }
    let cnt = cnt as usize;
    let ptr_sz = core::mem::size_of::<*mut u8>();
    let align = buf.align_offset(ptr_sz);
    let canon_len = canon.iter().position(|&b| b == 0).unwrap_or(0);
    let h_length: usize = if af == AF_INET6 { 16 } else { 4 };
    let need =
        4 * ptr_sz + (cnt + 1) * (ptr_sz + h_length) + name.len() + 1 + canon_len + 1 + align;
    if need > buflen {
        return (ERANGE, 0);
    }
    // SAFETY: (whole block) we verified `need <= buflen`; every write
    // below stays inside buf[align..need), mirroring musl's layout:
    // aliases array (3 ptrs), addr_list (cnt+1 ptrs), the addresses,
    // then canon and name strings.
    unsafe {
        let mut p = buf.add(align);
        (*h).h_addrtype = af;
        (*h).h_length = h_length as i32;
        (*h).h_aliases = p.cast();
        p = p.add(3 * ptr_sz);
        (*h).h_addr_list = p.cast();
        p = p.add((cnt + 1) * ptr_sz);
        for (i, a) in addrs.iter().take(cnt).enumerate() {
            *(*h).h_addr_list.add(i) = p;
            core::ptr::copy_nonoverlapping(a.addr.as_ptr(), p, h_length);
            p = p.add(h_length);
        }
        *(*h).h_addr_list.add(cnt) = core::ptr::null_mut();
        (*h).h_name = p;
        *(*h).h_aliases = p;
        core::ptr::copy_nonoverlapping(canon.as_ptr(), p, canon_len);
        *p.add(canon_len) = 0;
        p = p.add(canon_len + 1);
        if canon[..canon_len] != *name {
            *(*h).h_aliases.add(1) = p;
            core::ptr::copy_nonoverlapping(name.as_ptr(), p, name.len());
            *p.add(name.len()) = 0;
        } else {
            *(*h).h_aliases.add(1) = core::ptr::null_mut();
        }
        *(*h).h_aliases.add(2) = core::ptr::null_mut();
        *res = h;
    }
    (0, 0)
}
