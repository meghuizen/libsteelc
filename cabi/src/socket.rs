//! Socket ABI: pure syscall delegation (sockaddr/msghdr structures
//! pass through untouched; their layouts are kernel == musl on all
//! three targets). Modern socket options (MPTCP, TCP Fast Open,
//! MSG_ZEROCOPY, BIG TCP) work by construction: nothing is filtered.

use crate::errno::err;
use core::ffi::c_int;

#[inline]
fn ret(r: isize) -> c_int {
    if r < 0 {
        steelc_rt::errno::set(-(r as i32));
        -1
    } else {
        r as c_int
    }
}

#[inline]
fn ret_sz(r: isize) -> isize {
    if r < 0 {
        steelc_rt::errno::set(-(r as i32));
        -1
    } else {
        r
    }
}

/// connect(2).
///
/// # Safety
/// `addr` valid for `len`.
#[no_mangle]
pub unsafe extern "C" fn steelc_connect(fd: c_int, addr: *const u8, len: u32) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::connect(fd, addr, len as usize) })
}

/// accept(2).
///
/// # Safety
/// `addr`/`alen` NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn steelc_accept(fd: c_int, addr: *mut u8, alen: *mut u32) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::accept4(fd, addr, alen, 0) })
}

/// accept4(2).
///
/// # Safety
/// As accept.
#[no_mangle]
pub unsafe extern "C" fn steelc_accept4(
    fd: c_int,
    addr: *mut u8,
    alen: *mut u32,
    flags: c_int,
) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::accept4(fd, addr, alen, flags) })
}

/// recv(2) == recvfrom with NULL address.
///
/// # Safety
/// `buf` valid for `len`.
#[no_mangle]
pub unsafe extern "C" fn steelc_recv(fd: c_int, buf: *mut u8, len: usize, flags: c_int) -> isize {
    // SAFETY: caller contract.
    unsafe {
        steelc_recvfrom(
            fd,
            buf,
            len,
            flags,
            core::ptr::null_mut(),
            core::ptr::null_mut(),
        )
    }
}

/// recvfrom(2).
///
/// # Safety
/// `buf` valid for `len`; `addr`/`alen` NULL or valid.
#[no_mangle]
pub unsafe extern "C" fn steelc_recvfrom(
    fd: c_int,
    buf: *mut u8,
    len: usize,
    flags: c_int,
    addr: *mut u8,
    alen: *mut u32,
) -> isize {
    // SAFETY: caller contract.
    ret_sz(unsafe { steelc_sys::recvfrom(fd, buf, len, flags, addr, alen) })
}

/// send(2) == sendto with NULL address.
///
/// # Safety
/// `buf` valid for `len`.
#[no_mangle]
pub unsafe extern "C" fn steelc_send(fd: c_int, buf: *const u8, len: usize, flags: c_int) -> isize {
    // SAFETY: caller contract.
    unsafe { crate::posix::steelc_sendto(fd, buf, len, flags, core::ptr::null(), 0) }
}

/// sendmsg(2).
///
/// # Safety
/// `msg` a valid msghdr.
#[no_mangle]
pub unsafe extern "C" fn steelc_sendmsg(fd: c_int, msg: *const u8, flags: c_int) -> isize {
    // SAFETY: caller contract.
    ret_sz(unsafe { steelc_sys::sendmsg(fd, msg, flags) })
}

/// recvmsg(2).
///
/// # Safety
/// `msg` a valid msghdr.
#[no_mangle]
pub unsafe extern "C" fn steelc_recvmsg(fd: c_int, msg: *mut u8, flags: c_int) -> isize {
    // SAFETY: caller contract.
    ret_sz(unsafe { steelc_sys::recvmsg(fd, msg, flags) })
}

/// sendmmsg(2).
///
/// # Safety
/// `msgs` valid for `n` mmsghdr entries.
#[no_mangle]
pub unsafe extern "C" fn steelc_sendmmsg(fd: c_int, msgs: *mut u8, n: u32, flags: c_int) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::sendmmsg(fd, msgs, n, flags) })
}

/// recvmmsg(2).
///
/// # Safety
/// `msgs` valid for `n`; `timeout` NULL or a timespec.
#[no_mangle]
pub unsafe extern "C" fn steelc_recvmmsg(
    fd: c_int,
    msgs: *mut u8,
    n: u32,
    flags: c_int,
    timeout: *mut u8,
) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::recvmmsg(fd, msgs, n, flags, timeout) })
}

/// setsockopt(2).
///
/// # Safety
/// `val` valid for `len`.
#[no_mangle]
pub unsafe extern "C" fn steelc_setsockopt(
    fd: c_int,
    level: c_int,
    opt: c_int,
    val: *const u8,
    len: u32,
) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::setsockopt(fd, level, opt, val, len) })
}

/// getsockopt(2).
///
/// # Safety
/// `val`/`len` valid (len in/out).
#[no_mangle]
pub unsafe extern "C" fn steelc_getsockopt(
    fd: c_int,
    level: c_int,
    opt: c_int,
    val: *mut u8,
    len: *mut u32,
) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::getsockopt(fd, level, opt, val, len) })
}

/// shutdown(2).
#[no_mangle]
pub extern "C" fn steelc_shutdown(fd: c_int, how: c_int) -> c_int {
    ret(steelc_sys::shutdown(fd, how))
}

/// getsockname(2).
///
/// # Safety
/// `addr`/`alen` valid.
#[no_mangle]
pub unsafe extern "C" fn steelc_getsockname(fd: c_int, addr: *mut u8, alen: *mut u32) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::getsockname(fd, addr, alen) })
}

/// getpeername(2).
///
/// # Safety
/// `addr`/`alen` valid.
#[no_mangle]
pub unsafe extern "C" fn steelc_getpeername(fd: c_int, addr: *mut u8, alen: *mut u32) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::getpeername(fd, addr, alen) })
}

/// socketpair(2).
///
/// # Safety
/// `fds` valid for two ints.
#[no_mangle]
pub unsafe extern "C" fn steelc_socketpair(
    domain: c_int,
    ty: c_int,
    proto: c_int,
    fds: *mut c_int,
) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::socketpair(domain, ty, proto, fds) })
}

/// sockatmark(3): ioctl SIOCATMARK.
#[no_mangle]
pub extern "C" fn steelc_sockatmark(fd: c_int) -> c_int {
    const SIOCATMARK: usize = 0x8905;
    let mut v: c_int = 0;
    // SAFETY: kernel writes one int.
    let r = unsafe { steelc_sys::ioctl(fd, SIOCATMARK, (&mut v as *mut c_int) as usize) };
    if r < 0 {
        steelc_rt::errno::set(-(r as i32));
        return -1;
    }
    v
}

/// htons(3)/ntohs/htonl/ntohl: real symbols, as in musl.
#[no_mangle]
pub extern "C" fn steelc_htons(v: u16) -> u16 {
    v.to_be()
}
/// ntohs(3).
#[no_mangle]
pub extern "C" fn steelc_ntohs(v: u16) -> u16 {
    u16::from_be(v)
}
/// htonl(3).
#[no_mangle]
pub extern "C" fn steelc_htonl(v: u32) -> u32 {
    v.to_be()
}
/// ntohl(3).
#[no_mangle]
pub extern "C" fn steelc_ntohl(v: u32) -> u32 {
    u32::from_be(v)
}

/// inet_pton(3).
///
/// # Safety
/// `src` NUL-terminated; `dst` sized for the family (4 or 16 bytes).
#[no_mangle]
pub unsafe extern "C" fn steelc_inet_pton(af: c_int, src: *const u8, dst: *mut u8) -> c_int {
    const AF_INET: c_int = 2;
    const AF_INET6: c_int = 10;
    if src.is_null() || dst.is_null() {
        steelc_rt::errno::set(err::EINVAL);
        return -1;
    }
    // SAFETY: caller contract.
    let len = unsafe { crate::string::steelc_strlen(src) };
    // SAFETY: len bytes exist.
    let s = unsafe { core::slice::from_raw_parts(src, len) };
    match af {
        AF_INET => match steelc_cstd::inet::pton4(s) {
            Some(a) => {
                // SAFETY: dst has 4 bytes per contract.
                unsafe { core::ptr::copy_nonoverlapping(a.as_ptr(), dst, 4) };
                1
            }
            None => 0,
        },
        AF_INET6 => match steelc_cstd::inet::pton6(s) {
            Some(a) => {
                // SAFETY: dst has 16 bytes per contract.
                unsafe { core::ptr::copy_nonoverlapping(a.as_ptr(), dst, 16) };
                1
            }
            None => 0,
        },
        _ => {
            steelc_rt::errno::set(97); // EAFNOSUPPORT
            -1
        }
    }
}

/// inet_ntop(3).
///
/// # Safety
/// `src` sized for the family; `dst` valid for `size`.
#[no_mangle]
pub unsafe extern "C" fn steelc_inet_ntop(
    af: c_int,
    src: *const u8,
    dst: *mut u8,
    size: u32,
) -> *const u8 {
    const AF_INET: c_int = 2;
    const AF_INET6: c_int = 10;
    let mut tmp = [0u8; 46];
    let n = match af {
        AF_INET => {
            // SAFETY: 4 bytes per contract.
            let a: [u8; 4] = unsafe { *src.cast::<[u8; 4]>() };
            steelc_cstd::inet::ntop4(&a, &mut tmp)
        }
        AF_INET6 => {
            // SAFETY: 16 bytes per contract.
            let a: [u8; 16] = unsafe { *src.cast::<[u8; 16]>() };
            steelc_cstd::inet::ntop6(&a, &mut tmp)
        }
        _ => {
            steelc_rt::errno::set(97); // EAFNOSUPPORT
            return core::ptr::null();
        }
    };
    match n {
        Some(n) if (n as u32) < size => {
            // SAFETY: n+1 <= size per check.
            unsafe {
                core::ptr::copy_nonoverlapping(tmp.as_ptr(), dst, n);
                *dst.add(n) = 0;
            }
            dst
        }
        _ => {
            steelc_rt::errno::set(28); // ENOSPC
            core::ptr::null()
        }
    }
}

/// inet_aton(3).
///
/// # Safety
/// `src` NUL-terminated; `dst` a struct in_addr (4 bytes).
#[no_mangle]
pub unsafe extern "C" fn steelc_inet_aton(src: *const u8, dst: *mut u32) -> c_int {
    // SAFETY: caller contract.
    let len = unsafe { crate::string::steelc_strlen(src) };
    // SAFETY: len bytes exist.
    let s = unsafe { core::slice::from_raw_parts(src, len) };
    match steelc_cstd::inet::aton(s) {
        Some(a) => {
            // SAFETY: dst valid per contract.
            unsafe { *dst = a };
            1
        }
        None => 0,
    }
}

/// inet_addr(3): aton or INADDR_NONE.
///
/// # Safety
/// `src` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_inet_addr(src: *const u8) -> u32 {
    let mut a: u32 = 0;
    // SAFETY: caller contract.
    if unsafe { steelc_inet_aton(src, &mut a) } == 1 {
        a
    } else {
        u32::MAX
    }
}

/// inet_ntoa(3): static buffer, as in musl.
///
/// # Safety
/// Result is static storage (not thread-safe, per C).
#[no_mangle]
pub unsafe extern "C" fn steelc_inet_ntoa(addr: u32) -> *mut u8 {
    static mut BUF: [u8; 16] = [0; 16];
    let a = addr.to_ne_bytes();
    let mut tmp = [0u8; 16];
    let n = steelc_cstd::inet::ntop4(&[a[0], a[1], a[2], a[3]], &mut tmp).unwrap_or(0);
    // SAFETY: single static, C contract accepts the race; n < 16.
    unsafe {
        let b = core::ptr::addr_of_mut!(BUF).cast::<u8>();
        core::ptr::copy_nonoverlapping(tmp.as_ptr(), b, n);
        *b.add(n) = 0;
        b
    }
}

/// inet_network(3): aton semantics, host order result.
///
/// # Safety
/// `src` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_inet_network(src: *const u8) -> u32 {
    // SAFETY: caller contract.
    u32::from_be(unsafe { steelc_inet_addr(src) })
}

/// inet_makeaddr(3).
#[no_mangle]
pub extern "C" fn steelc_inet_makeaddr(net: u32, host: u32) -> u32 {
    let v = if net < 256 {
        net << 24 | host
    } else if net < 65536 {
        net << 16 | host
    } else {
        net << 8 | host
    };
    v.to_be()
}

/// inet_lnaof(3).
#[no_mangle]
pub extern "C" fn steelc_inet_lnaof(addr: u32) -> u32 {
    let v = u32::from_be(addr);
    if v >> 31 == 0 {
        v & 0xff_ffff
    } else if v >> 30 == 2 {
        v & 0xffff
    } else {
        v & 0xff
    }
}

/// inet_netof(3).
#[no_mangle]
pub extern "C" fn steelc_inet_netof(addr: u32) -> u32 {
    let v = u32::from_be(addr);
    if v >> 31 == 0 {
        v >> 24
    } else if v >> 30 == 2 {
        v >> 16
    } else {
        v >> 8
    }
}
