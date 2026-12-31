//! netdb ABI: getaddrinfo/getnameinfo/hostent/servent/res_* exports.
//! Pure delegation to steelc-dns; the only "logic" here is C-string
//! plumbing, the environment-driven resolver options (steelc
//! extensions, see SECURITY.md "DNS resolver") and the static-storage
//! wrappers the legacy API requires.

use core::ffi::{c_char, c_int};
use steelc_dns::gai::{Addrinfo, Hostent};
use steelc_dns::{eai, gai, herr, lookup, nameinfo, query, wire, Opts, Service, MAXSERVS};

/// NUL-terminated C string -> byte slice (without the NUL).
///
/// # Safety
/// `p` NUL-terminated when non-null.
unsafe fn cstr<'a>(p: *const c_char) -> Option<&'a [u8]> {
    if p.is_null() {
        return None;
    }
    // SAFETY: caller contract.
    let len = unsafe { crate::string::steelc_strlen(p.cast()) };
    // SAFETY: len bytes exist before the NUL.
    Some(unsafe { core::slice::from_raw_parts(p.cast::<u8>(), len) })
}

/// One environment variable as bytes (valid until the env mutates;
/// only used within a single call).
fn env(name: &'static core::ffi::CStr) -> Option<&'static [u8]> {
    // SAFETY: name is NUL-terminated; getenv returns a C string.
    unsafe { cstr(crate::stdlib::steelc_getenv(name.as_ptr())) }
}

/// Resolver options from the steelc environment extensions:
/// STEELC_RESOLV_CONF (path override), STEELC_DNS_PORT (server port),
/// STEELC_DNS_CACHE=0 (disable cache), STEELC_DNS_0X20=0 (disable
/// strict case verification). Documented in SECURITY.md.
fn opts() -> Opts<'static> {
    let mut o = Opts {
        resolv_conf: env(c"STEELC_RESOLV_CONF").filter(|p| !p.is_empty()),
        ..Opts::default()
    };
    if let Some(p) = env(c"STEELC_DNS_PORT") {
        let mut v = 0u32;
        let mut ok = !p.is_empty() && p.len() <= 5;
        for &b in p {
            if !b.is_ascii_digit() {
                ok = false;
                break;
            }
            v = v * 10 + u32::from(b - b'0');
        }
        if ok && (1..=65535).contains(&v) {
            o.port = v as u16;
        }
    }
    if env(c"STEELC_DNS_CACHE") == Some(b"0") {
        o.cache = false;
    }
    if env(c"STEELC_DNS_0X20") == Some(b"0") {
        o.dns0x20 = false;
    }
    o
}

/// getaddrinfo(3).
///
/// # Safety
/// `node`/`service` NUL-terminated or NULL; `hints` NULL or valid;
/// `res` a valid out-pointer.
#[no_mangle]
pub unsafe extern "C" fn steelc_getaddrinfo(
    node: *const c_char,
    service: *const c_char,
    hints: *const Addrinfo,
    res: *mut *mut Addrinfo,
) -> c_int {
    // SAFETY: caller contract.
    let host = unsafe { cstr(node) };
    // SAFETY: caller contract.
    let serv = unsafe { cstr(service) };
    // SAFETY: hints NULL or valid per contract.
    let hint = unsafe { hints.as_ref() };
    // SAFETY: res valid per contract.
    let (e, errno) = unsafe { gai::getaddrinfo(host, serv, hint, res, &opts()) };
    if e == eai::SYSTEM && errno < 0 {
        steelc_rt::errno::set(-errno);
    }
    e
}

/// freeaddrinfo(3).
///
/// # Safety
/// `p` from getaddrinfo (or NULL).
#[no_mangle]
pub unsafe extern "C" fn steelc_freeaddrinfo(p: *mut Addrinfo) {
    // SAFETY: caller contract.
    unsafe { gai::freeaddrinfo(p) }
}

/// getnameinfo(3).
///
/// # Safety
/// `sa` valid for `sl` bytes; `node`/`serv` NULL or valid for their
/// stated lengths.
#[no_mangle]
pub unsafe extern "C" fn steelc_getnameinfo(
    sa: *const u8,
    sl: u32,
    node: *mut c_char,
    nodelen: u32,
    serv: *mut c_char,
    servlen: u32,
    flags: c_int,
) -> c_int {
    if sa.is_null() {
        return eai::FAMILY;
    }
    // SAFETY: sa valid for sl bytes per contract.
    let sab = unsafe { core::slice::from_raw_parts(sa, sl as usize) };
    // SAFETY: node valid for nodelen when non-null.
    let n = if node.is_null() || nodelen == 0 {
        None
    } else {
        Some(unsafe { core::slice::from_raw_parts_mut(node.cast::<u8>(), nodelen as usize) })
    };
    // SAFETY: serv valid for servlen when non-null.
    let s = if serv.is_null() || servlen == 0 {
        None
    } else {
        Some(unsafe { core::slice::from_raw_parts_mut(serv.cast::<u8>(), servlen as usize) })
    };
    nameinfo::getnameinfo(sab, n, s, flags, &opts())
}

/// gai_strerror(3).
#[no_mangle]
pub extern "C" fn steelc_gai_strerror(ecode: c_int) -> *const c_char {
    gai::gai_strerror_bytes(ecode).as_ptr().cast()
}

// ---------------------------------------------------------------- h_errno

/// The h_errno storage. Process-global for now (musl keeps a per-thread
/// copy in the TCB; TODO phase N4: move into the steelc TCB). In the
/// take-charge build this is the REAL `h_errno` data symbol (musl
/// exports it; a data symbol cannot be asm-aliased across objects).
#[cfg(feature = "take-charge")]
#[no_mangle]
#[allow(non_upper_case_globals)]
pub static mut h_errno: c_int = 0;
#[cfg(not(feature = "take-charge"))]
static mut H_ERRNO: c_int = 0;

fn h_errno_ptr() -> *mut c_int {
    #[cfg(feature = "take-charge")]
    {
        core::ptr::addr_of_mut!(h_errno)
    }
    #[cfg(not(feature = "take-charge"))]
    {
        core::ptr::addr_of_mut!(H_ERRNO)
    }
}

/// __h_errno_location.
///
/// # Safety
/// Always safe; unsafe extern for ABI uniformity.
#[no_mangle]
pub unsafe extern "C" fn steelc___h_errno_location() -> *mut c_int {
    h_errno_ptr()
}

fn set_h_errno(v: c_int) {
    // SAFETY: single word store; the C contract of h_errno accepts the
    // (process-global) race exactly as other legacy netdb state.
    unsafe { *h_errno_ptr() = v };
}

/// hstrerror(3).
#[no_mangle]
pub extern "C" fn steelc_hstrerror(ecode: c_int) -> *const c_char {
    gai::hstrerror_bytes(ecode).as_ptr().cast()
}

/// herror(3): "<msg>: <hstrerror(h_errno)>\n" to stderr.
///
/// # Safety
/// `msg` NUL-terminated or NULL.
#[no_mangle]
pub unsafe extern "C" fn steelc_herror(msg: *const c_char) {
    // SAFETY: caller contract.
    let m = unsafe { cstr(msg) }.unwrap_or(b"");
    // SAFETY: reading our own static.
    let err = gai::hstrerror_bytes(unsafe { *h_errno_ptr() });
    let err = &err[..err.len() - 1];
    let mut buf = [0u8; 640];
    let mut o = 0;
    for part in [m, if m.is_empty() { b"" } else { b": " }, err, b"\n"] {
        let n = part.len().min(buf.len() - o);
        buf[o..o + n].copy_from_slice(&part[..n]);
        o += n;
    }
    steelc_sys::write(2, &buf[..o]);
}

// ----------------------------------------------------------- hostent API

/// gethostbyname2_r(3).
///
/// # Safety
/// C contract: `name` NUL-terminated, `buf` valid for `buflen`,
/// `h`/`res`/`err` valid.
#[no_mangle]
pub unsafe extern "C" fn steelc_gethostbyname2_r(
    name: *const c_char,
    af: c_int,
    h: *mut Hostent,
    buf: *mut c_char,
    buflen: usize,
    res: *mut *mut Hostent,
    err: *mut c_int,
) -> c_int {
    // SAFETY: caller contract.
    let Some(n) = (unsafe { cstr(name) }) else {
        // SAFETY: err valid per contract.
        unsafe { *err = herr::HOST_NOT_FOUND };
        return 0;
    };
    // SAFETY: caller contract.
    let (r, he) = unsafe { gai::gethostbyname2_fill(n, af, h, buf.cast(), buflen, res, &opts()) };
    if he != 0 {
        // SAFETY: err valid per contract.
        unsafe { *err = he };
    }
    r
}

/// gethostbyname_r(3): AF_INET fixed.
///
/// # Safety
/// As gethostbyname2_r.
#[no_mangle]
pub unsafe extern "C" fn steelc_gethostbyname_r(
    name: *const c_char,
    h: *mut Hostent,
    buf: *mut c_char,
    buflen: usize,
    res: *mut *mut Hostent,
    err: *mut c_int,
) -> c_int {
    // SAFETY: caller contract.
    unsafe { steelc_gethostbyname2_r(name, steelc_dns::AF_INET, h, buf, buflen, res, err) }
}

/// gethostbyaddr_r(3).
///
/// # Safety
/// C contract: `a` holds `l` bytes; buffers valid.
#[no_mangle]
pub unsafe extern "C" fn steelc_gethostbyaddr_r(
    a: *const u8,
    l: u32,
    af: c_int,
    h: *mut Hostent,
    buf: *mut c_char,
    buflen: usize,
    res: *mut *mut Hostent,
    err: *mut c_int,
) -> c_int {
    // SAFETY: caller contract.
    let (r, he) = unsafe { gai::gethostbyaddr_fill(a, l, af, h, buf.cast(), buflen, res, &opts()) };
    if he != 0 {
        // SAFETY: err valid per contract.
        unsafe { *err = he };
    }
    r
}

/// Static result storage for gethostbyname/gethostbyname2/gethostbyaddr
/// (not thread-safe, per the C contract of these legacy interfaces).
/// 4 KiB covers the worst case (48 addresses + names) by construction.
struct HostStatic {
    h: Hostent,
    buf: [u8; 4096],
}
static mut HOST_STATIC: HostStatic = HostStatic {
    h: Hostent {
        h_name: core::ptr::null_mut(),
        h_aliases: core::ptr::null_mut(),
        h_addrtype: 0,
        h_length: 0,
        h_addr_list: core::ptr::null_mut(),
    },
    buf: [0; 4096],
};

/// gethostbyname2(3): static storage.
///
/// # Safety
/// `name` NUL-terminated; result is static storage.
#[no_mangle]
pub unsafe extern "C" fn steelc_gethostbyname2(name: *const c_char, af: c_int) -> *mut Hostent {
    let mut res: *mut Hostent = core::ptr::null_mut();
    let he: c_int;
    let st = core::ptr::addr_of_mut!(HOST_STATIC);
    // SAFETY: name per contract; the static buffers live forever and
    // the single-threaded contract of gethostbyname applies.
    let r = unsafe {
        let Some(n) = cstr(name) else {
            set_h_errno(herr::HOST_NOT_FOUND);
            return core::ptr::null_mut();
        };
        let (r, he2) = gai::gethostbyname2_fill(
            n,
            af,
            core::ptr::addr_of_mut!((*st).h),
            (*st).buf.as_mut_ptr(),
            4096,
            &mut res,
            &opts(),
        );
        he = he2;
        r
    };
    if he != 0 {
        set_h_errno(he);
    }
    if r != 0 {
        set_h_errno(herr::NO_RECOVERY);
        return core::ptr::null_mut();
    }
    res
}

/// gethostbyname(3).
///
/// # Safety
/// As gethostbyname2.
#[no_mangle]
pub unsafe extern "C" fn steelc_gethostbyname(name: *const c_char) -> *mut Hostent {
    // SAFETY: caller contract.
    unsafe { steelc_gethostbyname2(name, steelc_dns::AF_INET) }
}

/// gethostbyaddr(3): static storage.
///
/// # Safety
/// `a` holds `l` bytes; result is static storage.
#[no_mangle]
pub unsafe extern "C" fn steelc_gethostbyaddr(a: *const u8, l: u32, af: c_int) -> *mut Hostent {
    let mut res: *mut Hostent = core::ptr::null_mut();
    let st = core::ptr::addr_of_mut!(HOST_STATIC);
    // SAFETY: caller contract; static storage as above.
    let (r, he) = unsafe {
        gai::gethostbyaddr_fill(
            a,
            l,
            af,
            core::ptr::addr_of_mut!((*st).h),
            (*st).buf.as_mut_ptr(),
            4096,
            &mut res,
            &opts(),
        )
    };
    if he != 0 {
        set_h_errno(he);
    }
    if r != 0 {
        if he == 0 {
            set_h_errno(herr::NO_RECOVERY);
        }
        return core::ptr::null_mut();
    }
    res
}

// ----------------------------------------------------------- servent API

/// musl struct servent.
#[repr(C)]
pub struct Servent {
    s_name: *mut c_char,
    s_aliases: *mut *mut c_char,
    /// Port in NETWORK byte order (historic API quirk).
    s_port: c_int,
    s_proto: *mut c_char,
}

const ENOENT: c_int = 2;
const EINVAL: c_int = 22;
const ERANGE: c_int = 34;

/// getservbyname_r(3) (musl's shape over __lookup_serv).
///
/// # Safety
/// C contract: strings NUL-terminated; `buf` valid for `buflen`;
/// `se`/`res` valid.
#[no_mangle]
pub unsafe extern "C" fn steelc_getservbyname_r(
    name: *const c_char,
    prots: *const c_char,
    se: *mut Servent,
    buf: *mut c_char,
    buflen: usize,
    res: *mut *mut Servent,
) -> c_int {
    // SAFETY: res valid per contract.
    unsafe { *res = core::ptr::null_mut() };
    // SAFETY: caller contract.
    let Some(n) = (unsafe { cstr(name) }) else {
        return ENOENT;
    };
    // A numeric port string is not a service record (musl).
    if !n.is_empty() && n.iter().all(|b| b.is_ascii_digit()) {
        return ENOENT;
    }
    // SAFETY: caller contract.
    let proto = match unsafe { cstr(prots) } {
        None => 0,
        Some(b"tcp") => steelc_dns::IPPROTO_TCP,
        Some(b"udp") => steelc_dns::IPPROTO_UDP,
        Some(_) => return EINVAL,
    };
    let align = buf.align_offset(core::mem::size_of::<*mut c_char>());
    if buflen < 2 * core::mem::size_of::<*mut c_char>() + align {
        return ERANGE;
    }
    let mut servs = [Service::default(); MAXSERVS];
    let cnt = lookup::lookup_serv(&mut servs, Some(n), proto, 0, 0);
    if cnt < 0 {
        return ENOENT;
    }
    // SAFETY: aliases array fits per the buflen check; se valid.
    unsafe {
        let aliases = buf.add(align).cast::<*mut c_char>();
        *aliases = name as *mut c_char;
        *aliases.add(1) = core::ptr::null_mut();
        (*se).s_name = name as *mut c_char;
        (*se).s_aliases = aliases;
        // htons(port), widened to int (the historic servent contract).
        (*se).s_port = i32::from(servs[0].port.to_be());
        (*se).s_proto = if i32::from(servs[0].proto) == steelc_dns::IPPROTO_TCP {
            c"tcp".as_ptr() as *mut c_char
        } else {
            c"udp".as_ptr() as *mut c_char
        };
        *res = se;
    }
    0
}

/// getservbyname(3): static storage.
///
/// # Safety
/// As getservbyname_r; result static.
#[no_mangle]
pub unsafe extern "C" fn steelc_getservbyname(
    name: *const c_char,
    prots: *const c_char,
) -> *mut Servent {
    static mut SE: Servent = Servent {
        s_name: core::ptr::null_mut(),
        s_aliases: core::ptr::null_mut(),
        s_port: 0,
        s_proto: core::ptr::null_mut(),
    };
    static mut BUF: [usize; 2] = [0; 2];
    let mut res: *mut Servent = core::ptr::null_mut();
    // SAFETY: static storage, single-threaded C contract.
    let r = unsafe {
        steelc_getservbyname_r(
            name,
            prots,
            core::ptr::addr_of_mut!(SE),
            core::ptr::addr_of_mut!(BUF).cast(),
            2 * core::mem::size_of::<usize>(),
            &mut res,
        )
    };
    if r != 0 {
        return core::ptr::null_mut();
    }
    res
}

/// getservbyport_r(3) (musl's shape over getnameinfo).
///
/// # Safety
/// C contract as getservbyname_r. `port` is network byte order.
#[no_mangle]
pub unsafe extern "C" fn steelc_getservbyport_r(
    port: c_int,
    prots: *const c_char,
    se: *mut Servent,
    buf: *mut c_char,
    buflen: usize,
    res: *mut *mut Servent,
) -> c_int {
    // SAFETY: caller contract (recursion mirrors musl).
    if prots.is_null() {
        let r = unsafe { steelc_getservbyport_r(port, c"tcp".as_ptr(), se, buf, buflen, res) };
        if r != 0 {
            // SAFETY: caller contract.
            return unsafe { steelc_getservbyport_r(port, c"udp".as_ptr(), se, buf, buflen, res) };
        }
        return r;
    }
    // SAFETY: res valid per contract.
    unsafe { *res = core::ptr::null_mut() };
    // SAFETY: caller contract.
    let p = unsafe { cstr(prots) }.unwrap_or(b"");
    if p != b"tcp" && p != b"udp" {
        return EINVAL;
    }
    let ptr_sz = core::mem::size_of::<*mut c_char>();
    let align = buf.align_offset(ptr_sz);
    if buflen <= align + 3 * ptr_sz {
        return ERANGE;
    }
    // sockaddr_in with the caller's (network-order) port.
    let mut sa = [0u8; 16];
    sa[0] = steelc_dns::AF_INET as u8;
    sa[2] = (port & 0xff) as u8;
    sa[3] = ((port >> 8) & 0xff) as u8;
    let host_port = u16::from(sa[2]) << 8 | u16::from(sa[3]);
    let flags = if p == b"udp" {
        steelc_dns::ni::DGRAM
    } else {
        0
    };
    // SAFETY: layout bounded by the buflen check; name area follows.
    unsafe {
        let aliases = buf.add(align).cast::<*mut c_char>();
        let namebuf = buf.add(align + 2 * ptr_sz).cast::<u8>();
        let namelen = buflen - align - 2 * ptr_sz;
        let name = core::slice::from_raw_parts_mut(namebuf, namelen);
        match nameinfo::getnameinfo(&sa, None, Some(name), flags, &opts()) {
            0 => {}
            eai::OVERFLOW => return ERANGE,
            _ => return ENOENT,
        }
        // A numeric result means "no record" (musl).
        let got = cstr(namebuf.cast()).unwrap_or(b"");
        if !got.is_empty() && got.iter().all(|b| b.is_ascii_digit()) {
            let mut v = 0u32;
            for &b in got.iter().take(6) {
                v = v * 10 + u32::from(b - b'0');
            }
            if v == u32::from(host_port) {
                return ENOENT;
            }
        }
        *aliases = namebuf.cast();
        *aliases.add(1) = core::ptr::null_mut();
        (*se).s_name = namebuf.cast();
        (*se).s_aliases = aliases;
        (*se).s_port = port;
        (*se).s_proto = prots as *mut c_char;
        *res = se;
    }
    0
}

/// getservbyport(3): static storage.
///
/// # Safety
/// As getservbyport_r; result static.
#[no_mangle]
pub unsafe extern "C" fn steelc_getservbyport(port: c_int, prots: *const c_char) -> *mut Servent {
    static mut SE: Servent = Servent {
        s_name: core::ptr::null_mut(),
        s_aliases: core::ptr::null_mut(),
        s_port: 0,
        s_proto: core::ptr::null_mut(),
    };
    static mut BUF: [u8; 64] = [0; 64];
    let mut res: *mut Servent = core::ptr::null_mut();
    // SAFETY: static storage, single-threaded C contract.
    let r = unsafe {
        steelc_getservbyport_r(
            port,
            prots,
            core::ptr::addr_of_mut!(SE),
            core::ptr::addr_of_mut!(BUF).cast(),
            64,
            &mut res,
        )
    };
    if r != 0 {
        return core::ptr::null_mut();
    }
    res
}

// -------------------------------------------------------------- res_* API

/// res_init(3): configuration is (re)read per query; nothing to do
/// (musl behavior).
#[no_mangle]
pub extern "C" fn steelc_res_init() -> c_int {
    0
}

/// res_mkquery(3). `data`/`newrr` are ignored, as in musl; the query id
/// comes from getrandom (musl uses the clock — hardened here).
///
/// # Safety
/// `dname` NUL-terminated; `buf` valid for `buflen`.
#[no_mangle]
pub unsafe extern "C" fn steelc_res_mkquery(
    op: c_int,
    dname: *const c_char,
    class: c_int,
    ty: c_int,
    _data: *const u8,
    _datalen: c_int,
    _newrr: *const u8,
    buf: *mut u8,
    buflen: c_int,
) -> c_int {
    // SAFETY: caller contract.
    let Some(name) = (unsafe { cstr(dname) }) else {
        return -1;
    };
    if buflen < 0 {
        return -1;
    }
    let mut tmp = [0u8; wire::MAX_QUERY];
    let qid = query::random_u64() as u16;
    let Some(n) = wire::mkquery_compat(&mut tmp, op, name, class, ty, qid) else {
        return -1;
    };
    if n > buflen as usize {
        return -1;
    }
    // SAFETY: buf valid for buflen >= n.
    unsafe { core::ptr::copy_nonoverlapping(tmp.as_ptr(), buf, n) };
    n as c_int
}

/// res_send(3): send a pre-formatted query, return the FULL answer
/// length (greater than `anslen` signals truncation) or -1.
///
/// # Safety
/// `msg` valid for `msglen`; `answer` valid for `anslen`.
#[no_mangle]
pub unsafe extern "C" fn steelc_res_send(
    msg: *const u8,
    msglen: c_int,
    answer: *mut u8,
    anslen: c_int,
) -> c_int {
    if msg.is_null() || answer.is_null() || msglen < 12 || anslen < 0 {
        return -1;
    }
    // SAFETY: caller contract.
    let m = unsafe { core::slice::from_raw_parts(msg, msglen as usize) };
    // SAFETY: caller contract.
    let out = unsafe { core::slice::from_raw_parts_mut(answer, anslen as usize) };
    query::res_send(m, out, &opts())
}

/// res_query(3) (res_search is an alias, as in musl: the search-domain
/// handling lives in getaddrinfo; direct res_query is always literal).
///
/// # Safety
/// `name` NUL-terminated; `dest` valid for `len`.
#[no_mangle]
pub unsafe extern "C" fn steelc_res_query(
    name: *const c_char,
    class: c_int,
    ty: c_int,
    dest: *mut u8,
    len: c_int,
) -> c_int {
    let mut q = [0u8; wire::MAX_QUERY];
    // SAFETY: caller contract.
    let Some(n) = (unsafe { cstr(name) }) else {
        set_h_errno(herr::NO_RECOVERY);
        return -1;
    };
    let qid = query::random_u64() as u16;
    let Some(ql) = wire::mkquery_compat(&mut q, 0, n, class, ty, qid) else {
        set_h_errno(herr::NO_RECOVERY);
        return -1;
    };
    if dest.is_null() || len < 0 {
        set_h_errno(herr::NO_RECOVERY);
        return -1;
    }
    // SAFETY: caller contract.
    let out = unsafe { core::slice::from_raw_parts_mut(dest, len as usize) };
    let r = query::res_send(&q[..ql], out, &opts());
    if r < 12 {
        set_h_errno(herr::TRY_AGAIN);
        return -1;
    }
    let seen = (r as usize).min(out.len());
    if seen >= 4 && out[3] & 15 == 3 {
        set_h_errno(herr::HOST_NOT_FOUND);
        return -1;
    }
    if seen >= 8 && out[3] & 15 == 0 && out[6] == 0 && out[7] == 0 {
        set_h_errno(herr::NO_DATA);
        return -1;
    }
    r
}

/// dn_expand(3).
///
/// # Safety
/// `base`/`end` delimit a valid buffer containing `src`; `dest` valid
/// for `space` bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_dn_expand(
    base: *const u8,
    end: *const u8,
    src: *const u8,
    dest: *mut c_char,
    space: c_int,
) -> c_int {
    if base.is_null() || end < base || src < base || src >= end || space <= 0 || dest.is_null() {
        return -1;
    }
    let len = end as usize - base as usize;
    // SAFETY: caller contract: base..end is readable.
    let msg = unsafe { core::slice::from_raw_parts(base, len) };
    let off = src as usize - base as usize;
    // SAFETY: dest valid for space bytes.
    let out = unsafe { core::slice::from_raw_parts_mut(dest.cast::<u8>(), space as usize) };
    wire::dn_expand(msg, off, out)
}
