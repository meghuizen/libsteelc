//! Name and service lookup: musl's __lookup_name/__lookup_serv model
//! (null, numeric, /etc/hosts, DNS with search domains, RFC 6724
//! destination sorting), extended with the nsswitch.conf `hosts:`
//! order, the in-process cache and the hardened transport in `query`.
//!
//! Record limits: the wire parser has NO record-count limit (musl's
//! historic 63-record rejection is a known limitation that Alpine
//! patches out); an answer is bounded only by the packet itself. The
//! getaddrinfo layer keeps at most [`MAXADDRS`] (48) addresses — the
//! caller-buffer bound musl also uses — and the cache stores at most
//! `cache::CACHE_ADDRS` (8) per entry (larger answers work, uncached).

use crate::cache;
use crate::config::{self, HostsSource, ResolvConf};
use crate::query;
use crate::wire;
use crate::{ai, eai, Address, Opts, Service, AF_INET, AF_INET6, AF_UNSPEC};
use crate::{IPPROTO_TCP, IPPROTO_UDP, MAXADDRS, MAXSERVS, SOCK_DGRAM, SOCK_STREAM};

/// Valid hostname for canonical-name purposes: 1..=254 bytes of UTF-8,
/// ASCII limited to alnum / '.' / '-' / '_' (musl rejects '_'; we
/// accept it — underscore labels are common in practice; documented
/// deviation).
pub fn is_valid_hostname(host: &[u8]) -> bool {
    if host.is_empty() || host.len() > 254 || core::str::from_utf8(host).is_err() {
        return false;
    }
    host.iter()
        .all(|&b| b >= 0x80 || b == b'.' || b == b'-' || b == b'_' || b.is_ascii_alphanumeric())
}

fn parse_scopeid(s: &[u8]) -> Option<u32> {
    if s.is_empty() || !s[0].is_ascii_digit() {
        return None;
    }
    let mut v: u64 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + u64::from(b - b'0');
        if v > u64::from(u32::MAX) {
            return None;
        }
    }
    Some(v as u32)
}

/// Parse `name` as an IP literal (musl __lookup_ipliteral): returns 1
/// and fills `out` on success, 0 when not numeric, EAI_NODATA when the
/// literal belongs to the wrong family. IPv6 accepts a `%scope` suffix:
/// numeric scope ids directly; otherwise — for link-local addresses
/// only (musl's rule) — the suffix is an interface name resolved via
/// if_nametoindex (steelc-net).
pub fn ip_literal(name: &[u8], family: i32, out: &mut Address) -> i32 {
    if let Some(a4) = steelc_cstd::inet::aton(name) {
        if family == AF_INET6 {
            return eai::NODATA;
        }
        let mut b = [0u8; 16];
        b[..4].copy_from_slice(&a4.to_ne_bytes());
        *out = Address {
            family: AF_INET,
            scopeid: 0,
            addr: b,
            sortkey: 0,
        };
        return 1;
    }
    let (host, scope) = match name.iter().position(|&b| b == b'%') {
        Some(i) => (&name[..i], Some(&name[i + 1..])),
        None => (name, None),
    };
    let Some(a6) = steelc_cstd::inet::pton6(host) else {
        return 0;
    };
    if family == AF_INET {
        return eai::NODATA;
    }
    let scopeid = match scope {
        None => 0,
        Some(s) => match parse_scopeid(s) {
            Some(v) => v,
            None => {
                // Interface-name scope: meaningful only for link-local
                // (fe80::/10) and multicast link-local (ffx2::) — musl.
                let linklocal =
                    (a6[0] == 0xfe && a6[1] & 0xc0 == 0x80) || (a6[0] == 0xff && a6[1] & 0x0f == 2);
                if !linklocal {
                    return eai::NONAME;
                }
                match steelc_net::ifindex::nametoindex(s) {
                    Ok(id) if id != 0 => id,
                    _ => return eai::NONAME,
                }
            }
        },
    };
    *out = Address {
        family: AF_INET6,
        scopeid,
        addr: a6,
        sortkey: 0,
    };
    1
}

/// NULL hostname handling (bind/connect defaults), musl name_from_null.
fn name_from_null(buf: &mut [Address], name: Option<&[u8]>, family: i32, flags: i32) -> usize {
    if name.is_some() {
        return 0;
    }
    let mut cnt = 0;
    let passive = flags & ai::PASSIVE != 0;
    if family != AF_INET6 {
        let mut a = Address {
            family: AF_INET,
            ..Default::default()
        };
        if !passive {
            a.addr[..4].copy_from_slice(&[127, 0, 0, 1]);
        }
        buf[cnt] = a;
        cnt += 1;
    }
    if family != AF_INET {
        let mut a = Address {
            family: AF_INET6,
            ..Default::default()
        };
        if !passive {
            a.addr[15] = 1;
        }
        buf[cnt] = a;
        cnt += 1;
    }
    cnt
}

/// /etc/hosts lookup over an in-memory buffer (pure; the file path
/// streams through the same per-line logic). Returns the count, 0 for
/// no match, or a negative EAI code.
pub fn name_from_hosts_buf(
    data: &[u8],
    name: &[u8],
    family: i32,
    buf: &mut [Address],
    canon: &mut [u8; 256],
) -> i32 {
    let mut st = HostsScan::default();
    config::for_each_line(data, |line| st.visit(line, name, family, buf, canon));
    st.result()
}

#[derive(Default)]
struct HostsScan {
    cnt: usize,
    badfam: i32,
    have_canon: bool,
}

impl HostsScan {
    fn visit(
        &mut self,
        line: &[u8],
        name: &[u8],
        family: i32,
        buf: &mut [Address],
        canon: &mut [u8; 256],
    ) -> bool {
        if self.cnt >= buf.len().min(MAXADDRS) {
            return false;
        }
        let Some(hl) = config::hosts_line(line) else {
            return true;
        };
        if !hl.matches(name) {
            return true;
        }
        let mut a = Address::default();
        match ip_literal(hl.ip, family, &mut a) {
            1 => {
                buf[self.cnt] = a;
                self.cnt += 1;
            }
            0 => return true,
            _ => {
                self.badfam = eai::NODATA;
                return true;
            }
        }
        if !self.have_canon {
            if let Some(first) = hl.names().next() {
                if is_valid_hostname(first) {
                    canon[..first.len()].copy_from_slice(first);
                    canon[first.len()] = 0;
                    self.have_canon = true;
                }
            }
        }
        true
    }

    fn result(&self) -> i32 {
        if self.cnt > 0 {
            self.cnt as i32
        } else {
            self.badfam
        }
    }
}

fn name_from_hosts(name: &[u8], family: i32, buf: &mut [Address], canon: &mut [u8; 256]) -> i32 {
    let fd = config::open_path(b"/etc/hosts");
    if fd < 0 {
        return 0;
    }
    let mut st = HostsScan::default();
    config::for_each_fd_line(fd, |line| st.visit(line, name, family, buf, canon));
    steelc_sys::close(fd);
    st.result()
}

/// Lowercase `name` into a fixed buffer for cache keys.
fn lower<'a>(name: &[u8], out: &'a mut [u8; 256]) -> &'a [u8] {
    let n = name.len().min(254);
    for (o, &b) in out.iter_mut().zip(&name[..n]) {
        *o = b.to_ascii_lowercase();
    }
    &out[..n]
}

struct DnsAnswer {
    addrs: [Address; MAXADDRS],
    cnt: usize,
    min_ttl: u32,
    canon: [u8; 256],
    canon_len: usize,
}

impl DnsAnswer {
    fn new() -> Self {
        DnsAnswer {
            addrs: [Address::default(); MAXADDRS],
            cnt: 0,
            min_ttl: u32::MAX,
            canon: [0; 256],
            canon_len: 0,
        }
    }
}

/// Parse one validated DNS response: collect the addresses of `qtype`
/// (A or AAAA, at most [`MAXADDRS`]), follow CNAMEs for the canonical
/// name, track the minimum TTL. The walk itself has no record limit.
fn parse_dns_answer(msg: &[u8], qtype: u16, out: &mut DnsAnswer) {
    wire::for_each_answer(msg, |rr| {
        if rr.class != wire::CLASS_IN {
            return true;
        }
        if rr.rtype == wire::RR_CNAME {
            let mut tmp = [0u8; 256];
            if let Some((l, _)) = wire::expand_name(msg, rr.rdata_pos, &mut tmp) {
                if is_valid_hostname(&tmp[..l]) {
                    out.canon[..l].copy_from_slice(&tmp[..l]);
                    out.canon[l] = 0;
                    out.canon_len = l;
                    out.min_ttl = out.min_ttl.min(rr.ttl);
                }
            }
            return true;
        }
        if rr.rtype != qtype || out.cnt >= MAXADDRS {
            return true;
        }
        let family = match (qtype, rr.rdata.len()) {
            (wire::RR_A, 4) => AF_INET,
            (wire::RR_AAAA, 16) => AF_INET6,
            _ => return true,
        };
        let mut a = Address {
            family,
            ..Default::default()
        };
        a.addr[..rr.rdata.len()].copy_from_slice(rr.rdata);
        out.addrs[out.cnt] = a;
        out.cnt += 1;
        out.min_ttl = out.min_ttl.min(rr.ttl);
        true
    });
}

/// One-name DNS lookup (both families when AF_UNSPEC), musl
/// name_from_dns + cache + hardened encoding. Returns count, 0 for
/// NXDOMAIN (search continues), or negative EAI.
fn name_from_dns(
    buf: &mut [Address],
    canon: &mut [u8; 256],
    name: &[u8],
    family: i32,
    conf: &ResolvConf,
    opts: &Opts,
) -> i32 {
    let mut qtypes = [0u16; 2];
    let mut nq = 0;
    if family != AF_INET6 {
        qtypes[nq] = wire::RR_A;
        nq += 1;
    }
    if family != AF_INET {
        qtypes[nq] = wire::RR_AAAA;
        nq += 1;
    }
    let mut keybuf = [0u8; 256];
    let key = lower(name, &mut keybuf);
    let now = cache::now_ms();

    // Cache pass.
    let mut cached: [Option<cache::CachedAnswer>; 2] = [None, None];
    if opts.cache {
        for i in 0..nq {
            cached[i] = cache::get(key, qtypes[i], now);
        }
    }

    // Network pass for the misses.
    let mut miss = [0usize; 2];
    let mut n = 0;
    for (i, c) in cached.iter().enumerate().take(nq) {
        if c.is_none() {
            miss[n] = i;
            n += 1;
        }
    }
    let mut qbufs = [[0u8; wire::MAX_QUERY]; 2];
    let mut qlens = [0usize; 2];
    // EDNS0 caps UDP answers at 1232 bytes; stack margin on top. TCP
    // answers beyond this allocate their exact size in the slot.
    let mut ab0 = [0u8; 2048];
    let mut ab1 = [0u8; 2048];
    let mut slots = [
        query::AnswerSlot::new(&mut ab0),
        query::AnswerSlot::new(&mut ab1),
    ];
    if n > 0 {
        for s in 0..n {
            let spec = wire::QuerySpec {
                name,
                qtype: qtypes[miss[s]],
                qid: query::random_u64() as u16,
                case_bits: if opts.dns0x20 {
                    Some(query::random_u64())
                } else {
                    None
                },
                cookie: Some(query::client_cookie()),
            };
            let Some(l) = wire::encode_query(&mut qbufs[s], &spec) else {
                return 0; // unencodable name: treated as non-resolving
            };
            qlens[s] = l;
        }
        // Parallel queries need distinct ids (musl does the same).
        if n == 2 && qbufs[0][..2] == qbufs[1][..2] {
            qbufs[1][1] = qbufs[1][1].wrapping_add(1);
        }
        let queries: [&[u8]; 2] = [&qbufs[0][..qlens[0]], &qbufs[1][..qlens[1]]];
        if query::msend(
            &queries[..n],
            &mut slots[..n],
            conf,
            opts.port,
            opts.dns0x20,
        )
        .is_err()
        {
            return eai::SYSTEM;
        }
        // Validation pass (musl's rcode handling).
        for (s, slot) in slots.iter().enumerate().take(n) {
            let b = slot.bytes();
            if b.len() < 4 || (b[3] & 15) == 2 {
                return eai::AGAIN;
            }
            match b[3] & 15 {
                0 => {}
                3 => {
                    if opts.cache {
                        cache::put(key, qtypes[miss[s]], &[], &[], cache::NEG_NXDOMAIN, 0, now);
                    }
                    return 0;
                }
                _ => return eai::FAIL,
            }
        }
    }
    // A cached NXDOMAIN short-circuits the same way.
    for c in cached.iter().take(nq).flatten() {
        if c.neg == cache::NEG_NXDOMAIN {
            return 0;
        }
    }

    // Collect addresses, v6 first (musl parses AAAA before A).
    let mut total = 0usize;
    for i in (0..nq).rev() {
        match &cached[i] {
            Some(c) => {
                for a in &c.addrs[..c.cnt] {
                    if total < buf.len() {
                        buf[total] = *a;
                        total += 1;
                    }
                }
                if c.canon_len > 0 {
                    canon[..c.canon_len].copy_from_slice(&c.canon[..c.canon_len]);
                    canon[c.canon_len] = 0;
                }
            }
            None => {
                let s = (0..n).find(|&s| miss[s] == i).unwrap_or(0);
                let mut ans = DnsAnswer::new();
                parse_dns_answer(slots[s].bytes(), qtypes[i], &mut ans);
                for a in &ans.addrs[..ans.cnt] {
                    if total < buf.len() {
                        buf[total] = *a;
                        total += 1;
                    }
                }
                if ans.canon_len > 0 {
                    canon[..=ans.canon_len].copy_from_slice(&ans.canon[..=ans.canon_len]);
                }
                if opts.cache {
                    let (neg, ttl) = if ans.cnt == 0 {
                        (cache::NEG_NODATA, 0)
                    } else {
                        (cache::NEG_NONE, ans.min_ttl)
                    };
                    cache::put(
                        key,
                        qtypes[i],
                        &ans.addrs[..ans.cnt.min(cache::CACHE_ADDRS)],
                        &ans.canon[..ans.canon_len],
                        neg,
                        ttl,
                        now,
                    );
                }
            }
        }
    }
    if total > 0 {
        total as i32
    } else {
        eai::NODATA
    }
}

/// DNS lookup with search-domain handling (musl name_from_dns_search).
fn name_from_dns_search(
    buf: &mut [Address],
    canon: &mut [u8; 256],
    name: &[u8],
    family: i32,
    opts: &Opts,
) -> i32 {
    let conf = config::load_resolv_conf(opts.resolv_conf);

    let mut l = name.len();
    let dots = name.iter().filter(|&&b| b == b'.').count();
    // >= ndots dots or a trailing dot suppresses the search list.
    let use_search = dots < conf.ndots as usize && !name.ends_with(b".");
    if name.ends_with(b".") {
        l -= 1;
    }
    if l == 0 || name[..l].ends_with(b".") || l >= 255 {
        return eai::NONAME;
    }
    let name = &name[..l];

    // canon doubles as the workspace for name + "." + search domain
    // (and provides the default canonical name), as in musl.
    canon[..l].copy_from_slice(name);
    canon[l] = b'.';

    if use_search {
        let search = conf.search;
        let send = search.iter().position(|&b| b == 0).unwrap_or(search.len());
        for dom in config::tokens(&search[..send]) {
            if l + 1 + dom.len() < 255 {
                canon[l + 1..l + 1 + dom.len()].copy_from_slice(dom);
                canon[l + 1 + dom.len()] = 0;
                let mut fqdn = [0u8; 256];
                let flen = l + 1 + dom.len();
                fqdn[..flen].copy_from_slice(&canon[..flen]);
                let cnt = name_from_dns(buf, canon, &fqdn[..flen], family, &conf, opts);
                if cnt != 0 {
                    return cnt;
                }
            }
        }
    }

    canon[l] = 0;
    let mut plain = [0u8; 256];
    plain[..l].copy_from_slice(name);
    name_from_dns(buf, canon, &plain[..l], family, &conf, opts)
}

/// RFC 6724 policy table (musl's subset: deprecated ranges omitted).
/// Returns (precedence, label).
pub fn policy_of(a: &[u8; 16]) -> (u8, u8) {
    const T: &[(&[u8], usize, u8, u8, u8)] = &[
        (
            &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            15,
            0xff,
            50,
            0,
        ),
        (&[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff], 11, 0xff, 35, 4),
        (&[0x20, 0x02], 1, 0xff, 30, 2),
        (&[0x20, 0x01], 3, 0xff, 5, 5),
        (&[0xfc], 0, 0xfe, 3, 13),
        (&[], 0, 0, 40, 1),
    ];
    for &(prefix, len, mask, prec, label) in T {
        // Prefixes are zero-padded to 16 bytes (musl's table encoding):
        // the first `len` bytes must match exactly, then byte `len`
        // under the mask.
        let pb = |i: usize| if i < prefix.len() { prefix[i] } else { 0 };
        if (0..len).any(|i| a[i] != pb(i)) {
            continue;
        }
        if a[len] & mask != pb(len) {
            continue;
        }
        return (prec, label);
    }
    (40, 1)
}

/// RFC 6724 scope of an address (v4 passed as v4-mapped v6 bytes).
pub fn scope_of(a: &[u8; 16]) -> u8 {
    if a[0] == 0xff {
        return a[1] & 15; // multicast scope field
    }
    if a[0] == 0xfe && a[1] & 0xc0 == 0x80 {
        return 2; // link-local
    }
    if a == &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1] {
        return 2; // loopback (treated as link-local, RFC 6724 3.4)
    }
    if a[0] == 0xfe && a[1] & 0xc0 == 0xc0 {
        return 5; // site-local
    }
    14 // global
}

/// Common prefix length of two v6 addresses, in bits.
pub fn prefix_match(s: &[u8; 16], d: &[u8; 16]) -> u8 {
    let mut i = 0u8;
    while i < 128 {
        let byte = (i / 8) as usize;
        let bit = 128u8 >> (i % 8);
        if (s[byte] ^ d[byte]) & bit != 0 {
            break;
        }
        i += 1;
    }
    i
}

const DAS_USABLE: i32 = 0x40000000;
const DAS_MATCHINGSCOPE: i32 = 0x20000000;
const DAS_MATCHINGLABEL: i32 = 0x10000000;

/// RFC 6724 sort key (musl's subset: rules 3, 4 and 7 omitted for
/// their runtime cost). `da6` is the destination as (possibly
/// v4-mapped) v6 bytes; `src` the source address the kernel chose when
/// the destination was connectable; `order` the original position.
pub fn sort_key(da6: &[u8; 16], src: Option<&[u8; 16]>, order: usize) -> i32 {
    let (dprec, dlabel) = policy_of(da6);
    let dscope = scope_of(da6);
    let mut key = 0i32;
    if let Some(sa) = src {
        key |= DAS_USABLE;
        if dscope == scope_of(sa) {
            key |= DAS_MATCHINGSCOPE;
        }
        if dlabel == policy_of(sa).1 {
            key |= DAS_MATCHINGLABEL;
        }
        key |= i32::from(prefix_match(sa, da6)) << 8;
    }
    key |= i32::from(dprec) << 20;
    key |= i32::from(15 - dscope) << 16;
    key |= (MAXADDRS - order) as i32;
    key
}

fn map_v4(a: &[u8; 16]) -> [u8; 16] {
    let mut m = [0u8; 16];
    m[10] = 0xff;
    m[11] = 0xff;
    m[12..16].copy_from_slice(&a[..4]);
    m
}

/// Probe which source address the kernel picks for `dst` (UDP connect
/// + getsockname, as musl and glibc do) and compute the RFC 6724 key.
fn probe_key(a: &Address, order: usize) -> i32 {
    const SOCK_CLOEXEC: i32 = 0x80000;
    let (da6, dst, dlen): ([u8; 16], [u8; 28], usize) = if a.family == AF_INET6 {
        let mut sa = [0u8; 28];
        sa[0] = AF_INET6 as u8;
        sa[2..4].copy_from_slice(&65535u16.to_be_bytes());
        sa[8..24].copy_from_slice(&a.addr);
        sa[24..28].copy_from_slice(&a.scopeid.to_ne_bytes());
        (a.addr, sa, 28)
    } else {
        let mut sa = [0u8; 28];
        sa[0] = AF_INET as u8;
        sa[2..4].copy_from_slice(&65535u16.to_be_bytes());
        sa[4..8].copy_from_slice(&a.addr[..4]);
        (map_v4(&a.addr), sa, 16)
    };
    let mut src: Option<[u8; 16]> = None;
    let fd = steelc_sys::socket(a.family, SOCK_DGRAM | SOCK_CLOEXEC, IPPROTO_UDP);
    if fd >= 0 {
        let fd = fd as i32;
        // SAFETY: dst holds a valid sockaddr of dlen bytes.
        if unsafe { steelc_sys::connect(fd, dst.as_ptr(), dlen) } == 0 {
            let mut sa = [0u8; 28];
            let mut sl: u32 = 28;
            // SAFETY: sa/sl are valid out-params.
            if unsafe { steelc_sys::getsockname(fd, sa.as_mut_ptr(), &mut sl) } == 0 {
                if a.family == AF_INET6 && sl >= 24 {
                    let mut s6 = [0u8; 16];
                    s6.copy_from_slice(&sa[8..24]);
                    src = Some(s6);
                } else if a.family == AF_INET && sl >= 8 {
                    let mut v4 = [0u8; 16];
                    v4[..4].copy_from_slice(&sa[4..8]);
                    src = Some(map_v4(&v4));
                }
            }
        }
        steelc_sys::close(fd as isize);
    }
    sort_key(&da6, src.as_ref(), order)
}

/// The full name lookup (musl __lookup_name + nsswitch order + cache).
/// `canon` receives the canonical name as a NUL-terminated C string.
/// Returns the number of addresses in `buf` or a negative EAI code.
pub fn lookup_name(
    buf: &mut [Address; MAXADDRS],
    canon: &mut [u8; 256],
    name: Option<&[u8]>,
    mut family: i32,
    mut flags: i32,
    opts: &Opts,
) -> i32 {
    canon[0] = 0;
    if let Some(n) = name {
        if n.is_empty() || n.len() > 254 {
            return eai::NONAME;
        }
        canon[..n.len()].copy_from_slice(n);
        canon[n.len()] = 0;
    }

    // V4MAPPED for AF_INET6 behaves like AF_UNSPEC + post-filtering.
    if flags & ai::V4MAPPED != 0 {
        if family == AF_INET6 {
            family = AF_UNSPEC;
        } else {
            flags -= ai::V4MAPPED;
        }
    }

    let mut cnt = name_from_null(buf, name, family, flags) as i32;
    if cnt == 0 {
        if let Some(n) = name {
            cnt = ip_literal(n, family, &mut buf[0]);
        }
    }
    if cnt == 0 && flags & ai::NUMERICHOST == 0 {
        let n = name.unwrap_or(b"");
        let order = config::load_hosts_order();
        for src in order.src.iter().take(order.n.max(1)) {
            cnt = match src {
                HostsSource::Files => name_from_hosts(n, family, buf, canon),
                HostsSource::Dns => name_from_dns_search(buf, canon, n, family, opts),
            };
            if cnt != 0 {
                break;
            }
        }
    }
    if cnt <= 0 {
        return if cnt != 0 { cnt } else { eai::NONAME };
    }
    let mut cnt = cnt as usize;

    // V4MAPPED filtering/translation.
    if flags & ai::V4MAPPED != 0 {
        if flags & ai::ALL == 0 && buf[..cnt].iter().any(|a| a.family == AF_INET6) {
            let mut j = 0;
            for i in 0..cnt {
                if buf[i].family == AF_INET6 {
                    buf[j] = buf[i];
                    j += 1;
                }
            }
            cnt = j;
        }
        for a in buf[..cnt].iter_mut() {
            if a.family == AF_INET {
                a.addr = map_v4(&a.addr);
                a.family = AF_INET6;
            }
        }
    }

    // RFC 6724 destination sort: skipped when it cannot matter
    // (fewer than 2 results or v4-only).
    if cnt >= 2 && family != AF_INET && buf[..cnt].iter().any(|a| a.family != AF_INET) {
        for (i, a) in buf[..cnt].iter_mut().enumerate() {
            a.sortkey = probe_key(a, i);
        }
        sort_by_key_desc(&mut buf[..cnt]);
    }
    cnt as i32
}

/// Descending insertion sort on `sortkey` (<= MAXADDRS elements; no
/// allocation; O(n^2) on at most 48 elements is the proven bound).
pub fn sort_by_key_desc(v: &mut [Address]) {
    for i in 1..v.len() {
        let x = v[i];
        let mut j = i;
        while j > 0 && v[j - 1].sortkey < x.sortkey {
            v[j] = v[j - 1];
            j -= 1;
        }
        v[j] = x;
    }
}

/// Service lookup (musl __lookup_serv + built-in fallback table).
/// Returns the number of (port, proto, socktype) expansions or a
/// negative EAI code.
pub fn lookup_serv(
    buf: &mut [Service; MAXSERVS],
    name: Option<&[u8]>,
    mut proto: i32,
    socktype: i32,
    flags: i32,
) -> i32 {
    match socktype {
        SOCK_STREAM => match proto {
            0 => proto = IPPROTO_TCP,
            IPPROTO_TCP => {}
            _ => return eai::SERVICE,
        },
        SOCK_DGRAM => match proto {
            0 => proto = IPPROTO_UDP,
            IPPROTO_UDP => {}
            _ => return eai::SERVICE,
        },
        0 => {}
        _ => {
            // Raw/other socket types: only without a service name.
            if name.is_some() {
                return eai::SERVICE;
            }
            buf[0] = Service {
                port: 0,
                proto: proto as u8,
                socktype: socktype as u8,
            };
            return 1;
        }
    }

    // Numeric port?
    let mut port: Option<u32> = None;
    if let Some(n) = name {
        if n.is_empty() {
            return eai::SERVICE;
        }
        if n.len() <= 9 && n.iter().all(|b| b.is_ascii_digit()) {
            let mut v = 0u32;
            for &b in n {
                v = v * 10 + u32::from(b - b'0');
            }
            port = Some(v);
        }
    } else {
        port = Some(0);
    }
    if let Some(p) = port {
        if p > 65535 {
            return eai::SERVICE;
        }
        let mut cnt = 0;
        if proto != IPPROTO_UDP {
            buf[cnt] = Service {
                port: p as u16,
                proto: IPPROTO_TCP as u8,
                socktype: SOCK_STREAM as u8,
            };
            cnt += 1;
        }
        if proto != IPPROTO_TCP {
            buf[cnt] = Service {
                port: p as u16,
                proto: IPPROTO_UDP as u8,
                socktype: SOCK_DGRAM as u8,
            };
            cnt += 1;
        }
        return cnt as i32;
    }
    if flags & ai::NUMERICSERV != 0 {
        return eai::NONAME;
    }
    let name = name.unwrap_or(b"");

    let mut cnt = 0usize;
    let fd = config::open_path(b"/etc/services");
    if fd >= 0 {
        config::for_each_fd_line(fd, |line| {
            if cnt >= MAXSERVS {
                return false;
            }
            if let Some((port, is_udp)) = config::services_line(line, name, proto) {
                let dup = buf[..cnt]
                    .iter()
                    .any(|s| s.port == port && (s.proto == IPPROTO_UDP as u8) == is_udp);
                if !dup {
                    buf[cnt] = Service {
                        port,
                        proto: if is_udp { IPPROTO_UDP } else { IPPROTO_TCP } as u8,
                        socktype: if is_udp { SOCK_DGRAM } else { SOCK_STREAM } as u8,
                    };
                    cnt += 1;
                }
            }
            true
        });
        steelc_sys::close(fd);
    }
    if cnt == 0 {
        // steelc extension: built-in well-known services so a system
        // without /etc/services still resolves common names.
        for &(n, port, mask) in config::BUILTIN_SERVICES {
            if !n.eq_ignore_ascii_case(name) {
                continue;
            }
            if mask & 1 != 0 && proto != IPPROTO_UDP && cnt < MAXSERVS {
                buf[cnt] = Service {
                    port,
                    proto: IPPROTO_TCP as u8,
                    socktype: SOCK_STREAM as u8,
                };
                cnt += 1;
            }
            if mask & 2 != 0 && proto != IPPROTO_TCP && cnt < MAXSERVS {
                buf[cnt] = Service {
                    port,
                    proto: IPPROTO_UDP as u8,
                    socktype: SOCK_DGRAM as u8,
                };
                cnt += 1;
            }
            break;
        }
    }
    if cnt > 0 {
        cnt as i32
    } else {
        eai::SERVICE
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_literals() {
        let mut a = Address::default();
        assert_eq!(ip_literal(b"127.0.0.1", AF_UNSPEC, &mut a), 1);
        assert_eq!((a.family, &a.addr[..4]), (AF_INET, &[127, 0, 0, 1][..]));
        assert_eq!(ip_literal(b"127.0.0.1", AF_INET6, &mut a), eai::NODATA);
        assert_eq!(ip_literal(b"::1", AF_UNSPEC, &mut a), 1);
        assert_eq!((a.family, a.addr[15]), (AF_INET6, 1));
        assert_eq!(ip_literal(b"::1", AF_INET, &mut a), eai::NODATA);
        assert_eq!(ip_literal(b"fe80::1%4", AF_INET6, &mut a), 1);
        assert_eq!(a.scopeid, 4);
        assert_eq!(ip_literal(b"not an ip", AF_UNSPEC, &mut a), 0);
        // inet_aton legacy forms resolve numerically (musl behavior).
        assert_eq!(ip_literal(b"127.1", AF_UNSPEC, &mut a), 1);
        assert_eq!(&a.addr[..4], &[127, 0, 0, 1]);
    }

    #[test]
    fn ipv6_scope_suffixes() {
        let mut a = Address::default();
        // Numeric scope ids always work, bounds included.
        assert_eq!(ip_literal(b"fe80::1%0", AF_INET6, &mut a), 1);
        assert_eq!(a.scopeid, 0);
        assert_eq!(ip_literal(b"fe80::1%4294967295", AF_INET6, &mut a), 1);
        assert_eq!(a.scopeid, u32::MAX);
        assert_eq!(
            ip_literal(b"fe80::1%4294967296", AF_INET6, &mut a),
            eai::NONAME
        );
        // Name scopes on a non-link-local address are rejected (musl).
        assert_eq!(ip_literal(b"2001:db8::1%lo", AF_INET6, &mut a), eai::NONAME);
        // Nonexistent interface name.
        assert_eq!(
            ip_literal(b"fe80::1%steelc-no-such-if0", AF_INET6, &mut a),
            eai::NONAME
        );
        // An empty scope is not a valid name either.
        assert_eq!(ip_literal(b"fe80::1%", AF_INET6, &mut a), eai::NONAME);
        // Interface-name scope: resolvable only when the interface
        // exists; "lo" always does on Linux, but skip gracefully when
        // the environment cannot answer (e.g. no netlink/ioctl).
        match steelc_net::ifindex::nametoindex(b"lo") {
            Ok(id) if id != 0 => {
                assert_eq!(ip_literal(b"fe80::1%lo", AF_INET6, &mut a), 1);
                assert_eq!(a.scopeid, id);
                // Multicast link-local also accepts a name scope.
                assert_eq!(ip_literal(b"ff02::1%lo", AF_INET6, &mut a), 1);
                assert_eq!(a.scopeid, id);
            }
            _ => eprintln!("skip: if_nametoindex(lo) unavailable in this environment"),
        }
    }

    #[test]
    fn hosts_parsing() {
        let hosts = b"# dev boxes\n127.0.0.1 localhost loghost\n::1 localhost\n10.0.0.7\tmy.box # x\nbadip my.box\n";
        let mut buf = [Address::default(); MAXADDRS];
        let mut canon = [0u8; 256];
        let n = name_from_hosts_buf(hosts, b"localhost", AF_UNSPEC, &mut buf, &mut canon);
        assert_eq!(n, 2);
        assert_eq!(buf[0].family, AF_INET);
        assert_eq!(buf[1].family, AF_INET6);
        assert_eq!(&canon[..10], b"localhost\0");
        let n = name_from_hosts_buf(hosts, b"MY.BOX", AF_UNSPEC, &mut buf, &mut canon);
        assert_eq!(n, 1);
        assert_eq!(&buf[0].addr[..4], &[10, 0, 0, 7]);
        let n = name_from_hosts_buf(hosts, b"localhost", AF_INET, &mut buf, &mut canon);
        assert_eq!(n, 1, "family filter keeps only v4");
        let n = name_from_hosts_buf(hosts, b"unknown", AF_UNSPEC, &mut buf, &mut canon);
        assert_eq!(n, 0);
    }

    #[test]
    fn null_name_defaults() {
        let mut buf = [Address::default(); 4];
        assert_eq!(name_from_null(&mut buf, None, AF_UNSPEC, 0), 2);
        assert_eq!(&buf[0].addr[..4], &[127, 0, 0, 1]);
        assert_eq!(buf[1].addr[15], 1);
        assert_eq!(name_from_null(&mut buf, None, AF_INET, ai::PASSIVE), 1);
        assert_eq!(buf[0].addr, [0; 16]);
        assert_eq!(name_from_null(&mut buf, Some(b"x"), AF_INET, 0), 0);
    }

    /// No record-count limit: a 150-A-record answer (musl historically
    /// rejected > 63) parses fully; getaddrinfo keeps MAXADDRS.
    #[test]
    fn parses_150_records_no_limit() {
        let mut m = vec![0u8; 12];
        m[0] = 0xab;
        m[1] = 0xcd;
        m[2] = 0x81;
        m[3] = 0x80;
        m[5] = 1; // qd
        let n_rr = 150u16;
        m[6..8].copy_from_slice(&n_rr.to_be_bytes());
        m.extend_from_slice(b"\x03big\x07example\x00\x00\x01\x00\x01");
        for i in 0..n_rr {
            m.extend_from_slice(&[0xc0, 12]); // name -> question
            m.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 60, 0, 4]);
            m.extend_from_slice(&[10, 0, (i >> 8) as u8, i as u8]);
        }
        let mut walked = 0;
        assert!(wire::for_each_answer(&m, |rr| {
            assert_eq!(rr.rtype, wire::RR_A);
            walked += 1;
            true
        }));
        assert_eq!(walked, 150, "wire parser walks every record");
        let mut ans = DnsAnswer::new();
        parse_dns_answer(&m, wire::RR_A, &mut ans);
        assert_eq!(ans.cnt, MAXADDRS, "getaddrinfo layer caps at MAXADDRS");
        assert_eq!(&ans.addrs[0].addr[..4], &[10, 0, 0, 0]);
        assert_eq!(&ans.addrs[47].addr[..4], &[10, 0, 0, 47]);
    }

    #[test]
    fn rfc6724_examples() {
        // Global v6 destination with a global v6 source vs loopback:
        // the matching-scope bit dominates loopback's higher precedence.
        let lo = {
            let mut a = [0u8; 16];
            a[15] = 1;
            a
        };
        let global = {
            let mut a = [0u8; 16];
            a[..4].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8]);
            a[15] = 5;
            a
        };
        let src_global = {
            let mut a = global;
            a[15] = 9;
            a
        };
        let k_global = sort_key(&global, Some(&src_global), 1);
        let k_lo = sort_key(&lo, Some(&src_global), 0);
        assert!(k_global > k_lo);

        // Unusable destination (no route) loses to any usable one.
        let v4 = map_v4(&{
            let mut a = [0u8; 16];
            a[..4].copy_from_slice(&[192, 0, 2, 1]);
            a
        });
        assert!(k_global > sort_key(&v4, None, 0));

        // Equal situations keep the original (DNS) order.
        let a1 = sort_key(&global, Some(&src_global), 0);
        let a2 = sort_key(&global, Some(&src_global), 1);
        assert!(a1 > a2);

        // Policy table sanity (RFC 6724 section 2.1).
        assert_eq!(policy_of(&lo), (50, 0));
        assert_eq!(policy_of(&v4), (35, 4));
        let mut teredo = [0u8; 16];
        teredo[..2].copy_from_slice(&[0x20, 0x01]);
        assert_eq!(policy_of(&teredo), (5, 5));
        let mut m2002 = [0u8; 16];
        m2002[..2].copy_from_slice(&[0x20, 0x02]);
        assert_eq!(policy_of(&m2002), (30, 2));
        let mut ula = [0u8; 16];
        ula[0] = 0xfd;
        assert_eq!(policy_of(&ula), (3, 13));
        assert_eq!(policy_of(&global), (40, 1));
        assert_eq!(scope_of(&lo), 2);
        let mut ll = [0u8; 16];
        ll[..2].copy_from_slice(&[0xfe, 0x80]);
        assert_eq!(scope_of(&ll), 2);
        assert_eq!(scope_of(&global), 14);
        assert_eq!(prefix_match(&global, &src_global), 124);
    }

    #[test]
    fn sorts_descending_stable() {
        let mk = |k: i32| Address {
            sortkey: k,
            ..Default::default()
        };
        let mut v = [mk(3), mk(10), mk(7), mk(10)];
        sort_by_key_desc(&mut v);
        let keys: Vec<i32> = v.iter().map(|a| a.sortkey).collect();
        assert_eq!(keys, vec![10, 10, 7, 3]);
    }

    #[test]
    fn serv_numeric_and_builtin() {
        let mut buf = [Service::default(); MAXSERVS];
        assert_eq!(lookup_serv(&mut buf, Some(b"80"), 0, 0, 0), 2);
        assert_eq!((buf[0].port, i32::from(buf[0].proto)), (80, IPPROTO_TCP));
        assert_eq!((buf[1].port, i32::from(buf[1].proto)), (80, IPPROTO_UDP));
        assert_eq!(lookup_serv(&mut buf, Some(b"80"), 0, SOCK_STREAM, 0), 1);
        assert_eq!(lookup_serv(&mut buf, Some(b"99999"), 0, 0, 0), eai::SERVICE);
        assert_eq!(lookup_serv(&mut buf, Some(b""), 0, 0, 0), eai::SERVICE);
        assert_eq!(
            lookup_serv(&mut buf, Some(b"http"), 0, 0, ai::NUMERICSERV),
            eai::NONAME
        );
        assert_eq!(lookup_serv(&mut buf, None, 0, 0, 0), 2);
        assert_eq!(lookup_serv(&mut buf, None, 0, 3 /* SOCK_RAW */, 0), 1);
        // "https" resolves via /etc/services on the host, or the
        // builtin table otherwise; either way 443/tcp comes back.
        let n = lookup_serv(&mut buf, Some(b"https"), 0, SOCK_STREAM, 0);
        assert_eq!(n, 1);
        assert_eq!((buf[0].port, i32::from(buf[0].proto)), (443, IPPROTO_TCP));
    }

    #[test]
    fn hostname_validation() {
        assert!(is_valid_hostname(b"example.com"));
        assert!(is_valid_hostname(b"_dmarc.example.com"));
        assert!(is_valid_hostname("b\u{fc}cher.example".as_bytes()));
        assert!(!is_valid_hostname(b""));
        assert!(!is_valid_hostname(b"bad host"));
        assert!(!is_valid_hostname(&[0xff, 0xfe]));
        assert!(!is_valid_hostname(&[b'a'; 255]));
    }

    /// Differential: our localhost resolution vs the host libc's
    /// (std::net uses the platform getaddrinfo). Loopback addresses
    /// must agree when both resolve.
    #[test]
    fn differential_localhost_vs_host_libc() {
        use std::net::ToSocketAddrs;
        let Ok(host) = "localhost:80".to_socket_addrs() else {
            eprintln!("skipping: host libc cannot resolve localhost");
            return;
        };
        let host: Vec<std::net::IpAddr> = host.map(|sa| sa.ip()).collect();
        let mut buf = [Address::default(); MAXADDRS];
        let mut canon = [0u8; 256];
        let n = lookup_name(
            &mut buf,
            &mut canon,
            Some(b"localhost"),
            AF_UNSPEC,
            0,
            &Opts::default(),
        );
        if n <= 0 {
            eprintln!("skipping: no /etc/hosts and no DNS for localhost (n={n})");
            return;
        }
        // Every address we return must be one the host libc returns too.
        for a in &buf[..n as usize] {
            let ip: std::net::IpAddr = if a.family == AF_INET {
                std::net::Ipv4Addr::new(a.addr[0], a.addr[1], a.addr[2], a.addr[3]).into()
            } else {
                std::net::Ipv6Addr::from(a.addr).into()
            };
            assert!(
                host.contains(&ip),
                "{ip} not in host libc's answer {host:?}"
            );
        }
    }

    /// Real DNS lookup of example.com — ONLY when the network is up:
    /// any failure (offline, filtered DNS) skips cleanly, so this can
    /// never be flaky; when it succeeds the answer must be sane.
    #[test]
    fn real_dns_when_online() {
        let opts = Opts {
            cache: false,
            ..Opts::default()
        };
        let mut buf = [Address::default(); MAXADDRS];
        let mut canon = [0u8; 256];
        let n = lookup_name(
            &mut buf,
            &mut canon,
            Some(b"example.com"),
            AF_UNSPEC,
            0,
            &opts,
        );
        if n <= 0 {
            eprintln!("skipping: offline or DNS filtered (n={n})");
            return;
        }
        for a in &buf[..n as usize] {
            assert!(a.family == AF_INET || a.family == AF_INET6);
            assert_ne!(a.addr, [0u8; 16], "no unspecified addresses");
        }
        // Cached repeat agrees (exercises the cache end to end).
        let opts_cache = Opts::default();
        let mut buf2 = [Address::default(); MAXADDRS];
        let n2 = lookup_name(
            &mut buf2,
            &mut canon,
            Some(b"example.com"),
            AF_UNSPEC,
            0,
            &opts_cache,
        );
        let n3 = lookup_name(
            &mut buf2,
            &mut canon,
            Some(b"example.com"),
            AF_UNSPEC,
            0,
            &opts_cache,
        );
        assert_eq!(n2, n3, "cache hit returns the same count");
    }

    /// localhost resolves through the real /etc/hosts on any Linux CI
    /// host (pure file read; no network).
    #[test]
    fn lookup_name_localhost_files() {
        let mut buf = [Address::default(); MAXADDRS];
        let mut canon = [0u8; 256];
        let opts = Opts::default();
        let n = lookup_name(
            &mut buf,
            &mut canon,
            Some(b"localhost"),
            AF_UNSPEC,
            0,
            &opts,
        );
        if n <= 0 {
            // A host without /etc/hosts: nothing to assert against.
            eprintln!("skipping: localhost did not resolve (n={n})");
            return;
        }
        assert!(buf[..n as usize]
            .iter()
            .any(|a| a.addr[..4] == [127, 0, 0, 1] || a.addr[15] == 1));
    }

    #[test]
    fn lookup_name_numeric_paths() {
        let mut buf = [Address::default(); MAXADDRS];
        let mut canon = [0u8; 256];
        let opts = Opts::default();
        let n = lookup_name(
            &mut buf,
            &mut canon,
            Some(b"192.0.2.7"),
            AF_UNSPEC,
            ai::NUMERICHOST,
            &opts,
        );
        assert_eq!(n, 1);
        assert_eq!(&buf[0].addr[..4], &[192, 0, 2, 7]);
        // AI_NUMERICHOST with a non-numeric name never hits the network.
        let n = lookup_name(
            &mut buf,
            &mut canon,
            Some(b"host.invalid"),
            AF_UNSPEC,
            ai::NUMERICHOST,
            &opts,
        );
        assert_eq!(n, eai::NONAME);
        // NULL + passive.
        let n = lookup_name(&mut buf, &mut canon, None, AF_UNSPEC, ai::PASSIVE, &opts);
        assert_eq!(n, 2);
        // V4MAPPED translation of a v4 literal under AF_INET6.
        let n = lookup_name(
            &mut buf,
            &mut canon,
            Some(b"192.0.2.7"),
            AF_INET6,
            ai::V4MAPPED,
            &opts,
        );
        assert_eq!(n, 1);
        assert_eq!(buf[0].family, AF_INET6);
        assert_eq!(&buf[0].addr[10..16], &[0xff, 0xff, 192, 0, 2, 7]);
    }
}
