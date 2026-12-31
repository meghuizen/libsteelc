//! getnameinfo: reverse host lookup (/etc/hosts, then a DNS PTR query
//! over the hardened transport) and reverse service lookup
//! (/etc/services plus the built-in table), musl's model.

use crate::config;
use crate::lookup::ip_literal;
use crate::query;
use crate::wire;
use crate::{eai, ni, Address, Opts, AF_INET, AF_INET6, AF_UNSPEC};

/// Write decimal `x` into `out`; returns the length.
fn itoa(out: &mut [u8; 12], mut x: u32) -> usize {
    let mut tmp = [0u8; 12];
    let mut n = 0;
    loop {
        tmp[n] = b'0' + (x % 10) as u8;
        x /= 10;
        n += 1;
        if x == 0 {
            break;
        }
    }
    for i in 0..n {
        out[i] = tmp[n - 1 - i];
    }
    n
}

/// Build the PTR qname for a v4 address: d.c.b.a.in-addr.arpa.
fn mkptr4(out: &mut [u8; 80], ip: &[u8]) -> usize {
    let mut o = 0;
    let mut num = [0u8; 12];
    for i in (0..4).rev() {
        let n = itoa(&mut num, u32::from(ip[i]));
        out[o..o + n].copy_from_slice(&num[..n]);
        o += n;
        out[o] = b'.';
        o += 1;
    }
    out[o..o + 12].copy_from_slice(b"in-addr.arpa");
    o + 12
}

/// Build the PTR qname for a v6 address: nibble-reversed ip6.arpa.
fn mkptr6(out: &mut [u8; 80], ip: &[u8; 16]) -> usize {
    const X: &[u8; 16] = b"0123456789abcdef";
    let mut o = 0;
    for i in (0..16).rev() {
        out[o] = X[usize::from(ip[i] & 15)];
        out[o + 1] = b'.';
        out[o + 2] = X[usize::from(ip[i] >> 4)];
        out[o + 3] = b'.';
        o += 4;
    }
    out[o..o + 8].copy_from_slice(b"ip6.arpa");
    o + 8
}

/// Reverse /etc/hosts over a buffer (pure; `a` is the v4-mapped or v6
/// address, 16 bytes). Writes the first matching name into `out` and
/// returns its length.
pub fn reverse_hosts_buf(data: &[u8], a: &[u8; 16], scopeid: u32, out: &mut [u8; 256]) -> usize {
    let mut found = 0usize;
    config::for_each_line(data, |line| {
        let Some(hl) = config::hosts_line(line) else {
            return true;
        };
        let mut lit = Address::default();
        if ip_literal(hl.ip, AF_UNSPEC, &mut lit) != 1 {
            return true;
        }
        let mapped = if lit.family == AF_INET {
            let mut m = [0u8; 16];
            m[10] = 0xff;
            m[11] = 0xff;
            m[12..16].copy_from_slice(&lit.addr[..4]);
            m
        } else {
            lit.addr
        };
        let lscope = if lit.family == AF_INET {
            0
        } else {
            lit.scopeid
        };
        if mapped != *a || lscope != scopeid {
            return true;
        }
        if let Some(first) = hl.names().next() {
            if first.len() < 256 {
                out[..first.len()].copy_from_slice(first);
                out[first.len()] = 0;
                found = first.len();
                return false;
            }
        }
        true
    });
    found
}

fn reverse_hosts(a: &[u8; 16], scopeid: u32, out: &mut [u8; 256]) -> usize {
    let fd = config::open_path(b"/etc/hosts");
    if fd < 0 {
        return 0;
    }
    let mut found = 0usize;
    config::for_each_fd_line(fd, |line| {
        // One line is a valid hosts buffer for the pure matcher.
        let n = reverse_hosts_buf(line, a, scopeid, out);
        if n > 0 {
            found = n;
            return false;
        }
        true
    });
    steelc_sys::close(fd);
    found
}

/// Reverse service lookup: /etc/services first, then the built-in
/// table (steelc extension). Writes the NUL-terminated name, returns
/// its length (0 = unknown).
fn reverse_service(port: u16, dgram: bool, out: &mut [u8; 64]) -> usize {
    let mut found = 0usize;
    let fd = config::open_path(b"/etc/services");
    if fd >= 0 {
        config::for_each_fd_line(fd, |line| {
            if let Some(name) = config::services_line_reverse(line, port, dgram) {
                if name.len() < 32 {
                    out[..name.len()].copy_from_slice(name);
                    out[name.len()] = 0;
                    found = name.len();
                    return false;
                }
            }
            true
        });
        steelc_sys::close(fd);
    }
    if found == 0 {
        for &(name, p, mask) in config::BUILTIN_SERVICES {
            let want = if dgram { 2 } else { 1 };
            if p == port && mask & want != 0 {
                out[..name.len()].copy_from_slice(name);
                out[name.len()] = 0;
                found = name.len();
                break;
            }
        }
    }
    found
}

/// PTR lookup over the resolver transport; writes the NUL-terminated
/// name into `out`, returns its length (0 = none).
fn reverse_dns(ptr_name: &[u8], out: &mut [u8; 256], opts: &Opts) -> usize {
    let conf = config::load_resolv_conf(opts.resolv_conf);
    let mut qbuf = [0u8; wire::MAX_QUERY];
    let spec = wire::QuerySpec {
        name: ptr_name,
        qtype: wire::RR_PTR,
        qid: query::random_u64() as u16,
        case_bits: if opts.dns0x20 {
            Some(query::random_u64())
        } else {
            None
        },
        cookie: Some(query::client_cookie()),
    };
    let Some(qlen) = wire::encode_query(&mut qbuf, &spec) else {
        return 0;
    };
    let mut abuf = [0u8; 2048];
    let mut slots = [query::AnswerSlot::new(&mut abuf)];
    let q: [&[u8]; 1] = [&qbuf[..qlen]];
    if query::msend(&q, &mut slots, &conf, opts.port, opts.dns0x20).is_err() {
        return 0;
    }
    let msg = slots[0].bytes();
    if msg.len() < 12 || msg[3] & 15 != 0 {
        return 0;
    }
    let mut found = 0usize;
    wire::for_each_answer(msg, |rr| {
        if rr.rtype == wire::RR_PTR && rr.class == wire::CLASS_IN {
            let mut tmp = [0u8; 256];
            if let Some((l, _)) = wire::expand_name(msg, rr.rdata_pos, &mut tmp) {
                if l > 0 && crate::lookup::is_valid_hostname(&tmp[..l]) {
                    out[..l].copy_from_slice(&tmp[..l]);
                    out[l] = 0;
                    found = l;
                    return false;
                }
            }
        }
        true
    });
    found
}

/// The getnameinfo core. `sa` is the raw sockaddr bytes (length
/// checked); `node`/`serv` receive NUL-terminated strings. Returns 0
/// or a negative EAI code.
pub fn getnameinfo(
    sa: &[u8],
    node: Option<&mut [u8]>,
    serv: Option<&mut [u8]>,
    flags: i32,
    opts: &Opts,
) -> i32 {
    if sa.len() < 2 {
        return eai::FAMILY;
    }
    let af = i32::from(sa[0]) | i32::from(sa[1]) << 8;
    let (a16, raw, scopeid): ([u8; 16], &[u8], u32) = match af {
        AF_INET => {
            if sa.len() < 16 {
                return eai::FAMILY;
            }
            let mut m = [0u8; 16];
            m[10] = 0xff;
            m[11] = 0xff;
            m[12..16].copy_from_slice(&sa[4..8]);
            (m, &sa[4..8], 0)
        }
        AF_INET6 => {
            if sa.len() < 28 {
                return eai::FAMILY;
            }
            let mut m = [0u8; 16];
            m.copy_from_slice(&sa[8..24]);
            let scope = u32::from_ne_bytes(sa[24..28].try_into().unwrap_or([0; 4]));
            (m, &sa[8..24], scope)
        }
        _ => return eai::FAMILY,
    };
    let port = u16::from(sa[2]) << 8 | u16::from(sa[3]);

    if let Some(node) = node {
        if !node.is_empty() {
            let mut buf = [0u8; 256];
            let mut blen = 0usize;
            if flags & ni::NUMERICHOST == 0 {
                blen = reverse_hosts(&a16, scopeid, &mut buf);
                if blen == 0 {
                    let mut ptr = [0u8; 80];
                    let plen = if af == AF_INET || a16[..12] == V4MAPPED_PREFIX {
                        mkptr4(&mut ptr, &a16[12..16])
                    } else {
                        mkptr6(&mut ptr, &a16)
                    };
                    blen = reverse_dns(&ptr[..plen], &mut buf, opts);
                }
            }
            if blen == 0 {
                if flags & ni::NAMEREQD != 0 {
                    return eai::NONAME;
                }
                // Numeric form.
                let n = if af == AF_INET {
                    steelc_cstd::inet::ntop4(
                        raw.try_into().as_ref().map_or(&[0; 4], |v: &&[u8; 4]| v),
                        &mut buf,
                    )
                } else {
                    steelc_cstd::inet::ntop6(
                        raw.try_into().as_ref().map_or(&[0; 16], |v: &&[u8; 16]| v),
                        &mut buf,
                    )
                };
                blen = n.unwrap_or(0);
                if af == AF_INET6 && scopeid != 0 && blen > 0 {
                    // Scope suffix: for link-local addresses the
                    // interface name via if_indextoname (unless
                    // NI_NUMERICSCOPE), numeric otherwise or when the
                    // index no longer resolves (musl).
                    let mut sbuf = [0u8; 16];
                    let mut num = [0u8; 12];
                    let mut scope: &[u8] = &[];
                    let linklocal = (a16[0] == 0xfe && a16[1] & 0xc0 == 0x80)
                        || (a16[0] == 0xff && a16[1] & 0x0f == 2);
                    if flags & ni::NUMERICSCOPE == 0 && linklocal {
                        if let Ok(n) = steelc_net::ifindex::indextoname(scopeid, &mut sbuf) {
                            scope = &sbuf[..n];
                        }
                    }
                    if scope.is_empty() {
                        let nl = itoa(&mut num, scopeid);
                        scope = &num[..nl];
                    }
                    if blen + 1 + scope.len() < buf.len() {
                        buf[blen] = b'%';
                        buf[blen + 1..blen + 1 + scope.len()].copy_from_slice(scope);
                        blen += 1 + scope.len();
                    }
                }
                buf[blen] = 0;
            }
            if blen + 1 > node.len() {
                return eai::OVERFLOW;
            }
            node[..blen].copy_from_slice(&buf[..blen]);
            node[blen] = 0;
        }
    }

    if let Some(serv) = serv {
        if !serv.is_empty() {
            let mut buf = [0u8; 64];
            let mut blen = 0usize;
            if flags & ni::NUMERICSERV == 0 {
                blen = reverse_service(port, flags & ni::DGRAM != 0, &mut buf);
            }
            if blen == 0 {
                let mut num = [0u8; 12];
                blen = itoa(&mut num, u32::from(port));
                buf[..blen].copy_from_slice(&num[..blen]);
                buf[blen] = 0;
            }
            if blen + 1 > serv.len() {
                return eai::OVERFLOW;
            }
            serv[..blen].copy_from_slice(&buf[..blen]);
            serv[blen] = 0;
        }
    }
    0
}

const V4MAPPED_PREFIX: [u8; 12] = [0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xff, 0xff];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ptr_names() {
        let mut out = [0u8; 80];
        let n = mkptr4(&mut out, &[192, 0, 2, 5]);
        assert_eq!(&out[..n], b"5.2.0.192.in-addr.arpa");
        let mut a = [0u8; 16];
        a[0] = 0x20;
        a[1] = 0x01;
        a[15] = 1;
        let n = mkptr6(&mut out, &a);
        assert!(core::str::from_utf8(&out[..n])
            .unwrap()
            .ends_with("ip6.arpa"));
        assert!(out[..n].starts_with(b"1.0.0.0."));
    }

    #[test]
    fn reverse_hosts_matches() {
        let hosts = b"127.0.0.1 localhost\n192.0.2.9 nine.example alias9\n::1 ip6-localhost\n";
        let mut m = [0u8; 16];
        m[10] = 0xff;
        m[11] = 0xff;
        m[12..16].copy_from_slice(&[192, 0, 2, 9]);
        let mut out = [0u8; 256];
        let n = reverse_hosts_buf(hosts, &m, 0, &mut out);
        assert_eq!(&out[..n], b"nine.example");
        let mut lo6 = [0u8; 16];
        lo6[15] = 1;
        let n = reverse_hosts_buf(hosts, &lo6, 0, &mut out);
        assert_eq!(&out[..n], b"ip6-localhost");
        let mut other = [0u8; 16];
        other[15] = 7;
        assert_eq!(reverse_hosts_buf(hosts, &other, 0, &mut out), 0);
    }

    #[test]
    fn numeric_nameinfo() {
        // sockaddr_in for 192.0.2.1:8080.
        let mut sa = [0u8; 16];
        sa[0] = AF_INET as u8;
        sa[2..4].copy_from_slice(&8080u16.to_be_bytes());
        sa[4..8].copy_from_slice(&[192, 0, 2, 1]);
        let mut node = [0u8; 64];
        let mut serv = [0u8; 32];
        let r = getnameinfo(
            &sa,
            Some(&mut node),
            Some(&mut serv),
            ni::NUMERICHOST | ni::NUMERICSERV,
            &Opts::default(),
        );
        assert_eq!(r, 0);
        assert_eq!(&node[..10], b"192.0.2.1\0");
        assert_eq!(&serv[..5], b"8080\0");
        // Overflow detection.
        let mut tiny = [0u8; 4];
        let r = getnameinfo(
            &sa,
            Some(&mut tiny),
            None,
            ni::NUMERICHOST,
            &Opts::default(),
        );
        assert_eq!(r, eai::OVERFLOW);
        // v6 with scope id.
        let mut sa6 = [0u8; 28];
        sa6[0] = AF_INET6 as u8;
        sa6[8] = 0xfe;
        sa6[9] = 0x80;
        sa6[23] = 1;
        sa6[24..28].copy_from_slice(&4u32.to_ne_bytes());
        let mut node = [0u8; 64];
        let r = getnameinfo(
            &sa6,
            Some(&mut node),
            None,
            ni::NUMERICHOST,
            &Opts::default(),
        );
        assert_eq!(r, 0);
        let s = core::str::from_utf8(&node).unwrap();
        assert!(s.starts_with("fe80::1%4\0"), "{s}");
        // Unknown family.
        let bad = [99u8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0];
        assert_eq!(
            getnameinfo(&bad, None, None, 0, &Opts::default()),
            eai::FAMILY
        );
    }
}
