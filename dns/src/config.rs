//! Resolver configuration parsers: /etc/resolv.conf, /etc/hosts,
//! /etc/nsswitch.conf (`hosts:` line) and /etc/services.
//!
//! All parsing is pure over byte slices (one line at a time) so the
//! fuzz targets in fuzz/ can drive it directly; file access is a thin
//! streaming layer over steelc_sys with fixed stack buffers (lines
//! longer than [`MAX_LINE`] are ignored, as musl does for resolv.conf,
//! rather than misinterpreted).

use crate::lookup::ip_literal;
use crate::{Address, MAXNS};

/// Maximum accepted config line length (longer lines are skipped).
pub const MAX_LINE: usize = 512;

/// Parsed resolv.conf (musl's `struct resolvconf`, extended: 8
/// nameservers instead of 3, `options rotate` support).
#[derive(Clone, Copy)]
pub struct ResolvConf {
    /// Nameserver addresses.
    pub ns: [Address; MAXNS],
    /// Number of valid entries in `ns`.
    pub nns: usize,
    /// options ndots (0..=15, default 1).
    pub ndots: u32,
    /// options attempts (1..=10, default 2).
    pub attempts: u32,
    /// options timeout, in milliseconds (default 5000, max 60000).
    pub timeout_ms: u32,
    /// options rotate: round-robin the first server tried.
    pub rotate: bool,
    /// search/domain list (whitespace separated, NUL terminated).
    pub search: [u8; 256],
}

impl Default for ResolvConf {
    fn default() -> Self {
        ResolvConf {
            ns: [Address::default(); MAXNS],
            nns: 0,
            ndots: 1,
            attempts: 2,
            timeout_ms: 5000,
            rotate: false,
            search: [0; 256],
        }
    }
}

impl ResolvConf {
    /// Fall back to localhost when no nameserver was configured (musl).
    pub fn finish(&mut self) {
        if self.nns == 0 {
            let mut a = Address::default();
            if ip_literal(b"127.0.0.1", crate::AF_UNSPEC, &mut a) == 1 {
                self.ns[0] = a;
                self.nns = 1;
            }
        }
    }
}

fn is_space(b: u8) -> bool {
    b == b' ' || b == b'\t' || b == b'\r' || b == 0x0b || b == 0x0c
}

fn split_pred(b: &u8) -> bool {
    is_space(*b)
}

/// Whitespace-separated tokens of a line (comment stripped at `#`/`;`).
pub fn tokens(line: &[u8]) -> impl Iterator<Item = &[u8]> {
    let line = match line.iter().position(|&b| b == b'#' || b == b';') {
        Some(i) => &line[..i],
        None => line,
    };
    line.split(split_pred).filter(|t| !t.is_empty())
}

// Internal shorthand.
use tokens as toks;

fn parse_u32(s: &[u8]) -> Option<u32> {
    if s.is_empty() || s.len() > 9 {
        return None;
    }
    let mut v = 0u32;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v * 10 + u32::from(b - b'0');
    }
    Some(v)
}

/// Leading decimal number of `s` (like strtoul: stops at the first
/// non-digit); None when `s` does not start with a digit.
fn leading_u32(s: &[u8]) -> Option<(u32, usize)> {
    let mut v = 0u32;
    let mut i = 0;
    while i < s.len() && s[i].is_ascii_digit() && i < 9 {
        v = v * 10 + u32::from(s[i] - b'0');
        i += 1;
    }
    if i == 0 {
        None
    } else {
        Some((v, i))
    }
}

/// Apply one resolv.conf line to `conf` (musl's rules; `rotate` added).
pub fn resolv_line(conf: &mut ResolvConf, line: &[u8]) {
    let mut it = toks(line);
    let Some(key) = it.next() else { return };
    match key {
        b"nameserver" => {
            if conf.nns >= MAXNS {
                return;
            }
            let Some(addr) = it.next() else { return };
            let mut a = Address::default();
            if ip_literal(addr, crate::AF_UNSPEC, &mut a) == 1 {
                conf.ns[conf.nns] = a;
                conf.nns += 1;
            }
        }
        b"options" => {
            for opt in it {
                if let Some(v) = opt.strip_prefix(b"ndots:").and_then(parse_u32) {
                    conf.ndots = v.min(15);
                } else if let Some(v) = opt.strip_prefix(b"attempts:").and_then(parse_u32) {
                    conf.attempts = v.clamp(1, 10);
                } else if let Some(v) = opt.strip_prefix(b"timeout:") {
                    // musl accepts a leading number (fractions ignored).
                    if let Some((secs, _)) = leading_u32(v) {
                        conf.timeout_ms = secs.min(60) * 1000;
                    }
                } else if opt == b"rotate" {
                    conf.rotate = true;
                }
            }
        }
        b"search" | b"domain" => {
            // Last directive wins (musl). Store the raw remainder.
            conf.search = [0; 256];
            let mut o = 0;
            for t in it {
                if o + t.len() + 1 >= conf.search.len() {
                    break;
                }
                if o > 0 {
                    conf.search[o] = b' ';
                    o += 1;
                }
                conf.search[o..o + t.len()].copy_from_slice(t);
                o += t.len();
            }
        }
        _ => {}
    }
}

/// Parse a whole resolv.conf buffer (tests/fuzzing; the runtime path
/// streams a file through the same [`resolv_line`]).
pub fn parse_resolv_conf(data: &[u8]) -> ResolvConf {
    let mut conf = ResolvConf::default();
    for_each_line(data, |line| {
        resolv_line(&mut conf, line);
        true
    });
    conf.finish();
    conf
}

/// One parsed /etc/hosts line: the address plus the name tokens.
pub struct HostsLine<'a> {
    /// The numeric address (first token), still unparsed.
    pub ip: &'a [u8],
    /// Remainder of the line (name tokens).
    rest: &'a [u8],
}

impl<'a> HostsLine<'a> {
    /// The hostname tokens.
    pub fn names(&self) -> impl Iterator<Item = &'a [u8]> {
        toks(self.rest)
    }
    /// Does any name token equal `name` (ASCII case-insensitive, as
    /// DNS names compare; musl compares case-sensitively — documented
    /// deviation, glibc-compatible)?
    pub fn matches(&self, name: &[u8]) -> bool {
        self.names().any(|n| n.eq_ignore_ascii_case(name))
    }
}

/// Split one /etc/hosts line into address + names. None for comments,
/// blank lines and lines without a name.
pub fn hosts_line(line: &[u8]) -> Option<HostsLine<'_>> {
    let line = match line.iter().position(|&b| b == b'#') {
        Some(i) => &line[..i],
        None => line,
    };
    let mut it = toks(line);
    let ip = it.next()?;
    let first_name = it.next()?;
    // rest = from the start of the first name to the end.
    let off = first_name.as_ptr() as usize - line.as_ptr() as usize;
    Some(HostsLine {
        ip,
        rest: &line[off..],
    })
}

/// A `hosts:` lookup source from nsswitch.conf.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum HostsSource {
    /// /etc/hosts.
    Files,
    /// The DNS resolver.
    Dns,
}

/// The resolution order (at most one of each source, in order).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HostsOrder {
    /// The sources to try, in order.
    pub src: [HostsSource; 2],
    /// Number of valid entries.
    pub n: usize,
}

impl Default for HostsOrder {
    fn default() -> Self {
        HostsOrder {
            src: [HostsSource::Files, HostsSource::Dns],
            n: 2,
        }
    }
}

/// Parse a nsswitch.conf `hosts:` line into an order. Unknown service
/// modules (mdns*, resolve, myhostname, nis, ...) are skipped — the
/// nscd bridge and glibc-NSS dlopen support are a later phase
/// (TODO phase N4: optional NSS module loading behind a build flag) —
/// and bracketed actions (`[NOTFOUND=return]`) are ignored.
/// Returns None when the line is not a `hosts:` line.
pub fn nsswitch_hosts_line(line: &[u8]) -> Option<HostsOrder> {
    let mut it = toks(line);
    let key = it.next()?;
    let rest0 = key.strip_prefix(b"hosts:");
    let rest0 = match (rest0, key) {
        (Some(r), _) => Some(r),
        (None, b"hosts") => None, // "hosts : ..." (space before colon)
        _ => return None,
    };
    let mut order = HostsOrder {
        src: [HostsSource::Files; 2],
        n: 0,
    };
    let push = |s: HostsSource, order: &mut HostsOrder| {
        if order.n < 2 && !order.src[..order.n].contains(&s) {
            order.src[order.n] = s;
            order.n += 1;
        }
    };
    let handle = |tok: &[u8], order: &mut HostsOrder| match tok {
        b"" => {}
        t if t.starts_with(b"[") => {} // action spec: ignored
        b"files" => push(HostsSource::Files, order),
        b"dns" => push(HostsSource::Dns, order),
        _ => {} // unknown module: skipped (TODO phase N4)
    };
    if let Some(r) = rest0 {
        handle(r, &mut order);
    } else {
        // consume the lone ":" token if present
        match it.next() {
            Some(b":") => {}
            Some(t) if t.starts_with(b":") => handle(&t[1..], &mut order),
            Some(_) | None => return None,
        }
    }
    for t in it {
        handle(t, &mut order);
    }
    Some(order)
}

/// Parse a whole nsswitch.conf buffer; the last `hosts:` line wins.
/// Falls back to `files dns` (also when the line names no known
/// source, so a `hosts: resolve` system still resolves).
pub fn parse_nsswitch(data: &[u8]) -> HostsOrder {
    let mut order = HostsOrder::default();
    for_each_line(data, |line| {
        if let Some(o) = nsswitch_hosts_line(line) {
            if o.n > 0 {
                order = o;
            }
        }
        true
    });
    order
}

/// Built-in well-known services (steelc extension: consulted when
/// /etc/services is absent or has no entry, so minimal containers
/// resolve common service names without any files). proto mask: 1 =
/// tcp, 2 = udp.
pub const BUILTIN_SERVICES: &[(&[u8], u16, u8)] = &[
    (b"ftp-data", 20, 1),
    (b"ftp", 21, 1),
    (b"ssh", 22, 1),
    (b"telnet", 23, 1),
    (b"smtp", 25, 1),
    (b"domain", 53, 3),
    (b"domain-s", 853, 3),
    (b"http", 80, 3),
    (b"kerberos", 88, 3),
    (b"pop3", 110, 1),
    (b"sunrpc", 111, 3),
    (b"ntp", 123, 2),
    (b"imap", 143, 1),
    (b"snmp", 161, 2),
    (b"ldap", 389, 3),
    (b"https", 443, 3),
    (b"smtps", 465, 1),
    (b"submission", 587, 1),
    (b"ldaps", 636, 3),
    (b"rsync", 873, 1),
    (b"imaps", 993, 1),
    (b"pop3s", 995, 1),
    (b"socks", 1080, 1),
    (b"nfs", 2049, 3),
    (b"mysql", 3306, 1),
    (b"postgresql", 5432, 1),
    (b"redis", 6379, 1),
    (b"http-alt", 8080, 3),
];

/// Match one /etc/services line against `name`: returns
/// `(port, is_udp)` when the line defines `name` (as canonical name or
/// alias) for a protocol allowed by `proto` (0 = any, IPPROTO_TCP,
/// IPPROTO_UDP).
pub fn services_line(line: &[u8], name: &[u8], proto: i32) -> Option<(u16, bool)> {
    let mut it = toks(line);
    let canon = it.next()?;
    let portproto = it.next()?;
    let slash = portproto.iter().position(|&b| b == b'/')?;
    let (port, used) = leading_u32(&portproto[..slash])?;
    if used != slash || port > 65535 {
        return None;
    }
    let is_udp = match &portproto[slash + 1..] {
        b"udp" => true,
        b"tcp" => false,
        _ => return None,
    };
    if (is_udp && proto == crate::IPPROTO_TCP) || (!is_udp && proto == crate::IPPROTO_UDP) {
        return None;
    }
    if canon.eq_ignore_ascii_case(name) || it.any(|a| a.eq_ignore_ascii_case(name)) {
        return Some((port as u16, is_udp));
    }
    None
}

/// Match one /etc/services line against a port for reverse lookup:
/// returns the canonical name when the line defines `port` with the
/// wanted protocol.
pub fn services_line_reverse(line: &[u8], port: u16, dgram: bool) -> Option<&[u8]> {
    let mut it = toks(line);
    let canon = it.next()?;
    let portproto = it.next()?;
    let slash = portproto.iter().position(|&b| b == b'/')?;
    let (p, used) = leading_u32(&portproto[..slash])?;
    if used != slash || p != u32::from(port) {
        return None;
    }
    let is_udp = &portproto[slash + 1..] == b"udp";
    let is_tcp = &portproto[slash + 1..] == b"tcp";
    if (dgram && !is_udp) || (!dgram && !is_tcp) {
        return None;
    }
    Some(canon)
}

/// Call `f` for each line of `data` (without the newline); `f`
/// returning false stops early. Lines longer than [`MAX_LINE`] are
/// skipped whole.
pub fn for_each_line(data: &[u8], mut f: impl FnMut(&[u8]) -> bool) {
    for line in data.split(|&b| b == b'\n') {
        if line.len() <= MAX_LINE && !f(line) {
            return;
        }
    }
}

/// Stream the lines of an open fd through `f` using fixed stack
/// buffers; `f` returning false stops early. Overlong lines skipped.
pub fn for_each_fd_line(fd: isize, mut f: impl FnMut(&[u8]) -> bool) {
    let mut chunk = [0u8; 1024];
    let mut line = [0u8; MAX_LINE];
    let mut llen = 0usize;
    let mut skipping = false;
    loop {
        let n = steelc_sys::read(fd, &mut chunk);
        if n <= 0 {
            break;
        }
        for &b in &chunk[..n as usize] {
            if b == b'\n' {
                if !skipping && !f(&line[..llen]) {
                    return;
                }
                llen = 0;
                skipping = false;
            } else if !skipping {
                if llen == line.len() {
                    skipping = true;
                } else {
                    line[llen] = b;
                    llen += 1;
                }
            }
        }
    }
    if llen > 0 && !skipping {
        f(&line[..llen]);
    }
}

/// Open `path` (NUL-free bytes, max 255) read-only via sys. Returns a
/// valid fd or a negative errno.
pub fn open_path(path: &[u8]) -> isize {
    let mut p = [0u8; 256];
    if path.len() >= p.len() || path.contains(&0) {
        return -36; // ENAMETOOLONG
    }
    p[..path.len()].copy_from_slice(path);
    // SAFETY: p is NUL-terminated (zero-initialized past path).
    unsafe { steelc_sys::open_ro(p.as_ptr()) }
}

/// Load resolv.conf: the override path (steelc extension
/// STEELC_RESOLV_CONF, for tests) or /etc/resolv.conf, with musl's
/// defaults and localhost fallback when the file is missing.
pub fn load_resolv_conf(path_override: Option<&[u8]>) -> ResolvConf {
    let mut conf = ResolvConf::default();
    let fd = open_path(path_override.unwrap_or(b"/etc/resolv.conf"));
    if fd >= 0 {
        for_each_fd_line(fd, |line| {
            resolv_line(&mut conf, line);
            true
        });
        steelc_sys::close(fd);
    }
    conf.finish();
    conf
}

/// Load the nsswitch `hosts:` order; default `files dns` when the file
/// or line is absent.
pub fn load_hosts_order() -> HostsOrder {
    let mut order = HostsOrder::default();
    let fd = open_path(b"/etc/nsswitch.conf");
    if fd >= 0 {
        for_each_fd_line(fd, |line| {
            if let Some(o) = nsswitch_hosts_line(line) {
                if o.n > 0 {
                    order = o;
                }
            }
            true
        });
        steelc_sys::close(fd);
    }
    order
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AF_INET, AF_INET6};

    #[test]
    fn resolv_conf_full() {
        let conf = parse_resolv_conf(
            b"# comment\n\
              nameserver 1.1.1.1\n\
              nameserver 2606:4700:4700::1111 # inline comment\n\
              nameserver not-an-ip\n\
              search example.com  corp.example.com\n\
              options ndots:3 timeout:7 attempts:4 rotate\n\
              nameserver 8.8.8.8\n",
        );
        assert_eq!(conf.nns, 3);
        assert_eq!(conf.ns[0].family, AF_INET);
        assert_eq!(&conf.ns[0].addr[..4], &[1, 1, 1, 1]);
        assert_eq!(conf.ns[1].family, AF_INET6);
        assert_eq!(conf.ns[2].addr[..4], [8, 8, 8, 8]);
        assert_eq!((conf.ndots, conf.attempts, conf.timeout_ms), (3, 4, 7000));
        assert!(conf.rotate);
        let s = &conf.search;
        let end = s.iter().position(|&b| b == 0).unwrap();
        assert_eq!(&s[..end], b"example.com corp.example.com");
    }

    #[test]
    fn resolv_conf_bounds_and_defaults() {
        let conf = parse_resolv_conf(b"");
        assert_eq!((conf.ndots, conf.attempts, conf.timeout_ms), (1, 2, 5000));
        assert_eq!(conf.nns, 1); // localhost fallback
        assert_eq!(&conf.ns[0].addr[..4], &[127, 0, 0, 1]);

        // Clamps and the 8-server cap.
        let mut text = Vec::new();
        for i in 0..12 {
            text.extend_from_slice(format!("nameserver 10.0.0.{i}\n").as_bytes());
        }
        text.extend_from_slice(b"options ndots:99 timeout:999 attempts:0\n");
        let conf = parse_resolv_conf(&text);
        assert_eq!(conf.nns, MAXNS);
        assert_eq!((conf.ndots, conf.timeout_ms, conf.attempts), (15, 60000, 1));
    }

    #[test]
    fn hosts_lines() {
        assert!(hosts_line(b"# comment only").is_none());
        assert!(hosts_line(b"").is_none());
        assert!(hosts_line(b"1.2.3.4").is_none());
        let l = hosts_line(b"127.0.0.1\tlocalhost my.box # dev\n").unwrap();
        assert_eq!(l.ip, b"127.0.0.1");
        assert!(l.matches(b"LOCALHOST"));
        assert!(l.matches(b"my.box"));
        assert!(!l.matches(b"box"));
        assert_eq!(l.names().count(), 2);
    }

    #[test]
    fn nsswitch_orders() {
        let o =
            parse_nsswitch(b"passwd: files\nhosts: files mdns4_minimal [NOTFOUND=return] dns\n");
        assert_eq!(
            (o.n, o.src[0], o.src[1]),
            (2, HostsSource::Files, HostsSource::Dns)
        );
        let o = parse_nsswitch(b"hosts: dns files\n");
        assert_eq!((o.src[0], o.src[1]), (HostsSource::Dns, HostsSource::Files));
        let o = parse_nsswitch(b"hosts: dns\n");
        assert_eq!((o.n, o.src[0]), (1, HostsSource::Dns));
        // Unknown-only line: fall back to the default order.
        let o = parse_nsswitch(b"hosts: resolve myhostname\n");
        assert_eq!(o, HostsOrder::default());
        // No hosts line at all.
        assert_eq!(parse_nsswitch(b"passwd: files\n"), HostsOrder::default());
    }

    #[test]
    fn services_matching() {
        let l = b"https\t\t443/tcp\t\t# HTTP over TLS";
        assert_eq!(services_line(l, b"https", 0), Some((443, false)));
        assert_eq!(services_line(l, b"https", crate::IPPROTO_UDP), None);
        let l = b"domain 53/udp nameserver";
        assert_eq!(services_line(l, b"nameserver", 0), Some((53, true)));
        assert_eq!(services_line_reverse(l, 53, true).unwrap(), b"domain");
        assert!(services_line_reverse(l, 53, false).is_none());
        assert!(services_line(b"bad 99999/tcp", b"bad", 0).is_none());
        assert!(services_line(b"x 80x/tcp", b"x", 0).is_none());
    }
}
