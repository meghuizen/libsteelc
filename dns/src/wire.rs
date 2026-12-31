//! DNS wire format: query encoder and a pure, bounded message parser.
//!
//! Parser discipline (SECURITY.md "DNS resolver"):
//! - every length is distrusted and bounds-checked against the slice;
//! - no recursion anywhere;
//! - name decompression follows at most [`MAX_JUMPS`] pointers and only
//!   ever jumps strictly BACKWARDS (a compliant encoder can only point
//!   at earlier data), so reference loops are structurally impossible
//!   and total work is hard-bounded;
//! - output names are capped at 254 bytes + NUL (RFC 1035 limit).
//!
//! Encoder hardening: the query id comes from getrandom (the caller
//! passes it in), qname casing is randomized per RFC draft "0x20"
//! (verified on the response via [`question_matches`]), and queries
//! carry EDNS0 with UDP size 1232 (the DNS-flag-day-2020 value) plus an
//! RFC 7873 client cookie.

/// A RR type.
pub const RR_A: u16 = 1;
/// CNAME RR type.
pub const RR_CNAME: u16 = 5;
/// PTR RR type.
pub const RR_PTR: u16 = 12;
/// TXT RR type.
pub const RR_TXT: u16 = 16;
/// AAAA RR type.
pub const RR_AAAA: u16 = 28;
/// SRV RR type.
pub const RR_SRV: u16 = 33;
/// OPT pseudo-RR type (EDNS0).
pub const RR_OPT: u16 = 41;

/// IN class.
pub const CLASS_IN: u16 = 1;

/// EDNS0 advertised UDP payload size: the DNS-flag-day-2020 value that
/// avoids IP fragmentation on virtually all paths.
pub const EDNS_UDP_SIZE: u16 = 1232;

/// Maximum compression pointers followed per name (belt and braces on
/// top of the backwards-only rule).
pub const MAX_JUMPS: usize = 128;

/// Maximum dotted-name output length (RFC 1035: 255 wire bytes).
pub const MAX_NAME: usize = 254;

/// Upper bound for an encoded query with EDNS0 + cookie:
/// 12 (header) + 255 (name) + 4 (type/class) + 23 (OPT with cookie).
pub const MAX_QUERY: usize = 294;

/// Parsed message header.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Header {
    /// Query id.
    pub qid: u16,
    /// Flag word (QR/opcode/AA/TC/RD/RA/rcode).
    pub flags: u16,
    /// Question count.
    pub qd: u16,
    /// Answer count.
    pub an: u16,
    /// Authority count.
    pub ns: u16,
    /// Additional count.
    pub ar: u16,
}

impl Header {
    /// Response code (low 4 bits).
    pub fn rcode(&self) -> u8 {
        (self.flags & 0xf) as u8
    }
    /// Truncation bit.
    pub fn tc(&self) -> bool {
        self.flags & 0x0200 != 0
    }
    /// Response bit.
    pub fn qr(&self) -> bool {
        self.flags & 0x8000 != 0
    }
}

fn be16(b: &[u8], i: usize) -> u16 {
    u16::from(b[i]) << 8 | u16::from(b[i + 1])
}

/// Parse the 12-byte header. None when the message is shorter.
pub fn header(msg: &[u8]) -> Option<Header> {
    if msg.len() < 12 {
        return None;
    }
    Some(Header {
        qid: be16(msg, 0),
        flags: be16(msg, 2),
        qd: be16(msg, 4),
        an: be16(msg, 6),
        ns: be16(msg, 8),
        ar: be16(msg, 10),
    })
}

/// Skip over a (possibly compressed) name starting at `pos`; returns
/// the offset just past it. Pointers are not followed (they terminate
/// the name in wire representation). None on truncation or bad labels.
pub fn skip_name(msg: &[u8], mut pos: usize) -> Option<usize> {
    loop {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            return Some(pos + 1);
        }
        if len & 0xc0 == 0xc0 {
            // Compression pointer: 2 bytes, ends the name.
            if pos + 1 >= msg.len() {
                return None;
            }
            return Some(pos + 2);
        }
        if len > 63 {
            return None;
        }
        pos += 1 + len;
        if pos >= msg.len() {
            return None;
        }
    }
}

/// Decompress the name at `pos` into `out` as a dotted string (no
/// trailing dot; the root name yields length 0). Returns
/// `(name_len, wire_len)` where `wire_len` is the size the name
/// occupies at `pos`. Enforces: pointers only jump strictly backwards,
/// at most [`MAX_JUMPS`] of them, labels <= 63, output <= [`MAX_NAME`].
pub fn expand_name(msg: &[u8], start: usize, out: &mut [u8; 256]) -> Option<(usize, usize)> {
    let mut pos = start;
    let mut olen = 0usize;
    let mut jumps = 0usize;
    let mut wire_len: Option<usize> = None;
    loop {
        let len = *msg.get(pos)? as usize;
        if len == 0 {
            out[olen] = 0;
            // Lazy: after a backwards jump `pos` is before `start`.
            return Some((olen, wire_len.unwrap_or_else(|| pos + 1 - start)));
        }
        if len & 0xc0 == 0xc0 {
            let lo = *msg.get(pos + 1)? as usize;
            let target = (len & 0x3f) << 8 | lo;
            // Only backwards: a loop is structurally impossible.
            if target >= pos {
                return None;
            }
            jumps += 1;
            if jumps > MAX_JUMPS {
                return None;
            }
            if wire_len.is_none() {
                wire_len = Some(pos + 2 - start);
            }
            pos = target;
            continue;
        }
        if len > 63 {
            return None;
        }
        let label = msg.get(pos + 1..pos + 1 + len)?;
        let need = len + usize::from(olen != 0);
        if olen + need > MAX_NAME {
            return None;
        }
        if olen != 0 {
            out[olen] = b'.';
            olen += 1;
        }
        out[olen..olen + len].copy_from_slice(label);
        olen += len;
        pos += 1 + len;
    }
}

/// One answer resource record (rdata borrowed from the message).
#[derive(Clone, Copy, Debug)]
pub struct Rr<'a> {
    /// RR type.
    pub rtype: u16,
    /// RR class.
    pub class: u16,
    /// Time to live in seconds.
    pub ttl: u32,
    /// Raw rdata.
    pub rdata: &'a [u8],
    /// Offset of rdata in the message (for name decompression).
    pub rdata_pos: usize,
}

/// Walk the answer section, calling `f` for each RR; `f` returning
/// false stops the walk early. Returns false when the message is
/// malformed (the caller should discard everything).
pub fn for_each_answer(msg: &[u8], mut f: impl FnMut(&Rr) -> bool) -> bool {
    let Some(h) = header(msg) else {
        return false;
    };
    let mut pos = 12usize;
    for _ in 0..h.qd {
        let Some(p) = skip_name(msg, pos) else {
            return false;
        };
        if p + 4 > msg.len() {
            return false;
        }
        pos = p + 4;
    }
    for _ in 0..h.an {
        let Some(p) = skip_name(msg, pos) else {
            return false;
        };
        if p + 10 > msg.len() {
            return false;
        }
        let rtype = be16(msg, p);
        let class = be16(msg, p + 2);
        let ttl = u32::from(be16(msg, p + 4)) << 16 | u32::from(be16(msg, p + 6));
        let rdlen = be16(msg, p + 8) as usize;
        let rdata_pos = p + 10;
        let Some(rdata) = msg.get(rdata_pos..rdata_pos + rdlen) else {
            return false;
        };
        if !f(&Rr {
            rtype,
            class,
            ttl,
            rdata,
            rdata_pos,
        }) {
            return true;
        }
        pos = rdata_pos + rdlen;
    }
    true
}

/// Encode a dotted name at `buf[pos..]` in canonical label form.
/// `case_bits` (when Some) randomizes the case of every ASCII letter
/// (0x20 hardening); the bits are consumed round-robin. Rejects empty
/// labels, labels > 63 and names > 253 bytes. A single trailing dot is
/// allowed (explicit root). Returns the offset past the terminator.
fn encode_name(buf: &mut [u8], pos: usize, name: &[u8], case_bits: Option<u64>) -> Option<usize> {
    let name = match name {
        [rest @ .., b'.'] => rest,
        _ => name,
    };
    if name.len() > 253 || buf.len() < pos + name.len() + 2 {
        return None;
    }
    let mut o = pos;
    let mut bit = 0u32;
    if !name.is_empty() {
        for label in name.split(|&b| b == b'.') {
            if label.is_empty() || label.len() > 63 {
                return None;
            }
            buf[o] = label.len() as u8;
            o += 1;
            for &c in label {
                buf[o] = match case_bits {
                    Some(bits) if c.is_ascii_alphabetic() => {
                        let up = bits >> (bit & 63) & 1 == 1;
                        bit += 1;
                        if up {
                            c.to_ascii_uppercase()
                        } else {
                            c.to_ascii_lowercase()
                        }
                    }
                    _ => c,
                };
                o += 1;
            }
        }
    }
    buf[o] = 0;
    Some(o + 1)
}

/// A query to encode.
pub struct QuerySpec<'a> {
    /// Dotted name (optionally with one trailing dot).
    pub name: &'a [u8],
    /// RR type to ask for.
    pub qtype: u16,
    /// Query id (from getrandom).
    pub qid: u16,
    /// 0x20 case randomization bits; None keeps the name as given.
    pub case_bits: Option<u64>,
    /// RFC 7873 client cookie; also enables EDNS0 (size 1232).
    pub cookie: Option<u64>,
}

/// Encode a recursive query (RD set) per `spec` into `buf`.
/// Returns the total length, or None when the name is invalid or the
/// buffer too small ([`MAX_QUERY`] always suffices).
pub fn encode_query(buf: &mut [u8], spec: &QuerySpec) -> Option<usize> {
    if buf.len() < 12 {
        return None;
    }
    buf[..12].fill(0);
    buf[0] = (spec.qid >> 8) as u8;
    buf[1] = spec.qid as u8;
    buf[2] = 0x01; // RD
    buf[5] = 1; // QDCOUNT
    let mut o = encode_name(buf, 12, spec.name, spec.case_bits)?;
    if buf.len() < o + 4 {
        return None;
    }
    buf[o] = (spec.qtype >> 8) as u8;
    buf[o + 1] = spec.qtype as u8;
    buf[o + 2] = 0;
    buf[o + 3] = CLASS_IN as u8;
    o += 4;
    if let Some(cookie) = spec.cookie {
        // OPT RR: root name, type 41, class = UDP size, ttl = 0,
        // rdata = one COOKIE option (code 10, 8-byte client cookie).
        if buf.len() < o + 23 {
            return None;
        }
        buf[10] = 0;
        buf[11] = 1; // ARCOUNT = 1
        buf[o] = 0; // root
        buf[o + 1] = 0;
        buf[o + 2] = RR_OPT as u8;
        buf[o + 3] = (EDNS_UDP_SIZE >> 8) as u8;
        buf[o + 4] = EDNS_UDP_SIZE as u8;
        buf[o + 5..o + 9].fill(0); // extended rcode/flags
        buf[o + 9] = 0;
        buf[o + 10] = 12; // RDLEN
        buf[o + 11] = 0;
        buf[o + 12] = 10; // COOKIE
        buf[o + 13] = 0;
        buf[o + 14] = 8;
        buf[o + 15..o + 23].copy_from_slice(&cookie.to_be_bytes());
        o += 23;
    }
    Some(o)
}

/// res_mkquery-shaped encoder (musl behavior: op <= 15, class/type <=
/// 255, AD bit set, no EDNS). Returns the length or None.
pub fn mkquery_compat(
    buf: &mut [u8],
    op: i32,
    name: &[u8],
    class: i32,
    qtype: i32,
    qid: u16,
) -> Option<usize> {
    // musl also rejects a name with two trailing dots.
    let stripped = match name {
        [rest @ .., b'.'] => rest,
        _ => name,
    };
    if stripped.last() == Some(&b'.') {
        return None;
    }
    if !(0..=15).contains(&op) || !(0..=255).contains(&class) || !(0..=255).contains(&qtype) {
        return None;
    }
    if buf.len() < 12 {
        return None;
    }
    buf[..12].fill(0);
    buf[0] = (qid >> 8) as u8;
    buf[1] = qid as u8;
    buf[2] = (op as u8) << 3 | 1; // opcode + RD
    buf[3] = 32; // AD
    buf[5] = 1;
    let o = encode_name(buf, 12, name, None)?;
    if buf.len() < o + 4 {
        return None;
    }
    buf[o] = 0;
    buf[o + 1] = qtype as u8;
    buf[o + 2] = 0;
    buf[o + 3] = class as u8;
    Some(o + 4)
}

/// dn_expand(3) semantics (musl's algorithm): expand the name at
/// `src` within `base`, writing a dotted NUL-terminated name into
/// `dest` (at most 254 name bytes). Unlike [`expand_name`] (our strict
/// resolver-internal parser), forward pointers are allowed because the
/// public C API must accept them; the iteration counter bounds the
/// walk at `base.len()/2` jumps, so loops still terminate. Returns the
/// wire length of the name at `src`, or -1.
pub fn dn_expand(base: &[u8], src: usize, dest: &mut [u8]) -> i32 {
    let end = base.len();
    if src >= end || dest.is_empty() {
        return -1;
    }
    let space = dest.len().min(255);
    let dend = space - 1; // room for the NUL
    let mut p = src;
    let mut dpos = 0usize;
    let mut len: i32 = -1;
    let mut i = 0usize;
    while i < end {
        let c = base[p] as usize;
        if c & 0xc0 != 0 {
            if p + 1 >= end {
                return -1;
            }
            let j = (c & 0x3f) << 8 | base[p + 1] as usize;
            if len < 0 {
                len = (p + 2 - src) as i32;
            }
            if j >= end {
                return -1;
            }
            p = j;
        } else if c != 0 {
            if dpos != 0 {
                if dpos >= dend {
                    return -1;
                }
                dest[dpos] = b'.';
                dpos += 1;
            }
            // musl: the label and at least one following byte must fit.
            if c >= end - (p + 1) || c >= dend - dpos {
                return -1;
            }
            dest[dpos..dpos + c].copy_from_slice(&base[p + 1..p + 1 + c]);
            dpos += c;
            p += 1 + c;
        } else {
            dest[dpos] = 0;
            if len < 0 {
                len = (p + 1 - src) as i32;
            }
            return len;
        }
        i += 2;
    }
    -1
}

/// Offset just past the (single) question section of an encoded query.
pub fn question_end(query: &[u8]) -> Option<usize> {
    let p = skip_name(query, 12)?;
    if p + 4 > query.len() {
        return None;
    }
    Some(p + 4)
}

/// Does the response echo our exact question? Compares QDCOUNT == 1 and
/// the raw question bytes. With `strict_case` (0x20 verification) the
/// comparison is byte-exact; otherwise ASCII case is folded, which is
/// what musl/glibc effectively accept.
pub fn question_matches(query: &[u8], resp: &[u8], strict_case: bool) -> bool {
    let Some(qend) = question_end(query) else {
        return false;
    };
    if resp.len() < qend || be16(resp, 4) != 1 {
        return false;
    }
    let q = &query[12..qend];
    let r = &resp[12..qend];
    if strict_case {
        return q == r;
    }
    q.iter().zip(r).all(|(a, b)| a.eq_ignore_ascii_case(b))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn q(
        name: &str,
        qtype: u16,
        bits: Option<u64>,
        cookie: Option<u64>,
    ) -> ([u8; MAX_QUERY], usize) {
        let mut buf = [0u8; MAX_QUERY];
        let n = encode_query(
            &mut buf,
            &QuerySpec {
                name: name.as_bytes(),
                qtype,
                qid: 0xabcd,
                case_bits: bits,
                cookie,
            },
        )
        .unwrap();
        (buf, n)
    }

    #[test]
    fn encode_and_parse_roundtrip() {
        let (buf, n) = q("www.example.com", RR_A, None, Some(0x1122334455667788));
        let h = header(&buf[..n]).unwrap();
        assert_eq!((h.qid, h.qd, h.ar), (0xabcd, 1, 1));
        let mut out = [0u8; 256];
        let (l, wl) = expand_name(&buf[..n], 12, &mut out).unwrap();
        assert_eq!(&out[..l], b"www.example.com");
        assert_eq!(wl, 17);
        assert_eq!(question_end(&buf[..n]), Some(12 + 17 + 4));
        // EDNS OPT present: type 41 at the tail, size 1232.
        assert_eq!(n, 12 + 17 + 4 + 23);
        assert_eq!(buf[12 + 17 + 4 + 2], 41);
    }

    #[test]
    fn zero_x20_randomizes_and_verifies() {
        let (qb, n) = q("www.example.com", RR_A, Some(u64::MAX), None);
        let mut out = [0u8; 256];
        let (l, _) = expand_name(&qb[..n], 12, &mut out).unwrap();
        assert_eq!(&out[..l], b"WWW.EXAMPLE.COM");
        // A response echoing the exact casing passes strict matching...
        let mut resp = [0u8; MAX_QUERY];
        resp[..n].copy_from_slice(&qb[..n]);
        resp[2] |= 0x80;
        assert!(question_matches(&qb[..n], &resp[..n], true));
        // ...a case-mangled echo fails strict but passes folded.
        resp[13] = resp[13].to_ascii_lowercase();
        assert!(!question_matches(&qb[..n], &resp[..n], true));
        assert!(question_matches(&qb[..n], &resp[..n], false));
    }

    #[test]
    fn rejects_bad_names() {
        let mut buf = [0u8; MAX_QUERY];
        let spec = |name: &'static str| QuerySpec {
            name: name.as_bytes(),
            qtype: RR_A,
            qid: 0,
            case_bits: None,
            cookie: None,
        };
        assert!(encode_query(&mut buf, &spec("a..b")).is_none());
        // Root queries are representable (musl res_mkquery allows "").
        assert!(encode_query(&mut buf, &spec("")).is_some());
        let long = "a".repeat(64);
        let long = Box::leak(long.into_boxed_str());
        assert!(encode_query(
            &mut buf,
            &QuerySpec {
                name: long.as_bytes(),
                qtype: RR_A,
                qid: 0,
                case_bits: None,
                cookie: None
            }
        )
        .is_none());
    }

    /// A hand-made response with one compressed A answer.
    fn sample_response() -> Vec<u8> {
        let mut m = vec![
            0xab, 0xcd, 0x81, 0x80, 0, 1, 0, 2, 0, 0, 0, 0, // header
        ];
        // question: example.com A IN
        m.extend_from_slice(b"\x07example\x03com\x00\x00\x01\x00\x01");
        // answer 1: CNAME -> www.example.com (compression to offset 20 = "com")
        m.extend_from_slice(&[0xc0, 12]); // name ptr -> offset 12
        m.extend_from_slice(&[0, 5, 0, 1, 0, 0, 0, 60, 0, 6]); // CNAME ttl 60 rdlen 6
        m.extend_from_slice(b"\x03www\xc0\x0c"); // www.example.com via ptr
                                                 // answer 2: A 1.2.3.4
        m.extend_from_slice(&[0xc0, 12]);
        m.extend_from_slice(&[0, 1, 0, 1, 0, 0, 0, 30, 0, 4, 1, 2, 3, 4]);
        m
    }

    #[test]
    fn walks_answers_and_decompresses() {
        let m = sample_response();
        let mut seen = vec![];
        assert!(for_each_answer(&m, |rr| {
            seen.push((rr.rtype, rr.ttl, rr.rdata.len()));
            if rr.rtype == RR_CNAME {
                let mut out = [0u8; 256];
                let (l, _) = expand_name(&m, rr.rdata_pos, &mut out).unwrap();
                assert_eq!(&out[..l], b"www.example.com");
            }
            true
        }));
        assert_eq!(seen, vec![(RR_CNAME, 60, 6), (RR_A, 30, 4)]);
    }

    #[test]
    fn rejects_forward_and_self_pointers() {
        let mut m = sample_response();
        // Make the CNAME rdata point FORWARD (to itself).
        let p = m.len() - 22; // "\x03www\xc0\x0c" start
        let mut out = [0u8; 256];
        m[p + 4] = 0xc0;
        m[p + 5] = p as u8 + 4; // self-pointer
        assert!(expand_name(&m, p, &mut out).is_none());
        m[p + 5] = (p + 100) as u8; // far forward
        assert!(expand_name(&m, p, &mut out).is_none());
    }

    #[test]
    fn jump_budget_is_enforced() {
        // Chain of pointers, each one strictly backwards: 12 + 2k -> 12 + 2(k-1).
        let mut m = vec![0u8; 12 + 2 * (MAX_JUMPS + 4)];
        m[12] = 0; // offset 12: root name
        for k in 1..=(MAX_JUMPS + 1) {
            let at = 12 + 2 * k;
            let target = 12 + 2 * (k - 1);
            m[at] = 0xc0 | (target >> 8) as u8;
            m[at + 1] = target as u8;
        }
        let mut out = [0u8; 256];
        // MAX_JUMPS jumps: ok (ends at the root label).
        assert!(expand_name(&m, 12 + 2 * MAX_JUMPS, &mut out).is_some());
        // One more: rejected.
        assert!(expand_name(&m, 12 + 2 * (MAX_JUMPS + 1), &mut out).is_none());
    }

    #[test]
    fn truncation_and_oversize_are_rejected() {
        let m = sample_response();
        for cut in 13..m.len() - 1 {
            // A truncated message must never panic; parsing may fail.
            let _ = for_each_answer(&m[..cut], |_| true);
        }
        // rdlen pointing past the end.
        let mut m2 = m.clone();
        let last = m2.len();
        m2[last - 5] = 0xff;
        assert!(!for_each_answer(&m2, |_| true));
        // Oversized label.
        let mut m3 = m.clone();
        m3[12] = 64;
        assert!(!for_each_answer(&m3, |_| true));
        let mut out = [0u8; 256];
        assert!(expand_name(&m3, 12, &mut out).is_none());
    }

    #[test]
    fn mkquery_matches_musl_shape() {
        let mut buf = [0u8; MAX_QUERY];
        let n = mkquery_compat(&mut buf, 0, b"example.com", 1, 1, 0x1234).unwrap();
        assert_eq!(n, 12 + 13 + 4); // header + encoded name + type/class
        assert_eq!(buf[2], 1); // RD
        assert_eq!(buf[3], 32); // AD
        assert!(mkquery_compat(&mut buf, 0, b"example.com..", 1, 1, 0).is_none());
        assert!(mkquery_compat(&mut buf, 16, b"x", 1, 1, 0).is_none());
        assert!(mkquery_compat(&mut buf, 0, b"x", 256, 1, 0).is_none());
    }
}
