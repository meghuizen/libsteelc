//! inet_pton/ntop/aton text<->binary address logic (pure, bounded).
//! Behavior oracle: musl + POSIX. inet_aton accepts the classic
//! a[.b[.c[.d]]] forms with decimal/octal/hex components; inet_pton
//! is strict dotted-quad (POSIX) and full RFC 4291/5952 for IPv6.

/// Strict IPv4 dotted-quad (inet_pton AF_INET): four decimal octets,
/// no leading zeros beyond "0", no hex/octal.
pub fn pton4(s: &[u8]) -> Option<[u8; 4]> {
    let mut out = [0u8; 4];
    let mut idx = 0;
    let mut i = 0;
    while idx < 4 {
        let start = i;
        let mut v: u32 = 0;
        while i < s.len() && s[i].is_ascii_digit() {
            v = v * 10 + u32::from(s[i] - b'0');
            if v > 255 || i - start >= 3 {
                return None;
            }
            i += 1;
        }
        if i == start {
            return None;
        }
        // No leading zeros (POSIX pton is strict).
        if i - start > 1 && s[start] == b'0' {
            return None;
        }
        out[idx] = v as u8;
        idx += 1;
        if idx < 4 {
            if i >= s.len() || s[i] != b'.' {
                return None;
            }
            i += 1;
        }
    }
    if i != s.len() {
        return None;
    }
    Some(out)
}

/// IPv6 inet_pton: groups, `::` elision, trailing dotted-quad.
pub fn pton6(s: &[u8]) -> Option<[u8; 16]> {
    let mut groups = [0u16; 8];
    let mut n = 0usize; // groups written before ::
    let mut elide: Option<usize> = None;
    let mut i = 0;
    if s.starts_with(b"::") {
        elide = Some(0);
        i = 2;
    } else if s.first() == Some(&b':') {
        return None;
    }
    while i < s.len() && n + elide.map_or(0, |_| 0) < 8 {
        // Try trailing IPv4.
        if s[i..].contains(&b'.') && !s[i..].contains(&b':') {
            let v4 = pton4(&s[i..])?;
            if n > 6 {
                return None;
            }
            groups[n] = u16::from(v4[0]) << 8 | u16::from(v4[1]);
            groups[n + 1] = u16::from(v4[2]) << 8 | u16::from(v4[3]);
            n += 2;
            i = s.len();
            break;
        }
        let start = i;
        let mut v: u32 = 0;
        while i < s.len() && s[i].is_ascii_hexdigit() && i - start < 4 {
            v = v << 4 | u32::from(hexval(s[i]));
            i += 1;
        }
        if i == start {
            return None;
        }
        groups[n] = v as u16;
        n += 1;
        if i == s.len() {
            break;
        }
        if s[i] != b':' {
            return None;
        }
        i += 1;
        if i < s.len() && s[i] == b':' {
            if elide.is_some() {
                return None;
            }
            elide = Some(n);
            i += 1;
            if i == s.len() {
                break;
            }
        } else if i == s.len() {
            return None; // trailing single colon
        }
        if n == 8 {
            return None;
        }
    }
    if i != s.len() {
        return None;
    }
    let mut out16 = [0u16; 8];
    match elide {
        Some(e) => {
            if n >= 8 {
                return None;
            }
            out16[..e].copy_from_slice(&groups[..e]);
            let tail = n - e;
            out16[8 - tail..].copy_from_slice(&groups[e..n]);
        }
        None => {
            if n != 8 {
                return None;
            }
            out16 = groups;
        }
    }
    let mut out = [0u8; 16];
    for (i, g) in out16.iter().enumerate() {
        out[2 * i] = (g >> 8) as u8;
        out[2 * i + 1] = *g as u8;
    }
    Some(out)
}

fn hexval(b: u8) -> u8 {
    match b {
        b'0'..=b'9' => b - b'0',
        b'a'..=b'f' => b - b'a' + 10,
        _ => b.wrapping_sub(b'A').wrapping_add(10),
    }
}

/// inet_ntop AF_INET: writes into `buf`, returns length. Needs >= 16.
pub fn ntop4(a: &[u8; 4], buf: &mut [u8]) -> Option<usize> {
    let mut pos = 0;
    for (i, &b) in a.iter().enumerate() {
        if i > 0 {
            *buf.get_mut(pos)? = b'.';
            pos += 1;
        }
        pos += put_dec(u32::from(b), buf.get_mut(pos..)?)?;
    }
    Some(pos)
}

/// inet_ntop AF_INET6 per RFC 5952: lowercase hex, longest zero run
/// (>= 2 groups) elided, leftmost on ties, v4-mapped printed dotted.
pub fn ntop6(a: &[u8; 16], buf: &mut [u8]) -> Option<usize> {
    let mut g = [0u16; 8];
    for i in 0..8 {
        g[i] = u16::from(a[2 * i]) << 8 | u16::from(a[2 * i + 1]);
    }
    // Longest zero run.
    let (mut best, mut best_len) = (0usize, 0usize);
    let mut i = 0;
    while i < 8 {
        if g[i] == 0 {
            let s = i;
            while i < 8 && g[i] == 0 {
                i += 1;
            }
            if i - s > best_len {
                best = s;
                best_len = i - s;
            }
        } else {
            i += 1;
        }
    }
    if best_len < 2 {
        best_len = 0;
    }
    let v4_mapped = best == 0 && (best_len == 5 && g[5] == 0xffff || best_len == 6);
    let mut pos = 0;
    let put = |b: u8, buf: &mut [u8], pos: &mut usize| -> Option<()> {
        *buf.get_mut(*pos)? = b;
        *pos += 1;
        Some(())
    };
    let mut gi = 0;
    let mut after_elide = false;
    while gi < 8 {
        if best_len > 0 && gi == best {
            put(b':', buf, &mut pos)?;
            put(b':', buf, &mut pos)?;
            gi += best_len;
            after_elide = true;
            if gi == 8 {
                return Some(pos);
            }
            continue;
        } else if gi > 0 && !after_elide {
            put(b':', buf, &mut pos)?;
        }
        after_elide = false;
        if v4_mapped && gi == 6 {
            let v4 = [a[12], a[13], a[14], a[15]];
            pos += ntop4(&v4, buf.get_mut(pos..)?)?;
            return Some(pos);
        }
        // Lowercase hex, no leading zeros.
        let v = g[gi];
        let mut started = false;
        for shift in [12u32, 8, 4, 0] {
            let d = ((v >> shift) & 0xf) as u8;
            if d != 0 || started || shift == 0 {
                started = true;
                put(if d < 10 { b'0' + d } else { b'a' + d - 10 }, buf, &mut pos)?;
            }
        }
        gi += 1;
    }
    Some(pos)
}

fn put_dec(mut v: u32, buf: &mut [u8]) -> Option<usize> {
    let mut tmp = [0u8; 10];
    let mut i = tmp.len();
    loop {
        i -= 1;
        tmp[i] = b'0' + (v % 10) as u8;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    let n = tmp.len() - i;
    buf.get_mut(..n)?.copy_from_slice(&tmp[i..]);
    Some(n)
}

/// inet_aton: classic forms a / a.b / a.b.c / a.b.c.d with 0x hex and
/// 0 octal components (musl/BSD behavior). Returns host-order parts
/// folded into the network-order address.
pub fn aton(s: &[u8]) -> Option<u32> {
    let mut parts = [0u32; 4];
    let mut n = 0usize;
    let mut i = 0;
    loop {
        if n == 4 {
            return None;
        }
        let (v, used) = parse_c_num(&s[i..])?;
        parts[n] = v;
        n += 1;
        i += used;
        if i == s.len() {
            break;
        }
        if s[i] != b'.' {
            return None;
        }
        i += 1;
    }
    let addr = match n {
        1 => parts[0],
        2 => {
            if parts[0] > 0xff || parts[1] > 0xff_ffff {
                return None;
            }
            parts[0] << 24 | parts[1]
        }
        3 => {
            if parts[0] > 0xff || parts[1] > 0xff || parts[2] > 0xffff {
                return None;
            }
            parts[0] << 24 | parts[1] << 16 | parts[2]
        }
        _ => {
            for p in parts {
                if p > 0xff {
                    return None;
                }
            }
            parts[0] << 24 | parts[1] << 16 | parts[2] << 8 | parts[3]
        }
    };
    Some(addr.to_be())
}

/// One C-style number: decimal, 0octal or 0xhex. Returns (value, len).
fn parse_c_num(s: &[u8]) -> Option<(u32, usize)> {
    if s.is_empty() {
        return None;
    }
    let (radix, start) = if s.len() > 1 && s[0] == b'0' && (s[1] | 0x20) == b'x' {
        (16u32, 2usize)
    } else if s[0] == b'0' && s.len() > 1 && s[1].is_ascii_digit() {
        (8, 1)
    } else {
        (10, 0)
    };
    let mut v: u32 = 0;
    let mut i = start;
    while i < s.len() {
        let d = match s[i] {
            b'0'..=b'7' => s[i] - b'0',
            b'8' | b'9' if radix >= 10 => s[i] - b'0',
            b'a'..=b'f' if radix == 16 => s[i] - b'a' + 10,
            b'A'..=b'F' if radix == 16 => s[i] - b'A' + 10,
            _ => break,
        };
        v = v.checked_mul(radix)?.checked_add(u32::from(d))?;
        i += 1;
    }
    if i == start {
        return None;
    }
    Some((v, i))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v4() {
        assert_eq!(pton4(b"192.168.0.1"), Some([192, 168, 0, 1]));
        assert_eq!(pton4(b"0.0.0.0"), Some([0; 4]));
        assert!(pton4(b"256.0.0.1").is_none());
        assert!(pton4(b"01.2.3.4").is_none()); // strict: no leading zero
        assert!(pton4(b"1.2.3").is_none());
        assert!(pton4(b"1.2.3.4.5").is_none());
        let mut b = [0u8; 16];
        let n = ntop4(&[10, 0, 255, 7], &mut b).unwrap();
        assert_eq!(&b[..n], b"10.0.255.7");
    }

    #[test]
    fn v6() {
        let mut b = [0u8; 46];
        for (txt, canon) in [
            ("::", "::"),
            ("::1", "::1"),
            ("2001:db8::8:800:200c:417a", "2001:db8::8:800:200c:417a"),
            ("2001:DB8:0:0:8:800:200C:417A", "2001:db8::8:800:200c:417a"),
            ("::ffff:129.144.52.38", "::ffff:129.144.52.38"),
            ("1:0:0:1:0:0:0:1", "1:0:0:1::1"), // leftmost-longest
            ("fe80::", "fe80::"),
        ] {
            let a = pton6(txt.as_bytes()).unwrap_or_else(|| panic!("{txt}"));
            let n = ntop6(&a, &mut b).unwrap();
            assert_eq!(
                core::str::from_utf8(&b[..n]).unwrap(),
                canon,
                "canon of {txt}"
            );
        }
        for bad in [
            "",
            ":",
            ":::",
            "1::2::3",
            "12345::",
            "::1.2.3",
            "1:2:3:4:5:6:7:8:9",
            "g::",
        ] {
            assert!(pton6(bad.as_bytes()).is_none(), "{bad}");
        }
        // Full 8 groups, no elision of a single zero (RFC 5952).
        let a = pton6(b"2001:db8:0:1:1:1:1:1").unwrap();
        let n = ntop6(&a, &mut b).unwrap();
        assert_eq!(&b[..n], b"2001:db8:0:1:1:1:1:1");
    }

    #[test]
    fn aton_classic() {
        assert_eq!(
            aton(b"1.2.3.4"),
            Some(u32::from_be_bytes([1, 2, 3, 4]).to_be())
        );
        assert_eq!(
            aton(b"127.1"),
            Some(u32::from_be_bytes([127, 0, 0, 1]).to_be())
        );
        assert_eq!(
            aton(b"0x7f.1"),
            Some(u32::from_be_bytes([127, 0, 0, 1]).to_be())
        );
        assert_eq!(
            aton(b"010.1"),
            Some(u32::from_be_bytes([8, 0, 0, 1]).to_be())
        );
        assert_eq!(
            aton(b"16909060"),
            Some(u32::from_be_bytes([1, 2, 3, 4]).to_be())
        );
        assert!(aton(b"1.2.3.256").is_none());
        assert!(aton(b"").is_none());
        assert!(aton(b"1..2").is_none());
    }
}
