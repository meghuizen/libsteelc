//! getpwnam/getpwuid: /etc/passwd line parser (musl's format rules:
//! colon-separated, 7 fields, numeric uid/gid). The caller (cabi)
//! owns the static result storage; this is the pure parse + lookup.

/// One parsed passwd entry: byte ranges into the caller's line buffer.
pub struct PwRanges {
    /// name, passwd, gecos, dir, shell as (start, end) into the line.
    pub fields: [(usize, usize); 5],
    /// uid, gid.
    pub uid: u32,
    /// gid.
    pub gid: u32,
}

/// Parse one passwd line. None for malformed lines (skipped, as musl).
pub fn parse_line(line: &[u8]) -> Option<PwRanges> {
    let mut iter = line.split(|&b| b == b':');
    let name = iter.next()?;
    let passwd = iter.next()?;
    let uid = parse_u32(iter.next()?)?;
    let gid = parse_u32(iter.next()?)?;
    let gecos = iter.next()?;
    let dir = iter.next()?;
    let shell = iter.next()?;
    if iter.next().is_some() {
        return None;
    }
    let off = |part: &[u8]| -> (usize, usize) {
        let start = part.as_ptr() as usize - line.as_ptr() as usize;
        (start, start + part.len())
    };
    Some(PwRanges {
        fields: [off(name), off(passwd), off(gecos), off(dir), off(shell)],
        uid,
        gid,
    })
}

fn parse_u32(s: &[u8]) -> Option<u32> {
    if s.is_empty() {
        return None;
    }
    let mut v: u32 = 0;
    for &b in s {
        if !b.is_ascii_digit() {
            return None;
        }
        v = v.checked_mul(10)?.checked_add(u32::from(b - b'0'))?;
    }
    Some(v)
}

/// Find the line matching `name` (or uid when name is None) in a
/// passwd-format buffer. Returns the line's byte range.
pub fn lookup(data: &[u8], name: Option<&[u8]>, uid: u32) -> Option<(usize, usize, PwRanges)> {
    let mut start = 0;
    for line_end in memchr_iter(data, b'\n') {
        let line = &data[start..line_end];
        let s = start;
        start = line_end + 1;
        if line.is_empty() || line[0] == b'#' {
            continue;
        }
        let Some(pw) = parse_line(line) else { continue };
        let hit = match name {
            Some(n) => &line[pw.fields[0].0..pw.fields[0].1] == n,
            None => pw.uid == uid,
        };
        if hit {
            return Some((s, line_end, pw));
        }
    }
    None
}

fn memchr_iter(data: &[u8], c: u8) -> impl Iterator<Item = usize> + '_ {
    data.iter()
        .enumerate()
        .filter_map(move |(i, &b)| if b == c { Some(i) } else { None })
}

#[cfg(test)]
mod tests {
    use super::*;

    const SAMPLE: &[u8] = b"root:x:0:0:root:/root:/bin/bash\n#c\nbad line\ndaemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin\n";

    #[test]
    fn finds_by_name_and_uid() {
        let (_, _, pw) = lookup(SAMPLE, Some(b"daemon"), 0).unwrap();
        assert_eq!((pw.uid, pw.gid), (1, 1));
        let (s, e, pw) = lookup(SAMPLE, None, 0).unwrap();
        let line = &SAMPLE[s..e];
        assert_eq!(&line[pw.fields[4].0..pw.fields[4].1], b"/bin/bash");
        assert!(lookup(SAMPLE, Some(b"nobody"), 0).is_none());
    }
}
