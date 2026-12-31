//! The scanf engine, mirror of fmt: a `Source` (FILE or string) and a
//! `ScanArgs` (va_list or a scripted arena for fuzzing). Returns the
//! number of assigned conversions; None stands for C's EOF return
//! (input failure before the first assignment).
//!
//! Floats route through the exact strtod core (strto.rs): correctly
//! rounded for every input, hex floats included.

/// Byte source with one-byte pushback (ungetc semantics).
pub trait Source {
    /// Next byte, None at end of input.
    fn next(&mut self) -> Option<u8>;
    /// Push the last byte back (at most one, immediately after next).
    fn unget(&mut self, b: u8);
}

/// Destination for assignments: hands out the next pointer argument.
pub trait ScanArgs {
    /// The next pointer argument, or None to fail safely (fuzzing guard;
    /// a real va_list never says no).
    fn ptr(&mut self) -> Option<*mut u8>;
}

#[derive(Clone, Copy, PartialEq)]
enum Len {
    None,
    Hh,
    H,
    L,
    Ll,
    Z,
    T,
    J,
}

struct Cursor<'a> {
    src: &'a mut dyn Source,
    /// Bytes consumed (for %n).
    consumed: usize,
    eof: bool,
    /// A conversion failed on CONTENT (matching failure). C then returns
    /// the assigned count, not EOF, even when the stream also ran dry
    /// (C11 7.21.6.2p16: EOF is for input failure before the first
    /// completed conversion).
    failed_match: bool,
}

impl Cursor<'_> {
    fn next(&mut self) -> Option<u8> {
        match self.src.next() {
            Some(b) => {
                self.consumed += 1;
                Some(b)
            }
            None => {
                self.eof = true;
                None
            }
        }
    }

    fn unget(&mut self, b: u8) {
        self.consumed -= 1;
        self.src.unget(b);
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.next() {
            if !b.is_ascii_whitespace() {
                self.unget(b);
                return;
            }
        }
    }
}

/// Run `fmt` against `src`. Some(n) = n conversions assigned; None = C's
/// EOF (input ended before anything matched or was assigned).
pub fn scan(fmt: &[u8], src: &mut dyn Source, args: &mut dyn ScanArgs) -> Option<i32> {
    let mut cur = Cursor {
        src,
        consumed: 0,
        eof: false,
        failed_match: false,
    };
    let mut assigned = 0i32;
    let mut matched_any = false;
    let mut i = 0usize;
    while i < fmt.len() {
        let c = fmt[i];
        if c.is_ascii_whitespace() {
            cur.skip_ws();
            i += 1;
            continue;
        }
        if c != b'%' {
            match cur.next() {
                Some(b) if b == c => {
                    matched_any = true;
                    i += 1;
                    continue;
                }
                Some(b) => {
                    cur.unget(b);
                    return done(assigned, matched_any, &cur);
                }
                None => return done(assigned, matched_any, &cur),
            }
        }
        i += 1;
        if fmt.get(i) == Some(&b'%') {
            cur.skip_ws();
            match cur.next() {
                Some(b'%') => {
                    matched_any = true;
                    i += 1;
                    continue;
                }
                Some(b) => {
                    cur.unget(b);
                    return done(assigned, matched_any, &cur);
                }
                None => return done(assigned, matched_any, &cur),
            }
        }
        let mut suppress = false;
        if fmt.get(i) == Some(&b'*') {
            suppress = true;
            i += 1;
        }
        let mut width = 0usize;
        while let Some(&d) = fmt.get(i) {
            if !d.is_ascii_digit() {
                break;
            }
            width = width.saturating_mul(10).saturating_add((d - b'0') as usize);
            i += 1;
        }
        let width = if width == 0 { usize::MAX } else { width };
        let mut len = Len::None;
        while let Some(&m) = fmt.get(i) {
            len = match (m, len) {
                (b'h', Len::H) => Len::Hh,
                (b'h', _) => Len::H,
                (b'l', Len::L) => Len::Ll,
                (b'l', _) => Len::L,
                (b'z', _) => Len::Z,
                (b't', _) => Len::T,
                (b'j', _) => Len::J,
                _ => break,
            };
            i += 1;
        }
        let conv = *fmt.get(i)?;
        i += 1;
        match conv {
            b'd' | b'i' | b'u' | b'o' | b'x' | b'X' => {
                cur.skip_ws();
                let base = match conv {
                    b'd' | b'u' => 10,
                    b'o' => 8,
                    b'x' | b'X' => 16,
                    _ => 0, // %i: detect
                };
                let Some((v, neg)) = read_int(&mut cur, base, width) else {
                    return done(assigned, matched_any, &cur);
                };
                matched_any = true;
                if !suppress {
                    let p = args.ptr()?;
                    let v = if neg {
                        (v as i64).wrapping_neg() as u64
                    } else {
                        v
                    };
                    // SAFETY: C contract — the pointer matches the length
                    // modifier's type.
                    unsafe { store_int(p, v, len) };
                    assigned += 1;
                }
            }
            b'f' | b'e' | b'g' | b'E' | b'G' | b'F' | b'a' | b'A' => {
                cur.skip_ws();
                let Some(v) = read_float(&mut cur, width) else {
                    return done(assigned, matched_any, &cur);
                };
                matched_any = true;
                if !suppress {
                    let p = args.ptr()?;
                    // SAFETY: C contract (float* default, double* for %lf).
                    unsafe {
                        match len {
                            Len::L | Len::Ll => (p as *mut f64).write_unaligned(v),
                            _ => (p as *mut f32).write_unaligned(v as f32),
                        }
                    }
                    assigned += 1;
                }
            }
            b'c' => {
                let n = if width == usize::MAX { 1 } else { width };
                let dst = if suppress { None } else { args.ptr() };
                if !suppress && dst.is_none() {
                    return None;
                }
                for k in 0..n {
                    let Some(b) = cur.next() else {
                        return done(assigned, matched_any, &cur);
                    };
                    if let Some(p) = dst {
                        // SAFETY: C contract — room for `width` bytes.
                        unsafe { p.add(k).write(b) };
                    }
                }
                matched_any = true;
                if !suppress {
                    assigned += 1;
                }
            }
            b's' => {
                cur.skip_ws();
                let dst = if suppress { None } else { args.ptr() };
                if !suppress && dst.is_none() {
                    return None;
                }
                let mut k = 0usize;
                while k < width {
                    match cur.next() {
                        Some(b) if !b.is_ascii_whitespace() => {
                            if let Some(p) = dst {
                                // SAFETY: C contract — caller's buffer;
                                // width bounds it when given.
                                unsafe { p.add(k).write(b) };
                            }
                            k += 1;
                        }
                        Some(b) => {
                            cur.unget(b);
                            break;
                        }
                        None => break,
                    }
                }
                if k == 0 {
                    return done(assigned, matched_any, &cur);
                }
                matched_any = true;
                if let Some(p) = dst {
                    // SAFETY: as above (NUL terminator).
                    unsafe { p.add(k).write(0) };
                    assigned += 1;
                }
            }
            b'[' => {
                // Scanset: %[chars] or %[^chars], ']' first is literal.
                let negate = fmt.get(i) == Some(&b'^');
                if negate {
                    i += 1;
                }
                let set_start = i;
                if fmt.get(i) == Some(&b']') {
                    i += 1;
                }
                while i < fmt.len() && fmt[i] != b']' {
                    i += 1;
                }
                let set = &fmt[set_start..i];
                if i == fmt.len() {
                    return None; // unterminated scanset
                }
                i += 1;
                let dst = if suppress { None } else { args.ptr() };
                if !suppress && dst.is_none() {
                    return None;
                }
                let mut k = 0usize;
                while k < width {
                    match cur.next() {
                        Some(b) if in_set(set, b) != negate => {
                            if let Some(p) = dst {
                                // SAFETY: C contract.
                                unsafe { p.add(k).write(b) };
                            }
                            k += 1;
                        }
                        Some(b) => {
                            cur.unget(b);
                            break;
                        }
                        None => break,
                    }
                }
                if k == 0 {
                    return done(assigned, matched_any, &cur);
                }
                matched_any = true;
                if let Some(p) = dst {
                    // SAFETY: as above.
                    unsafe { p.add(k).write(0) };
                    assigned += 1;
                }
            }
            b'n' => {
                if !suppress {
                    let p = args.ptr()?;
                    // SAFETY: C contract (%n in scanf is a read count,
                    // not the printf write-back gadget).
                    unsafe { store_int(p, cur.consumed as u64, len) };
                }
            }
            _ => return None,
        }
    }
    done(assigned, matched_any, &cur)
}

fn done(assigned: i32, matched_any: bool, cur: &Cursor) -> Option<i32> {
    if assigned == 0 && !matched_any && cur.eof && !cur.failed_match {
        None // C: EOF
    } else {
        Some(assigned)
    }
}

fn in_set(set: &[u8], b: u8) -> bool {
    // Ranges a-z supported, '-' at the edges is literal (POSIX allows
    // either reading; glibc/musl do ranges).
    let mut i = 0;
    while i < set.len() {
        if i + 2 < set.len() && set[i + 1] == b'-' {
            if set[i] <= b && b <= set[i + 2] {
                return true;
            }
            i += 3;
        } else {
            if set[i] == b {
                return true;
            }
            i += 1;
        }
    }
    false
}

/// # Safety
/// `p` points at an integer of the modifier's width.
unsafe fn store_int(p: *mut u8, v: u64, len: Len) {
    // SAFETY: caller contract.
    unsafe {
        match len {
            Len::Hh => p.write(v as u8),
            Len::H => (p as *mut u16).write_unaligned(v as u16),
            Len::None => (p as *mut u32).write_unaligned(v as u32),
            _ => (p as *mut u64).write_unaligned(v),
        }
    }
}

/// Integer with optional sign and 0x/0 prefix detection when base == 0.
fn read_int(cur: &mut Cursor, mut base: u32, width: usize) -> Option<(u64, bool)> {
    let mut taken = 0usize;
    let mut take = |cur: &mut Cursor| {
        if taken >= width {
            return None;
        }
        taken += 1;
        cur.next()
    };
    let mut b = take(cur)?;
    let neg = match b {
        b'-' => {
            b = take(cur)?;
            true
        }
        b'+' => {
            b = take(cur)?;
            false
        }
        _ => false,
    };
    if base == 0 {
        base = 10;
        if b == b'0' {
            match take(cur) {
                Some(x) if x == b'x' || x == b'X' => {
                    base = 16;
                    b = take(cur)?;
                }
                Some(x) => {
                    cur.unget(x);
                    base = 8;
                    b = b'0';
                }
                None => return Some((0, neg)),
            }
        }
    } else if base == 16 && b == b'0' {
        match take(cur) {
            Some(x) if x == b'x' || x == b'X' => match take(cur) {
                Some(d) => b = d,
                None => return Some((0, neg)),
            },
            Some(x) => {
                cur.unget(x);
                b = b'0';
            }
            None => return Some((0, neg)),
        }
    }
    let digit = |c: u8| -> Option<u64> {
        let d = match c {
            b'0'..=b'9' => (c - b'0') as u64,
            b'a'..=b'f' => (c - b'a' + 10) as u64,
            b'A'..=b'F' => (c - b'A' + 10) as u64,
            _ => return None,
        };
        (d < base as u64).then_some(d)
    };
    let mut v = digit(b).or_else(|| {
        cur.unget(b);
        None
    })?;
    while let Some(c) = take(cur) {
        match digit(c) {
            Some(d) => v = v.wrapping_mul(base as u64).wrapping_add(d),
            None => {
                cur.unget(c);
                break;
            }
        }
    }
    Some((v, neg))
}

/// Float conversion: collect the longest prefix that can still become a
/// valid float (C's scanf rule), then hand it to the exact strtod core
/// (correctly rounded, hex floats included).
fn read_float(cur: &mut Cursor, width: usize) -> Option<f64> {
    let mut buf = [0u8; 896];
    let mut n = 0usize;
    while n < width.min(buf.len() - 1) {
        let Some(b) = cur.next() else { break };
        buf[n] = b;
        n += 1;
        // Candidate check: would the token still parse to its full
        // length with one more character class? Cheap acceptance: stop
        // when strtod stops consuming the whole prefix AND the new byte
        // cannot extend a valid token.
        if !may_extend(&buf[..n]) {
            cur.unget(b);
            n -= 1;
            break;
        }
    }
    if n == 0 {
        return None;
    }
    let r = crate::strto::strtod(&buf[..n]);
    if r.len == 0 {
        // Nothing valid (e.g. a lone sign). One-byte pushback is all a
        // stream gives us; C leaves the stream here too.
        cur.failed_match = true;
        cur.unget(buf[n - 1]);
        return None;
    }
    if r.len != n {
        // The stream gave us a longer would-be token (e.g. "10e" or
        // "0x.") than strtod accepts. C scanf has one byte of pushback,
        // so this is a matching failure, not a shorter match: musl and
        // glibc fail here too (C11 7.21.6.2p9: the input item is read
        // as the longest prefix-shaped sequence; if it isn't a valid
        // float, the directive fails).
        cur.failed_match = true;
        cur.unget(buf[n - 1]);
        return None;
    }
    Some(r.value)
}

/// Could `tok` be a prefix of a valid float token? Conservative DFA-ish
/// check over sign/digits/point/exponent/hex/inf/nan spellings.
fn may_extend(tok: &[u8]) -> bool {
    let lower = |b: u8| b.to_ascii_lowercase();
    let mut i = 0;
    if i < tok.len() && (tok[i] == b'+' || tok[i] == b'-') {
        i += 1;
    }
    if i >= tok.len() {
        return true;
    }
    // inf / infinity / nan prefixes.
    const INFINITY: &[u8] = b"infinity";
    const NAN: &[u8] = b"nan";
    let rest = &tok[i..];
    if rest.iter().zip(INFINITY).all(|(&a, &b)| lower(a) == b) && rest.len() <= INFINITY.len() {
        return true;
    }
    if rest.iter().zip(NAN).all(|(&a, &b)| lower(a) == b) && rest.len() <= NAN.len() {
        return true;
    }
    // Hex: 0x[hex digits][.][hex digits][p[sign]digits]
    if rest.len() >= 2 && rest[0] == b'0' && lower(rest[1]) == b'x' {
        let mut seen_p = false;
        let mut seen_point = false;
        for (k, &b) in rest[2..].iter().enumerate() {
            match b {
                b'.' if !seen_point && !seen_p => seen_point = true,
                b'p' | b'P' if !seen_p => seen_p = true,
                b'+' | b'-' => {
                    let prev = rest[2 + k - 1];
                    if !(prev == b'p' || prev == b'P') {
                        return false;
                    }
                }
                _ if b.is_ascii_hexdigit() && !seen_p => {}
                _ if b.is_ascii_digit() => {}
                _ => return false,
            }
        }
        return true;
    }
    // Decimal: digits[.digits][e[sign]digits]
    let mut seen_e = false;
    let mut seen_point = false;
    for (k, &b) in rest.iter().enumerate() {
        match b {
            b'0'..=b'9' => {}
            b'.' if !seen_point && !seen_e => seen_point = true,
            b'e' | b'E' if !seen_e && k > 0 => seen_e = true,
            b'+' | b'-' => {
                if k == 0 {
                    return false;
                }
                let prev = rest[k - 1];
                if !(prev == b'e' || prev == b'E') {
                    return false;
                }
            }
            _ => return false,
        }
    }
    true
}
