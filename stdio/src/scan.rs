//! The scanf engine, mirror of fmt: a `Source` (FILE or string) and a
//! `ScanArgs` (va_list or a scripted arena for fuzzing). Returns the
//! number of assigned conversions; None stands for C's EOF return
//! (input failure before the first assignment).
//!
//! Floats parse with 19-digit mantissa accumulation + a decimal exponent
//! applied in one multiplication — right to ~1 ulp. TODO phase E:
//! exact strtod (big-int halfway comparison; the strtod fuzz target is
//! already in place for it).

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
    if assigned == 0 && !matched_any && cur.eof {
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

/// Decimal float: 19-digit mantissa + tracked decimal exponent.
fn read_float(cur: &mut Cursor, width: usize) -> Option<f64> {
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
    // inf / nan (prefix match, case-insensitive).
    if b == b'i' || b == b'I' || b == b'n' || b == b'N' {
        let word: &[u8] = if b == b'i' || b == b'I' { b"nf" } else { b"an" };
        for &w in word {
            match take(cur) {
                Some(c) if c.to_ascii_lowercase() == w => {}
                Some(c) => {
                    cur.unget(c);
                    return None;
                }
                None => return None,
            }
        }
        let v = if b == b'i' || b == b'I' {
            f64::INFINITY
        } else {
            f64::NAN
        };
        return Some(if neg { -v } else { v });
    }
    let mut mant = 0u64;
    let mut mdigits = 0u32;
    let mut dec_exp = 0i32;
    let mut any = false;
    let mut seen_point = false;
    loop {
        match b {
            b'0'..=b'9' => {
                any = true;
                if mdigits < 19 {
                    mant = mant * 10 + (b - b'0') as u64;
                    mdigits += 1;
                    if seen_point {
                        dec_exp -= 1;
                    }
                } else if !seen_point {
                    dec_exp += 1;
                }
            }
            b'.' if !seen_point => seen_point = true,
            _ => {
                cur.unget(b);
                break;
            }
        }
        match take(cur) {
            Some(c) => b = c,
            None => break,
        }
    }
    if !any {
        return None;
    }
    // Exponent part.
    if let Some(c) = take(cur) {
        if c == b'e' || c == b'E' {
            let mut e = 0i64;
            let mut eneg = false;
            let mut saw = false;
            let mut c2 = take(cur);
            if let Some(x) = c2 {
                if x == b'-' || x == b'+' {
                    eneg = x == b'-';
                    c2 = take(cur);
                }
            }
            let mut c2v = c2;
            while let Some(x) = c2v {
                if x.is_ascii_digit() {
                    saw = true;
                    e = (e * 10 + (x - b'0') as i64).min(100_000);
                    c2v = take(cur);
                } else {
                    cur.unget(x);
                    break;
                }
            }
            if saw {
                dec_exp += if eneg { -e as i32 } else { e as i32 };
            } else {
                cur.unget(c); // bare 'e' is not part of the number
            }
        } else {
            cur.unget(c);
        }
    }
    let mut v = mant as f64;
    v *= pow10(dec_exp);
    Some(if neg { -v } else { v })
}

fn pow10(e: i32) -> f64 {
    let mut r = 1f64;
    let (mut n, inv) = if e < 0 { (-e, true) } else { (e, false) };
    let mut base = 10f64;
    while n > 0 {
        if n & 1 == 1 {
            r *= base;
        }
        base *= base;
        n >>= 1;
    }
    if inv {
        1.0 / r
    } else {
        r
    }
}
