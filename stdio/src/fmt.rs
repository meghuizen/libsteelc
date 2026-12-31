//! The printf engine. One parser/formatter behind two abstractions:
//! `Sink` (where bytes go: FILE, bounded buffer, counter) and `Args`
//! (where values come from: a C va_list, or a scripted source so the
//! parser can be fuzzed without constructing variadic frames).
//!
//! Floating point is exact: an f64 is m*2^e with m < 2^53, so the value
//! is held as BIG * 10^-k where BIG = m*5^k (e < 0, k = -e) or m*2^e —
//! a base-1e9 limb integer. Every digit printf can ask for is a digit of
//! BIG, and rounding is half-even on the exact decimal expansion.
//!
//! Security: %n is rejected outright (hardening default, SECURITY.md:
//! the write-back gadget is not worth the museum piece). Unknown or
//! unsupported conversions stop formatting with an error instead of
//! walking the va_list out of sync. Width/precision are capped so a
//! hostile format cannot ask for gigabyte padding.

/// Where formatted bytes go.
pub trait Sink {
    /// Deliver bytes; false aborts formatting (stream error).
    fn put(&mut self, s: &[u8]) -> bool;
}

/// Where conversion arguments come from.
pub trait Args {
    /// Next integer-register argument (everything up to 64 bits).
    fn int(&mut self) -> u64;
    /// Next double argument.
    fn float(&mut self) -> f64;
    /// Next pointer argument.
    fn ptr(&mut self) -> usize;
}

/// Hard cap on width/precision: large enough for any real format, small
/// enough that a hostile one cannot demand gigabytes of padding.
pub const MAX_FIELD: usize = 1 << 20;

const F_MINUS: u32 = 1;
const F_PLUS: u32 = 2;
const F_SPACE: u32 = 4;
const F_HASH: u32 = 8;
const F_ZERO: u32 = 16;

/// Length modifiers (how to reinterpret the fetched integer).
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

/// Format `fmt` into `sink`. Returns bytes produced, or None on an
/// invalid/unsupported format or sink failure (C returns -1).
pub fn format(fmt: &[u8], args: &mut dyn Args, sink: &mut dyn Sink) -> Option<usize> {
    let mut out = Counted { inner: sink, n: 0 };
    let mut i = 0usize;
    while i < fmt.len() {
        // Literal run up to the next '%'.
        let start = i;
        while i < fmt.len() && fmt[i] != b'%' {
            i += 1;
        }
        if i > start && !out.put_counted(&fmt[start..i]) {
            return None;
        }
        if i == fmt.len() {
            break;
        }
        i += 1; // past '%'
        if i < fmt.len() && fmt[i] == b'%' {
            if !out.put_counted(b"%") {
                return None;
            }
            i += 1;
            continue;
        }
        // Flags.
        let mut flags = 0u32;
        while i < fmt.len() {
            match fmt[i] {
                b'-' => flags |= F_MINUS,
                b'+' => flags |= F_PLUS,
                b' ' => flags |= F_SPACE,
                b'#' => flags |= F_HASH,
                b'0' => flags |= F_ZERO,
                _ => break,
            }
            i += 1;
        }
        // Width.
        let mut width = 0usize;
        if i < fmt.len() && fmt[i] == b'*' {
            let w = args.int() as i64;
            if w < 0 {
                flags |= F_MINUS;
                width = (-w) as usize;
            } else {
                width = w as usize;
            }
            i += 1;
        } else {
            while i < fmt.len() && fmt[i].is_ascii_digit() {
                width = width
                    .saturating_mul(10)
                    .saturating_add((fmt[i] - b'0') as usize);
                i += 1;
            }
        }
        if width > MAX_FIELD {
            return None;
        }
        // Precision.
        let mut prec: Option<usize> = None;
        if i < fmt.len() && fmt[i] == b'.' {
            i += 1;
            if i < fmt.len() && fmt[i] == b'*' {
                let p = args.int() as i64;
                prec = if p < 0 { None } else { Some(p as usize) };
                i += 1;
            } else {
                let mut p = 0usize;
                while i < fmt.len() && fmt[i].is_ascii_digit() {
                    p = p
                        .saturating_mul(10)
                        .saturating_add((fmt[i] - b'0') as usize);
                    i += 1;
                }
                prec = Some(p);
            }
        }
        if prec.unwrap_or(0) > MAX_FIELD {
            return None;
        }
        // Length modifier.
        let mut len = Len::None;
        while i < fmt.len() {
            len = match (fmt[i], len) {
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
        let &conv = fmt.get(i)?;
        i += 1;
        match conv {
            b'd' | b'i' => {
                let v = sign_extend(args.int(), len);
                let (neg, mag) = if v < 0 {
                    (true, (v as i128).unsigned_abs())
                } else {
                    (false, v as u128)
                };
                if !emit_int(&mut out, mag, 10, false, neg, flags, width, prec, b"") {
                    return None;
                }
            }
            b'u' | b'o' | b'x' | b'X' => {
                let v = zero_extend(args.int(), len) as u128;
                let (base, upper, pfx): (u32, bool, &[u8]) = match conv {
                    b'u' => (10, false, b""),
                    b'o' => (8, false, if flags & F_HASH != 0 { b"0" } else { b"" }),
                    b'x' => (
                        16,
                        false,
                        if flags & F_HASH != 0 && v != 0 {
                            b"0x"
                        } else {
                            b""
                        },
                    ),
                    _ => (
                        16,
                        true,
                        if flags & F_HASH != 0 && v != 0 {
                            b"0X"
                        } else {
                            b""
                        },
                    ),
                };
                if !emit_int(
                    &mut out,
                    v,
                    base,
                    upper,
                    false,
                    flags & !(F_PLUS | F_SPACE),
                    width,
                    prec,
                    pfx,
                ) {
                    return None;
                }
            }
            b'c' => {
                let b = [args.int() as u8];
                if !pad_emit(&mut out, &b, width, flags) {
                    return None;
                }
            }
            b's' => {
                let p = args.ptr() as *const u8;
                let s: &[u8] = if p.is_null() {
                    b"(null)"
                } else {
                    // SAFETY: C contract — %s points at a NUL-terminated
                    // string; precision bounds the scan (musl behavior).
                    unsafe {
                        let max = prec.unwrap_or(usize::MAX);
                        let mut n = 0usize;
                        while n < max && *p.add(n) != 0 {
                            n += 1;
                        }
                        core::slice::from_raw_parts(p, n)
                    }
                };
                let s = &s[..s.len().min(prec.unwrap_or(usize::MAX))];
                if !pad_emit(&mut out, s, width, flags) {
                    return None;
                }
            }
            b'p' => {
                let v = args.ptr() as u128;
                if v == 0 {
                    if !pad_emit(&mut out, b"(nil)", width, flags) {
                        return None;
                    }
                } else if !emit_int(&mut out, v, 16, false, false, flags, width, prec, b"0x") {
                    return None;
                }
            }
            b'f' | b'F' | b'e' | b'E' | b'g' | b'G' | b'a' | b'A' => {
                if len == Len::Ll {
                    return None; // %Lf long double: TODO phase E (f80/f128 ABI)
                }
                let v = args.float();
                if !emit_float(&mut out, v, conv, flags, width, prec) {
                    return None;
                }
            }
            b'n' => return None, // rejected by design (SECURITY.md)
            _ => return None,
        }
    }
    Some(out.n)
}

fn sign_extend(raw: u64, len: Len) -> i64 {
    match len {
        Len::Hh => raw as u8 as i8 as i64,
        Len::H => raw as u16 as i16 as i64,
        Len::None => raw as u32 as i32 as i64,
        _ => raw as i64,
    }
}

fn zero_extend(raw: u64, len: Len) -> u64 {
    match len {
        Len::Hh => raw as u8 as u64,
        Len::H => raw as u16 as u64,
        Len::None => raw as u32 as u64,
        _ => raw,
    }
}

struct Counted<'a> {
    inner: &'a mut dyn Sink,
    n: usize,
}

impl Counted<'_> {
    fn put_counted(&mut self, s: &[u8]) -> bool {
        self.n += s.len();
        self.inner.put(s)
    }

    fn fill(&mut self, c: u8, mut n: usize) -> bool {
        let chunk = [c; 64];
        while n > 0 {
            let k = n.min(64);
            if !self.put_counted(&chunk[..k]) {
                return false;
            }
            n -= k;
        }
        true
    }
}

fn pad_emit(out: &mut Counted, body: &[u8], width: usize, flags: u32) -> bool {
    let pad = width.saturating_sub(body.len());
    if flags & F_MINUS == 0 && !out.fill(b' ', pad) {
        return false;
    }
    if !out.put_counted(body) {
        return false;
    }
    flags & F_MINUS == 0 || out.fill(b' ', pad)
}

/// Integer emission with the full C field logic: sign/space/plus, alt
/// prefix, precision = minimum digits, zero-fill vs space-fill.
#[allow(clippy::too_many_arguments)]
fn emit_int(
    out: &mut Counted,
    mag: u128,
    base: u32,
    upper: bool,
    neg: bool,
    flags: u32,
    width: usize,
    prec: Option<usize>,
    prefix: &[u8],
) -> bool {
    let mut digits = [0u8; 40];
    let mut n = 0usize;
    let mut v = mag;
    let table: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    loop {
        digits[39 - n] = table[(v % base as u128) as usize];
        v /= base as u128;
        n += 1;
        if v == 0 {
            break;
        }
    }
    let mut body = &digits[40 - n..];
    if prec == Some(0) && mag == 0 {
        body = b"";
    }
    let sign: &[u8] = if neg {
        b"-"
    } else if flags & F_PLUS != 0 {
        b"+"
    } else if flags & F_SPACE != 0 {
        b" "
    } else {
        b""
    };
    // '#o' means at least one leading zero.
    let zeros_prec = prec.unwrap_or(0).saturating_sub(body.len());
    let core_len = sign.len() + prefix.len() + zeros_prec + body.len();
    let pad = width.saturating_sub(core_len);
    let zero_pad = flags & F_ZERO != 0 && flags & F_MINUS == 0 && prec.is_none();
    if !zero_pad && flags & F_MINUS == 0 && !out.fill(b' ', pad) {
        return false;
    }
    if !out.put_counted(sign) || !out.put_counted(prefix) {
        return false;
    }
    if zero_pad && !out.fill(b'0', pad) {
        return false;
    }
    if !out.fill(b'0', zeros_prec) || !out.put_counted(body) {
        return false;
    }
    flags & F_MINUS == 0 || out.fill(b' ', pad)
}

// ---- exact float formatting ----

/// Base-1e9 big integer, little-endian limbs, stack-allocated. Big
/// enough for the largest exact f64 expansion (~1100 decimal digits).
struct Big {
    limbs: [u32; 140],
    len: usize,
}

impl Big {
    fn from_u64(v: u64) -> Self {
        let mut b = Big {
            limbs: [0; 140],
            len: 0,
        };
        let mut v = v;
        while v > 0 {
            b.limbs[b.len] = (v % 1_000_000_000) as u32;
            v /= 1_000_000_000;
            b.len += 1;
        }
        b
    }

    /// self *= m (m < 2^32), with carry.
    fn mul_small(&mut self, m: u32) {
        let mut carry = 0u64;
        for l in self.limbs[..self.len].iter_mut() {
            let p = *l as u64 * m as u64 + carry;
            *l = (p % 1_000_000_000) as u32;
            carry = p / 1_000_000_000;
        }
        while carry > 0 {
            self.limbs[self.len] = (carry % 1_000_000_000) as u32;
            carry /= 1_000_000_000;
            self.len += 1;
        }
    }

    /// Total decimal digit count (0 for zero).
    fn ndigits(&self) -> usize {
        if self.len == 0 {
            return 0;
        }
        let top = self.limbs[self.len - 1];
        let mut d = 0;
        let mut t = top;
        while t > 0 {
            d += 1;
            t /= 10;
        }
        (self.len - 1) * 9 + d
    }

    /// Decimal digit at position `idx` counted from the LEAST significant
    /// (idx 0 = units digit of the limb array).
    fn digit(&self, idx: usize) -> u8 {
        let limb = idx / 9;
        if limb >= self.len {
            return 0;
        }
        let mut v = self.limbs[limb];
        for _ in 0..idx % 9 {
            v /= 10;
        }
        (v % 10) as u8
    }
}

/// Exact decimal expansion: value = big * 10^-frac (sign separate).
/// None for nan/inf (handled by the caller).
fn expand(v: f64) -> Option<(bool, Big, usize)> {
    let bits = v.to_bits();
    let neg = bits >> 63 != 0;
    let biased = ((bits >> 52) & 0x7ff) as i32;
    let frac = bits & ((1u64 << 52) - 1);
    if biased == 0x7ff {
        return None;
    }
    let (m, e2) = if biased == 0 {
        (frac, -1074i32) // subnormal
    } else {
        (frac | 1 << 52, biased - 1075)
    };
    let mut big = Big::from_u64(m);
    if e2 >= 0 {
        // m * 2^e2, multiply in <= 2^29 chunks.
        let mut e = e2;
        while e > 0 {
            let k = e.min(29);
            big.mul_small(1u32 << k);
            e -= k;
        }
        Some((neg, big, 0))
    } else {
        // m * 5^k * 10^-k; 5^13 is the largest power of five in u32.
        let mut k = -e2;
        while k > 0 {
            let step = k.min(13);
            big.mul_small(5u32.pow(step as u32));
            k -= step;
        }
        Some((neg, big, (-e2) as usize))
    }
}

/// Round the expansion to `keep_from` (drop all digits below index
/// `keep_from`), half-even on the exact tail. Returns true when the kept
/// part must be incremented by 10^keep_from.
fn round_up_at(big: &Big, keep_from: usize) -> bool {
    if keep_from == 0 {
        return false;
    }
    let first = big.digit(keep_from - 1);
    if first < 5 {
        return false;
    }
    if first > 5 {
        return true;
    }
    for i in (0..keep_from - 1).rev() {
        if big.digit(i) != 0 {
            return true;
        }
        if i == 0 {
            break;
        }
    }
    // Exact half: round to even.
    big.digit(keep_from) % 2 == 1
}

/// Digits of (big rounded at keep_from), most significant first, into
/// `buf`. Returns (digit_count, bumped) where bumped means rounding
/// produced one extra leading digit (9.99 -> 10.0 at the same keep).
fn rounded_digits(big: &Big, keep_from: usize, buf: &mut [u8]) -> (usize, bool) {
    let nd = big.ndigits();
    let kept = nd.saturating_sub(keep_from);
    let up = round_up_at(big, keep_from);
    if kept == 0 {
        buf[0] = if up { b'1' } else { b'0' };
        return (1, up);
    }
    let mut carry = up;
    let mut n = 0usize;
    for pos in 0..kept {
        let mut d = big.digit(keep_from + pos) + u8::from(carry);
        carry = d == 10;
        if carry {
            d = 0;
        }
        buf[n] = b'0' + d;
        n += 1;
    }
    if carry {
        buf[n] = b'1';
        n += 1;
    }
    buf[..n].reverse();
    (n, carry)
}

#[allow(clippy::too_many_arguments)]
fn emit_float(
    out: &mut Counted,
    v: f64,
    conv: u8,
    flags: u32,
    width: usize,
    prec: Option<usize>,
) -> bool {
    let upper = conv.is_ascii_uppercase();
    let lower_conv = conv.to_ascii_lowercase();
    let Some((neg, big, frac)) = expand(v) else {
        // nan / inf.
        let bits = v.to_bits();
        let neg = bits >> 63 != 0;
        let is_nan = bits & ((1u64 << 52) - 1) != 0;
        let mut body = [0u8; 4];
        let text: &[u8] = match (is_nan, upper) {
            (true, false) => b"nan",
            (true, true) => b"NAN",
            (false, false) => b"inf",
            (false, true) => b"INF",
        };
        let mut n = 0;
        if neg {
            body[0] = b'-';
            n = 1;
        }
        body[n..n + 3].copy_from_slice(text);
        return pad_emit(out, &body[..n + 3], width, flags & !F_ZERO);
    };
    if lower_conv == b'a' {
        return emit_hex_float(out, v, upper, flags, width, prec);
    }
    let sign: &[u8] = if neg {
        b"-"
    } else if flags & F_PLUS != 0 {
        b"+"
    } else if flags & F_SPACE != 0 {
        b" "
    } else {
        b""
    };
    let mut digits = [0u8; 1120];
    let nd = big.ndigits();
    // Highest decimal exponent: digit index nd-1 has weight 10^(nd-1-frac).
    let (kind, p) = match lower_conv {
        b'f' => (b'f', prec.unwrap_or(6)),
        b'e' => (b'e', prec.unwrap_or(6)),
        _ => {
            // %g: P significant digits; style by the exponent AFTER
            // rounding to P digits (9.99e2 at P=2 becomes 1.0e3).
            let pg = match prec.unwrap_or(6) {
                0 => 1,
                p => p,
            };
            let mut exp10 = if nd == 0 {
                0
            } else {
                nd as i64 - 1 - frac as i64
            };
            let keep = nd.saturating_sub(pg);
            let (_, bumped) = rounded_digits(&big, keep, &mut digits);
            if bumped {
                exp10 += 1;
            }
            if exp10 >= -4 && exp10 < pg as i64 {
                (b'f', (pg as i64 - 1 - exp10).max(0) as usize)
            } else {
                (b'e', pg - 1)
            }
        }
    };
    let strip_zeros = lower_conv == b'g' && flags & F_HASH == 0;
    let mut body = [0u8; 1200];
    let blen = if kind == b'f' {
        // Keep digits down to 10^-p: drop those below index frac - p.
        let keep_from = frac.saturating_sub(p);
        let (cnt, _) = rounded_digits(&big, keep_from, &mut digits);
        // cnt digits with the lowest at weight 10^-(min(frac,p)).
        let fdigits = frac.min(p);
        build_fixed(&digits[..cnt], fdigits, p, strip_zeros, &mut body)
    } else {
        // %e: p digits after the point = p+1 significant digits.
        let keep = nd.saturating_sub(p + 1);
        let (cnt, bumped) = rounded_digits(&big, keep, &mut digits);
        let mut exp10 = if nd == 0 {
            0
        } else {
            nd as i64 - 1 - frac as i64
        };
        if bumped {
            exp10 += 1;
        }
        build_sci(
            &digits[..cnt.min(p + 1)],
            exp10,
            p,
            strip_zeros,
            upper,
            &mut body,
        )
    };
    let core_len = sign.len() + blen;
    let pad = width.saturating_sub(core_len);
    let zero_pad = flags & F_ZERO != 0 && flags & F_MINUS == 0;
    if !zero_pad && flags & F_MINUS == 0 && !out.fill(b' ', pad) {
        return false;
    }
    if !out.put_counted(sign) {
        return false;
    }
    if zero_pad && !out.fill(b'0', pad) {
        return false;
    }
    if !out.put_counted(&body[..blen]) {
        return false;
    }
    flags & F_MINUS == 0 || out.fill(b' ', pad)
}

/// Lay out fixed notation from MSB-first digits whose last digit has
/// weight 10^-fdigits, printing exactly `p` fractional digits (or fewer
/// when `strip`, %g style).
fn build_fixed(digits: &[u8], fdigits: usize, p: usize, strip: bool, body: &mut [u8]) -> usize {
    let int_digits = digits.len().saturating_sub(fdigits);
    let mut n = 0usize;
    if int_digits == 0 {
        body[n] = b'0';
        n += 1;
    } else {
        body[n..n + int_digits].copy_from_slice(&digits[..int_digits]);
        n += int_digits;
    }
    // Fraction slots, right-aligned under 10^-1..10^-fdigits.
    let mut fr = [b'0'; 1120];
    let have = digits.len() - int_digits;
    fr[fdigits - have..fdigits].copy_from_slice(&digits[int_digits..]);
    let mut fcount = p;
    if strip {
        let upto = p.min(fdigits);
        fcount = fr[..upto]
            .iter()
            .rposition(|&c| c != b'0')
            .map_or(0, |i| i + 1);
    }
    if fcount > 0 {
        body[n] = b'.';
        n += 1;
        let from_src = fcount.min(fdigits);
        body[n..n + from_src].copy_from_slice(&fr[..from_src]);
        n += from_src;
        for _ in from_src..fcount {
            body[n] = b'0';
            n += 1;
        }
    }
    n
}

/// Lay out scientific notation d.ddd e±XX.
fn build_sci(
    digits: &[u8],
    exp10: i64,
    p: usize,
    strip: bool,
    upper: bool,
    body: &mut [u8],
) -> usize {
    let mut n = 0usize;
    body[n] = if digits.is_empty() { b'0' } else { digits[0] };
    n += 1;
    let mut frac = [b'0'; 64];
    let have = digits.len().saturating_sub(1).min(frac.len());
    frac[..have].copy_from_slice(&digits[1..1 + have]);
    let mut fcount = p;
    if strip {
        fcount = frac[..p.min(frac.len())]
            .iter()
            .rposition(|&c| c != b'0')
            .map_or(0, |i| i + 1);
    }
    if fcount > 0 {
        body[n] = b'.';
        n += 1;
        for k in 0..fcount {
            body[n] = if k < frac.len() { frac[k] } else { b'0' };
            n += 1;
        }
    }
    body[n] = if upper { b'E' } else { b'e' };
    n += 1;
    let (es, mag) = if exp10 < 0 {
        (b'-', (-exp10) as u64)
    } else {
        (b'+', exp10 as u64)
    };
    body[n] = es;
    n += 1;
    let mut tmp = [0u8; 20];
    let mut t = 0;
    let mut m = mag;
    loop {
        tmp[t] = b'0' + (m % 10) as u8;
        m /= 10;
        t += 1;
        if m == 0 {
            break;
        }
    }
    while t < 2 {
        tmp[t] = b'0';
        t += 1;
    }
    for k in (0..t).rev() {
        body[n] = tmp[k];
        n += 1;
    }
    n
}

/// %a: exact hexadecimal float, trivially exact from the bits.
fn emit_hex_float(
    out: &mut Counted,
    v: f64,
    upper: bool,
    flags: u32,
    width: usize,
    prec: Option<usize>,
) -> bool {
    let bits = v.to_bits();
    let neg = bits >> 63 != 0;
    let biased = ((bits >> 52) & 0x7ff) as i64;
    let mut frac = bits & ((1u64 << 52) - 1);
    let (lead, e2) = if biased == 0 {
        if frac == 0 {
            (0u8, 0i64)
        } else {
            (0u8, -1022)
        }
    } else {
        (1u8, biased - 1023)
    };
    // Round the 13 hex fraction digits to prec when given (half-even).
    let mut hex = [0u8; 13];
    for (k, h) in hex.iter_mut().enumerate() {
        *h = ((frac >> (48 - 4 * k)) & 0xf) as u8;
    }
    let mut nhex = 13usize;
    while nhex > 0 && hex[nhex - 1] == 0 {
        nhex -= 1;
    }
    let mut lead = lead;
    if let Some(p) = prec {
        if p < nhex {
            let first = hex[p];
            let rest_nonzero = hex[p + 1..13].iter().any(|&h| h != 0) || first & 0x7 != 0;
            let half = first >= 8;
            let mut up = half && (rest_nonzero || first > 8);
            if half && !up {
                let prev = if p == 0 { lead } else { hex[p - 1] };
                up = prev & 1 == 1;
            }
            if up {
                let mut k = p;
                loop {
                    if k == 0 {
                        lead += 1; // 1.f..f -> 2.0 (still one hex digit)
                        break;
                    }
                    k -= 1;
                    if hex[k] == 0xf {
                        hex[k] = 0;
                    } else {
                        hex[k] += 1;
                        break;
                    }
                }
            }
            nhex = p;
        }
        frac = 0; // silence unused after this point
        let _ = frac;
    }
    let table: &[u8; 16] = if upper {
        b"0123456789ABCDEF"
    } else {
        b"0123456789abcdef"
    };
    let mut body = [0u8; 64];
    let mut n = 0;
    body[n..n + 2].copy_from_slice(if upper { b"0X" } else { b"0x" });
    n += 2;
    body[n] = b'0' + lead;
    n += 1;
    let show = prec.map_or(nhex, |p| p.min(32));
    if show > 0 || flags & F_HASH != 0 {
        body[n] = b'.';
        n += 1;
        for k in 0..show {
            body[n] = table[if k < 13 { hex[k] as usize } else { 0 }];
            n += 1;
        }
    }
    body[n] = if upper { b'P' } else { b'p' };
    n += 1;
    let (es, mag) = if e2 < 0 { (b'-', -e2) } else { (b'+', e2) };
    body[n] = es;
    n += 1;
    let mut tmp = [0u8; 8];
    let mut t = 0;
    let mut m = mag as u64;
    loop {
        tmp[t] = b'0' + (m % 10) as u8;
        m /= 10;
        t += 1;
        if m == 0 {
            break;
        }
    }
    for k in (0..t).rev() {
        body[n] = tmp[k];
        n += 1;
    }
    let sign: &[u8] = if neg {
        b"-"
    } else if flags & F_PLUS != 0 {
        b"+"
    } else if flags & F_SPACE != 0 {
        b" "
    } else {
        b""
    };
    let pad = width.saturating_sub(sign.len() + n);
    if flags & F_MINUS == 0 && flags & F_ZERO == 0 && !out.fill(b' ', pad) {
        return false;
    }
    if !out.put_counted(sign) {
        return false;
    }
    if flags & F_ZERO != 0 && flags & F_MINUS == 0 {
        if !out.put_counted(&body[..2]) || !out.fill(b'0', pad) || !out.put_counted(&body[2..n]) {
            return false;
        }
    } else if !out.put_counted(&body[..n]) {
        return false;
    }
    flags & F_MINUS == 0 || out.fill(b' ', pad)
}
