//! strtod/strtof and the strtol family: correctly rounded, no tables.
//!
//! Decimal floats: parse the digit string exactly (capped at 800
//! significant digits plus a sticky bit — beyond that only "there is
//! more" can matter), make a fast ~1-ulp guess, then walk ulp by ulp
//! deciding each step with an EXACT comparison: the input is a decimal
//! integer times a power of ten, every IEEE midpoint is (2m±1)*2^(e-1),
//! and big.rs expands both sides to exact decimal digit streams. Ties
//! round half-even, like the hardware. The same comparison decides
//! overflow (against the max-finite/infinity midpoint) and subnormal/
//! zero boundaries, so the full range is correct, not just the easy
//! middle.
//!
//! Hex floats (0x1.8p+3) are exact by construction: 64 mantissa bits
//! accumulated with a sticky bit, rounded half-even to the target once.
//!
//! strtof runs the same machinery on the f32 grid directly — rounding
//! through f64 first would double-round.
//!
//! errno (ERANGE) is NOT set yet: errno lives in the steelc TCB and
//! these functions must also run on host-libc threads in hosted tests;
//! the take-charge __errno_location wiring is TODO phase F. Return
//! values (HUGE_VAL, 0) follow C.

use crate::big::expand_raw;
use crate::pow5::{POW5, POW5_MAX_Q, POW5_MIN_Q};

/// Random-access byte source the parsers scan. The accesses are
/// effectively sequential with O(1) lookahead, so a streaming source
/// (like a wide string viewed as bytes) stays O(n) overall. Implemented
/// by `[u8]` (the C-string path) and `WideSrc` (the wcsto* path); the
/// parsers above never materialize the input, so arbitrarily long digit
/// runs cost no memory on either source.
pub trait ByteSrc {
    /// Byte at offset `i`, None at/after the end of input.
    fn at(&self, i: usize) -> Option<u8>;
    /// Eight consecutive bytes starting at `i` (little-endian), for the
    /// SWAR digit fast path. None is always a correct answer (the
    /// callers fall back to the per-byte path).
    fn read8(&self, i: usize) -> Option<u64> {
        let _ = i;
        None
    }
}

impl ByteSrc for [u8] {
    #[inline]
    fn at(&self, i: usize) -> Option<u8> {
        self.get(i).copied()
    }
    #[inline]
    fn read8(&self, i: usize) -> Option<u64> {
        self.get(i..i + 8)
            .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
    }
}

impl<const N: usize> ByteSrc for [u8; N] {
    #[inline]
    fn at(&self, i: usize) -> Option<u8> {
        self.as_slice().at(i)
    }
    #[inline]
    fn read8(&self, i: usize) -> Option<u64> {
        self.as_slice().read8(i)
    }
}

/// A 0-terminated wide (wchar_t = u32) string viewed as a byte source —
/// musl's wcstox model: ASCII passes through, everything else becomes
/// '@', which can never be part of a number and therefore ends the
/// numeric token exactly where musl ends it. One byte = one wide char,
/// so a consumed length maps 1:1 onto wide elements for endptr.
///
/// Deviation (documented): musl stores the LOW BYTE of a (signed)
/// negative wchar_t into its byte buffer; we map every value >= 0x80 to
/// '@'. This differs only for invalid wide strings containing negative
/// wchar_t values whose low byte happens to be numeric.
///
/// Never reads past the terminator: the probe frontier advances one
/// element at a time and stops at the first NUL.
pub struct WideSrc {
    p: *const u32,
    /// Elements proven non-NUL (indices < probed are inside the string).
    probed: core::cell::Cell<usize>,
    /// Offset of the terminator once seen.
    end: core::cell::Cell<Option<usize>>,
}

impl WideSrc {
    /// # Safety
    /// `p` points to a 0-terminated u32 string that outlives the source.
    pub unsafe fn new(p: *const u32) -> Self {
        WideSrc {
            p,
            probed: core::cell::Cell::new(0),
            end: core::cell::Cell::new(None),
        }
    }
}

impl ByteSrc for WideSrc {
    fn at(&self, i: usize) -> Option<u8> {
        if let Some(e) = self.end.get() {
            if i >= e {
                return None;
            }
        }
        while self.probed.get() <= i {
            let k = self.probed.get();
            // SAFETY: k == 0 or element k-1 was non-NUL, so index k is
            // still inside the string (at worst its terminator).
            let v = unsafe { *self.p.add(k) };
            if v == 0 {
                self.end.set(Some(k));
                return None;
            }
            self.probed.set(k + 1);
        }
        // SAFETY: i < probed, proven non-NUL and inside the string.
        let v = unsafe { *self.p.add(i) };
        Some(if v < 128 { v as u8 } else { b'@' })
    }
}

/// A parsed decimal: digits[..n] (MSB first, no leading zero), the
/// exponent of the most significant digit (value = 0.digits * 10^(msd_exp+1)),
/// and a sticky flag for truncated-away nonzero digits.
struct Decimal {
    digits: [u8; 800],
    n: usize,
    msd_exp: i64,
    neg: bool,
    sticky: bool,
}

/// How many bytes of `s` a float occupies, with the parsed value.
pub struct FloatResult {
    /// The value (f64 grid; strtof re-rounds on the f32 grid itself).
    pub value: f64,
    /// Bytes consumed (C's endptr offset); 0 = no conversion.
    pub len: usize,
    /// C's ERANGE condition: overflow to infinity, or underflow (a
    /// nonzero input that rounds to zero or a subnormal).
    pub erange: bool,
}

/// Float spec for the generic driver.
trait Grid {
    const MANT_BITS: u32;
    const MAX_EXP: i32; // exponent of 2 for which value overflows (2^MAX_EXP = inf boundary base)
    const MIN_EXP2: i32; // exponent of the least subnormal (2^MIN_EXP2)
    fn from_parts(m: u64, e2: i32) -> f64;
    fn decompose(v: f64) -> (u64, i32); // (mantissa incl. hidden bit or subnormal, e2 such that v = m*2^e2)
    fn next_up(v: f64) -> f64;
    fn next_down(v: f64) -> f64;
    fn max_finite() -> f64;
    fn min_subnormal() -> f64;
}

struct F64;
impl Grid for F64 {
    const MANT_BITS: u32 = 52;
    const MAX_EXP: i32 = 1024;
    const MIN_EXP2: i32 = -1074;
    fn from_parts(m: u64, e2: i32) -> f64 {
        // m in [2^52, 2^53) normal, or subnormal with e2 == MIN_EXP2.
        if m == 0 {
            return 0.0;
        }
        if e2 <= Self::MIN_EXP2 && m < 1 << 52 {
            return f64::from_bits(m);
        }
        f64::from_bits(((e2 + 1075) as u64) << 52 | (m & ((1 << 52) - 1)))
    }
    fn decompose(v: f64) -> (u64, i32) {
        let bits = v.to_bits() & !(1 << 63);
        let biased = (bits >> 52) as i32;
        let frac = bits & ((1 << 52) - 1);
        if biased == 0 {
            (frac, -1074)
        } else {
            (frac | 1 << 52, biased - 1075)
        }
    }
    fn next_up(v: f64) -> f64 {
        v.next_up()
    }
    fn next_down(v: f64) -> f64 {
        v.next_down()
    }
    fn max_finite() -> f64 {
        f64::MAX
    }
    fn min_subnormal() -> f64 {
        f64::from_bits(1)
    }
}

struct F32;
impl Grid for F32 {
    const MANT_BITS: u32 = 23;
    const MAX_EXP: i32 = 128;
    const MIN_EXP2: i32 = -149;
    fn from_parts(m: u64, e2: i32) -> f64 {
        if m == 0 {
            return 0.0;
        }
        if e2 <= Self::MIN_EXP2 && m < 1 << 23 {
            return f32::from_bits(m as u32) as f64;
        }
        f32::from_bits(((e2 + 150) as u32) << 23 | (m as u32 & ((1 << 23) - 1))) as f64
    }
    fn decompose(v: f64) -> (u64, i32) {
        let bits = (v as f32).to_bits() & !(1 << 31);
        let biased = (bits >> 23) as i32;
        let frac = (bits & ((1 << 23) - 1)) as u64;
        if biased == 0 {
            (frac, -149)
        } else {
            (frac | 1 << 23, biased - 150)
        }
    }
    fn next_up(v: f64) -> f64 {
        (v as f32).next_up() as f64
    }
    fn next_down(v: f64) -> f64 {
        (v as f32).next_down() as f64
    }
    fn max_finite() -> f64 {
        f32::MAX as f64
    }
    fn min_subnormal() -> f64 {
        f32::from_bits(1) as f64
    }
}

/// Compare the decimal input against the EXACT value m*2^e2.
/// Returns Less/Equal/Greater for input vs value.
fn cmp_exact(dec: &Decimal, m: u64, e2: i32) -> core::cmp::Ordering {
    use core::cmp::Ordering::*;
    let (big, frac) = expand_raw(m, e2);
    let nd = big.ndigits();
    if nd == 0 {
        return if dec.n == 0 && !dec.sticky {
            Equal
        } else {
            Greater
        };
    }
    if dec.n == 0 && !dec.sticky {
        return Less;
    }
    // Value's MSD exponent: digit nd-1 has weight 10^(nd-1-frac).
    let v_msd = nd as i64 - 1 - frac as i64;
    if dec.msd_exp != v_msd {
        return if dec.msd_exp > v_msd { Greater } else { Less };
    }
    // Same leading weight: compare digit streams MSB-first.
    let longest = dec.n.max(nd);
    for j in 0..longest {
        let a = if j < dec.n { dec.digits[j] } else { 0 };
        let b = if j < nd { big.digit(nd - 1 - j) } else { 0 };
        if a != b {
            return if a > b { Greater } else { Less };
        }
    }
    if dec.sticky {
        Greater
    } else {
        Equal
    }
}

/// Eisel-Lemire: w * 10^q correctly rounded on grid G, or None when the
/// 128-bit product cannot prove the rounding (rare; the exact big-int
/// walk then decides). The hot path for everything the tiny exact-f64
/// path does not cover: two 64x64->128 multiplications and a table read.
/// Conservative by construction — every tie or boundary suspicion
/// returns None rather than guessing.
fn eisel_lemire<G: Grid>(w: u64, q: i64) -> Option<f64> {
    if w == 0 {
        return Some(0.0);
    }
    if !(POW5_MIN_Q..=POW5_MAX_Q).contains(&q) {
        return None; // far over/underflow: let the walk classify it
    }
    let lz = w.leading_zeros();
    let w = w << lz;
    let (hi5, lo5) = POW5[(q - POW5_MIN_Q) as usize];
    // 128-bit approximation of w * 5^q, widened once if the low bits
    // leave the rounding in doubt.
    let mask = u64::MAX >> (G::MANT_BITS + 3);
    let first = w as u128 * hi5 as u128;
    let (mut p_hi, mut p_lo) = ((first >> 64) as u64, first as u64);
    if p_hi & mask == mask {
        let second = w as u128 * lo5 as u128;
        let add = (second >> 64) as u64;
        let (lo2, carry) = p_lo.overflowing_add(add);
        p_lo = lo2;
        if carry {
            p_hi = p_hi.wrapping_add(1);
        }
        if p_hi & mask == mask && p_lo.wrapping_add(w) < p_lo {
            return None; // still ambiguous after the second product
        }
    }
    let upperbit = (p_hi >> 63) as i32;
    let shift = upperbit + 64 - G::MANT_BITS as i32 - 3;
    let mut mantissa = p_hi >> shift;
    // power2 of the leading bit: log2(10^q) approx + normalization.
    let power2 = ((217_706 * q) >> 16) as i32 + 63 + upperbit - lz as i32;
    // Normal range only; subnormals and the inf boundary go to the walk.
    let e_min = G::MIN_EXP2 + G::MANT_BITS as i32; // smallest normal exponent of the leading bit
    if power2 < e_min + 1 || power2 >= G::MAX_EXP {
        return None;
    }
    // Round-to-even trap: a mantissa ending in 0b01 with nothing below
    // could be a true halfway case the truncated table cannot settle.
    if p_lo <= 1
        && mantissa & 0b11 == 0b01
        && (mantissa << shift) == p_hi
        && (-27..=55).contains(&q)
    {
        return None; // possible exact tie: exact walk decides
    }
    mantissa += mantissa & 1; // round up on the half bit
    mantissa >>= 1;
    let (mantissa, power2) = if mantissa >> (G::MANT_BITS + 1) != 0 {
        (mantissa >> 1, power2 + 1)
    } else {
        (mantissa, power2)
    };
    if power2 >= G::MAX_EXP {
        return None;
    }
    Some(G::from_parts(mantissa, power2 - G::MANT_BITS as i32))
}

/// Slow exact path: ulp walk with big-int halfway comparisons. Only
/// reached when Eisel-Lemire reports ambiguity (rare). Sign is applied
/// by the caller.
fn round_slow<G: Grid>(dec: &Decimal) -> f64 {
    if dec.n == 0 {
        return 0.0;
    }
    // Initial guess within a few ulp: 19 digits times a power of ten.
    let mut m19 = 0u64;
    let take = dec.n.min(19);
    for &d in &dec.digits[..take] {
        m19 = m19 * 10 + d as u64;
    }
    let guess_exp = dec.msd_exp + 1 - take as i64;
    let mut v = apply_pow10(m19 as f64, guess_exp);
    if G::MANT_BITS != 52 {
        v = v as f32 as f64;
    }
    // Clamp into the finite grid so midpoint walking has a footing.
    if v.is_infinite() || v > G::max_finite() {
        v = G::max_finite();
    }
    if v == 0.0 {
        v = G::min_subnormal();
    }
    // Walk ulps with exact comparisons (the guess is near; bounded walk).
    for _ in 0..1100 {
        let (m, e2) = G::decompose(v);
        // Upper midpoint: between v and next_up(v) = (2m+1) * 2^(e2-1).
        match cmp_exact(dec, 2 * m + 1, e2 - 1) {
            core::cmp::Ordering::Greater => {
                if v == G::max_finite() {
                    return f64::INFINITY; // beyond the overflow midpoint
                }
                v = G::next_up(v);
                continue;
            }
            core::cmp::Ordering::Equal => {
                // Tie: to even.
                return if m & 1 == 1 {
                    if v == G::max_finite() {
                        f64::INFINITY
                    } else {
                        G::next_up(v)
                    }
                } else {
                    v
                };
            }
            core::cmp::Ordering::Less => {}
        }
        // Lower midpoint: between next_down(v) and v.
        let down = G::next_down(v);
        if down < 0.0 || v == 0.0 {
            return v.max(0.0);
        }
        if down == 0.0 {
            // Underflow boundary: midpoint(0, min_sub) = min_sub / 2.
            let (ms, es) = G::decompose(G::min_subnormal());
            match cmp_exact(dec, ms, es - 1) {
                core::cmp::Ordering::Greater => return v,
                core::cmp::Ordering::Equal => return 0.0, // tie to even (0)
                core::cmp::Ordering::Less => return 0.0,
            }
        }
        let (md, ed) = G::decompose(down);
        match cmp_exact(dec, 2 * md + 1, ed - 1) {
            core::cmp::Ordering::Less => {
                v = down;
                continue;
            }
            core::cmp::Ordering::Equal => {
                // Tie between down and v: pick the even mantissa.
                return if md & 1 == 0 { down } else { v };
            }
            core::cmp::Ordering::Greater => return v,
        }
    }
    v // unreachable in practice: the guess is within a few ulp
}

fn pow10_exact(e: u32) -> f64 {
    // 10^0..10^22 are exact in f64.
    let mut r = 1f64;
    for _ in 0..e {
        r *= 10.0;
    }
    r
}

fn apply_pow10(m: f64, e: i64) -> f64 {
    // Two-step application bounds the error to a few ulp — good enough
    // for a guess that exact comparisons then correct.
    let mut v = m;
    let mut e = e;
    while e > 0 {
        let k = e.min(280);
        v *= pow10_approx(k as i32);
        e -= k;
        if v.is_infinite() {
            return v;
        }
    }
    while e < 0 {
        let k = e.max(-280);
        v *= pow10_approx(k as i32);
        e -= k;
        if v == 0.0 {
            return v;
        }
    }
    v
}

fn pow10_approx(e: i32) -> f64 {
    let mut r = 1f64;
    let mut base = 10f64;
    let (mut n, inv) = (e.unsigned_abs(), e < 0);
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

/// Single-pass significand scan: no digit buffer, no zeroing — the hot
/// path keeps only the first 19 significant digits in a u64. The full
/// digit array (parse_decimal) is materialized only when Eisel-Lemire
/// reports ambiguity.
struct Quick {
    m: u64,       // first min(n_sig, 19) significant digits
    n_sig: u64,   // total significant digits (incl. dropped)
    msd_exp: i64, // decimal exponent of the most significant digit
    neg: bool,
    truncated: bool, // a NONZERO digit was dropped beyond the 19
    end: usize,      // bytes consumed from the start of `s`
}

/// SWAR: do 8 bytes hold 8 ASCII digits?
#[inline]
fn is_8digits(v: u64) -> bool {
    let a = v.wrapping_add(0x4646_4646_4646_4646);
    let b = v.wrapping_sub(0x3030_3030_3030_3030);
    (a | b) & 0x8080_8080_8080_8080 == 0
}

/// SWAR: 8 ASCII digits (little-endian load) to their value, three
/// multiply-and-mask steps (the classic fast_float reduction).
#[inline]
fn parse_8digits(mut v: u64) -> u64 {
    const MASK: u64 = 0x0000_00FF_0000_00FF;
    const MUL1: u64 = 0x000F_4240_0000_0064; // 100 + (1_000_000 << 32)
    const MUL2: u64 = 0x0000_2710_0000_0001; // 1 + (10_000 << 32)
    v -= 0x3030_3030_3030_3030;
    v = (v * 10) + (v >> 8);
    let v1 = (v & MASK).wrapping_mul(MUL1);
    let v2 = ((v >> 16) & MASK).wrapping_mul(MUL2);
    (v1.wrapping_add(v2) >> 32) as u32 as u64
}

fn quick_parse<S: ByteSrc + ?Sized>(s: &S, start: usize) -> Option<Quick> {
    let mut i = start;
    let mut q = Quick {
        m: 0,
        n_sig: 0,
        msd_exp: 0,
        neg: false,
        truncated: false,
        end: 0,
    };
    match s.at(i) {
        Some(b'-') => {
            q.neg = true;
            i += 1;
        }
        Some(b'+') => i += 1,
        _ => {}
    }
    let mut any = false;
    let mut seen_point = false;
    let mut int_digits = 0i64;
    let mut lead_zero_frac = 0i64;
    // Phase A: leading zeros and the point carry no significance.
    loop {
        match s.at(i) {
            Some(b'0') => {
                any = true;
                if seen_point {
                    lead_zero_frac += 1;
                }
            }
            Some(b'.') if !seen_point => seen_point = true,
            _ => break,
        }
        i += 1;
    }
    // Phase B: significant digits — SWAR 8-at-a-time while they fit the
    // 19-digit mantissa, per-byte at the boundaries, SWAR again for the
    // counted-only tail of very long inputs.
    loop {
        while q.n_sig + 8 <= 19 {
            let Some(c) = s.read8(i) else { break };
            if !is_8digits(c) {
                break;
            }
            q.m = q.m * 100_000_000 + parse_8digits(c);
            q.n_sig += 8;
            if !seen_point {
                int_digits += 8;
            }
            i += 8;
        }
        match s.at(i) {
            Some(b) if b.is_ascii_digit() => {
                let d = (b - b'0') as u64;
                if q.n_sig < 19 {
                    q.m = q.m * 10 + d;
                } else {
                    q.truncated |= d != 0;
                }
                q.n_sig += 1;
                if !seen_point {
                    int_digits += 1;
                }
                i += 1;
                if q.n_sig >= 19 {
                    while let Some(c) = s.read8(i) {
                        if !is_8digits(c) {
                            break;
                        }
                        q.truncated |= c != 0x3030_3030_3030_3030;
                        q.n_sig += 8;
                        if !seen_point {
                            int_digits += 8;
                        }
                        i += 8;
                    }
                }
            }
            Some(b'.') if !seen_point => {
                seen_point = true;
                i += 1;
            }
            _ => break,
        }
    }
    any |= q.n_sig > 0;
    if !any {
        return None;
    }
    q.msd_exp = if int_digits > 0 {
        int_digits - 1
    } else {
        -1 - lead_zero_frac
    };
    if let Some(e) = s.at(i) {
        if e == b'e' || e == b'E' {
            let mut j = i + 1;
            let mut eneg = false;
            if let Some(sgn) = s.at(j) {
                if sgn == b'-' || sgn == b'+' {
                    eneg = sgn == b'-';
                    j += 1;
                }
            }
            let mut val = 0i64;
            let mut saw = false;
            while let Some(d) = s.at(j) {
                if !d.is_ascii_digit() {
                    break;
                }
                saw = true;
                val = (val * 10 + (d - b'0') as i64).min(1_000_000);
                j += 1;
            }
            if saw {
                q.msd_exp += if eneg { -val } else { val };
                i = j;
            }
        }
    }
    q.end = i;
    Some(q)
}

/// The byte cursor for parsing (whitespace already skipped by callers
/// that want C strtod semantics — parse() skips it itself).
fn parse_decimal<S: ByteSrc + ?Sized>(s: &S, at: &mut usize) -> Option<Decimal> {
    let mut dec = Decimal {
        digits: [0; 800],
        n: 0,
        msd_exp: 0,
        neg: false,
        sticky: false,
    };
    let mut i = *at;
    match s.at(i) {
        Some(b'-') => {
            dec.neg = true;
            i += 1;
        }
        Some(b'+') => i += 1,
        _ => {}
    }
    let mut any = false;
    let mut seen_point = false;
    let mut int_digits = 0i64; // digits before the point (significant)
    let mut lead_zero_frac = 0i64; // zeros right after the point before the first sig digit
    while let Some(b) = s.at(i) {
        match b {
            b'0'..=b'9' => {
                any = true;
                let d = b - b'0';
                if dec.n == 0 && d == 0 {
                    if seen_point {
                        lead_zero_frac += 1;
                    }
                    // leading integer zeros carry no weight
                } else {
                    if dec.n < 800 {
                        dec.digits[dec.n] = d;
                        dec.n += 1;
                    } else if d != 0 {
                        dec.sticky = true;
                    }
                    if !seen_point {
                        int_digits += 1;
                    }
                }
            }
            b'.' if !seen_point => seen_point = true,
            _ => break,
        }
        i += 1;
    }
    if !any {
        return None;
    }
    // Exponent of the MSD: with int_digits significant integer digits the
    // MSD weighs 10^(int_digits-1); a pure fraction starts below zero.
    dec.msd_exp = if int_digits > 0 {
        int_digits - 1
    } else {
        -1 - lead_zero_frac
    };
    // Optional exponent part.
    if let Some(e) = s.at(i) {
        if e == b'e' || e == b'E' {
            let mut j = i + 1;
            let mut eneg = false;
            if let Some(sgn) = s.at(j) {
                if sgn == b'-' || sgn == b'+' {
                    eneg = sgn == b'-';
                    j += 1;
                }
            }
            let mut val = 0i64;
            let mut saw = false;
            while let Some(d) = s.at(j) {
                if !d.is_ascii_digit() {
                    break;
                }
                saw = true;
                val = (val * 10 + (d - b'0') as i64).min(1_000_000);
                j += 1;
            }
            if saw {
                dec.msd_exp += if eneg { -val } else { val };
                i = j;
            }
        }
    }
    *at = i;
    Some(dec)
}

/// Hex float 0x1.8p+3: exact mantissa accumulation, one half-even round.
/// Bookkeeping rule: value = M * 2^e2 where M keeps the top <= 60 bits;
/// a digit that does not fit raises e2 by 4 (it sits above M's LSB), a
/// fractional digit lowers e2 by 4 (it moves the point), and both can
/// apply to the same digit.
fn parse_hex<G: Grid, S: ByteSrc + ?Sized>(s: &S, at: &mut usize, neg: bool) -> Option<f64> {
    let mut i = *at; // positioned after "0x"
    let mut m = 0u64;
    let mut sticky = false;
    let mut e2 = 0i64;
    let mut any = false;
    let mut seen_point = false;
    while let Some(b) = s.at(i) {
        let d = match b {
            b'0'..=b'9' => b - b'0',
            b'a'..=b'f' => b - b'a' + 10,
            b'A'..=b'F' => b - b'A' + 10,
            b'.' if !seen_point => {
                seen_point = true;
                i += 1;
                continue;
            }
            _ => break,
        };
        any = true;
        if m >> 59 == 0 {
            m = m << 4 | d as u64;
        } else {
            sticky |= d != 0;
            e2 += 4;
        }
        if seen_point {
            e2 -= 4;
        }
        i += 1;
    }
    if !any {
        return None;
    }
    // Binary exponent part.
    if let Some(p) = s.at(i) {
        if p == b'p' || p == b'P' {
            let mut j = i + 1;
            let mut eneg = false;
            if let Some(sgn) = s.at(j) {
                if sgn == b'-' || sgn == b'+' {
                    eneg = sgn == b'-';
                    j += 1;
                }
            }
            let mut val = 0i64;
            let mut saw = false;
            while let Some(d) = s.at(j) {
                if !d.is_ascii_digit() {
                    break;
                }
                saw = true;
                val = (val * 10 + (d - b'0') as i64).min(1 << 20);
                j += 1;
            }
            if saw {
                e2 += if eneg { -val } else { val };
                i = j;
            }
        }
    }
    *at = i;
    if m == 0 {
        return Some(if neg { -0.0 } else { 0.0 });
    }
    // Normalize to exactly MANT_BITS+1 bits, half-even.
    let want = G::MANT_BITS as i32 + 1;
    let have = 64 - m.leading_zeros() as i32;
    // e2 is the exponent of M's LSB; the leading bit sits at e2 + have-1.
    let e_lead = e2 + (have - 1) as i64;
    let v = if have > want {
        let drop = (have - want) as u32;
        let rest = m & ((1u64 << drop) - 1);
        let half = 1u64 << (drop - 1);
        let mut kept = m >> drop;
        let mut e_lead = e_lead;
        if rest > half || (rest == half && (sticky || kept & 1 == 1)) {
            kept += 1;
            if kept >> want != 0 {
                kept >>= 1;
                e_lead += 1;
            }
        }
        build_from_norm::<G>(kept, e_lead, sticky || rest != 0)
    } else {
        build_from_norm::<G>(m << (want - have), e_lead, sticky)
    };
    Some(if neg { -v } else { v })
}

/// Place a (MANT_BITS+1)-bit normalized mantissa at binary exponent e2
/// (exponent of the leading bit) onto the grid, handling subnormals,
/// with half-even on the subnormal shift.
fn build_from_norm<G: Grid>(m: u64, e2: i64, sticky: bool) -> f64 {
    let want = G::MANT_BITS as i32 + 1;
    let e_lsb = e2 - (want - 1) as i64;
    if e2 >= G::MAX_EXP as i64 {
        return f64::INFINITY;
    }
    if e_lsb >= G::MIN_EXP2 as i64 {
        return G::from_parts(m, e_lsb as i32);
    }
    // Subnormal: shift right with one more rounding.
    let drop = (G::MIN_EXP2 as i64 - e_lsb) as u32;
    if drop >= 64 {
        return 0.0;
    }
    let rest = m & ((1u64 << drop) - 1);
    let half = 1u64 << (drop - 1);
    let mut kept = m >> drop;
    if rest > half || (rest == half && (sticky || kept & 1 == 1)) {
        kept += 1;
    }
    G::from_parts(kept, G::MIN_EXP2)
}

fn scan_float<G: Grid, S: ByteSrc + ?Sized>(s: &S) -> FloatResult {
    let mut i = 0usize;
    while s.at(i).is_some_and(|b| b.is_ascii_whitespace()) {
        i += 1;
    }
    let start_num = i;
    // inf / infinity / nan (case-insensitive), with sign.
    let mut j = i;
    let neg = match s.at(j) {
        Some(b'-') => {
            j += 1;
            true
        }
        Some(b'+') => {
            j += 1;
            false
        }
        _ => false,
    };
    let lower = |k: usize| s.at(k).map(|b| b.to_ascii_lowercase());
    if lower(j) == Some(b'i') && lower(j + 1) == Some(b'n') && lower(j + 2) == Some(b'f') {
        let mut end = j + 3;
        if (3..8).all(|k| lower(j + k) == Some(b"inity"[k - 3])) {
            end = j + 8;
        }
        return FloatResult {
            value: if neg {
                f64::NEG_INFINITY
            } else {
                f64::INFINITY
            },
            len: end,
            erange: false, // a literal infinity is not a range error
        };
    }
    if lower(j) == Some(b'n') && lower(j + 1) == Some(b'a') && lower(j + 2) == Some(b'n') {
        return FloatResult {
            value: if neg { -f64::NAN } else { f64::NAN },
            len: j + 3,
            erange: false,
        };
    }
    // Hex?
    if lower(j) == Some(b'0') && (lower(j + 1) == Some(b'x')) {
        let mut at = j + 2;
        if let Some(v) = parse_hex::<G, S>(s, &mut at, neg) {
            let erange = v.is_infinite() || (v == 0.0 && hex_had_nonzero(s, j + 2, at));
            return FloatResult {
                value: v,
                len: at,
                erange,
            };
        }
        // "0x" with no digits: C parses "0".
        return FloatResult {
            value: if neg { -0.0 } else { 0.0 },
            len: j + 1,
            erange: false,
        };
    }
    let Some(q) = quick_parse(s, start_num) else {
        return FloatResult {
            value: 0.0,
            len: 0,
            erange: false,
        };
    };
    let v = if q.n_sig == 0 {
        0.0
    } else if q.msd_exp > 400 {
        f64::INFINITY
    } else if q.msd_exp < -400 {
        0.0
    } else {
        let int_exp = q.msd_exp + 1 - q.n_sig as i64;
        let take = q.n_sig.min(19);
        let guess_exp = q.msd_exp + 1 - take as i64;
        let truncated = q.n_sig > 19 || q.truncated;
        if G::MANT_BITS == 52 && !truncated && q.n_sig <= 15 && (-22..=22).contains(&int_exp) {
            // Exact in f64 arithmetic: one multiply or divide.
            let p = pow10_exact(int_exp.unsigned_abs() as u32);
            if int_exp >= 0 {
                q.m as f64 * p
            } else {
                q.m as f64 / p
            }
        } else {
            let fast = match eisel_lemire::<G>(q.m, guess_exp) {
                Some(v) if !truncated => Some(v),
                // Truncated: the tail cannot matter if w and w+1 agree.
                Some(v) => match eisel_lemire::<G>(q.m + 1, guess_exp) {
                    Some(v2) if v2.to_bits() == v.to_bits() => Some(v),
                    _ => None,
                },
                None => None,
            };
            match fast {
                Some(v) => v,
                None => {
                    let mut at = start_num;
                    let dec = parse_decimal(s, &mut at).unwrap_or(Decimal {
                        digits: [0; 800],
                        n: 0,
                        msd_exp: 0,
                        neg: false,
                        sticky: false,
                    });
                    round_slow::<G>(&dec)
                }
            }
        }
    };
    // ERANGE: overflow, full underflow, or a subnormal result (glibc and
    // musl both flag gradual underflow).
    let nonzero_input = q.n_sig > 0;
    let erange = nonzero_input && (v.is_infinite() || v == 0.0 || is_subnormal::<G>(v));
    FloatResult {
        value: if q.neg { -v } else { v },
        len: q.end,
        erange,
    }
}

fn is_subnormal<G: Grid>(v: f64) -> bool {
    if v == 0.0 || !v.is_finite() {
        return false;
    }
    let (m, _) = G::decompose(v);
    m >> G::MANT_BITS == 0
}

/// Did the hex digits between `from` and `to` contain a nonzero digit?
fn hex_had_nonzero<S: ByteSrc + ?Sized>(s: &S, from: usize, to: usize) -> bool {
    (from..to).any(|k| s.at(k).is_some_and(|b| b.is_ascii_hexdigit() && b != b'0'))
}

/// strtod core over any byte source (no NUL needed).
pub fn strtod<S: ByteSrc + ?Sized>(s: &S) -> FloatResult {
    scan_float::<F64, S>(s)
}

/// strtof core: correctly rounded ON THE F32 GRID (no double rounding).
pub fn strtof<S: ByteSrc + ?Sized>(s: &S) -> FloatResult {
    scan_float::<F32, S>(s)
}

/// strtol family core: returns (value-as-u64, negative, consumed, overflowed).
/// Base 0 auto-detects 0x/0 prefixes; bases 2..=36 accepted.
pub fn strtoint<S: ByteSrc + ?Sized>(s: &S, base: u32) -> (u64, bool, usize, bool) {
    let mut i = 0usize;
    while s.at(i).is_some_and(|b| b.is_ascii_whitespace()) {
        i += 1;
    }
    let neg = match s.at(i) {
        Some(b'-') => {
            i += 1;
            true
        }
        Some(b'+') => {
            i += 1;
            false
        }
        _ => false,
    };
    let mut base = base;
    if !(base == 0 || (2..=36).contains(&base)) {
        return (0, false, 0, false);
    }
    if (base == 0 || base == 16)
        && s.at(i) == Some(b'0')
        && s.at(i + 1).is_some_and(|b| b == b'x' || b == b'X')
        && s.at(i + 2).is_some_and(|b| b.is_ascii_hexdigit())
    {
        base = 16;
        i += 2;
    } else if base == 0 {
        base = if s.at(i) == Some(b'0') { 8 } else { 10 };
    }
    let digit = |b: u8| -> Option<u64> {
        let d = match b {
            b'0'..=b'9' => (b - b'0') as u64,
            b'a'..=b'z' => (b - b'a' + 10) as u64,
            b'A'..=b'Z' => (b - b'A' + 10) as u64,
            _ => return None,
        };
        (d < base as u64).then_some(d)
    };
    let mut v = 0u64;
    let mut any = false;
    let mut overflow = false;
    while let Some(b) = s.at(i) {
        let Some(d) = digit(b) else { break };
        any = true;
        let (m, o1) = v.overflowing_mul(base as u64);
        let (a, o2) = m.overflowing_add(d);
        overflow |= o1 | o2;
        v = a;
        i += 1;
    }
    if !any {
        return (0, false, 0, false);
    }
    (v, neg, i, overflow)
}
