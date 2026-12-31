//! Differential-test helpers (test builds only; tests run hosted with
//! std, so `std::f64`/`f32` — the host libm — is the oracle). On the
//! musl test targets (qemu aarch64/riscv64) the oracle IS musl, so a
//! ported path must match bit-exactly there; on a glibc host a few
//! functions may legitimately differ by an ulp — callers pass the
//! documented budget.

use std::eprintln;

/// xorshift64 PRNG: deterministic, seedable, no dependencies.
pub struct XorShift64(pub u64);

impl XorShift64 {
    /// Next raw 64-bit value.
    pub fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    /// Random f64 from raw bits: covers every class (±normal,
    /// denormal, zero, inf, NaN payloads) with exponent-uniform spread.
    pub fn next_f64_bits(&mut self) -> f64 {
        f64::from_bits(self.next_u64())
    }

    /// Random f32 from raw bits.
    pub fn next_f32_bits(&mut self) -> f32 {
        f32::from_bits(self.next_u64() as u32)
    }

    /// Uniform-ish f64 in [lo, hi] (linear, for targeted ranges).
    #[allow(dead_code)] // for the family tests as they land
    pub fn next_f64_range(&mut self, lo: f64, hi: f64) -> f64 {
        let u = (self.next_u64() >> 11) as f64 * (1.0 / (1u64 << 53) as f64);
        lo + (hi - lo) * u
    }
}

/// Monotone integer key over f64 bit patterns (sign-magnitude to
/// offset): adjacent representable values differ by 1.
fn mono64(x: f64) -> u64 {
    let b = x.to_bits();
    if b >> 63 != 0 {
        !b
    } else {
        b | 0x8000_0000_0000_0000
    }
}

/// Monotone integer key over f32 bit patterns.
fn mono32(x: f32) -> u32 {
    let b = x.to_bits();
    if b >> 31 != 0 {
        !b
    } else {
        b | 0x8000_0000
    }
}

/// ulp distance between two f64 (0 when both NaN; MAX when one is).
pub fn ulp_diff(a: f64, b: f64) -> u64 {
    match (a.is_nan(), b.is_nan()) {
        (true, true) => 0,
        (true, false) | (false, true) => u64::MAX,
        _ => mono64(a).abs_diff(mono64(b)),
    }
}

/// ulp distance between two f32.
pub fn ulp_diff_f(a: f32, b: f32) -> u32 {
    match (a.is_nan(), b.is_nan()) {
        (true, true) => 0,
        (true, false) | (false, true) => u32::MAX,
        _ => mono32(a).abs_diff(mono32(b)),
    }
}

/// Hand-picked f64 edge cases, expanded with their bit neighbors.
pub fn edges64() -> Vec<f64> {
    let base: &[f64] = &[
        0.0,
        -0.0,
        1.0,
        -1.0,
        0.5,
        -0.5,
        2.0,
        -2.0,
        1.5,
        f64::INFINITY,
        f64::NEG_INFINITY,
        f64::NAN,
        -f64::NAN,
        f64::from_bits(0x7ff8_dead_beef_0001), // NaN payload
        f64::MIN_POSITIVE,                     // 0x1p-1022
        -f64::MIN_POSITIVE,
        f64::from_bits(1),                     // min denormal
        f64::from_bits(0x8000_0000_0000_0001), // -min denormal
        f64::from_bits(0x000f_ffff_ffff_ffff), // max denormal
        f64::MAX,
        f64::MIN,
        f64::EPSILON,
        core::f64::consts::PI,
        -core::f64::consts::PI,
        core::f64::consts::FRAC_PI_2,
        core::f64::consts::E,
        0.1,
        -0.1,
        1e-300,
        1e300,
        -1e300,
        4503599627370496.0,  // 0x1p52
        -4503599627370496.0, // -0x1p52
        9007199254740991.0,  // 2^53-1
        0.7,
        -0.7,
        3.0,
        -3.0,
        10.0,
        100.0,
        708.0,  // exp overflow boundary region
        -708.0, // exp underflow region
        709.782712893384,
        -745.0,
        1024.0,
        -1075.0,
    ];
    let mut v = Vec::new();
    for &x in base {
        v.push(x);
        if x.is_finite() {
            v.push(f64::from_bits(x.to_bits().wrapping_add(1)));
            v.push(f64::from_bits(x.to_bits().wrapping_sub(1)));
        }
    }
    v
}

/// Hand-picked f32 edge cases, expanded with their bit neighbors.
pub fn edges32() -> Vec<f32> {
    let base: &[f32] = &[
        0.0,
        -0.0,
        1.0,
        -1.0,
        0.5,
        -0.5,
        2.0,
        -2.0,
        1.5,
        f32::INFINITY,
        f32::NEG_INFINITY,
        f32::NAN,
        -f32::NAN,
        f32::MIN_POSITIVE,
        -f32::MIN_POSITIVE,
        f32::from_bits(1),
        f32::from_bits(0x8000_0001),
        f32::from_bits(0x007f_ffff), // max denormal
        f32::MAX,
        f32::MIN,
        f32::EPSILON,
        core::f32::consts::PI,
        -core::f32::consts::PI,
        core::f32::consts::E,
        0.1,
        -0.1,
        8388608.0, // 0x1p23
        -8388608.0,
        0.7,
        3.0,
        10.0,
        88.0, // expf overflow boundary region
        -88.0,
        127.0,
        -150.0,
    ];
    let mut v = Vec::new();
    for &x in base {
        v.push(x);
        if x.is_finite() {
            v.push(f32::from_bits(x.to_bits().wrapping_add(1)));
            v.push(f32::from_bits(x.to_bits().wrapping_sub(1)));
        }
    }
    v
}

/// Independent correctly-rounded reference for x * 2^n (round to
/// nearest, ties to even), built on integer arithmetic only — the
/// oracle for scalbn/ldexp since std has no exact equivalent.
pub fn ref_scalbn(x: f64, n: i32) -> f64 {
    if x == 0.0 || !x.is_finite() {
        return x;
    }
    let bits = x.to_bits();
    let sign = bits & (1u64 << 63);
    let mut m = bits & ((1u64 << 52) - 1);
    let mut e = ((bits >> 52) & 0x7ff) as i64; // biased
    if e == 0 {
        // normalize subnormal: value = m * 2^(1-1023-52)
        let sh = m.leading_zeros() as i64 - 11;
        m <<= sh;
        e = 1 - sh;
    }
    m |= 1u64 << 52;
    // value = m * 2^(e - 1023 - 52); new biased exponent:
    let eb = e + n as i64;
    if eb >= 0x7ff {
        return f64::from_bits(sign | (0x7ffu64 << 52)); // overflow -> inf
    }
    if eb >= 1 {
        return f64::from_bits(sign | ((eb as u64) << 52) | (m & ((1u64 << 52) - 1)));
    }
    // subnormal: shift right by s with round-to-nearest-even
    let s = 1 - eb;
    if s >= 54 {
        return f64::from_bits(sign); // +-0
    }
    let s = s as u32;
    let q = m >> s;
    let rem = m & ((1u64 << s) - 1);
    let half = 1u64 << (s - 1);
    let q = if rem > half || (rem == half && q & 1 != 0) {
        q + 1
    } else {
        q
    };
    f64::from_bits(sign | q)
}

/// f32 variant of [`ref_scalbn`].
pub fn ref_scalbnf(x: f32, n: i32) -> f32 {
    if x == 0.0 || !x.is_finite() {
        return x;
    }
    let bits = x.to_bits();
    let sign = bits & (1u32 << 31);
    let mut m = bits & ((1u32 << 23) - 1);
    let mut e = ((bits >> 23) & 0xff) as i64;
    if e == 0 {
        let sh = m.leading_zeros() as i64 - 8;
        m <<= sh;
        e = 1 - sh;
    }
    m |= 1u32 << 23;
    let eb = e + n as i64;
    if eb >= 0xff {
        return f32::from_bits(sign | (0xffu32 << 23));
    }
    if eb >= 1 {
        return f32::from_bits(sign | ((eb as u32) << 23) | (m & ((1u32 << 23) - 1)));
    }
    let s = 1 - eb;
    if s >= 25 {
        return f32::from_bits(sign);
    }
    let s = s as u32;
    let q = m >> s;
    let rem = m & ((1u32 << s) - 1);
    let half = 1u32 << (s - 1);
    let q = if rem > half || (rem == half && q & 1 != 0) {
        q + 1
    } else {
        q
    };
    f32::from_bits(sign | q)
}

fn fail1(name: &str, x: f64, got: f64, want: f64) {
    eprintln!(
        "{name}({x:e} [{:#018x}]): got {got:e} [{:#018x}], host {want:e} [{:#018x}]",
        x.to_bits(),
        got.to_bits(),
        want.to_bits()
    );
}

/// Differential check of a unary f64 function: edge sweep + `n` random
/// raw-bit samples, each within `max_ulp` of the host (0 = bit-exact
/// including zero signs; NaN only has to be NaN).
pub fn check1(
    name: &str,
    ours: impl Fn(f64) -> f64,
    host: impl Fn(f64) -> f64,
    max_ulp: u64,
    n: usize,
) {
    let mut worst = 0u64;
    let mut bad = 0usize;
    let mut run = |x: f64| {
        let (got, want) = (ours(x), host(x));
        let d = if max_ulp == 0 && !(got.is_nan() && want.is_nan()) {
            if got.to_bits() == want.to_bits() {
                0
            } else {
                u64::MAX
            }
        } else {
            ulp_diff(got, want)
        };
        if d > max_ulp {
            if bad < 20 {
                fail1(name, x, got, want);
            }
            bad += 1;
        }
        worst = worst.max(if d == u64::MAX { 0 } else { d });
    };
    for x in edges64() {
        run(x);
    }
    let mut rng = XorShift64(0x9e3779b97f4a7c15);
    for _ in 0..n {
        run(rng.next_f64_bits());
    }
    assert!(bad == 0, "{name}: {bad} mismatches (max_ulp={max_ulp})");
}

/// Differential check of a unary f32 function (see [`check1`]).
pub fn check1f(
    name: &str,
    ours: impl Fn(f32) -> f32,
    host: impl Fn(f32) -> f32,
    max_ulp: u32,
    n: usize,
) {
    let mut bad = 0usize;
    let mut run = |x: f32| {
        let (got, want) = (ours(x), host(x));
        let d = if max_ulp == 0 && !(got.is_nan() && want.is_nan()) {
            if got.to_bits() == want.to_bits() {
                0
            } else {
                u32::MAX
            }
        } else {
            ulp_diff_f(got, want)
        };
        if d > max_ulp {
            if bad < 20 {
                eprintln!(
                    "{name}({x:e} [{:#010x}]): got {got:e} [{:#010x}], host {want:e} [{:#010x}]",
                    x.to_bits(),
                    got.to_bits(),
                    want.to_bits()
                );
            }
            bad += 1;
        }
    };
    for x in edges32() {
        run(x);
    }
    let mut rng = XorShift64(0x2545f4914f6cdd1d);
    for _ in 0..n {
        run(rng.next_f32_bits());
    }
    assert!(bad == 0, "{name}: {bad} mismatches (max_ulp={max_ulp})");
}

/// Differential check of a binary f64 function: all edge pairs + `n`
/// random pairs.
pub fn check2(
    name: &str,
    ours: impl Fn(f64, f64) -> f64,
    host: impl Fn(f64, f64) -> f64,
    max_ulp: u64,
    n: usize,
) {
    let mut bad = 0usize;
    let mut run = |x: f64, y: f64| {
        let (got, want) = (ours(x, y), host(x, y));
        let d = if max_ulp == 0 && !(got.is_nan() && want.is_nan()) {
            if got.to_bits() == want.to_bits() {
                0
            } else {
                u64::MAX
            }
        } else {
            ulp_diff(got, want)
        };
        if d > max_ulp {
            if bad < 20 {
                eprintln!(
                    "{name}({x:e}, {y:e}) [{:#018x},{:#018x}]: got {got:e} [{:#018x}], host {want:e} [{:#018x}]",
                    x.to_bits(),
                    y.to_bits(),
                    got.to_bits(),
                    want.to_bits()
                );
            }
            bad += 1;
        }
    };
    let e = edges64();
    for &x in &e {
        for &y in &e {
            run(x, y);
        }
    }
    let mut rng = XorShift64(0xdeadbeefcafef00d);
    for _ in 0..n {
        let (x, y) = (rng.next_f64_bits(), rng.next_f64_bits());
        run(x, y);
    }
    assert!(bad == 0, "{name}: {bad} mismatches (max_ulp={max_ulp})");
}

/// Differential check of a binary f32 function (see [`check2`]).
pub fn check2f(
    name: &str,
    ours: impl Fn(f32, f32) -> f32,
    host: impl Fn(f32, f32) -> f32,
    max_ulp: u32,
    n: usize,
) {
    let mut bad = 0usize;
    let mut run = |x: f32, y: f32| {
        let (got, want) = (ours(x, y), host(x, y));
        let d = if max_ulp == 0 && !(got.is_nan() && want.is_nan()) {
            if got.to_bits() == want.to_bits() {
                0
            } else {
                u32::MAX
            }
        } else {
            ulp_diff_f(got, want)
        };
        if d > max_ulp {
            if bad < 20 {
                eprintln!(
                    "{name}({x:e}, {y:e}) [{:#010x},{:#010x}]: got {got:e} [{:#010x}], host {want:e} [{:#010x}]",
                    x.to_bits(),
                    y.to_bits(),
                    got.to_bits(),
                    want.to_bits()
                );
            }
            bad += 1;
        }
    };
    let e = edges32();
    for &x in &e {
        for &y in &e {
            run(x, y);
        }
    }
    let mut rng = XorShift64(0x123456789abcdef1);
    for _ in 0..n {
        let (x, y) = (rng.next_f32_bits(), rng.next_f32_bits());
        run(x, y);
    }
    assert!(bad == 0, "{name}: {bad} mismatches (max_ulp={max_ulp})");
}
