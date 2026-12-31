//! Base-1e9 big-integer decimal expansions: the shared exact core of
//! printf's float formatting and strtod's correctly rounded parsing.

/// Base-1e9 big integer, little-endian limbs, stack-allocated. Big
/// enough for the largest exact f64 expansion (~1100 decimal digits).
pub(crate) struct Big {
    limbs: [u32; 140],
    len: usize,
}

impl Big {
    pub(crate) fn from_u64(v: u64) -> Self {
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
    pub(crate) fn mul_small(&mut self, m: u32) {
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
    pub(crate) fn ndigits(&self) -> usize {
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
    pub(crate) fn digit(&self, idx: usize) -> u8 {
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

/// Exact decimal expansion of m * 2^e2: value = big * 10^-frac. The
/// building block for both printf (via `expand`) and strtod's halfway
/// comparisons (midpoint mantissas up to 2^54+1 fit easily).
pub(crate) fn expand_raw(m: u64, e2: i32) -> (Big, usize) {
    let mut big = Big::from_u64(m);
    if e2 >= 0 {
        // m * 2^e2, multiply in <= 2^29 chunks.
        let mut e = e2;
        while e > 0 {
            let k = e.min(29);
            big.mul_small(1u32 << k);
            e -= k;
        }
        (big, 0)
    } else {
        // m * 5^k * 10^-k; 5^13 is the largest power of five in u32.
        let mut k = -e2;
        while k > 0 {
            let step = k.min(13);
            big.mul_small(5u32.pow(step as u32));
            k -= step;
        }
        (big, (-e2) as usize)
    }
}

/// Exact decimal expansion: value = big * 10^-frac (sign separate).
/// None for nan/inf (handled by the caller).
pub(crate) fn expand(v: f64) -> Option<(bool, Big, usize)> {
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
    let (big, f) = expand_raw(m, e2);
    Some((neg, big, f))
}
