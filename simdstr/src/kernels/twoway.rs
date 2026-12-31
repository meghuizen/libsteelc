//! Substring search: the two-way algorithm (Crochemore–Perrin), as in
//! musl. Guaranteed O(haystack + needle) comparisons and O(1) space —
//! an adversarial needle/haystack pair cannot go quadratic (CLAUDE.md:
//! both-inputs-untrusted routines need a proven worst-case bound).
//! A 256-bit byte set of the needle gives the sublinear skip on
//! haystack bytes that cannot end a match.
//!
//! Load-safety case: byte loads only, all within proven bounds (memmem)
//! or before the lazily discovered NUL (strstr).
use crate::Lanes;

/// Maximal suffix per Crochemore–Perrin: returns (start, period) of the
/// maximal suffix of `n` under normal (`rev = false`) or reversed byte
/// order. Standard textbook formulation.
fn maximal_suffix(n: &[u8], rev: bool) -> (usize, usize) {
    let m = n.len();
    let mut ms: isize = -1; // candidate start - 1
    let mut j: usize = 0; // scan position
    let mut k: usize = 1;
    let mut p: usize = 1; // period
    while j + k < m {
        let a = n[j + k];
        let b = n[(ms + k as isize) as usize];
        let a_lt_b = if rev { b < a } else { a < b };
        if a_lt_b {
            j += k;
            k = 1;
            p = (j as isize - ms) as usize;
        } else if a == b {
            if k != p {
                k += 1;
            } else {
                j += p;
                k = 1;
            }
        } else {
            ms = j as isize;
            j = (ms + 1) as usize;
            k = 1;
            p = 1;
        }
    }
    ((ms + 1) as usize, p)
}

/// The critical factorization (position l, period p) of the needle.
fn critical(n: &[u8]) -> (usize, usize) {
    let (l1, p1) = maximal_suffix(n, false);
    let (l2, p2) = maximal_suffix(n, true);
    if l1 >= l2 {
        (l1, p1)
    } else {
        (l2, p2)
    }
}

/// Floor of the lazy haystack discovery step (see `TwoWay::search`).
const ENSURE_CHUNK: usize = 1024;

struct TwoWay<'a> {
    needle: &'a [u8],
    /// Critical position.
    l: usize,
    /// Shift period, and whether the left factor is a suffix of the
    /// period-sized prefix (enables the memory optimization).
    period: usize,
    periodic: bool,
    /// 256-bit membership of needle bytes: a window whose last byte is
    /// not in the needle can skip a whole needle length.
    byteset: [u64; 4],
}

impl<'a> TwoWay<'a> {
    fn new(needle: &'a [u8]) -> Self {
        let (l, mut p) = critical(needle);
        // Memory optimization applies only when the needle is actually
        // periodic across the critical point (the bound guard keeps the
        // comparison inside the needle).
        let periodic = l + p <= needle.len() && needle[..l] == needle[p..p + l];
        if !periodic {
            p = 1 + l.max(needle.len() - l);
        }
        let mut byteset = [0u64; 4];
        for &b in needle {
            byteset[(b >> 6) as usize] |= 1u64 << (b & 63);
        }
        TwoWay {
            needle,
            l,
            period: p,
            periodic,
            byteset,
        }
    }

    #[inline]
    fn in_set(&self, b: u8) -> bool {
        self.byteset[(b >> 6) as usize] >> (b & 63) & 1 != 0
    }

    /// First match position in `h`, scanning only `h[..len]` where `len`
    /// is grown on demand by `ensure` (returns known valid length, which
    /// stops growing at a NUL for strstr). `ensure(k)` returns the
    /// currently proven length, at least `min(k, final length)`.
    #[inline(always)]
    fn search<L: Lanes>(
        &self,
        h: *const u8,
        mut ensure: impl FnMut(usize) -> usize,
    ) -> Option<usize> {
        let m = self.needle.len();
        let n0 = self.needle[0];
        let mut pos = 0;
        let mut mem = 0usize; // bytes at the left already known to match
        let mut known = ensure(m);
        loop {
            if pos + m > known {
                // Ask for a growing chunk beyond the window: the lazy-NUL
                // ensure of strstr then scans vectors in long runs instead
                // of needle-sized nibbles (it stops at the NUL regardless).
                // Doubling keeps the over-scan amortized: at most as many
                // bytes beyond the match as were needed up to it.
                known = ensure(pos + m + ENSURE_CHUNK.max(known));
                if pos + m > known {
                    return None;
                }
            }
            if mem == 0 {
                // SIMD prefilter: with no memorized prefix, a match at
                // `pos` requires h[pos] == needle[0]; jump there with the
                // vector memchr. `pos` only ever moves forward, so the
                // two-way linear bound is preserved.
                // SAFETY: pos..known are proven readable bytes of h.
                match unsafe { super::memchr::memchr::<L>(h.add(pos), n0, known - pos) } {
                    Some(0) => {}
                    Some(j) => {
                        pos += j;
                        continue; // re-check the window bound at the top
                    }
                    None => {
                        // No candidate below `known`; the next possible
                        // window starts there (the top of the loop grows
                        // `known` or concludes no match).
                        pos = known;
                        continue;
                    }
                }
            }
            // Skip loop: last byte of the window must be a needle byte.
            // SAFETY: pos + m <= known proven bytes.
            let last = unsafe { *h.add(pos + m - 1) };
            if !self.in_set(last) {
                pos += m;
                mem = 0;
                continue;
            }
            // Right factor, left to right.
            let mut i = self.l.max(mem);
            // SAFETY: indices < pos + m <= known.
            while i < m && self.needle[i] == unsafe { *h.add(pos + i) } {
                i += 1;
            }
            if i < m {
                pos += i - self.l + 1;
                mem = 0;
                continue;
            }
            // Left factor, right to left, down to what memory proved.
            let mut j = self.l;
            // SAFETY: indices < pos + m <= known.
            while j > mem && self.needle[j - 1] == unsafe { *h.add(pos + j - 1) } {
                j -= 1;
            }
            if j <= mem {
                return Some(pos);
            }
            pos += self.period;
            mem = if self.periodic { m - self.period } else { 0 };
        }
    }
}

/// memmem(3): offset of `needle` in `hay[..hn]`, or None.
///
/// # Safety
/// `hay` valid for `hn` bytes, `needle` for `nn` bytes.
#[inline(always)]
pub unsafe fn memmem<L: Lanes>(
    hay: *const u8,
    hn: usize,
    needle: *const u8,
    nn: usize,
) -> Option<usize> {
    if nn == 0 {
        return Some(0);
    }
    if nn > hn {
        return None;
    }
    // SAFETY: caller contract.
    let n = unsafe { core::slice::from_raw_parts(needle, nn) };
    if nn == 1 {
        // SAFETY: caller contract.
        return unsafe { super::memchr::memchr::<L>(hay, n[0], hn) };
    }
    TwoWay::new(n).search::<L>(hay, |_| hn)
}

/// strstr(3): offset of `needle` in NUL-terminated `hay`, or None. The
/// haystack length is discovered lazily (never scans further than one
/// needle length past the current window).
///
/// # Safety
/// Both pointers are NUL-terminated strings.
#[inline(always)]
pub unsafe fn strstr<L: Lanes>(hay: *const u8, needle: *const u8) -> Option<usize> {
    // SAFETY: caller contract.
    let nn = unsafe { super::strlen::strlen::<L>(needle) };
    if nn == 0 {
        return Some(0);
    }
    // SAFETY: caller contract.
    let n = unsafe { core::slice::from_raw_parts(needle, nn) };
    if nn == 1 {
        // SAFETY: caller contract.
        let i = unsafe { super::strchr::strchrnul::<L>(hay, n[0]) };
        // SAFETY: strchrnul stays inside the string.
        return if unsafe { *hay.add(i) } == n[0] {
            Some(i)
        } else {
            None
        };
    }
    // Lazily proven haystack prefix: `proven` bytes are known non-NUL
    // (so readable); `done` means the NUL was found at `proven`. The scan
    // for the NUL is the strlen kernel's shape: byte steps to the lane
    // boundary, then ALIGNED vector loads only (an aligned read never
    // crosses a page, so it is safe past `proven` up to the NUL's page).
    let mut proven = 0usize;
    let mut done = false;
    let zero = L::splat(0);
    let ensure = |want: usize| -> usize {
        while !done && proven < want && !(hay as usize + proven).is_multiple_of(L::WIDTH) {
            // SAFETY: bytes [0, proven) are non-NUL, so byte `proven` is
            // still inside the string.
            if unsafe { *hay.add(proven) } == 0 {
                done = true;
            } else {
                proven += 1;
            }
        }
        while !done && proven < want {
            // SAFETY: hay+proven is WIDTH-aligned and byte `proven` is
            // inside the string; an aligned read stays on its page.
            let v = unsafe { L::load_aligned(hay.add(proven)) };
            let m = v.eq_mask(zero);
            if m != 0 {
                proven += L::first_match(m);
                done = true;
            } else {
                proven += L::WIDTH;
            }
        }
        proven
    };
    TwoWay::new(n).search::<L>(hay, ensure)
}
