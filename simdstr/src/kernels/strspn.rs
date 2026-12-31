//! strspn/strcspn/strpbrk: one 256-bit stack bitmap (32 bytes, no heap),
//! one pass. Load-safety case: byte loads inside the string, plus ALIGNED
//! word loads only (an aligned word never crosses a page, so reading past
//! the NUL within the final word is safe — the strlen argument).
//!
//! The scan classifies a whole aligned word per iteration, branchlessly:
//! extract each byte from the register, look its membership bit up in the
//! bitmap, pack the answers into a per-byte mask and take one branch per
//! word. The NUL needs no separate check: for strspn it is simply not a
//! member of `accept`, for strcspn it is added to the stop set.
//! TODO phase 2: pshufb-style nibble classification in the SIMD tiers.

const WORD: usize = core::mem::size_of::<usize>();

/// 256-bit membership set of the bytes in a NUL-terminated C string
/// (the NUL itself is never a member unless `with_nul` adds it).
struct ByteSet([u64; 4]);

impl ByteSet {
    /// # Safety
    /// `set` points to a NUL-terminated string.
    unsafe fn new(set: *const u8) -> Self {
        let mut bits = [0u64; 4];
        let mut i = 0;
        loop {
            // SAFETY: inside the set string until its NUL.
            let b = unsafe { *set.add(i) };
            if b == 0 {
                return ByteSet(bits);
            }
            bits[(b >> 6) as usize] |= 1u64 << (b & 63);
            i += 1;
        }
    }

    /// Add the NUL to the set (turns "reject set" into "stop set").
    fn with_nul(mut self) -> Self {
        self.0[0] |= 1;
        self
    }

    #[inline(always)]
    fn contains(&self, b: u8) -> bool {
        self.0[(b >> 6) as usize] >> (b & 63) & 1 != 0
    }
}

/// Offset of the first byte whose set membership is NOT `member_run`:
/// with `member_run = true` the scan runs over members (strspn shape),
/// with `false` over non-members (strcspn shape, NUL already in `set`).
///
/// # Safety
/// `s` points to a NUL-terminated string, and the scan provably stops at
/// or before the NUL: for `member_run = true` the NUL is not a member,
/// for `member_run = false` the NUL IS a member of `set`.
#[inline(always)]
unsafe fn scan<const MEMBER_RUN: bool>(s: *const u8, set: &ByteSet) -> usize {
    let mut i = 0;
    // Byte prologue to the word boundary (stops at the NUL by the
    // contract above, so every load is inside the string).
    while !(s as usize + i).is_multiple_of(WORD) {
        // SAFETY: bytes 0..i are run members, so byte i is inside the
        // string (the run always ends at or before the NUL).
        if set.contains(unsafe { *s.add(i) }) != MEMBER_RUN {
            return i;
        }
        i += 1;
    }
    loop {
        // SAFETY: s+i is word-aligned and byte i is inside the string;
        // an aligned word read never crosses a page boundary.
        let w = usize::to_le(unsafe { s.add(i).cast::<usize>().read() });
        // Branchless per-byte classification: bit k = membership of byte k.
        let mut members = 0usize;
        for k in 0..WORD {
            members |= (set.contains((w >> (8 * k)) as u8) as usize) << k;
        }
        let stops = if MEMBER_RUN {
            !members & ((1 << WORD) - 1)
        } else {
            members
        };
        if stops != 0 {
            return i + stops.trailing_zeros() as usize;
        }
        i += WORD;
    }
}

/// strspn(3): length of the prefix of `s` made of bytes in `accept`.
///
/// # Safety
/// Both are NUL-terminated strings.
pub unsafe fn strspn(s: *const u8, accept: *const u8) -> usize {
    // SAFETY: caller contract.
    let set = unsafe { ByteSet::new(accept) };
    // SAFETY: the NUL is never in `accept`'s set, so the member run ends
    // at or before it.
    unsafe { scan::<true>(s, &set) }
}

/// Vector scan for the first of up to three stop bytes or the NUL (the
/// strchrnul shape with extra needles). OR-ing `eq_mask`s is valid on
/// every tier: each mask's lowest set bit is genuine (SWAR's spurious
/// bits only sit ABOVE its first match), so the OR's lowest set bit is
/// the earliest stop.
///
/// # Safety
/// `s` points to a NUL-terminated string.
#[inline(always)]
unsafe fn scan_stop3<L: crate::Lanes>(s: *const u8, c1: u8, c2: u8, c3: u8) -> usize {
    // c2/c3 may repeat c1: duplicates only OR the same lanes again.
    let zero = L::splat(0);
    let (n1, n2, n3) = (L::splat(c1), L::splat(c2), L::splat(c3));
    let mut i = 0;
    while !(s as usize + i).is_multiple_of(L::WIDTH) {
        // SAFETY: inside the string until its NUL.
        let b = unsafe { *s.add(i) };
        if b == 0 || b == c1 || b == c2 || b == c3 {
            return i;
        }
        i += 1;
    }
    loop {
        // SAFETY: aligned load; the string is mapped up to and including
        // its NUL and an aligned read stays on its page.
        let v = unsafe { L::load_aligned(s.add(i)) };
        let m = v.eq_mask(zero) | v.eq_mask(n1) | v.eq_mask(n2) | v.eq_mask(n3);
        if m != 0 {
            return i + L::first_match(m);
        }
        i += L::WIDTH;
    }
}

/// strcspn(3): length of the prefix of `s` free of bytes in `reject`.
///
/// # Safety
/// Both are NUL-terminated strings.
#[inline(always)]
pub unsafe fn strcspn<L: crate::Lanes>(s: *const u8, reject: *const u8) -> usize {
    // SAFETY: caller contract (reads stop at reject's NUL).
    let (r0, r1) = unsafe { (*reject, *reject.add(if *reject != 0 { 1 } else { 0 })) };
    if r0 == 0 {
        // Empty reject set: the whole string.
        // SAFETY: caller contract.
        return unsafe { super::strlen::strlen::<L>(s) };
    }
    if r1 == 0 {
        // One-byte reject set: this is strchrnul.
        // SAFETY: caller contract.
        return unsafe { super::strchr::strchrnul::<L>(s, r0) };
    }
    // Small sets (the common delimiter case) scan at vector speed with
    // one compare per needle; bigger sets take the bitmap word scan.
    // SAFETY: r1 != 0, so reject has at least 2 bytes before its NUL.
    let r2 = unsafe { *reject.add(2) };
    if r2 == 0 {
        // SAFETY: caller contract.
        return unsafe { scan_stop3::<L>(s, r0, r1, r1) };
    }
    // SAFETY: r2 != 0, so index 3 is still inside the reject string.
    if unsafe { *reject.add(3) } == 0 {
        // SAFETY: caller contract.
        return unsafe { scan_stop3::<L>(s, r0, r1, r2) };
    }
    // SAFETY: caller contract.
    let set = unsafe { ByteSet::new(reject) }.with_nul();
    // SAFETY: the NUL is in the stop set, so the non-member run ends at
    // or before it.
    unsafe { scan::<false>(s, &set) }
}
