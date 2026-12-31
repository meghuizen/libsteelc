//! strspn/strcspn/strpbrk: one 256-bit stack bitmap (32 bytes, no heap),
//! one pass. Load-safety case: byte loads only, never past the NUL.

/// 256-bit membership set of the bytes in a NUL-terminated C string
/// (the NUL itself is never a member).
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

    #[inline]
    fn contains(&self, b: u8) -> bool {
        self.0[(b >> 6) as usize] >> (b & 63) & 1 != 0
    }
}

/// strspn(3): length of the prefix of `s` made of bytes in `accept`.
///
/// # Safety
/// Both are NUL-terminated strings.
pub unsafe fn strspn(s: *const u8, accept: *const u8) -> usize {
    // SAFETY: caller contract.
    let set = unsafe { ByteSet::new(accept) };
    let mut i = 0;
    loop {
        // SAFETY: inside s until its NUL (NUL is never in the set).
        let b = unsafe { *s.add(i) };
        if !set.contains(b) {
            return i;
        }
        i += 1;
    }
}

/// strcspn(3): length of the prefix of `s` free of bytes in `reject`.
///
/// # Safety
/// Both are NUL-terminated strings.
pub unsafe fn strcspn<L: crate::Lanes>(s: *const u8, reject: *const u8) -> usize {
    // SAFETY: caller contract.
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
    // SAFETY: caller contract.
    let set = unsafe { ByteSet::new(reject) };
    let mut i = 0;
    loop {
        // SAFETY: inside s until its NUL.
        let b = unsafe { *s.add(i) };
        if b == 0 || set.contains(b) {
            return i;
        }
        i += 1;
    }
}
