//! Bounded views over a loaded (or synthetic) object image.
//!
//! All post-mapping parsing (dynamic section, hash tables, symbol names,
//! relocation tables) goes through [`Image`]: reads are expressed in
//! link-time vaddr space and are refused unless they fall entirely
//! inside one mapped segment. The PROT_NONE holes between segments are
//! therefore unreachable by construction, and every primitive copies the
//! bytes out — no references into the image are ever handed out, so
//! relocation writes cannot alias a parser read.
//!
//! Unit tests and the fuzz targets build an [`Image`] over plain heap
//! buffers; the loader builds it over the mmap'ed segments.

/// One mapped segment: its link-time vaddr range and where those bytes
/// live in memory right now.
#[derive(Clone, Copy)]
pub struct SegView {
    /// Link-time virtual address of the first byte.
    pub vaddr: usize,
    /// Length in bytes.
    pub len: usize,
    /// Runtime address of the first byte.
    pub ptr: *const u8,
    /// The segment is writable (relocation targets must be here).
    pub writable: bool,
    /// The segment is executable (DT_INIT/init_array must be here).
    pub exec: bool,
}

/// A bounded, read-only view of an object image as a set of segments.
pub struct Image<'a> {
    segs: &'a [SegView],
}

impl<'a> Image<'a> {
    /// A view over `segs`. The caller guarantees the segments stay
    /// mapped (readable) for the view's lifetime and do not overlap in
    /// vaddr space.
    pub fn new(segs: &'a [SegView]) -> Self {
        Image { segs }
    }

    /// The segment containing `[vaddr, vaddr+len)` entirely, or None.
    pub fn seg_of(&self, vaddr: usize, len: usize) -> Option<&SegView> {
        let end = vaddr.checked_add(len)?;
        self.segs
            .iter()
            .find(|s| vaddr >= s.vaddr && end <= s.vaddr + s.len)
    }

    /// Is `[vaddr, vaddr+len)` inside one readable segment?
    pub fn contains(&self, vaddr: usize, len: usize) -> bool {
        self.seg_of(vaddr, len).is_some()
    }

    /// Is `[vaddr, vaddr+len)` inside one WRITABLE segment?
    pub fn writable(&self, vaddr: usize, len: usize) -> bool {
        self.seg_of(vaddr, len).is_some_and(|s| s.writable)
    }

    /// Is `vaddr` inside an executable segment?
    pub fn executable(&self, vaddr: usize) -> bool {
        self.seg_of(vaddr, 1).is_some_and(|s| s.exec)
    }

    /// Runtime address of `vaddr` if `[vaddr, vaddr+len)` is mapped.
    pub fn runtime_ptr(&self, vaddr: usize, len: usize) -> Option<*const u8> {
        let s = self.seg_of(vaddr, len)?;
        Some(s.ptr.wrapping_add(vaddr - s.vaddr))
    }

    /// Copy `N` bytes at `vaddr` out of the image.
    pub fn read<const N: usize>(&self, vaddr: usize) -> Option<[u8; N]> {
        let p = self.runtime_ptr(vaddr, N)?;
        let mut out = [0u8; N];
        // SAFETY: runtime_ptr proved the range lies in one mapped,
        // readable segment.
        unsafe { core::ptr::copy_nonoverlapping(p, out.as_mut_ptr(), N) };
        Some(out)
    }

    /// Little-endian u32 at `vaddr`.
    pub fn u32(&self, vaddr: usize) -> Option<u32> {
        self.read::<4>(vaddr).map(u32::from_le_bytes)
    }

    /// Little-endian u64 at `vaddr`.
    pub fn u64(&self, vaddr: usize) -> Option<u64> {
        self.read::<8>(vaddr).map(u64::from_le_bytes)
    }

    /// Length of the NUL-terminated string at `vaddr`, scanning at most
    /// `max` bytes (NUL excluded). None if unmapped or unterminated.
    pub fn cstr_len(&self, vaddr: usize, max: usize) -> Option<usize> {
        for i in 0..max {
            match self.read::<1>(vaddr.checked_add(i)?) {
                Some([0]) => return Some(i),
                Some(_) => {}
                None => return None,
            }
        }
        None
    }

    /// Does the NUL-terminated string at `vaddr` equal `needle`?
    /// Bounded: reads at most `needle.len()+1` bytes.
    pub fn cstr_eq(&self, vaddr: usize, needle: &[u8]) -> bool {
        for (i, &b) in needle.iter().enumerate() {
            match self.read::<1>(vaddr.wrapping_add(i)) {
                Some([x]) if x == b => {}
                _ => return false,
            }
        }
        matches!(self.read::<1>(vaddr.wrapping_add(needle.len())), Some([0]))
    }

    /// Copy the NUL-terminated string at `vaddr` into `out`; returns the
    /// string length. Fails when unterminated within `out.len()-1`.
    pub fn cstr_copy(&self, vaddr: usize, out: &mut [u8]) -> Option<usize> {
        let n = self.cstr_len(vaddr, out.len().checked_sub(1)?)?;
        for (i, slot) in out.iter_mut().enumerate().take(n) {
            *slot = self.read::<1>(vaddr + i)?[0];
        }
        out[n] = 0;
        Some(n)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn img(segs: &[SegView]) -> Image<'_> {
        Image::new(segs)
    }

    #[test]
    fn bounded_reads() {
        let buf: [u8; 16] = *b"abc\0defgh\0ijklmn";
        let seg = SegView {
            vaddr: 0x1000,
            len: 16,
            ptr: buf.as_ptr(),
            writable: false,
            exec: false,
        };
        let v = [seg];
        let im = img(&v);
        assert_eq!(im.read::<4>(0x1000), Some(*b"abc\0"));
        assert!(im.read::<4>(0x100c).is_some()); // last in-bounds 4-byte read
        assert!(im.read::<4>(0x100d).is_none()); // crosses the end
        assert!(im.read::<4>(0xfff).is_none()); // before the start
        assert!(im.read::<1>(usize::MAX).is_none()); // overflow
        assert_eq!(im.cstr_len(0x1000, 16), Some(3));
        assert!(im.cstr_eq(0x1000, b"abc"));
        assert!(!im.cstr_eq(0x1000, b"ab"));
        assert!(!im.cstr_eq(0x1000, b"abcd"));
        // Unterminated at the segment end.
        assert_eq!(im.cstr_len(0x100a, 16), None);
        let mut out = [0u8; 8];
        assert_eq!(im.cstr_copy(0x1004, &mut out), Some(5));
        assert_eq!(&out[..6], b"defgh\0");
    }

    #[test]
    fn hole_between_segments_is_unreadable() {
        let a = [1u8; 8];
        let b = [2u8; 8];
        let segs = [
            SegView {
                vaddr: 0x1000,
                len: 8,
                ptr: a.as_ptr(),
                writable: false,
                exec: true,
            },
            SegView {
                vaddr: 0x3000,
                len: 8,
                ptr: b.as_ptr(),
                writable: true,
                exec: false,
            },
        ];
        let im = img(&segs);
        assert!(im.contains(0x1000, 8));
        assert!(im.contains(0x3000, 8));
        assert!(!im.contains(0x2000, 1)); // the hole
        assert!(!im.contains(0x1004, 8)); // straddles out of a segment
        assert!(im.writable(0x3000, 8));
        assert!(!im.writable(0x1000, 8));
        assert!(im.executable(0x1007));
        assert!(!im.executable(0x3000));
    }
}
