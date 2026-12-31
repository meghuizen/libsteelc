//! Dynamic symbol table access: bounded GNU-hash and SysV-hash lookup.
//!
//! The dynsym has no size of its own; it is bounded through the hash
//! tables (SysV `nchain`, or the GNU-hash chain walk — the counting
//! approach follows relibc's ld_so, with hard caps added). All reads go
//! through [`Image`], so a crafted table cannot read outside the mapped
//! segments, and every loop is bounded by [`MAX_SYMS`].

use crate::dyninfo::DynInfo;
use crate::error::DlError;
use crate::image::Image;

/// Hard cap on dynsym entries considered (also bounds all hash walks).
pub const MAX_SYMS: usize = 1 << 20;

/// Size of an Elf64_Sym.
pub const SYM_SIZE: usize = 24;

/// st_info binding: global.
pub const STB_GLOBAL: u8 = 1;
/// st_info binding: weak.
pub const STB_WEAK: u8 = 2;
/// st_info type: TLS object (refused in phase 1 lookups).
pub const STT_TLS: u8 = 6;
/// st_info type: GNU ifunc (refused in phase 1 lookups).
pub const STT_GNU_IFUNC: u8 = 10;
/// st_shndx: undefined.
pub const SHN_UNDEF: u16 = 0;

/// One decoded Elf64_Sym.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Sym {
    /// strtab offset of the name.
    pub name: u32,
    /// st_info (binding << 4 | type).
    pub info: u8,
    /// Section index (SHN_UNDEF = undefined).
    pub shndx: u16,
    /// vaddr (or absolute value for SHN_ABS).
    pub value: usize,
    /// Size in bytes.
    pub size: usize,
}

impl Sym {
    /// Symbol binding (STB_*).
    pub fn bind(&self) -> u8 {
        self.info >> 4
    }
    /// Symbol type (STT_*).
    pub fn typ(&self) -> u8 {
        self.info & 0xf
    }
    /// Is this a definition usable for resolution (defined, global or
    /// weak binding)?
    pub fn is_definition(&self) -> bool {
        self.shndx != SHN_UNDEF && (self.bind() == STB_GLOBAL || self.bind() == STB_WEAK)
    }
}

/// Read dynsym entry `idx` (bounded by the image and [`MAX_SYMS`]).
pub fn sym(img: &Image<'_>, d: &DynInfo, idx: usize) -> Result<Sym, DlError> {
    if idx >= MAX_SYMS {
        return Err(DlError::BadDynamic);
    }
    let off = d
        .symtab
        .checked_add(idx.checked_mul(SYM_SIZE).ok_or(DlError::BadDynamic)?)
        .ok_or(DlError::BadDynamic)?;
    let b = img.read::<SYM_SIZE>(off).ok_or(DlError::BadDynamic)?;
    Ok(Sym {
        name: u32::from_le_bytes([b[0], b[1], b[2], b[3]]),
        info: b[4],
        shndx: u16::from_le_bytes([b[6], b[7]]),
        value: u64::from_le_bytes([b[8], b[9], b[10], b[11], b[12], b[13], b[14], b[15]]) as usize,
        size: u64::from_le_bytes([b[16], b[17], b[18], b[19], b[20], b[21], b[22], b[23]]) as usize,
    })
}

/// Does the symbol's name (strtab offset) equal `needle`? Bounded by
/// DT_STRSZ via the image view of the string table.
pub fn name_eq(img: &Image<'_>, d: &DynInfo, name_off: u32, needle: &[u8]) -> bool {
    let off = name_off as usize;
    if off >= d.strsz || needle.len() >= d.strsz - off {
        return false;
    }
    img.cstr_eq(d.strtab + off, needle)
}

/// The GNU hash function.
pub fn gnu_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 5381;
    for &b in name {
        h = h.wrapping_mul(33).wrapping_add(b as u32);
    }
    h
}

/// The SysV ELF hash function.
pub fn sysv_hash(name: &[u8]) -> u32 {
    let mut h: u32 = 0;
    for &b in name {
        h = (h << 4).wrapping_add(b as u32);
        let g = h & 0xf000_0000;
        h ^= g >> 24;
        h &= !g;
    }
    h
}

/// GNU hash header: (nbuckets, symoffset, bloom_size, bloom_shift).
fn gnu_header(img: &Image<'_>, at: usize) -> Result<(usize, usize, usize, u32), DlError> {
    let nbuckets = img.u32(at).ok_or(DlError::BadDynamic)? as usize;
    let symoffset = img.u32(at + 4).ok_or(DlError::BadDynamic)? as usize;
    let bloom_size = img.u32(at + 8).ok_or(DlError::BadDynamic)? as usize;
    let bloom_shift = img.u32(at + 12).ok_or(DlError::BadDynamic)?;
    if nbuckets == 0
        || nbuckets > MAX_SYMS
        || bloom_size == 0
        || !bloom_size.is_power_of_two()
        || bloom_size > MAX_SYMS
        || symoffset > MAX_SYMS
    {
        return Err(DlError::BadDynamic);
    }
    Ok((nbuckets, symoffset, bloom_size, bloom_shift))
}

/// Look `needle` up through the GNU hash table. Returns the dynsym
/// index, or None when absent.
pub fn gnu_lookup(
    img: &Image<'_>,
    d: &DynInfo,
    needle: &[u8],
) -> Result<Option<(usize, Sym)>, DlError> {
    let at = d.gnu_hash;
    let (nbuckets, symoffset, bloom_size, bloom_shift) = gnu_header(img, at)?;
    let h = gnu_hash(needle);
    // Bloom filter (u64 words).
    let bloom_base = at + 16;
    let word_idx = (h as usize / 64) % bloom_size;
    let word = img
        .u64(bloom_base + word_idx * 8)
        .ok_or(DlError::BadDynamic)?;
    let mask = (1u64 << (h % 64)) | (1u64 << ((h >> bloom_shift) % 64));
    if word & mask != mask {
        return Ok(None);
    }
    let buckets = bloom_base + bloom_size * 8;
    let chains = buckets + nbuckets * 4;
    let mut idx = img
        .u32(buckets + (h as usize % nbuckets) * 4)
        .ok_or(DlError::BadDynamic)? as usize;
    if idx < symoffset {
        return Ok(None); // empty bucket (or malformed: below symoffset)
    }
    // idx is a chain cursor seeded from the bucket, not a loop counter.
    #[allow(clippy::explicit_counter_loop)]
    for _ in 0..MAX_SYMS {
        let ch = img
            .u32(chains + (idx - symoffset) * 4)
            .ok_or(DlError::BadDynamic)?;
        if (ch ^ h) >> 1 == 0 {
            let s = sym(img, d, idx)?;
            if name_eq(img, d, s.name, needle) {
                return Ok(Some((idx, s)));
            }
        }
        if ch & 1 != 0 {
            return Ok(None); // end of chain
        }
        idx += 1;
    }
    Err(DlError::BadDynamic) // chain never terminated within the cap
}

/// Look `needle` up through the SysV hash table.
pub fn sysv_lookup(
    img: &Image<'_>,
    d: &DynInfo,
    needle: &[u8],
) -> Result<Option<(usize, Sym)>, DlError> {
    let at = d.sysv_hash;
    let nbucket = img.u32(at).ok_or(DlError::BadDynamic)? as usize;
    let nchain = img.u32(at + 4).ok_or(DlError::BadDynamic)? as usize;
    if nbucket == 0 || nbucket > MAX_SYMS || nchain > MAX_SYMS {
        return Err(DlError::BadDynamic);
    }
    let buckets = at + 8;
    let chains = buckets + nbucket * 4;
    let h = sysv_hash(needle) as usize;
    let mut idx = img
        .u32(buckets + (h % nbucket) * 4)
        .ok_or(DlError::BadDynamic)? as usize;
    for _ in 0..MAX_SYMS {
        if idx == 0 {
            return Ok(None); // STN_UNDEF ends the chain
        }
        if idx >= nchain {
            return Err(DlError::BadDynamic);
        }
        let s = sym(img, d, idx)?;
        if name_eq(img, d, s.name, needle) {
            return Ok(Some((idx, s)));
        }
        idx = img.u32(chains + idx * 4).ok_or(DlError::BadDynamic)? as usize;
    }
    Err(DlError::BadDynamic)
}

/// Look `needle` up in this object (GNU hash preferred); only
/// definitions (defined global/weak) are returned.
pub fn lookup_def(img: &Image<'_>, d: &DynInfo, needle: &[u8]) -> Result<Option<Sym>, DlError> {
    let hit = if d.gnu_hash != 0 {
        gnu_lookup(img, d, needle)?
    } else {
        sysv_lookup(img, d, needle)?
    };
    Ok(hit.map(|(_, s)| s).filter(|s| s.is_definition()))
}

/// Number of dynsym entries, bounded: SysV `nchain` when present, else
/// the GNU-hash bucket maximum plus a chain walk to its stop bit.
pub fn sym_count(img: &Image<'_>, d: &DynInfo) -> Result<usize, DlError> {
    if d.sysv_hash != 0 {
        let nchain = img.u32(d.sysv_hash + 4).ok_or(DlError::BadDynamic)? as usize;
        if nchain > MAX_SYMS {
            return Err(DlError::BadDynamic);
        }
        return Ok(nchain);
    }
    let at = d.gnu_hash;
    let (nbuckets, symoffset, bloom_size, _) = gnu_header(img, at)?;
    let buckets = at + 16 + bloom_size * 8;
    let chains = buckets + nbuckets * 4;
    let mut max = 0usize;
    for i in 0..nbuckets {
        let b = img.u32(buckets + i * 4).ok_or(DlError::BadDynamic)? as usize;
        if b > max {
            max = b;
        }
    }
    if max < symoffset {
        return Ok(symoffset); // exports nothing hashed
    }
    let mut idx = max;
    // idx is a chain cursor seeded from the highest bucket, not a counter.
    #[allow(clippy::explicit_counter_loop)]
    for _ in 0..MAX_SYMS {
        let ch = img
            .u32(chains + (idx - symoffset) * 4)
            .ok_or(DlError::BadDynamic)?;
        if ch & 1 != 0 {
            return Ok(idx + 1);
        }
        idx += 1;
    }
    Err(DlError::BadDynamic)
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::image::SegView;
    use std::vec::Vec;

    /// Build a tiny image with a dynsym (2 symbols + null), a strtab, a
    /// SysV hash and a GNU hash over "foo" (idx 1) and "barbar" (idx 2).
    struct Fixture {
        buf: Vec<u8>,
    }
    const STRTAB: usize = 0x1000;
    const SYMTAB: usize = 0x1100;
    const SYSV: usize = 0x1300;
    const GNU: usize = 0x1400;
    const BASE: usize = 0x1000;

    fn put32(b: &mut [u8], off: usize, v: u32) {
        b[off - BASE..off - BASE + 4].copy_from_slice(&v.to_le_bytes());
    }
    fn put64(b: &mut [u8], off: usize, v: u64) {
        b[off - BASE..off - BASE + 8].copy_from_slice(&v.to_le_bytes());
    }
    fn put_sym(b: &mut [u8], idx: usize, name: u32, info: u8, shndx: u16, value: u64, size: u64) {
        let off = SYMTAB + idx * SYM_SIZE;
        put32(b, off, name);
        b[off - BASE + 4] = info;
        b[off - BASE + 6..off - BASE + 8].copy_from_slice(&shndx.to_le_bytes());
        put64(b, off + 8, value);
        put64(b, off + 16, size);
    }

    fn fixture() -> Fixture {
        let mut b = std::vec![0u8; 0x800];
        // strtab: "\0foo\0barbar\0"
        b[STRTAB - BASE..STRTAB - BASE + 12].copy_from_slice(b"\0foo\0barbar\0");
        put_sym(&mut b, 0, 0, 0, 0, 0, 0);
        put_sym(&mut b, 1, 1, (STB_GLOBAL << 4) | 2, 10, 0x4000, 16); // foo
        put_sym(&mut b, 2, 5, (STB_WEAK << 4) | 1, 11, 0x5000, 8); // barbar
                                                                   // SysV hash: nbucket=1, nchain=3; bucket0 -> 1 -> 2 -> 0.
        put32(&mut b, SYSV, 1);
        put32(&mut b, SYSV + 4, 3);
        put32(&mut b, SYSV + 8, 1); // bucket 0
        put32(&mut b, SYSV + 12, 0); // chain[0]
        put32(&mut b, SYSV + 16, 2); // chain[1]
        put32(&mut b, SYSV + 20, 0); // chain[2]
                                     // GNU hash: nbuckets=1, symoffset=1, bloom_size=1 (all ones).
        put32(&mut b, GNU, 1);
        put32(&mut b, GNU + 4, 1);
        put32(&mut b, GNU + 8, 1);
        put32(&mut b, GNU + 12, 0);
        put64(&mut b, GNU + 16, u64::MAX); // bloom
        put32(&mut b, GNU + 24, 1); // bucket -> first sym idx 1
                                    // chains: [h(foo)&!1, h(barbar)|1]
        put32(&mut b, GNU + 28, gnu_hash(b"foo") & !1);
        put32(&mut b, GNU + 32, gnu_hash(b"barbar") | 1);
        Fixture { buf: b }
    }

    fn dyninfo(gnu: bool, sysv: bool) -> DynInfo {
        DynInfo {
            strtab: STRTAB,
            strsz: 12,
            symtab: SYMTAB,
            gnu_hash: if gnu { GNU } else { 0 },
            sysv_hash: if sysv { SYSV } else { 0 },
            rela: Default::default(),
            rel: Default::default(),
            relr: Default::default(),
            jmprel: Default::default(),
            jmprel_is_rela: true,
            init: 0,
            fini: 0,
            init_array: (0, 0),
            fini_array: (0, 0),
            needed: [0; crate::MAX_NEEDED],
            nneeded: 0,
            runpath: u32::MAX,
            soname: u32::MAX,
        }
    }

    fn with_img<R>(fx: &Fixture, f: impl FnOnce(&Image<'_>) -> R) -> R {
        let segs = [SegView {
            vaddr: BASE,
            len: fx.buf.len(),
            ptr: fx.buf.as_ptr(),
            writable: false,
            exec: false,
        }];
        f(&Image::new(&segs))
    }

    #[test]
    fn sysv_lookup_works() {
        let fx = fixture();
        with_img(&fx, |img| {
            let d = dyninfo(false, true);
            let s = sysv_lookup(img, &d, b"foo").unwrap().unwrap().1;
            assert_eq!(s.value, 0x4000);
            let s = sysv_lookup(img, &d, b"barbar").unwrap().unwrap().1;
            assert_eq!(s.value, 0x5000);
            assert!(sysv_lookup(img, &d, b"nope").unwrap().is_none());
            assert_eq!(sym_count(img, &d).unwrap(), 3);
        });
    }

    #[test]
    fn gnu_lookup_works() {
        let fx = fixture();
        with_img(&fx, |img| {
            let d = dyninfo(true, false);
            let s = gnu_lookup(img, &d, b"foo").unwrap().unwrap().1;
            assert_eq!(s.value, 0x4000);
            assert!(s.is_definition());
            let s = gnu_lookup(img, &d, b"barbar").unwrap().unwrap().1;
            assert_eq!(s.value, 0x5000);
            assert_eq!(s.bind(), STB_WEAK);
            assert!(gnu_lookup(img, &d, b"nope").unwrap().is_none());
            assert_eq!(sym_count(img, &d).unwrap(), 3);
        });
    }

    #[test]
    fn lookup_def_filters_undefined() {
        let fx = fixture();
        with_img(&fx, |img| {
            let mut d = dyninfo(true, false);
            assert!(lookup_def(img, &d, b"foo").unwrap().is_some());
            // SysV path agrees.
            d.gnu_hash = 0;
            d.sysv_hash = SYSV;
            assert!(lookup_def(img, &d, b"foo").unwrap().is_some());
        });
    }

    #[test]
    fn corrupt_tables_error_not_panic() {
        let fx = fixture();
        with_img(&fx, |img| {
            // GNU hash pointing at the strtab: garbage header values must
            // yield an error or None, never a panic or wild read.
            let mut d = dyninfo(true, false);
            d.gnu_hash = STRTAB;
            let _ = gnu_lookup(img, &d, b"foo");
            let _ = sym_count(img, &d);
            // SysV hash out of bounds.
            let mut d = dyninfo(false, true);
            d.sysv_hash = BASE + 0x7fc;
            assert!(sysv_lookup(img, &d, b"foo").is_err());
        });
    }

    #[test]
    fn unterminated_chain_bounded() {
        // A SysV chain that loops (1 -> 1) must hit the cap, not hang.
        let mut fx = fixture();
        put32(&mut fx.buf, SYSV + 16, 1); // chain[1] = 1 (self-loop)
        with_img(&fx, |img| {
            let d = dyninfo(false, true);
            assert!(sysv_lookup(img, &d, b"zzz").is_err());
        });
    }
}
