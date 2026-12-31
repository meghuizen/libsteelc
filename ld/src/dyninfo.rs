//! Bounded PT_DYNAMIC parsing: collect the entries this loader honors,
//! validate every referenced address against the mapped image.

use crate::error::DlError;
use crate::image::Image;
use crate::MAX_NEEDED;

/// DT_NULL terminates the table.
pub const DT_NULL: i64 = 0;
/// DT_NEEDED: strtab offset of a dependency name.
pub const DT_NEEDED: i64 = 1;
/// DT_PLTRELSZ.
pub const DT_PLTRELSZ: i64 = 2;
/// DT_HASH (SysV hash table).
pub const DT_HASH: i64 = 4;
/// DT_STRTAB.
pub const DT_STRTAB: i64 = 5;
/// DT_SYMTAB.
pub const DT_SYMTAB: i64 = 6;
/// DT_RELA.
pub const DT_RELA: i64 = 7;
/// DT_RELASZ.
pub const DT_RELASZ: i64 = 8;
/// DT_RELAENT.
pub const DT_RELAENT: i64 = 9;
/// DT_STRSZ.
pub const DT_STRSZ: i64 = 10;
/// DT_SYMENT.
pub const DT_SYMENT: i64 = 11;
/// DT_INIT.
pub const DT_INIT: i64 = 12;
/// DT_FINI.
pub const DT_FINI: i64 = 13;
/// DT_SONAME (strtab offset).
pub const DT_SONAME: i64 = 14;
/// DT_RPATH (legacy; ignored — only DT_RUNPATH is honored).
pub const DT_RPATH: i64 = 15;
/// DT_REL.
pub const DT_REL: i64 = 17;
/// DT_RELSZ.
pub const DT_RELSZ: i64 = 18;
/// DT_RELENT.
pub const DT_RELENT: i64 = 19;
/// DT_PLTREL: DT_RELA or DT_REL.
pub const DT_PLTREL: i64 = 20;
/// DT_TEXTREL: the object wants writable text — refused.
pub const DT_TEXTREL: i64 = 22;
/// DT_JMPREL.
pub const DT_JMPREL: i64 = 23;
/// DT_INIT_ARRAY.
pub const DT_INIT_ARRAY: i64 = 25;
/// DT_FINI_ARRAY.
pub const DT_FINI_ARRAY: i64 = 26;
/// DT_INIT_ARRAYSZ.
pub const DT_INIT_ARRAYSZ: i64 = 27;
/// DT_FINI_ARRAYSZ.
pub const DT_FINI_ARRAYSZ: i64 = 28;
/// DT_RUNPATH (strtab offset).
pub const DT_RUNPATH: i64 = 29;
/// DT_FLAGS.
pub const DT_FLAGS: i64 = 30;
/// DT_RELRSZ.
pub const DT_RELRSZ: i64 = 35;
/// DT_RELR.
pub const DT_RELR: i64 = 36;
/// DT_RELRENT.
pub const DT_RELRENT: i64 = 37;
/// DT_GNU_HASH.
pub const DT_GNU_HASH: i64 = 0x6fff_fef5;
/// DT_FLAGS_1.
pub const DT_FLAGS_1: i64 = 0x6fff_fffb;

/// DF_TEXTREL in DT_FLAGS.
pub const DF_TEXTREL: u64 = 4;

/// Cap on init/fini array entries (defense against absurd arrays).
pub const MAX_ARRAY: usize = 4096;

/// A relocation table: vaddr + byte size.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Table {
    /// vaddr of the first entry (0 = absent).
    pub vaddr: usize,
    /// Size in bytes.
    pub size: usize,
}

/// Everything the loader consumes from PT_DYNAMIC, validated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DynInfo {
    /// String table vaddr.
    pub strtab: usize,
    /// String table size (every name read is bounded by it).
    pub strsz: usize,
    /// Symbol table vaddr (entry size 24).
    pub symtab: usize,
    /// GNU hash table vaddr (0 = absent).
    pub gnu_hash: usize,
    /// SysV hash table vaddr (0 = absent).
    pub sysv_hash: usize,
    /// DT_RELA table.
    pub rela: Table,
    /// DT_REL table.
    pub rel: Table,
    /// DT_RELR table.
    pub relr: Table,
    /// DT_JMPREL (PLT) table.
    pub jmprel: Table,
    /// DT_JMPREL entries are RELA (vs REL).
    pub jmprel_is_rela: bool,
    /// DT_INIT function vaddr (0 = none).
    pub init: usize,
    /// DT_FINI function vaddr (0 = none).
    pub fini: usize,
    /// DT_INIT_ARRAY (vaddr, entry count).
    pub init_array: (usize, usize),
    /// DT_FINI_ARRAY (vaddr, entry count).
    pub fini_array: (usize, usize),
    /// DT_NEEDED strtab offsets.
    pub needed: [u32; MAX_NEEDED],
    /// Number of valid entries in `needed`.
    pub nneeded: usize,
    /// DT_RUNPATH strtab offset (u32::MAX = absent).
    pub runpath: u32,
    /// DT_SONAME strtab offset (u32::MAX = absent).
    pub soname: u32,
}

/// Parse the dynamic section at `vaddr` (`size` bytes) inside `img`.
/// Rejects DT_TEXTREL/DF_TEXTREL, validates every table against the
/// mapped segments and bounds every count.
pub fn parse(img: &Image<'_>, vaddr: usize, size: usize) -> Result<DynInfo, DlError> {
    let nmax = (size / 16).min(1024);
    let mut d = DynInfo {
        strtab: 0,
        strsz: 0,
        symtab: 0,
        gnu_hash: 0,
        sysv_hash: 0,
        rela: Table::default(),
        rel: Table::default(),
        relr: Table::default(),
        jmprel: Table::default(),
        jmprel_is_rela: true,
        init: 0,
        fini: 0,
        init_array: (0, 0),
        fini_array: (0, 0),
        needed: [0; MAX_NEEDED],
        nneeded: 0,
        runpath: u32::MAX,
        soname: u32::MAX,
    };
    let (mut relaent, mut relent, mut relrent) = (24usize, 16usize, 8usize);
    let (mut init_arraysz, mut fini_arraysz) = (0usize, 0usize);
    let mut pltrelsz = 0usize;
    let mut seen_null = false;
    for i in 0..nmax {
        let off = vaddr + i * 16;
        let tag = img.u64(off).ok_or(DlError::BadDynamic)? as i64;
        let val = img.u64(off + 8).ok_or(DlError::BadDynamic)? as usize;
        match tag {
            DT_NULL => {
                seen_null = true;
                break;
            }
            DT_NEEDED => {
                if d.nneeded == MAX_NEEDED {
                    return Err(DlError::BadDynamic);
                }
                d.needed[d.nneeded] = u32::try_from(val).map_err(|_| DlError::BadDynamic)?;
                d.nneeded += 1;
            }
            DT_STRTAB => d.strtab = val,
            DT_STRSZ => d.strsz = val,
            DT_SYMTAB => d.symtab = val,
            DT_SYMENT => {
                if val != 24 {
                    return Err(DlError::BadDynamic);
                }
            }
            DT_HASH => d.sysv_hash = val,
            DT_GNU_HASH => d.gnu_hash = val,
            DT_RELA => d.rela.vaddr = val,
            DT_RELASZ => d.rela.size = val,
            DT_RELAENT => relaent = val,
            DT_REL => d.rel.vaddr = val,
            DT_RELSZ => d.rel.size = val,
            DT_RELENT => relent = val,
            DT_RELR => d.relr.vaddr = val,
            DT_RELRSZ => d.relr.size = val,
            DT_RELRENT => relrent = val,
            DT_JMPREL => d.jmprel.vaddr = val,
            DT_PLTRELSZ => pltrelsz = val,
            DT_PLTREL => d.jmprel_is_rela = val as i64 == DT_RELA,
            DT_INIT => d.init = val,
            DT_FINI => d.fini = val,
            DT_INIT_ARRAY => d.init_array.0 = val,
            DT_INIT_ARRAYSZ => init_arraysz = val,
            DT_FINI_ARRAY => d.fini_array.0 = val,
            DT_FINI_ARRAYSZ => fini_arraysz = val,
            DT_RUNPATH => d.runpath = u32::try_from(val).unwrap_or(u32::MAX),
            DT_SONAME => d.soname = u32::try_from(val).unwrap_or(u32::MAX),
            DT_TEXTREL => return Err(DlError::TextRel),
            DT_FLAGS if val as u64 & DF_TEXTREL != 0 => {
                return Err(DlError::TextRel);
            }
            _ => {}
        }
    }
    if !seen_null {
        return Err(DlError::BadDynamic);
    }
    d.jmprel.size = pltrelsz;
    // Entry sizes are ABI constants; anything else is hostile.
    if relaent != 24 || relent != 16 || relrent != 8 {
        return Err(DlError::BadDynamic);
    }
    // A string table is mandatory; it bounds every name read.
    if d.strtab == 0 || d.strsz == 0 || !img.contains(d.strtab, d.strsz) {
        return Err(DlError::BadDynamic);
    }
    // A symbol table and at least one hash table (to bound it).
    if d.symtab == 0 || !img.contains(d.symtab, 24) {
        return Err(DlError::BadDynamic);
    }
    if d.gnu_hash == 0 && d.sysv_hash == 0 {
        return Err(DlError::BadDynamic);
    }
    // Relocation tables must lie within the image, with sane sizes.
    for t in [&d.rela, &d.rel, &d.relr, &d.jmprel] {
        if t.vaddr != 0 && (t.size == 0 || !img.contains(t.vaddr, t.size)) {
            return Err(DlError::BadDynamic);
        }
        if t.vaddr == 0 && t.size != 0 {
            return Err(DlError::BadDynamic);
        }
    }
    // Init/fini: must point into executable segments; arrays bounded.
    for f in [d.init, d.fini] {
        if f != 0 && !img.executable(f) {
            return Err(DlError::BadDynamic);
        }
    }
    d.init_array = check_array(img, d.init_array.0, init_arraysz)?;
    d.fini_array = check_array(img, d.fini_array.0, fini_arraysz)?;
    Ok(d)
}

fn check_array(img: &Image<'_>, vaddr: usize, size: usize) -> Result<(usize, usize), DlError> {
    if vaddr == 0 {
        return if size == 0 {
            Ok((0, 0))
        } else {
            Err(DlError::BadDynamic)
        };
    }
    if size % 8 != 0 || size / 8 > MAX_ARRAY || !img.contains(vaddr, size) {
        return Err(DlError::BadDynamic);
    }
    Ok((vaddr, size / 8))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::image::SegView;

    /// Build a fake RW segment at vaddr 0x1000 holding `entries` dynamic
    /// pairs followed by a string table at 0x1000 + 0x800 and a symtab +
    /// sysv hash right after.
    fn build(entries: &[(i64, u64)]) -> std::vec::Vec<u8> {
        let mut buf = std::vec![0u8; 0x1000];
        for (i, (t, v)) in entries.iter().enumerate() {
            buf[i * 16..i * 16 + 8].copy_from_slice(&t.to_le_bytes());
            buf[i * 16 + 8..i * 16 + 16].copy_from_slice(&v.to_le_bytes());
        }
        buf
    }

    fn base_entries() -> std::vec::Vec<(i64, u64)> {
        std::vec![
            (DT_STRTAB, 0x1800),
            (DT_STRSZ, 0x100),
            (DT_SYMTAB, 0x1900),
            (DT_HASH, 0x1a00),
            (DT_NULL, 0),
        ]
    }

    fn parse_built(buf: &[u8]) -> Result<DynInfo, DlError> {
        let seg = SegView {
            vaddr: 0x1000,
            len: buf.len(),
            ptr: buf.as_ptr(),
            writable: true,
            exec: false,
        };
        let segs = [seg];
        let img = Image::new(&segs);
        parse(&img, 0x1000, 0x400)
    }

    #[test]
    fn minimal_ok() {
        let buf = build(&base_entries());
        let d = parse_built(&buf).unwrap();
        assert_eq!(d.strtab, 0x1800);
        assert_eq!(d.strsz, 0x100);
        assert_eq!(d.sysv_hash, 0x1a00);
    }

    #[test]
    fn textrel_rejected() {
        let mut e = base_entries();
        e.insert(0, (DT_TEXTREL, 0));
        assert_eq!(parse_built(&build(&e)), Err(DlError::TextRel));
        let mut e = base_entries();
        e.insert(0, (DT_FLAGS, DF_TEXTREL));
        assert_eq!(parse_built(&build(&e)), Err(DlError::TextRel));
    }

    #[test]
    fn missing_null_rejected() {
        // An all-zero entry IS DT_NULL per the ELF spec, so zero padding
        // terminates legitimately; the hostile case is a table that runs to
        // the end of its capacity without ever terminating.
        let mut e = base_entries();
        e.pop(); // drop DT_NULL
        const DT_DEBUG: i64 = 21; // ignored tag
        while e.len() < 0x1000 / 16 {
            e.push((DT_DEBUG, 0));
        }
        assert_eq!(parse_built(&build(&e)), Err(DlError::BadDynamic));
    }

    #[test]
    fn strtab_out_of_image_rejected() {
        let mut e = base_entries();
        e[0] = (DT_STRTAB, 0x80000); // outside the segment
        assert_eq!(parse_built(&build(&e)), Err(DlError::BadDynamic));
    }

    #[test]
    fn no_hash_rejected() {
        let mut e = base_entries();
        e.retain(|&(t, _)| t != DT_HASH);
        assert_eq!(parse_built(&build(&e)), Err(DlError::BadDynamic));
    }

    #[test]
    fn bad_entsizes_rejected() {
        let mut e = base_entries();
        e.insert(0, (DT_SYMENT, 16));
        assert_eq!(parse_built(&build(&e)), Err(DlError::BadDynamic));
        let mut e = base_entries();
        e.insert(0, (DT_RELAENT, 16));
        assert_eq!(parse_built(&build(&e)), Err(DlError::BadDynamic));
    }

    #[test]
    fn reloc_table_bounds_checked() {
        let mut e = base_entries();
        e.insert(0, (DT_RELA, 0x1c00));
        e.insert(1, (DT_RELASZ, 0x10000)); // runs out of the segment
        assert_eq!(parse_built(&build(&e)), Err(DlError::BadDynamic));
    }

    #[test]
    fn init_must_be_executable() {
        let mut e = base_entries();
        e.insert(0, (DT_INIT, 0x1400)); // inside the RW (non-X) segment
        assert_eq!(parse_built(&build(&e)), Err(DlError::BadDynamic));
    }

    #[test]
    fn needed_collected() {
        let mut e = base_entries();
        e.insert(0, (DT_NEEDED, 7));
        e.insert(1, (DT_NEEDED, 13));
        let d = parse_built(&build(&e)).unwrap();
        assert_eq!(d.nneeded, 2);
        assert_eq!(&d.needed[..2], &[7, 13]);
    }
}
