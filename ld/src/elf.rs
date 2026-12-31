//! Bounded ELF64 header and program-header parsing.
//!
//! Pure functions over byte slices — no I/O, no mapping — so the whole
//! layer is unit-testable and fuzzable (fuzz/ld_elf). Every offset and
//! size is distrusted: all arithmetic is checked, every structural
//! invariant a later stage relies on is enforced here (sorted,
//! non-overlapping, page-congruent PT_LOADs; W^X; caps).

use crate::error::DlError;
use crate::{MAX_PHDRS, MAX_SEGS, MAX_TOTAL_MAP};

/// e_type: shared object.
pub const ET_DYN: u16 = 3;
/// p_type: loadable segment.
pub const PT_LOAD: u32 = 1;
/// p_type: dynamic section.
pub const PT_DYNAMIC: u32 = 2;
/// p_type: program interpreter request.
pub const PT_INTERP: u32 = 3;
/// p_type: TLS template.
pub const PT_TLS: u32 = 7;
/// p_type: RELRO region.
pub const PT_GNU_RELRO: u32 = 0x6474_e552;

/// p_flags: executable.
pub const PF_X: u32 = 1;
/// p_flags: writable.
pub const PF_W: u32 = 2;
/// p_flags: readable.
pub const PF_R: u32 = 4;

/// The e_machine this process can load.
#[cfg(target_arch = "x86_64")]
pub const EM_HOST: u16 = 62;
/// The e_machine this process can load.
#[cfg(target_arch = "aarch64")]
pub const EM_HOST: u16 = 183;
/// The e_machine this process can load.
#[cfg(target_arch = "riscv64")]
pub const EM_HOST: u16 = 243;

/// Size of an ELF64 ehdr.
pub const EHDR_SIZE: usize = 64;
/// Size of an ELF64 phdr.
pub const PHDR_SIZE: usize = 56;

/// The fields of a validated ELF header this loader needs.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Ehdr {
    /// File offset of the program-header table.
    pub phoff: u64,
    /// Number of program headers (bounded by [`MAX_PHDRS`]).
    pub phnum: usize,
}

fn le16(b: &[u8], off: usize) -> u16 {
    u16::from_le_bytes([b[off], b[off + 1]])
}
fn le32(b: &[u8], off: usize) -> u32 {
    u32::from_le_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}
fn le64(b: &[u8], off: usize) -> u64 {
    let mut a = [0u8; 8];
    a.copy_from_slice(&b[off..off + 8]);
    u64::from_le_bytes(a)
}

/// Parse and validate an ELF64 header for in-process loading:
/// little-endian ELF64, ET_DYN, the host machine, sane phdr geometry.
pub fn parse_ehdr(b: &[u8]) -> Result<Ehdr, DlError> {
    if b.len() < EHDR_SIZE {
        return Err(DlError::BadElf);
    }
    if &b[0..4] != b"\x7fELF" {
        return Err(DlError::BadElf);
    }
    // EI_CLASS=ELFCLASS64, EI_DATA=ELFDATA2LSB, EI_VERSION=1.
    if b[4] != 2 || b[5] != 1 || b[6] != 1 {
        return Err(DlError::BadClass);
    }
    if le16(b, 16) != ET_DYN {
        return Err(DlError::NotDyn);
    }
    if le16(b, 18) != EM_HOST {
        return Err(DlError::WrongMachine);
    }
    if le32(b, 20) != 1 {
        return Err(DlError::BadClass);
    }
    let phoff = le64(b, 32);
    let phentsize = le16(b, 54) as usize;
    let phnum = le16(b, 56) as usize;
    if phentsize != PHDR_SIZE || phnum == 0 || phnum > MAX_PHDRS {
        return Err(DlError::BadPhdrs);
    }
    // The phdr table must not wrap the file offset space.
    if phoff.checked_add((phnum * PHDR_SIZE) as u64).is_none() {
        return Err(DlError::BadPhdrs);
    }
    Ok(Ehdr { phoff, phnum })
}

/// One PT_LOAD mapping instruction (validated).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct LoadSeg {
    /// Link-time vaddr.
    pub vaddr: usize,
    /// Bytes in memory.
    pub memsz: usize,
    /// File offset.
    pub offset: u64,
    /// Bytes from the file (<= memsz).
    pub filesz: usize,
    /// PF_* flags (never W+X).
    pub flags: u32,
}

/// The validated mapping plan for one object.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LoadPlan {
    /// PT_LOAD segments, ascending, non-overlapping page ranges.
    pub loads: [LoadSeg; MAX_SEGS],
    /// Number of valid entries in `loads`.
    pub nloads: usize,
    /// PT_DYNAMIC (vaddr, size), required for a useful object.
    pub dynamic: Option<(usize, usize)>,
    /// PT_GNU_RELRO (vaddr, size) to re-protect after relocation.
    pub relro: Option<(usize, usize)>,
    /// The object carries PT_TLS (refused in phase 1 by the caller).
    pub has_tls: bool,
    /// Page-floor of the lowest PT_LOAD vaddr.
    pub span_start: usize,
    /// Page-ceil of the highest PT_LOAD end.
    pub span_end: usize,
}

impl LoadPlan {
    /// Total reservation size.
    pub fn span(&self) -> usize {
        self.span_end - self.span_start
    }
}

fn page_floor(v: usize, page: usize) -> usize {
    v & !(page - 1)
}
fn page_ceil(v: usize, page: usize) -> Option<usize> {
    v.checked_add(page - 1).map(|x| x & !(page - 1))
}

/// Parse and validate the program-header table (`b` holds `phnum`
/// headers). `page` must be a power of two.
pub fn parse_phdrs(b: &[u8], phnum: usize, page: usize) -> Result<LoadPlan, DlError> {
    if b.len() < phnum * PHDR_SIZE || phnum > MAX_PHDRS {
        return Err(DlError::BadPhdrs);
    }
    let mut plan = LoadPlan {
        loads: [LoadSeg::default(); MAX_SEGS],
        nloads: 0,
        dynamic: None,
        relro: None,
        has_tls: false,
        span_start: 0,
        span_end: 0,
    };
    let mut prev_end_page: Option<usize> = None;
    for i in 0..phnum {
        let h = &b[i * PHDR_SIZE..(i + 1) * PHDR_SIZE];
        let p_type = le32(h, 0);
        let p_flags = le32(h, 4);
        let p_offset = le64(h, 8);
        let p_vaddr = le64(h, 16) as usize;
        let p_filesz = le64(h, 32);
        let p_memsz = le64(h, 40) as usize;
        match p_type {
            PT_LOAD => {
                if p_memsz == 0 {
                    continue;
                }
                if p_flags & (PF_W | PF_X) == (PF_W | PF_X) {
                    return Err(DlError::WxSegment);
                }
                if p_filesz as usize > p_memsz {
                    return Err(DlError::BadSegments);
                }
                // BSS (memsz > filesz) needs a writable segment to zero.
                if (p_filesz as usize) < p_memsz && p_flags & PF_W == 0 {
                    return Err(DlError::BadSegments);
                }
                // File offset and vaddr must be congruent modulo the page.
                if (p_offset as usize ^ p_vaddr) & (page - 1) != 0 {
                    return Err(DlError::BadSegments);
                }
                let end = p_vaddr.checked_add(p_memsz).ok_or(DlError::BadSegments)?;
                if p_offset.checked_add(p_filesz).is_none() {
                    return Err(DlError::BadSegments);
                }
                let end_page = page_ceil(end, page).ok_or(DlError::BadSegments)?;
                // Ascending and page-disjoint: segments may not share a
                // page (each gets exactly one protection).
                if let Some(prev) = prev_end_page {
                    if page_floor(p_vaddr, page) < prev {
                        return Err(DlError::BadSegments);
                    }
                }
                if plan.nloads == MAX_SEGS {
                    return Err(DlError::BadPhdrs);
                }
                if plan.nloads == 0 {
                    plan.span_start = page_floor(p_vaddr, page);
                }
                plan.span_end = end_page;
                prev_end_page = Some(end_page);
                plan.loads[plan.nloads] = LoadSeg {
                    vaddr: p_vaddr,
                    memsz: p_memsz,
                    offset: p_offset,
                    filesz: p_filesz as usize,
                    flags: p_flags,
                };
                plan.nloads += 1;
            }
            PT_DYNAMIC => {
                if p_memsz == 0 || p_memsz > 1 << 20 {
                    return Err(DlError::BadDynamic);
                }
                plan.dynamic = Some((p_vaddr, p_memsz));
            }
            PT_GNU_RELRO => {
                plan.relro = Some((p_vaddr, p_memsz));
            }
            PT_TLS => plan.has_tls = true,
            // A PT_INTERP in an ET_DYN we are asked to dlopen is a
            // PIE executable, not a library.
            PT_INTERP => return Err(DlError::NotDyn),
            _ => {}
        }
    }
    if plan.nloads == 0 {
        return Err(DlError::BadPhdrs);
    }
    if plan.span() > MAX_TOTAL_MAP {
        return Err(DlError::TooBig);
    }
    Ok(plan)
}

#[cfg(test)]
mod tests {
    use super::*;

    const PAGE: usize = 4096;

    fn ehdr_bytes() -> [u8; EHDR_SIZE] {
        let mut b = [0u8; EHDR_SIZE];
        b[0..4].copy_from_slice(b"\x7fELF");
        b[4] = 2; // ELFCLASS64
        b[5] = 1; // little-endian
        b[6] = 1; // EV_CURRENT
        b[16..18].copy_from_slice(&ET_DYN.to_le_bytes());
        b[18..20].copy_from_slice(&EM_HOST.to_le_bytes());
        b[20..24].copy_from_slice(&1u32.to_le_bytes());
        b[32..40].copy_from_slice(&64u64.to_le_bytes()); // phoff
        b[54..56].copy_from_slice(&(PHDR_SIZE as u16).to_le_bytes());
        b[56..58].copy_from_slice(&2u16.to_le_bytes()); // phnum
        b
    }

    fn phdr(
        p_type: u32,
        flags: u32,
        off: u64,
        vaddr: u64,
        filesz: u64,
        memsz: u64,
    ) -> [u8; PHDR_SIZE] {
        let mut b = [0u8; PHDR_SIZE];
        b[0..4].copy_from_slice(&p_type.to_le_bytes());
        b[4..8].copy_from_slice(&flags.to_le_bytes());
        b[8..16].copy_from_slice(&off.to_le_bytes());
        b[16..24].copy_from_slice(&vaddr.to_le_bytes());
        b[32..40].copy_from_slice(&filesz.to_le_bytes());
        b[40..48].copy_from_slice(&memsz.to_le_bytes());
        b[48..56].copy_from_slice(&(PAGE as u64).to_le_bytes());
        b
    }

    fn cat(phdrs: &[[u8; PHDR_SIZE]]) -> ([u8; MAX_PHDRS * PHDR_SIZE], usize) {
        let mut out = [0u8; MAX_PHDRS * PHDR_SIZE];
        for (i, p) in phdrs.iter().enumerate() {
            out[i * PHDR_SIZE..(i + 1) * PHDR_SIZE].copy_from_slice(p);
        }
        (out, phdrs.len())
    }

    #[test]
    fn ehdr_happy_and_sad() {
        let good = ehdr_bytes();
        let e = parse_ehdr(&good).unwrap();
        assert_eq!(e.phoff, 64);
        assert_eq!(e.phnum, 2);

        // Truncated.
        assert_eq!(parse_ehdr(&good[..32]), Err(DlError::BadElf));
        // Bad magic.
        let mut b = good;
        b[0] = b'X';
        assert_eq!(parse_ehdr(&b), Err(DlError::BadElf));
        // 32-bit class.
        let mut b = good;
        b[4] = 1;
        assert_eq!(parse_ehdr(&b), Err(DlError::BadClass));
        // Big-endian.
        let mut b = good;
        b[5] = 2;
        assert_eq!(parse_ehdr(&b), Err(DlError::BadClass));
        // ET_EXEC.
        let mut b = good;
        b[16..18].copy_from_slice(&2u16.to_le_bytes());
        assert_eq!(parse_ehdr(&b), Err(DlError::NotDyn));
        // Wrong machine.
        let mut b = good;
        b[18..20].copy_from_slice(&0xffffu16.to_le_bytes());
        assert_eq!(parse_ehdr(&b), Err(DlError::WrongMachine));
        // Oversized phnum.
        let mut b = good;
        b[56..58].copy_from_slice(&((MAX_PHDRS + 1) as u16).to_le_bytes());
        assert_eq!(parse_ehdr(&b), Err(DlError::BadPhdrs));
        // Zero phnum.
        let mut b = good;
        b[56..58].copy_from_slice(&0u16.to_le_bytes());
        assert_eq!(parse_ehdr(&b), Err(DlError::BadPhdrs));
        // Wrong phentsize.
        let mut b = good;
        b[54..56].copy_from_slice(&64u16.to_le_bytes());
        assert_eq!(parse_ehdr(&b), Err(DlError::BadPhdrs));
        // phoff wraps.
        let mut b = good;
        b[32..40].copy_from_slice(&u64::MAX.to_le_bytes());
        assert_eq!(parse_ehdr(&b), Err(DlError::BadPhdrs));
    }

    #[test]
    fn phdrs_happy_path() {
        let (b, n) = cat(&[
            phdr(PT_LOAD, PF_R | PF_X, 0, 0, 0x800, 0x800),
            phdr(PT_LOAD, PF_R | PF_W, 0x1000, 0x1000, 0x100, 0x400),
            phdr(PT_DYNAMIC, PF_R | PF_W, 0x1000, 0x1000, 0x80, 0x80),
            phdr(PT_GNU_RELRO, PF_R, 0x1000, 0x1000, 0, 0x100),
        ]);
        let p = parse_phdrs(&b, n.max(4), PAGE).unwrap();
        assert_eq!(p.nloads, 2);
        assert_eq!(p.span_start, 0);
        assert_eq!(p.span_end, 0x2000);
        assert_eq!(p.dynamic, Some((0x1000, 0x80)));
        assert_eq!(p.relro, Some((0x1000, 0x100)));
        assert!(!p.has_tls);
    }

    #[test]
    fn phdrs_reject_wx() {
        let (b, n) = cat(&[phdr(PT_LOAD, PF_R | PF_W | PF_X, 0, 0, 0x800, 0x800)]);
        assert_eq!(parse_phdrs(&b, n, PAGE), Err(DlError::WxSegment));
    }

    #[test]
    fn phdrs_reject_overlap_and_order() {
        // Same page twice.
        let (b, n) = cat(&[
            phdr(PT_LOAD, PF_R | PF_X, 0, 0, 0x400, 0x400),
            phdr(PT_LOAD, PF_R | PF_W, 0x800, 0x800, 0x100, 0x100),
        ]);
        assert_eq!(parse_phdrs(&b, n, PAGE), Err(DlError::BadSegments));
        // Descending.
        let (b, n) = cat(&[
            phdr(PT_LOAD, PF_R | PF_X, 0x1000, 0x1000, 0x400, 0x400),
            phdr(PT_LOAD, PF_R | PF_W, 0, 0, 0x100, 0x100),
        ]);
        assert_eq!(parse_phdrs(&b, n, PAGE), Err(DlError::BadSegments));
    }

    #[test]
    fn phdrs_reject_bad_sizes() {
        // filesz > memsz.
        let (b, n) = cat(&[phdr(PT_LOAD, PF_R, 0, 0, 0x800, 0x400)]);
        assert_eq!(parse_phdrs(&b, n, PAGE), Err(DlError::BadSegments));
        // BSS in a read-only segment.
        let (b, n) = cat(&[phdr(PT_LOAD, PF_R, 0, 0, 0x400, 0x800)]);
        assert_eq!(parse_phdrs(&b, n, PAGE), Err(DlError::BadSegments));
        // offset/vaddr incongruent.
        let (b, n) = cat(&[phdr(PT_LOAD, PF_R, 0x200, 0x300, 0x100, 0x100)]);
        assert_eq!(parse_phdrs(&b, n, PAGE), Err(DlError::BadSegments));
        // vaddr + memsz overflows.
        let (b, n) = cat(&[phdr(PT_LOAD, PF_R | PF_W, 0, !0xfffu64, 0x100, 0x2000)]);
        assert_eq!(parse_phdrs(&b, n, PAGE), Err(DlError::BadSegments));
        // Span over the budget.
        let (b, n) = cat(&[
            phdr(PT_LOAD, PF_R, 0, 0, 0x100, 0x100),
            phdr(
                PT_LOAD,
                PF_R | PF_W,
                0x1000,
                (MAX_TOTAL_MAP + 0x1000) as u64,
                0x100,
                0x100,
            ),
        ]);
        assert_eq!(parse_phdrs(&b, n, PAGE), Err(DlError::TooBig));
    }

    #[test]
    fn phdrs_tls_and_interp() {
        let (b, n) = cat(&[
            phdr(PT_LOAD, PF_R | PF_X, 0, 0, 0x800, 0x800),
            phdr(PT_TLS, PF_R, 0, 0, 0x10, 0x10),
        ]);
        assert!(parse_phdrs(&b, n, PAGE).unwrap().has_tls);
        let (b, n) = cat(&[
            phdr(PT_LOAD, PF_R | PF_X, 0, 0, 0x800, 0x800),
            phdr(PT_INTERP, PF_R, 0, 0, 0x10, 0x10),
        ]);
        assert_eq!(parse_phdrs(&b, n, PAGE), Err(DlError::NotDyn));
    }

    #[test]
    fn phdrs_no_load() {
        let (b, n) = cat(&[phdr(PT_DYNAMIC, PF_R, 0, 0, 0x10, 0x10)]);
        assert_eq!(parse_phdrs(&b, n, PAGE), Err(DlError::BadPhdrs));
    }
}
