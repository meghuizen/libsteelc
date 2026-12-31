//! Relocation processing: eager (RTLD_NOW semantics, always), bounded,
//! and write-validated.
//!
//! Supported in phase 1: RELATIVE, the S+A family (ABS64/GLOB_DAT/
//! JUMP_SLOT), DT_RELA/DT_REL/DT_RELR. Everything else — IRELATIVE,
//! every TLS relocation (no PT_TLS modules in phase 1), COPY (illegal in
//! a shared object anyway) — is refused with a precise dlerror carrying
//! the numeric type. Refusal happens before any write of that table.
//!
//! Every write target must fall inside one of the object's WRITABLE
//! mapped segments, 8-byte aligned: a reloc aimed at text (or at another
//! object) is structurally impossible, which is what makes rejecting
//! DT_TEXTREL airtight rather than advisory.

use crate::dyninfo::{DynInfo, Table};
use crate::error::DlError;
use crate::image::Image;
use crate::symtab::{self, Sym};

/// Arch relocation type numbers (the ones this loader distinguishes).
pub mod r {
    #![allow(missing_docs)]
    #[cfg(target_arch = "x86_64")]
    mod arch {
        pub const NONE: u32 = 0;
        pub const RELATIVE: u32 = 8; // R_X86_64_RELATIVE
        pub const ABS: u32 = 1; // R_X86_64_64
        pub const GLOB_DAT: u32 = 6;
        pub const JUMP_SLOT: u32 = 7;
        pub const IRELATIVE: u32 = 37;
        pub const COPY: u32 = 5;
        pub const TLS_LO: u32 = 16; // DTPMOD64..TPOFF64 + TLSDESC(36)
        pub const TLS_HI: u32 = 18;
        pub const TLSDESC: u32 = 36;
    }
    #[cfg(target_arch = "aarch64")]
    mod arch {
        pub const NONE: u32 = 0;
        pub const RELATIVE: u32 = 1027; // R_AARCH64_RELATIVE
        pub const ABS: u32 = 257; // R_AARCH64_ABS64
        pub const GLOB_DAT: u32 = 1025;
        pub const JUMP_SLOT: u32 = 1026;
        pub const IRELATIVE: u32 = 1032;
        pub const COPY: u32 = 1024;
        pub const TLS_LO: u32 = 1028; // TLS_DTPMOD64..TLS_TPREL64
        pub const TLS_HI: u32 = 1030;
        pub const TLSDESC: u32 = 1031;
    }
    #[cfg(target_arch = "riscv64")]
    mod arch {
        pub const NONE: u32 = 0;
        pub const RELATIVE: u32 = 3; // R_RISCV_RELATIVE
        pub const ABS: u32 = 2; // R_RISCV_64
        pub const GLOB_DAT: u32 = u32::MAX; // riscv64 has no GLOB_DAT
        pub const JUMP_SLOT: u32 = 5;
        pub const IRELATIVE: u32 = 58;
        pub const COPY: u32 = 4;
        pub const TLS_LO: u32 = 6; // TLS_DTPMOD32..TLS_TPREL64
        pub const TLS_HI: u32 = 11;
        pub const TLSDESC: u32 = 12;
    }
    pub use arch::*;
}

/// How a needed symbol resolved.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Resolution {
    /// Defined at this absolute runtime address.
    Def(usize),
    /// Undefined but weak: resolves to 0 (musl behavior).
    WeakZero,
    /// Not found anywhere (hard error for a non-weak reference).
    NotFound,
}

/// Resolves a symbol reference of the object being relocated: gets the
/// name and the referencing symbol (for weak/TLS checks), answers with
/// an absolute address decision.
pub trait Resolver {
    /// Resolve `name` (the reference comes from dynsym entry `sym`).
    fn resolve(&self, name_vaddr: usize, sym: &Sym) -> Resolution;
}

/// Validate + apply one relocation table. `bias` is runtime base minus
/// link-time zero. Writes only inside writable segments of `img`.
///
/// # Safety
/// `img` must describe live mappings of the object and `bias` must be
/// its real load bias: validated writes land in the object's own
/// writable segments.
pub unsafe fn apply_table(
    img: &Image<'_>,
    d: &DynInfo,
    bias: usize,
    table: Table,
    with_addend: bool,
    resolver: &dyn Resolver,
) -> Result<(), DlError> {
    if table.vaddr == 0 {
        return Ok(());
    }
    let ent = if with_addend { 24 } else { 16 };
    if !table.size.is_multiple_of(ent) {
        return Err(DlError::BadDynamic);
    }
    let n = table.size / ent;
    for i in 0..n {
        let at = table.vaddr + i * ent;
        let r_offset = img.u64(at).ok_or(DlError::BadDynamic)? as usize;
        let r_info = img.u64(at + 8).ok_or(DlError::BadDynamic)?;
        let r_type = r_info as u32;
        let r_sym = (r_info >> 32) as usize;
        if r_type == r::NONE {
            continue;
        }
        // Every supported reloc writes one 64-bit word at r_offset.
        let target = check_target(img, bias, r_offset)?;
        let addend = if with_addend {
            img.u64(at + 16).ok_or(DlError::BadDynamic)? as usize
        } else {
            // REL: the addend is the word currently at the target.
            // SAFETY: check_target proved it mapped and writable.
            unsafe { core::ptr::read(target as *const usize) }
        };
        let value = match r_type {
            t if t == r::RELATIVE => bias.wrapping_add(addend),
            t if t == r::ABS || t == r::GLOB_DAT || t == r::JUMP_SLOT => {
                if r_sym == 0 {
                    return Err(DlError::BadDynamic);
                }
                let s = symtab::sym(img, d, r_sym)?;
                if s.typ() == symtab::STT_TLS {
                    return Err(DlError::UnsupportedReloc(r_type));
                }
                if s.typ() == symtab::STT_GNU_IFUNC {
                    return Err(DlError::UnsupportedReloc(r_type));
                }
                match resolver.resolve(d.strtab + s.name as usize, &s) {
                    Resolution::Def(addr) => addr.wrapping_add(addend),
                    Resolution::WeakZero => 0,
                    Resolution::NotFound => return Err(DlError::UndefinedSymbol),
                }
            }
            // IRELATIVE, TLS family, TLSDESC, COPY, anything unknown:
            // refuse the whole load with the numeric type.
            t => return Err(DlError::UnsupportedReloc(t)),
        };
        // SAFETY: check_target proved the word lies inside one writable
        // mapped segment of this object and is 8-byte aligned.
        unsafe { core::ptr::write(target as *mut usize, value) };
    }
    Ok(())
}

/// Apply a DT_RELR table (compressed relative relocations).
///
/// # Safety
/// As [`apply_table`].
pub unsafe fn apply_relr(img: &Image<'_>, bias: usize, table: Table) -> Result<(), DlError> {
    if table.vaddr == 0 {
        return Ok(());
    }
    if table.size % 8 != 0 {
        return Err(DlError::BadDynamic);
    }
    let n = table.size / 8;
    let mut where_ = 0usize;
    for i in 0..n {
        let word = img.u64(table.vaddr + i * 8).ok_or(DlError::BadDynamic)? as usize;
        if word & 1 == 0 {
            // An address entry.
            let target = check_target(img, bias, word)?;
            // SAFETY: validated by check_target.
            unsafe {
                let p = target as *mut usize;
                core::ptr::write(p, core::ptr::read(p).wrapping_add(bias));
            }
            where_ = word.wrapping_add(8);
        } else {
            // A bitmap over the next 63 words.
            let mut bits = word >> 1;
            let mut off = where_;
            while bits != 0 {
                if bits & 1 != 0 {
                    let target = check_target(img, bias, off)?;
                    // SAFETY: validated by check_target.
                    unsafe {
                        let p = target as *mut usize;
                        core::ptr::write(p, core::ptr::read(p).wrapping_add(bias));
                    }
                }
                bits >>= 1;
                off = off.wrapping_add(8);
            }
            where_ = where_.wrapping_add(63 * 8);
        }
    }
    Ok(())
}

/// The runtime address for a relocation write at link-vaddr `r_offset`:
/// must be 8-aligned and inside one WRITABLE segment.
fn check_target(img: &Image<'_>, bias: usize, r_offset: usize) -> Result<usize, DlError> {
    if r_offset % 8 != 0 || !img.writable(r_offset, 8) {
        return Err(DlError::RelocBounds);
    }
    Ok(bias.wrapping_add(r_offset))
}

#[cfg(test)]
mod tests {
    extern crate std;
    use super::*;
    use crate::image::SegView;
    use crate::MAX_NEEDED;
    use std::vec::Vec;

    struct FixedResolver(Resolution);
    impl Resolver for FixedResolver {
        fn resolve(&self, _n: usize, _s: &Sym) -> Resolution {
            self.0
        }
    }

    /// Image layout (link vaddrs):
    ///   0x1000..0x1800 RO  : reloc tables + dynsym + strtab
    ///   0x2000..0x2800 RW  : relocation targets
    /// The RW segment is backed by its own buffer; bias translates
    /// link vaddr -> runtime address of that buffer.
    struct Fx {
        ro: Vec<u8>,
        rw: Vec<u8>,
    }
    const RO: usize = 0x1000;
    const RW: usize = 0x2000;
    const SYMTAB: usize = RO + 0x400;
    const STRTAB: usize = RO + 0x600;

    fn dyninfo() -> DynInfo {
        DynInfo {
            strtab: STRTAB,
            strsz: 0x20,
            symtab: SYMTAB,
            gnu_hash: 0,
            sysv_hash: 0,
            rela: Default::default(),
            rel: Default::default(),
            relr: Default::default(),
            jmprel: Default::default(),
            jmprel_is_rela: true,
            init: 0,
            fini: 0,
            init_array: (0, 0),
            fini_array: (0, 0),
            needed: [0; MAX_NEEDED],
            nneeded: 0,
            runpath: u32::MAX,
            soname: u32::MAX,
        }
    }

    fn fx() -> Fx {
        let mut ro = std::vec![0u8; 0x800];
        let rw = std::vec![0u8; 0x800];
        // strtab "\0sym\0"; dynsym[1] = global defined "sym".
        ro[STRTAB - RO..STRTAB - RO + 5].copy_from_slice(b"\0sym\0");
        let s = SYMTAB - RO + 24;
        ro[s..s + 4].copy_from_slice(&1u32.to_le_bytes());
        ro[s + 4] = symtab::STB_GLOBAL << 4;
        ro[s + 6..s + 8].copy_from_slice(&10u16.to_le_bytes());
        Fx { ro, rw }
    }

    fn put_rela(fx: &mut Fx, idx: usize, off: u64, sym: u32, ty: u32, addend: u64) {
        let at = idx * 24;
        fx.ro[at..at + 8].copy_from_slice(&off.to_le_bytes());
        let info = ((sym as u64) << 32) | ty as u64;
        fx.ro[at + 8..at + 16].copy_from_slice(&info.to_le_bytes());
        fx.ro[at + 16..at + 24].copy_from_slice(&addend.to_le_bytes());
    }

    /// Runs `f` with (img, bias) where bias maps RW's link vaddr onto the
    /// rw buffer. The RO segment gets its own correct SegView, so image
    /// reads work; only writes into RW are exercised.
    fn with_img<R>(fx: &mut Fx, f: impl FnOnce(&Image<'_>, usize) -> R) -> R {
        // as_mut_ptr: the write provenance must cover the relocation
        // writes done through bias + r_offset.
        let bias = fx.rw.as_mut_ptr() as usize - RW;
        let segs = [
            SegView {
                vaddr: RO,
                len: fx.ro.len(),
                ptr: fx.ro.as_mut_ptr(),
                writable: false,
                exec: false,
            },
            SegView {
                vaddr: RW,
                len: fx.rw.len(),
                ptr: fx.rw.as_mut_ptr(),
                writable: true,
                exec: false,
            },
        ];
        f(&Image::new(&segs), bias)
    }

    fn rw_word(fx: &Fx, vaddr: usize) -> usize {
        let mut b = [0u8; 8];
        b.copy_from_slice(&fx.rw[vaddr - RW..vaddr - RW + 8]);
        usize::from_le_bytes(b)
    }

    #[test]
    fn relative_applies_bias_plus_addend() {
        let mut f = fx();
        put_rela(&mut f, 0, RW as u64 + 16, 0, r::RELATIVE, 0x1234);
        let t = Table {
            vaddr: RO,
            size: 24,
        };
        let bias = with_img(&mut f, |img, bias| {
            // SAFETY: test buffers; targets validated inside.
            unsafe {
                apply_table(
                    img,
                    &dyninfo(),
                    bias,
                    t,
                    true,
                    &FixedResolver(Resolution::NotFound),
                )
            }
            .unwrap();
            bias
        });
        assert_eq!(rw_word(&f, RW + 16), bias + 0x1234);
    }

    #[test]
    fn symbol_reloc_resolves() {
        let mut f = fx();
        let ty = if r::GLOB_DAT != u32::MAX {
            r::GLOB_DAT
        } else {
            r::ABS
        };
        put_rela(&mut f, 0, RW as u64 + 32, 1, ty, 8);
        let t = Table {
            vaddr: RO,
            size: 24,
        };
        with_img(&mut f, |img, bias| {
            // SAFETY: as above.
            unsafe {
                apply_table(
                    img,
                    &dyninfo(),
                    bias,
                    t,
                    true,
                    &FixedResolver(Resolution::Def(0xdead_0000)),
                )
            }
            .unwrap();
        });
        assert_eq!(rw_word(&f, RW + 32), 0xdead_0008);
    }

    #[test]
    fn weak_undefined_writes_zero() {
        let mut f = fx();
        f.rw[40..48].copy_from_slice(&u64::MAX.to_le_bytes());
        put_rela(&mut f, 0, RW as u64 + 40, 1, r::ABS, 99);
        let t = Table {
            vaddr: RO,
            size: 24,
        };
        with_img(&mut f, |img, bias| {
            // SAFETY: as above.
            unsafe {
                apply_table(
                    img,
                    &dyninfo(),
                    bias,
                    t,
                    true,
                    &FixedResolver(Resolution::WeakZero),
                )
            }
            .unwrap();
        });
        assert_eq!(rw_word(&f, RW + 40), 0);
    }

    #[test]
    fn missing_symbol_is_hard_error() {
        let mut f = fx();
        put_rela(&mut f, 0, RW as u64 + 48, 1, r::ABS, 0);
        let t = Table {
            vaddr: RO,
            size: 24,
        };
        with_img(&mut f, |img, bias| {
            // SAFETY: as above.
            let e = unsafe {
                apply_table(
                    img,
                    &dyninfo(),
                    bias,
                    t,
                    true,
                    &FixedResolver(Resolution::NotFound),
                )
            };
            assert_eq!(e, Err(DlError::UndefinedSymbol));
        });
    }

    #[test]
    fn write_outside_writable_rejected() {
        let mut f = fx();
        // Target in the RO segment.
        put_rela(&mut f, 0, RO as u64 + 64, 0, r::RELATIVE, 0);
        let t = Table {
            vaddr: RO,
            size: 24,
        };
        with_img(&mut f, |img, bias| {
            // SAFETY: as above (no write happens).
            let e = unsafe {
                apply_table(
                    img,
                    &dyninfo(),
                    bias,
                    t,
                    true,
                    &FixedResolver(Resolution::NotFound),
                )
            };
            assert_eq!(e, Err(DlError::RelocBounds));
        });
        // Unaligned target.
        put_rela(&mut f, 0, RW as u64 + 12, 0, r::RELATIVE, 0);
        with_img(&mut f, |img, bias| {
            // SAFETY: as above.
            let e = unsafe {
                apply_table(
                    img,
                    &dyninfo(),
                    bias,
                    t,
                    true,
                    &FixedResolver(Resolution::NotFound),
                )
            };
            assert_eq!(e, Err(DlError::RelocBounds));
        });
        // Outside any segment.
        put_rela(&mut f, 0, 0x9000, 0, r::RELATIVE, 0);
        with_img(&mut f, |img, bias| {
            // SAFETY: as above.
            let e = unsafe {
                apply_table(
                    img,
                    &dyninfo(),
                    bias,
                    t,
                    true,
                    &FixedResolver(Resolution::NotFound),
                )
            };
            assert_eq!(e, Err(DlError::RelocBounds));
        });
    }

    #[test]
    fn unsupported_types_refused_with_number() {
        let mut f = fx();
        put_rela(&mut f, 0, RW as u64 + 16, 1, r::IRELATIVE, 0);
        let t = Table {
            vaddr: RO,
            size: 24,
        };
        with_img(&mut f, |img, bias| {
            // SAFETY: as above.
            let e = unsafe {
                apply_table(
                    img,
                    &dyninfo(),
                    bias,
                    t,
                    true,
                    &FixedResolver(Resolution::Def(1)),
                )
            };
            assert_eq!(e, Err(DlError::UnsupportedReloc(r::IRELATIVE)));
        });
        // A TLS reloc type.
        put_rela(&mut f, 0, RW as u64 + 16, 1, r::TLS_LO, 0);
        with_img(&mut f, |img, bias| {
            // SAFETY: as above.
            let e = unsafe {
                apply_table(
                    img,
                    &dyninfo(),
                    bias,
                    t,
                    true,
                    &FixedResolver(Resolution::Def(1)),
                )
            };
            assert_eq!(e, Err(DlError::UnsupportedReloc(r::TLS_LO)));
        });
    }

    #[test]
    fn relr_bitmap_decodes() {
        let mut f = fx();
        // Pre-seed targets with values; RELR adds the bias in place.
        for i in 0..4 {
            let off = 64 + i * 8;
            f.rw[off..off + 8].copy_from_slice(&(100 + i as u64).to_le_bytes());
        }
        // RELR: address entry RW+64 (where advances to RW+72), then a
        // bitmap word: bit i (1-based after the marker) covers where+(i-1)*8,
        // musl's decoding. Bits 1,2 -> RW+72, RW+80.
        let e0 = (RW + 64) as u64; // even: direct
        let e1: u64 = ((1 << 0) | (1 << 1)) << 1 | 1; // bitmap: +0, +8
        f.ro[0..8].copy_from_slice(&e0.to_le_bytes());
        f.ro[8..16].copy_from_slice(&e1.to_le_bytes());
        let t = Table {
            vaddr: RO,
            size: 16,
        };
        let bias = with_img(&mut f, |img, bias| {
            // SAFETY: as above.
            unsafe { apply_relr(img, bias, t) }.unwrap();
            bias
        });
        assert_eq!(rw_word(&f, RW + 64), 100 + bias);
        assert_eq!(rw_word(&f, RW + 72), 101 + bias);
        assert_eq!(rw_word(&f, RW + 80), 102 + bias);
        assert_eq!(rw_word(&f, RW + 88), 103); // untouched
    }
}
