//! vDSO lookup: resolve kernel-exported fast-path functions from the ELF
//! image at AT_SYSINFO_EHDR, so clock_gettime needs no syscall. Pure
//! pointer-walk ELF parsing (phdrs -> PT_DYNAMIC -> DT_SYMTAB/STRTAB/
//! HASH); no allocation, tolerant of absence (qemu-user has no vDSO).
//!
//! Security: the vDSO is kernel-provided, read-only mapped memory; we
//! bound every walk by the counts the image itself declares and fall
//! back to the syscall on any shape we do not expect.

use crate::auxv;
use core::sync::atomic::{AtomicUsize, Ordering};
use steelc_sys as sys;

const PT_LOAD: u32 = 1;
const PT_DYNAMIC: u32 = 2;
const DT_HASH: i64 = 4;
const DT_STRTAB: i64 = 5;
const DT_SYMTAB: i64 = 6;

#[repr(C)]
struct Ehdr {
    ident: [u8; 16],
    etype: u16,
    machine: u16,
    version: u32,
    entry: usize,
    phoff: usize,
    shoff: usize,
    flags: u32,
    ehsize: u16,
    phentsize: u16,
    phnum: u16,
    shentsize: u16,
    shnum: u16,
    shstrndx: u16,
}

#[repr(C)]
struct Phdr {
    ptype: u32,
    flags: u32,
    offset: usize,
    vaddr: usize,
    paddr: usize,
    filesz: usize,
    memsz: usize,
    align: usize,
}

#[repr(C)]
struct Sym {
    name: u32,
    info: u8,
    other: u8,
    shndx: u16,
    value: usize,
    size: usize,
}

/// 0 = uninitialized, 1 = no vDSO / not found, else the fn address.
static CLOCK_GETTIME: AtomicUsize = AtomicUsize::new(0);

/// Find `name` in the vDSO's dynamic symbol table. Returns the runtime
/// address, or None when there is no vDSO or no such symbol.
///
/// # Safety
/// Only sound on the kernel-mapped vDSO image (trusted, read-only).
unsafe fn lookup(base: usize, name: &[u8]) -> Option<usize> {
    if base == 0 {
        return None;
    }
    // SAFETY: kernel-provided ELF image, bounded walks per its own counts.
    unsafe {
        let eh = &*(base as *const Ehdr);
        if &eh.ident[..4] != b"\x7fELF" {
            return None;
        }
        let mut dynp: *const [i64; 2] = core::ptr::null();
        let mut load_off = None;
        for i in 0..eh.phnum as usize {
            let ph = &*((base + eh.phoff + i * eh.phentsize as usize) as *const Phdr);
            match ph.ptype {
                PT_DYNAMIC => dynp = (base + ph.offset) as *const [i64; 2],
                PT_LOAD if load_off.is_none() => {
                    load_off = Some(base + ph.offset - ph.vaddr);
                }
                _ => {}
            }
        }
        let off = load_off?;
        if dynp.is_null() {
            return None;
        }
        let (mut hash, mut strtab, mut symtab) = (0usize, 0usize, 0usize);
        let mut d = dynp;
        while (*d)[0] != 0 {
            let v = (*d)[1] as usize;
            match (*d)[0] {
                DT_HASH => hash = off + v,
                DT_STRTAB => strtab = off + v,
                DT_SYMTAB => symtab = off + v,
                _ => {}
            }
            d = d.add(1);
        }
        if hash == 0 || strtab == 0 || symtab == 0 {
            return None;
        }
        // DT_HASH layout: nbucket, nchain, buckets..., chains...; nchain
        // equals the number of dynsym entries.
        let nchain = *((hash + 4) as *const u32) as usize;
        for i in 0..nchain {
            let sym = &*((symtab + i * size_of::<Sym>()) as *const Sym);
            if sym.value == 0 {
                continue;
            }
            let mut s = (strtab + sym.name as usize) as *const u8;
            let mut matched = true;
            for &b in name {
                if *s != b {
                    matched = false;
                    break;
                }
                s = s.add(1);
            }
            if matched && *s == 0 {
                return Some(off + sym.value);
            }
        }
        None
    }
}

fn clock_gettime_fn() -> usize {
    let mut f = CLOCK_GETTIME.load(Ordering::Acquire);
    if f == 0 {
        // SAFETY: AT_SYSINFO_EHDR is the kernel's vDSO mapping (or 0).
        f = unsafe { lookup(auxv::get().vdso, b"__vdso_clock_gettime").unwrap_or(1) };
        CLOCK_GETTIME.store(f, Ordering::Release);
    }
    f
}

/// clock_gettime in ns via the vDSO when present, else the syscall.
pub fn clock_gettime_ns(clock: usize) -> i64 {
    let f = clock_gettime_fn();
    if f > 1 {
        let mut ts = [0i64; 2];
        // SAFETY: vDSO ABI: int (*)(clockid_t, struct timespec *).
        let f: extern "C" fn(usize, *mut i64) -> i32 = unsafe { core::mem::transmute(f) };
        if f(clock, ts.as_mut_ptr()) == 0 {
            return ts[0] * 1_000_000_000 + ts[1];
        }
    }
    sys::clock_gettime_ns(clock)
}

/// True when the vDSO fast path is active (for tests/diagnostics).
pub fn has_vdso_clock() -> bool {
    clock_gettime_fn() > 1
}
