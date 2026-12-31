//! vDSO lookup: resolve kernel-exported fast-path functions from the ELF
//! image at AT_SYSINFO_EHDR, so clock_gettime and getrandom need no
//! syscall. Pure pointer-walk ELF parsing (phdrs -> PT_DYNAMIC ->
//! DT_SYMTAB/STRTAB/HASH); no allocation, tolerant of absence (qemu-user
//! has no vDSO).
//!
//! Security: the vDSO is kernel-provided, read-only mapped memory — but
//! the parser still refuses to read outside `[base, base+max_len)`:
//! every offset, count and string walk is bounds-checked against that
//! window with overflow-checked arithmetic, and all field loads are
//! unaligned-safe. That makes the parser total on arbitrary bytes, which
//! `fuzz/fuzz_targets/vdso_parse.rs` exercises directly.

use crate::auxv;
use core::sync::atomic::{AtomicUsize, Ordering};
use steelc_sys as sys;

const PT_DYNAMIC: u32 = 2;
const DT_HASH: u64 = 4;
const DT_STRTAB: u64 = 5;
const DT_SYMTAB: u64 = 6;

/// The window we allow the parser to touch for the kernel image. Real
/// vDSOs are 2-4 pages; 16 pages is generous and still guarantees we
/// never wander into unrelated mappings on a malformed offset.
const KERNEL_IMAGE_CAP: usize = 16 * 4096;

const EHDR_LEN: usize = 64;
const SYM_LEN: usize = 24;
const DYN_LEN: usize = 16;

/// Bounds-checked unaligned load of a `$t` at `base + off`, `None` when
/// the read would leave the window.
macro_rules! load {
    ($t:ty, $base:expr, $max:expr, $off:expr) => {{
        let off: usize = $off;
        if off.checked_add(size_of::<$t>()).is_none_or(|e| e > $max) {
            None
        } else {
            // SAFETY: caller of lookup() guarantees [base, base+max) is
            // readable; the read stays inside it (checked above).
            Some(unsafe { (($base + off) as *const $t).read_unaligned() })
        }
    }};
}

/// Find `name` in the dynamic symbol table of the ELF image mapped at
/// `base`, never touching a byte at or past `base + max_len`. Returns the
/// runtime address (load bias applied), or None when the image is absent,
/// malformed, or lacks the symbol. Total on arbitrary bytes when the
/// whole window is readable (the fuzz target's mode of use).
///
/// # Safety
/// Every offset the image's own headers point at (within `max_len`) must
/// be readable. A fully readable `max_len` window satisfies that for any
/// byte content; the kernel's vDSO satisfies it because its offsets are
/// internally consistent and stay inside its own mapping.
pub unsafe fn lookup(base: usize, max_len: usize, name: &[u8]) -> Option<usize> {
    if base == 0 || max_len < EHDR_LEN {
        return None;
    }
    let max = max_len;
    let magic = load!([u8; 4], base, max, 0)?;
    if magic != *b"\x7fELF" {
        return None;
    }
    let phoff = load!(usize, base, max, 0x20)?;
    let phentsize = load!(u16, base, max, 0x36)? as usize;
    let phnum = load!(u16, base, max, 0x38)? as usize;
    if phentsize < 56 {
        return None;
    }
    let mut dyn_off = None;
    let mut load_off = None;
    for i in 0..phnum {
        let ph = phoff.checked_add(i.checked_mul(phentsize)?)?;
        let ptype = load!(u32, base, max, ph)?;
        let offset = load!(usize, base, max, ph.checked_add(0x08)?)?;
        let vaddr = load!(usize, base, max, ph.checked_add(0x10)?)?;
        match ptype {
            PT_DYNAMIC => dyn_off = Some(offset),
            // PT_LOAD: the first one fixes the load bias.
            1 if load_off.is_none() => {
                load_off = Some(base.checked_add(offset)?.checked_sub(vaddr)?);
            }
            _ => {}
        }
    }
    let bias = load_off?;
    let mut d = dyn_off?;
    let (mut hash, mut strtab, mut symtab) = (None, None, None);
    // The _DYNAMIC array ends at DT_NULL; also hard-bounded by the window.
    while d.checked_add(DYN_LEN)? <= max {
        let tag = load!(u64, base, max, d)?;
        if tag == 0 {
            break;
        }
        let val = load!(usize, base, max, d + 8)?;
        match tag {
            DT_HASH => hash = bias.checked_sub(base)?.checked_add(val),
            DT_STRTAB => strtab = bias.checked_sub(base)?.checked_add(val),
            DT_SYMTAB => symtab = bias.checked_sub(base)?.checked_add(val),
            _ => {}
        }
        d += DYN_LEN;
    }
    let (hash, strtab, symtab) = (hash?, strtab?, symtab?);
    // DT_HASH layout: nbucket, nchain, buckets..., chains...; nchain
    // equals the number of dynsym entries.
    let nchain = load!(u32, base, max, hash.checked_add(4)?)? as usize;
    for i in 0..nchain.min(max / SYM_LEN) {
        let s = symtab.checked_add(i * SYM_LEN)?;
        let value = load!(usize, base, max, s.checked_add(8)?)?;
        if value == 0 {
            continue;
        }
        let name_off = load!(u32, base, max, s)? as usize;
        let mut p = strtab.checked_add(name_off)?;
        let mut matched = true;
        for &b in name {
            if load!(u8, base, max, p)? != b {
                matched = false;
                break;
            }
            p += 1;
        }
        if matched && load!(u8, base, max, p)? == 0 {
            return bias.checked_add(value);
        }
    }
    None
}

/// Resolve a vDSO symbol by any of `names`, caching the answer in `cell`
/// (0 = unresolved, 1 = absent, else the address).
fn cached_lookup(cell: &AtomicUsize, names: &[&[u8]]) -> usize {
    let mut f = cell.load(Ordering::Acquire);
    if f == 0 {
        let base = auxv::get().vdso;
        f = 1;
        for name in names {
            // SAFETY: AT_SYSINFO_EHDR is the kernel's vDSO mapping (or 0,
            // which lookup rejects). Its offsets are internally consistent
            // and stay inside its own mapping, so every byte the parser
            // dereferences is backed; the cap only adds a refusal for
            // offsets a well-formed kernel image never produces.
            if let Some(a) = unsafe { lookup(base, KERNEL_IMAGE_CAP, name) } {
                f = a;
                break;
            }
        }
        cell.store(f, Ordering::Release);
    }
    f
}

/// 0 = uninitialized, 1 = no vDSO / not found, else the fn address.
static CLOCK_GETTIME: AtomicUsize = AtomicUsize::new(0);
static GETRANDOM: AtomicUsize = AtomicUsize::new(0);

fn clock_gettime_fn() -> usize {
    cached_lookup(
        &CLOCK_GETTIME,
        &[b"__vdso_clock_gettime", b"__kernel_clock_gettime"],
    )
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

/// Address of the vDSO getrandom entry (Linux 6.11+: `__vdso_getrandom`
/// on x86_64/riscv64, `__kernel_getrandom` on aarch64), or 0/1 sentinel
/// when absent. rt::random turns this into the per-thread fast path.
pub fn getrandom_fn() -> usize {
    cached_lookup(&GETRANDOM, &[b"__vdso_getrandom", b"__kernel_getrandom"])
}
