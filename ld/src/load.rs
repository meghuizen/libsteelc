//! Mapping an ET_DYN file into the process, W^X throughout.
//!
//! The whole span is reserved PROT_NONE first (holes between segments
//! stay inaccessible: guard pages for free), then each PT_LOAD is
//! file-mapped MAP_FIXED into the reservation with its final protection
//! — text is never writable at any point, data is never executable, the
//! parser already refused W+X. BSS tails are zeroed (a file mapping's
//! last page carries file bytes past p_filesz) and pure-BSS pages are
//! anonymous.
//!
//! A global accounting cell enforces [`crate::MAX_TOTAL_MAP`] across all
//! loaded objects.

use crate::elf::{self, LoadPlan, PF_W, PF_X};
use crate::error::DlError;
use crate::{MAX_PHDRS, MAX_SEGS, MAX_TOTAL_MAP};
use core::sync::atomic::{AtomicUsize, Ordering};
use steelc_sys as sys;
use steelc_sys::mman::{
    MAP_ANONYMOUS, MAP_FIXED, MAP_NORESERVE, MAP_PRIVATE, PROT_EXEC, PROT_NONE, PROT_READ,
    PROT_WRITE,
};

/// Sum of all spans currently mapped by this loader.
static TOTAL_MAPPED: AtomicUsize = AtomicUsize::new(0);

/// One mapped segment's metadata (kept for the object's lifetime).
#[derive(Debug, Clone, Copy, Default)]
pub struct SegMeta {
    /// Link-time vaddr.
    pub vaddr: usize,
    /// Bytes in memory.
    pub memsz: usize,
    /// Writable.
    pub w: bool,
    /// Executable.
    pub x: bool,
}

/// A fully mapped (not yet relocated) object.
pub struct Mapped {
    /// Runtime address of the reservation.
    pub base: usize,
    /// Reservation length.
    pub span: usize,
    /// Runtime address minus link vaddr.
    pub bias: usize,
    /// Mapped segments.
    pub segs: [SegMeta; MAX_SEGS],
    /// Number of valid `segs`.
    pub nsegs: usize,
    /// PT_GNU_RELRO (vaddr, size) if present.
    pub relro: Option<(usize, usize)>,
    /// PT_DYNAMIC (vaddr, size).
    pub dynamic: (usize, usize),
    /// st_dev of the backing file.
    pub dev: u64,
    /// st_ino of the backing file.
    pub ino: u64,
}

/// stat(2) via fstatat(AT_EMPTY_PATH): (st_dev, st_ino, st_size).
/// Offsets 0/8/48 hold on x86_64 and on the generic (aarch64/riscv64)
/// layout alike.
fn fstat_fd(fd: isize) -> Result<(u64, u64, u64), DlError> {
    const AT_EMPTY_PATH: i32 = 0x1000;
    let mut st = [0u8; 144];
    // SAFETY: empty NUL path + AT_EMPTY_PATH stats the fd itself; the
    // kernel writes at most sizeof(struct stat) <= 144 bytes.
    let r = unsafe {
        sys::fstatat(
            fd as i32,
            c"".as_ptr().cast(),
            st.as_mut_ptr(),
            AT_EMPTY_PATH,
        )
    };
    if r < 0 {
        return Err(DlError::Open);
    }
    let rd = |off: usize| {
        let mut b = [0u8; 8];
        b.copy_from_slice(&st[off..off + 8]);
        u64::from_le_bytes(b)
    };
    Ok((rd(0), rd(8), rd(48)))
}

/// Read the ELF header and program headers of `fd`, validated. Every
/// file-backed segment byte must exist in the file (no SIGBUS from
/// mapping past EOF).
pub fn read_headers(fd: isize, file_size: u64, page: usize) -> Result<LoadPlan, DlError> {
    let mut eh = [0u8; elf::EHDR_SIZE];
    if sys::pread_buf(fd, &mut eh, 0) != elf::EHDR_SIZE as isize {
        return Err(DlError::BadElf);
    }
    let e = elf::parse_ehdr(&eh)?;
    let ph_bytes = e.phnum * elf::PHDR_SIZE;
    match e.phoff.checked_add(ph_bytes as u64) {
        Some(end) if end <= file_size => {}
        _ => return Err(DlError::BadPhdrs),
    }
    let mut ph = [0u8; MAX_PHDRS * elf::PHDR_SIZE];
    if sys::pread_buf(fd, &mut ph[..ph_bytes], e.phoff) != ph_bytes as isize {
        return Err(DlError::BadPhdrs);
    }
    let plan = elf::parse_phdrs(&ph[..ph_bytes], e.phnum, page)?;
    for s in &plan.loads[..plan.nloads] {
        match s.offset.checked_add(s.filesz as u64) {
            Some(end) if end <= file_size => {}
            _ => return Err(DlError::BadPhdrs),
        }
    }
    Ok(plan)
}

fn prot_of(flags: u32) -> usize {
    let mut p = PROT_READ; // execute-only/unreadable segments: not here
    if flags & PF_W != 0 {
        p |= PROT_WRITE;
    }
    if flags & PF_X != 0 {
        p |= PROT_EXEC;
    }
    p
}

/// Map the object described by `plan` from `fd`. On success the budget
/// is charged; [`unmap`] returns it.
pub fn map_object(fd: isize, plan: &LoadPlan, page: usize) -> Result<Mapped, DlError> {
    let span = plan.span();
    // Charge the global budget first (CAS loop).
    let mut cur = TOTAL_MAPPED.load(Ordering::Relaxed);
    loop {
        let next = cur.checked_add(span).ok_or(DlError::TooBig)?;
        if next > MAX_TOTAL_MAP {
            return Err(DlError::TooBig);
        }
        match TOTAL_MAPPED.compare_exchange_weak(cur, next, Ordering::Relaxed, Ordering::Relaxed) {
            Ok(_) => break,
            Err(c) => cur = c,
        }
    }
    let release = || {
        TOTAL_MAPPED.fetch_sub(span, Ordering::Relaxed);
    };

    // SAFETY: fresh anonymous reservation at a kernel-chosen address.
    let base = unsafe {
        sys::mmap(
            core::ptr::null_mut(),
            span,
            PROT_NONE,
            MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE,
            -1,
            0,
        )
    };
    if base < 0 {
        release();
        return Err(DlError::Map);
    }
    let base = base as usize;
    let bias = base - plan.span_start;
    let fail = |mapped_base: usize| {
        // SAFETY: tearing down our own fresh reservation.
        unsafe { sys::munmap(mapped_base as *mut u8, span) };
        release();
    };

    let mut m = Mapped {
        base,
        span,
        bias,
        segs: [SegMeta::default(); MAX_SEGS],
        nsegs: 0,
        relro: plan.relro,
        dynamic: (0, 0),
        dev: 0,
        ino: 0,
    };
    for s in &plan.loads[..plan.nloads] {
        let prot = prot_of(s.flags);
        let map_start = s.vaddr & !(page - 1);
        let file_page = (s.offset as usize) & !(page - 1);
        let file_end = s.vaddr + s.filesz;
        // File-backed part (may be absent for pure-BSS segments).
        if s.filesz > 0 {
            let len = file_end.next_multiple_of(page) - map_start;
            // SAFETY: MAP_FIXED inside our own fresh reservation;
            // offsets validated against the file size in read_headers.
            let r = unsafe {
                sys::mmap(
                    (bias + map_start) as *mut u8,
                    len,
                    prot,
                    MAP_PRIVATE | MAP_FIXED,
                    fd,
                    file_page,
                )
            };
            if r < 0 {
                fail(base);
                return Err(DlError::Map);
            }
            // Zero the BSS head: file bytes past p_filesz in the last
            // file-backed page (the parser guarantees PF_W when
            // memsz > filesz).
            if s.memsz > s.filesz {
                let tail_end = file_end.next_multiple_of(page);
                // SAFETY: within the writable pages just mapped.
                unsafe {
                    core::ptr::write_bytes((bias + file_end) as *mut u8, 0, tail_end - file_end);
                }
            }
        }
        // Anonymous BSS pages past the file-backed pages.
        let seg_end = s.vaddr + s.memsz;
        let anon_start = if s.filesz > 0 {
            file_end.next_multiple_of(page)
        } else {
            map_start
        };
        let anon_end = seg_end.next_multiple_of(page);
        if anon_end > anon_start {
            // SAFETY: MAP_FIXED inside our own fresh reservation.
            let r = unsafe {
                sys::mmap(
                    (bias + anon_start) as *mut u8,
                    anon_end - anon_start,
                    prot,
                    MAP_PRIVATE | MAP_FIXED | MAP_ANONYMOUS,
                    -1,
                    0,
                )
            };
            if r < 0 {
                fail(base);
                return Err(DlError::Map);
            }
        }
        m.segs[m.nsegs] = SegMeta {
            vaddr: s.vaddr,
            memsz: s.memsz,
            w: s.flags & PF_W != 0,
            x: s.flags & PF_X != 0,
        };
        m.nsegs += 1;
    }
    match plan.dynamic {
        Some(d) => m.dynamic = d,
        None => {
            fail(base);
            return Err(DlError::BadDynamic);
        }
    }
    Ok(m)
}

/// Tear down a mapping that never became visible (load failure before
/// publication; published objects are never unmapped).
pub fn unmap(m: &Mapped) {
    // SAFETY: the reservation belongs to this loader and was never
    // published; no code in it has run.
    unsafe { sys::munmap(m.base as *mut u8, m.span) };
    TOTAL_MAPPED.fetch_sub(m.span, Ordering::Relaxed);
}

/// Open + stat + read headers + map: the whole file-to-memory step.
/// `path_cstr` must be NUL-terminated. The fd is closed either way.
pub fn load_file(path_cstr: &[u8], page: usize) -> Result<Mapped, DlError> {
    if path_cstr.last() != Some(&0) {
        return Err(DlError::BadPath);
    }
    // SAFETY: NUL-terminated path.
    let fd = unsafe { sys::open_ro(path_cstr.as_ptr()) };
    if fd < 0 {
        return Err(DlError::Open);
    }
    let res = (|| {
        let (dev, ino, size) = fstat_fd(fd)?;
        let plan = read_headers(fd, size, page)?;
        if plan.has_tls {
            return Err(DlError::TlsModule);
        }
        let mut m = map_object(fd, &plan, page)?;
        m.dev = dev;
        m.ino = ino;
        Ok(m)
    })();
    sys::close(fd);
    res
}

/// After relocation: re-protect the RELRO region read-only and seal the
/// whole span (mseal is best-effort — ENOSYS on pre-6.10 kernels).
/// Sealing the span freezes every mapping of the object: no mprotect,
/// no munmap, no MAP_FIXED overwrite, ever — consistent with dlclose
/// never unloading.
pub fn protect_and_seal(m: &Mapped, page: usize) {
    if let Some((vaddr, len)) = m.relro {
        if len > 0 {
            let start = m.bias + (vaddr & !(page - 1));
            let end = (m.bias + vaddr + len).next_multiple_of(page);
            // SAFETY: shrinking permissions on this object's own pages.
            unsafe { sys::mprotect(start as *mut u8, end - start, PROT_READ) };
        }
    }
    // SAFETY: sealing this object's own reservation; it is never
    // unmapped or re-protected later (no-unload dlclose).
    unsafe { sys::mseal(m.base as *mut u8, m.span) };
}
