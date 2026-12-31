//! Loader errors and the thread-local dlerror slot.
//!
//! Storage follows rt's errno model: on an rt-owned thread the message
//! lives in the TCB (`dl_err_buf`/`dl_err_pending`, reserved for this
//! crate); on a foreign (host-libc) thread one process-global fallback
//! cell is used — racy across foreign threads but never memory-unsafe,
//! and dead code in a take-charge build where every thread is ours.

use core::sync::atomic::AtomicU32;
use steelc_rt::tcb::Tcb;

/// Why a dlopen/dlsym operation failed. Every variant renders to a
/// static, allocation-free message (plus a decimal detail where noted).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DlError {
    /// Not an ELF file / malformed or truncated ELF header.
    BadElf,
    /// Wrong ELF class, byte order or version.
    BadClass,
    /// Not an ET_DYN shared object.
    NotDyn,
    /// Wrong e_machine for this process.
    WrongMachine,
    /// Program-header table out of bounds, oversized or malformed.
    BadPhdrs,
    /// A PT_LOAD segment asks for W+X.
    WxSegment,
    /// DT_TEXTREL / DF_TEXTREL: the object wants writable text.
    TextRel,
    /// PT_LOAD segments overlap, are unsorted or misaligned.
    BadSegments,
    /// Object or total mapping budget exceeded ([`crate::MAX_TOTAL_MAP`]).
    TooBig,
    /// More than [`crate::MAX_LIBS`] objects loaded.
    TooManyLibs,
    /// DT_NEEDED depth exceeds [`crate::MAX_DEPTH`].
    TooDeep,
    /// File could not be opened/read.
    Open,
    /// mmap/mprotect failed while mapping segments.
    Map,
    /// The dynamic section is missing or malformed.
    BadDynamic,
    /// The object has PT_TLS (TLS modules: TODO phase 2).
    TlsModule,
    /// Relocation type not supported in phase 1 (detail = r_type).
    UnsupportedReloc(u32),
    /// A relocation writes outside the object's writable segments.
    RelocBounds,
    /// A symbol a relocation needs could not be resolved.
    UndefinedSymbol,
    /// dlsym: symbol not found.
    SymbolNotFound,
    /// Bad/stale handle passed to dlsym/dlclose/dlinfo.
    BadHandle,
    /// Invalid dlopen mode (neither RTLD_LAZY nor RTLD_NOW set).
    InvalidMode,
    /// RTLD_NOLOAD: the object is not already loaded.
    NotLoaded,
    /// Path or name too long / invalid.
    BadPath,
    /// dlinfo: unsupported request.
    BadRequest,
}

impl DlError {
    /// The static message text for this error.
    pub fn msg(self) -> &'static [u8] {
        match self {
            DlError::BadElf => b"not a valid ELF file",
            DlError::BadClass => b"unsupported ELF class/data/version",
            DlError::NotDyn => b"not an ET_DYN shared object",
            DlError::WrongMachine => b"wrong architecture",
            DlError::BadPhdrs => b"malformed program headers",
            DlError::WxSegment => b"W+X segment refused (W^X policy)",
            DlError::TextRel => b"text relocations refused (DT_TEXTREL)",
            DlError::BadSegments => b"overlapping or misaligned PT_LOAD segments",
            DlError::TooBig => b"mapping budget exceeded",
            DlError::TooManyLibs => b"too many loaded objects",
            DlError::TooDeep => b"DT_NEEDED dependency chain too deep",
            DlError::Open => b"cannot open file",
            DlError::Map => b"cannot map segments",
            DlError::BadDynamic => b"missing or malformed dynamic section",
            DlError::TlsModule => b"object has PT_TLS (TLS modules: TODO phase 2)",
            DlError::UnsupportedReloc(_) => b"unsupported relocation type ",
            DlError::RelocBounds => b"relocation outside writable segments",
            DlError::UndefinedSymbol => b"undefined symbol while relocating",
            DlError::SymbolNotFound => b"symbol not found",
            DlError::BadHandle => b"invalid handle",
            DlError::InvalidMode => b"invalid mode for dlopen()",
            DlError::NotLoaded => b"object not already loaded (RTLD_NOLOAD)",
            DlError::BadPath => b"invalid or oversized path",
            DlError::BadRequest => b"unsupported dlinfo request",
        }
    }
}

/// Size of the per-thread message buffer (mirrors `Tcb::dl_err_buf`).
pub const ERR_BUF: usize = 128;

/// Fallback slot for foreign (host-libc) threads: pending flag + buffer.
/// Racy across foreign threads by the same argument as rt's
/// FOREIGN_ERRNO; take-charge builds never reach it.
static FOREIGN_PENDING: AtomicU32 = AtomicU32::new(0);
static mut FOREIGN_BUF: [u8; ERR_BUF] = [0; ERR_BUF];

/// Returns (pending-flag ptr, buffer ptr) for the calling thread.
fn slot() -> (*mut u32, *mut u8) {
    if Tcb::is_ours() {
        // SAFETY: magic verified; the TP points at an rt TCB and the dl
        // slot is owned by this crate.
        unsafe {
            let t = Tcb::current();
            (&raw mut (*t).dl_err_pending, (*t).dl_err_buf.as_mut_ptr())
        }
    } else {
        (FOREIGN_PENDING.as_ptr(), &raw mut FOREIGN_BUF as *mut u8)
    }
}

/// Record a dlerror message: `context` (e.g. the path or symbol name,
/// may be empty) + ": " + the error text (+ decimal detail). Truncates
/// to the buffer; always NUL-terminated.
pub fn set(context: &[u8], err: DlError) {
    let (pending, buf) = slot();
    let mut w = Writer { buf, len: 0 };
    w.push(b"dlopen/dlsym: ");
    if !context.is_empty() {
        w.push(context);
        w.push(b": ");
    }
    w.push(err.msg());
    if let DlError::UnsupportedReloc(n) = err {
        w.push_dec(n);
    }
    w.terminate();
    // SAFETY: slot() returns a valid, thread-owned (or global) flag.
    unsafe { *pending = 1 };
}

/// dlerror(): the pending message (NUL-terminated, thread-local storage)
/// or null; clears the pending state (one-shot, musl behavior).
pub fn take() -> *mut u8 {
    let (pending, buf) = slot();
    // SAFETY: slot() returns valid thread-owned (or global) storage.
    unsafe {
        if *pending == 0 {
            return core::ptr::null_mut();
        }
        *pending = 0;
        buf
    }
}

/// Bounded writer into the fixed error buffer.
struct Writer {
    buf: *mut u8,
    len: usize,
}

impl Writer {
    fn push(&mut self, s: &[u8]) {
        for &b in s {
            if self.len >= ERR_BUF - 1 {
                break;
            }
            // SAFETY: len < ERR_BUF - 1 keeps the write in the buffer.
            unsafe { *self.buf.add(self.len) = if b == 0 { b'?' } else { b } };
            self.len += 1;
        }
    }
    fn push_dec(&mut self, mut n: u32) {
        let mut tmp = [0u8; 10];
        let mut i = tmp.len();
        loop {
            i -= 1;
            tmp[i] = b'0' + (n % 10) as u8;
            n /= 10;
            if n == 0 {
                break;
            }
        }
        self.push(&tmp[i..]);
    }
    fn terminate(&mut self) {
        // SAFETY: len <= ERR_BUF - 1 by construction.
        unsafe { *self.buf.add(self.len) = 0 };
    }
}

#[cfg(test)]
mod tests {
    extern crate std;

    use super::*;

    /// Hosted tests share the FOREIGN slot (no steelc TCB), so the three
    /// set/take tests must not interleave; serialize them.
    static LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn msg_bytes(p: *mut u8) -> &'static [u8] {
        assert!(!p.is_null());
        let mut n = 0;
        // SAFETY: take() returns a NUL-terminated buffer.
        unsafe {
            while *p.add(n) != 0 {
                n += 1;
            }
            core::slice::from_raw_parts(p, n)
        }
    }

    #[test]
    fn set_take_roundtrip() {
        let _g = LOCK.lock().unwrap();
        set(b"/lib/x.so", DlError::WxSegment);
        let m = msg_bytes(take());
        assert!(m.ends_with(b"W+X segment refused (W^X policy)"));
        assert!(m.starts_with(b"dlopen/dlsym: /lib/x.so: "));
        // One-shot.
        assert!(take().is_null());
    }

    #[test]
    fn unsupported_reloc_has_number() {
        let _g = LOCK.lock().unwrap();
        set(b"", DlError::UnsupportedReloc(1027));
        let m = msg_bytes(take());
        assert!(m.ends_with(b"unsupported relocation type 1027"));
    }

    #[test]
    fn truncation_is_safe() {
        let _g = LOCK.lock().unwrap();
        let long = [b'a'; 300];
        set(&long, DlError::Open);
        let m = msg_bytes(take());
        assert!(m.len() < ERR_BUF);
    }
}
