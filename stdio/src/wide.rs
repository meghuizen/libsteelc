//! Wide-character stdio (musl model): a wide stream stays BYTE-buffered;
//! fputwc encodes wchar -> multibyte into the ordinary buffer, fgetwc
//! decodes bytes -> wchar, and the orientation (fwide) just pins the
//! LC_CTYPE in effect (File::wide_pin). The printf core is shared: the
//! sinks here implement the wide side of fmt::Sink, so vfwprintf and
//! vswprintf reuse the one formatter (ByteSrc's mirror image on the
//! sink side, docs/subsystem-roadmap-lessons.md).
//!
//! Callers (cabi) hold the stream lock around every call here, exactly
//! like the byte-side wrappers.

use crate::file::File;
use crate::fmt::{Payload, Sink};
use steelc_cstd::mb;

/// WEOF.
pub const WEOF: u32 = u32::MAX;

/// fputwc body: ASCII goes straight through; everything else is
/// encoded with the stream's pinned LC_CTYPE. Returns the char or WEOF
/// (stream error flag set, EILSEQ reported via the bool).
pub fn fputwc(f: &mut File, wc: u32, cur_utf8: bool) -> (u32, bool) {
    let utf8 = f.wide_pin(cur_utf8);
    if wc < 0x80 {
        let b = [wc as u8];
        if f.write(&b) != 1 {
            return (WEOF, false);
        }
        return (wc, false);
    }
    let mut buf = [0u8; 4];
    let n = mb::wcrtomb(&mut buf, wc, utf8);
    if n == mb::ILSEQ {
        f.set_err();
        return (WEOF, true);
    }
    if f.write(&buf[..n]) != n {
        return (WEOF, false);
    }
    (wc, false)
}

/// fgetwc body: byte-by-byte decode (musl's robust path). Returns the
/// char or WEOF; the bool asks the caller to set EILSEQ.
pub fn fgetwc(f: &mut File, cur_utf8: bool) -> (u32, bool) {
    let utf8 = f.wide_pin(cur_utf8);
    let mut st = 0u32;
    let mut first = true;
    loop {
        let c = f.getc();
        if c < 0 {
            if !first {
                // EOF inside a character: error (musl).
                f.set_err();
                return (WEOF, true);
            }
            return (WEOF, false);
        }
        let b = [c as u8];
        // SAFETY: one readable byte; st is a local state cell.
        let (r, w) = unsafe { mb::mbrtowc(&mut st, b.as_ptr(), 1, utf8) };
        match r {
            mb::ILSEQ => {
                if !first {
                    // Push the offending byte back (musl).
                    f.ungetc(b[0]);
                    f.set_err();
                }
                return (WEOF, true);
            }
            mb::INCOMPLETE => first = false,
            0 => return (0, false),
            _ => return (w, false),
        }
    }
}

/// ungetwc body: encode and push the bytes back (all or nothing).
pub fn ungetwc(f: &mut File, wc: u32, cur_utf8: bool) -> u32 {
    let utf8 = f.wide_pin(cur_utf8);
    if wc == WEOF {
        return WEOF;
    }
    let mut buf = [0u8; 4];
    let n = mb::wcrtomb(&mut buf, wc, utf8);
    if n == mb::ILSEQ || !f.ungetc_bytes(&buf[..n]) {
        return WEOF;
    }
    wc
}

/// fputws body (without the trailing lock juggling): 0 ok, -1 error.
///
/// # Safety
/// `ws` is a NUL-terminated wide string.
pub unsafe fn fputws(f: &mut File, ws: *const u32, cur_utf8: bool) -> i32 {
    let utf8 = f.wide_pin(cur_utf8);
    let mut chunk = [0u8; 256];
    let mut i = 0usize;
    loop {
        let mut n = 0usize;
        // SAFETY: caller contract — NUL-terminated.
        while n + 4 <= chunk.len() {
            let wc = unsafe { *ws.add(i) };
            if wc == 0 {
                break;
            }
            let mut buf = [0u8; 4];
            let k = mb::wcrtomb(&mut buf, wc, utf8);
            if k == mb::ILSEQ {
                f.set_err();
                return -1;
            }
            chunk[n..n + k].copy_from_slice(&buf[..k]);
            n += k;
            i += 1;
        }
        if n == 0 {
            return 0;
        }
        if f.write(&chunk[..n]) != n {
            return -1;
        }
    }
}

/// fgetws body: up to n-1 wide chars, stops after '\n'. Returns false
/// when nothing was read or the stream errored (musl: NULL).
///
/// # Safety
/// `out` has room for `n` wide chars.
pub unsafe fn fgetws(f: &mut File, out: *mut u32, n: i32, cur_utf8: bool) -> bool {
    if n <= 0 {
        return false;
    }
    let mut got = 0usize;
    while (got as i32) < n - 1 {
        let (wc, _ilseq) = fgetwc(f, cur_utf8);
        if wc == WEOF {
            break;
        }
        // SAFETY: caller contract — room for n entries.
        unsafe { out.add(got).write(wc) };
        got += 1;
        if wc == u32::from(b'\n') {
            break;
        }
    }
    // SAFETY: got <= n-1.
    unsafe { out.add(got).write(0) };
    got != 0 && !f.error()
}

/// Count characters in multibyte text (the wide sinks' text_units):
/// UTF-8 counts non-continuation bytes, the byte locale counts bytes.
fn mb_units(s: &[u8], utf8: bool) -> usize {
    if !utf8 {
        return s.len();
    }
    s.iter().filter(|&&b| b & 0xc0 != 0x80).count()
}

/// The %c payload as a wide char, musl's wprintf: btowc(arg) — ASCII
/// passes, the byte locale maps high bytes to code units, UTF-8 yields
/// WEOF (which musl then writes/encodes as-is, failing on streams).
fn btowc(c: u8, utf8: bool) -> u32 {
    if c < 0x80 {
        u32::from(c)
    } else if !utf8 {
        mb::codeunit(c)
    } else {
        WEOF
    }
}

/// Shared payload logic for wide sinks: measure/emit in WIDE CHAR
/// units. `emit_wc` delivers one decoded wide char.
///
/// # Safety
/// Payload string pointers are NUL-terminated (fmt::Sink contract).
unsafe fn wide_payload(
    p: Payload,
    prec: usize,
    emit: bool,
    utf8: bool,
    mut emit_wc: impl FnMut(u32) -> bool,
) -> Option<usize> {
    match p {
        Payload::Str(s) => {
            // Decode the multibyte argument; width/precision count
            // characters (musl wprintf %s); invalid input = EILSEQ.
            let mut st = 0u32;
            let mut i = 0usize;
            let mut units = 0usize;
            loop {
                if units == prec {
                    break;
                }
                // SAFETY: caller contract — NUL-terminated; mbrtowc
                // reads at most 4 bytes and stops at NUL.
                let (r, wc) = unsafe { mb::mbrtowc(&mut st, s.add(i), 4, utf8) };
                match r {
                    0 => break,
                    mb::ILSEQ | mb::INCOMPLETE => return None,
                    k => {
                        if emit && !emit_wc(wc) {
                            return None;
                        }
                        i += k;
                        units += 1;
                    }
                }
            }
            Some(units)
        }
        Payload::WStr(ws) => {
            let mut units = 0usize;
            loop {
                if units == prec {
                    break;
                }
                // SAFETY: caller contract — NUL-terminated.
                let wc = unsafe { *ws.add(units) };
                if wc == 0 {
                    break;
                }
                if emit && !emit_wc(wc) {
                    return None;
                }
                units += 1;
            }
            Some(units)
        }
        Payload::Char(c) => {
            if emit && !emit_wc(btowc(c, utf8)) {
                return None;
            }
            Some(1)
        }
        Payload::WChar(wc) => {
            if emit && !emit_wc(wc) {
                return None;
            }
            Some(1)
        }
    }
}

/// vfwprintf's sink: wide chars re-encoded into the byte stream with
/// the pinned LC_CTYPE; the count is in wide chars.
pub struct FileWideSink<'a> {
    /// The stream (lock held by the caller).
    pub f: &'a mut File,
    /// The pinned LC_CTYPE bit (File::wide_pin).
    pub utf8: bool,
}

impl Sink for FileWideSink<'_> {
    fn put(&mut self, s: &[u8]) -> bool {
        self.f.write(s) == s.len()
    }
    fn text_units(&self, s: &[u8]) -> usize {
        mb_units(s, self.utf8)
    }
    unsafe fn payload(
        &mut self,
        p: Payload,
        prec: usize,
        emit: bool,
        _utf8: bool,
    ) -> Option<usize> {
        let utf8 = self.utf8;
        // %s payload bytes are already in the pinned encoding: decoding
        // then re-encoding is the identity, so emission writes the
        // original bytes (after validation); %ls/%lc encode per char.
        let f = &mut *self.f;
        // SAFETY: fmt::Sink payload contract.
        unsafe {
            wide_payload(p, prec, emit, utf8, |wc| {
                let mut buf = [0u8; 4];
                let n = mb::wcrtomb(&mut buf, wc, utf8);
                if n == mb::ILSEQ {
                    f.set_err();
                    return false;
                }
                f.write(&buf[..n]) == n
            })
        }
    }
}

/// vswprintf's sink: decodes the formatter's multibyte text back into
/// the caller's wide buffer. Overflow fails the conversion (musl's
/// vswprintf returns -1 when the result does not fit).
pub struct WideBufSink {
    dst: *mut u32,
    /// Room for wide chars EXCLUDING the terminating NUL.
    cap: usize,
    at: usize,
    st: u32,
    utf8: bool,
}

impl WideBufSink {
    /// A sink over `dst` with room for `n` wide chars INCLUDING the
    /// terminator the caller writes afterwards at [`Self::len`].
    pub fn new(dst: *mut u32, n: usize, utf8: bool) -> Self {
        Self {
            dst,
            cap: n.saturating_sub(1),
            at: 0,
            st: 0,
            utf8,
        }
    }

    /// Wide chars written so far (the NUL slot).
    pub fn len(&self) -> usize {
        self.at
    }

    /// True when nothing was written.
    pub fn is_empty(&self) -> bool {
        self.at == 0
    }

    fn push(&mut self, wc: u32) -> bool {
        if self.at >= self.cap {
            return false;
        }
        // SAFETY: at < cap <= caller's buffer size - 1 (new()).
        unsafe { self.dst.add(self.at).write(wc) };
        self.at += 1;
        true
    }
}

impl Sink for WideBufSink {
    fn put(&mut self, s: &[u8]) -> bool {
        if !self.utf8 {
            // Byte locale: bytes map 1:1 onto code units.
            for &b in s {
                let wc = if b < 0x80 {
                    u32::from(b)
                } else {
                    mb::codeunit(b)
                };
                if !self.push(wc) {
                    return false;
                }
            }
            return true;
        }
        let mut i = 0usize;
        while i < s.len() {
            // SAFETY: in bounds of s.
            let (r, wc) = unsafe { mb::mbrtowc(&mut self.st, s[i..].as_ptr(), s.len() - i, true) };
            match r {
                mb::ILSEQ => return false,
                mb::INCOMPLETE => return true, // tail continues next put
                0 => {
                    if !self.push(0) {
                        return false;
                    }
                    i += 1;
                }
                k => {
                    if !self.push(wc) {
                        return false;
                    }
                    i += k;
                }
            }
        }
        true
    }
    fn text_units(&self, s: &[u8]) -> usize {
        mb_units(s, self.utf8)
    }
    unsafe fn payload(
        &mut self,
        p: Payload,
        prec: usize,
        emit: bool,
        _utf8: bool,
    ) -> Option<usize> {
        let utf8 = self.utf8;
        // musl's wprintf writes btowc's result as-is (even WEOF), so no
        // validation here — push stores the raw code unit.
        let mut ok = true;
        // SAFETY: fmt::Sink payload contract.
        let r = unsafe {
            wide_payload(p, prec, emit, utf8, |wc| {
                ok = self.push(wc);
                ok
            })
        };
        if !ok {
            return None;
        }
        r
    }
}
