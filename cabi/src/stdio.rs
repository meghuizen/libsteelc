//! stdio delegation. Interim steelc_ prefix like the rest of cabi.
//! stdin/stdout/stderr are const pointer objects (musl shape).

use steelc_stdio::{file, File, EOF};
use steelc_sys as sys;

/// FILE* object symbol wrapper (const pointer, like musl's `stdin`).
#[repr(transparent)]
pub struct StdFilePtr(pub *mut File);
// SAFETY: the pointed-to File serializes itself.
unsafe impl Sync for StdFilePtr {}

#[no_mangle]
pub static steelc_stdin: StdFilePtr = StdFilePtr(steelc_stdio::STDIN.0.get());
#[no_mangle]
pub static steelc_stdout: StdFilePtr = StdFilePtr(steelc_stdio::STDOUT.0.get());
#[no_mangle]
pub static steelc_stderr: StdFilePtr = StdFilePtr(steelc_stdio::STDERR.0.get());

/// First-op hook: registers the std streams in the flush-all chain and
/// the exit flush (idempotent, one atomic swap).
fn ensure() {
    let _ = steelc_stdio::std_streams();
}

/// # Safety
/// C contract of fwrite: `ptr` holds `size * nmemb` readable bytes, `f`
/// is an open stream.
#[no_mangle]
pub unsafe extern "C" fn steelc_fwrite(
    ptr: *const u8,
    size: usize,
    nmemb: usize,
    f: *mut File,
) -> usize {
    ensure();
    let Some(total) = size.checked_mul(nmemb) else {
        return 0;
    };
    if total == 0 {
        return 0;
    }
    // SAFETY: caller contract.
    let (src, f) = unsafe { (core::slice::from_raw_parts(ptr, total), &mut *f) };
    f.lock.lock();
    let n = f.write(src);
    f.lock.unlock();
    n / size
}

/// # Safety
/// C contract of fread: `ptr` has room for `size * nmemb` bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_fread(
    ptr: *mut u8,
    size: usize,
    nmemb: usize,
    f: *mut File,
) -> usize {
    ensure();
    let Some(total) = size.checked_mul(nmemb) else {
        return 0;
    };
    if total == 0 {
        return 0;
    }
    // SAFETY: caller contract.
    let (dst, f) = unsafe { (core::slice::from_raw_parts_mut(ptr, total), &mut *f) };
    f.lock.lock();
    let n = f.read(dst);
    f.lock.unlock();
    n / size
}

/// # Safety
/// C contract of fputs: `s` is a NUL-terminated string.
#[no_mangle]
pub unsafe extern "C" fn steelc_fputs(s: *const u8, f: *mut File) -> i32 {
    ensure();
    // SAFETY: caller contract (NUL-terminated).
    let len = unsafe { crate::string::steelc_strlen(s) };
    // SAFETY: as above; f open per contract.
    let (src, f) = unsafe { (core::slice::from_raw_parts(s, len), &mut *f) };
    f.lock.lock();
    let ok = f.write(src) == len;
    f.lock.unlock();
    if ok {
        0
    } else {
        EOF
    }
}

/// # Safety
/// C contract of puts.
#[no_mangle]
pub unsafe extern "C" fn steelc_puts(s: *const u8) -> i32 {
    // SAFETY: caller contract.
    let out = steelc_stdout.0;
    if unsafe { steelc_fputs(s, out) } != 0 {
        return EOF;
    }
    // SAFETY: stdout is open.
    let f = unsafe { &mut *out };
    f.lock.lock();
    let ok = f.write(b"\n") == 1;
    f.lock.unlock();
    if ok {
        0
    } else {
        EOF
    }
}

/// # Safety
/// C contract of fputc.
#[no_mangle]
pub unsafe extern "C" fn steelc_fputc(c: i32, f: *mut File) -> i32 {
    ensure();
    let b = [c as u8];
    // SAFETY: caller contract.
    let f = unsafe { &mut *f };
    f.lock.lock();
    let ok = f.write(&b) == 1;
    f.lock.unlock();
    if ok {
        b[0] as i32
    } else {
        EOF
    }
}

/// # Safety
/// C contract of putchar.
#[no_mangle]
pub unsafe extern "C" fn steelc_putchar(c: i32) -> i32 {
    // SAFETY: stdout is open.
    unsafe { steelc_fputc(c, steelc_stdout.0) }
}

/// # Safety
/// C contract of fgetc.
#[no_mangle]
pub unsafe extern "C" fn steelc_fgetc(f: *mut File) -> i32 {
    ensure();
    // SAFETY: caller contract.
    let f = unsafe { &mut *f };
    f.lock.lock();
    let c = f.getc();
    f.lock.unlock();
    c
}

/// # Safety
/// C contract of getchar.
#[no_mangle]
pub unsafe extern "C" fn steelc_getchar() -> i32 {
    // SAFETY: stdin is open.
    unsafe { steelc_fgetc(steelc_stdin.0) }
}

/// # Safety
/// C contract of fgets: `s` has room for `n` bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_fgets(s: *mut u8, n: i32, f: *mut File) -> *mut u8 {
    ensure();
    if n <= 0 {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let (out, f) = unsafe { (core::slice::from_raw_parts_mut(s, n as usize), &mut *f) };
    f.lock.lock();
    let ok = f.gets(out);
    f.lock.unlock();
    if ok {
        s
    } else {
        core::ptr::null_mut()
    }
}

/// # Safety
/// C contract of fflush; NULL flushes every open stream.
#[no_mangle]
pub unsafe extern "C" fn steelc_fflush(f: *mut File) -> i32 {
    ensure();
    if f.is_null() {
        file::flush_all();
        return 0;
    }
    // SAFETY: caller contract.
    let f = unsafe { &mut *f };
    f.lock.lock();
    let r = f.flush();
    f.lock.unlock();
    r
}

/// # Safety
/// C contract of setvbuf (before any other operation on the stream).
#[no_mangle]
pub unsafe extern "C" fn steelc_setvbuf(f: *mut File, buf: *mut u8, mode: i32, size: usize) -> i32 {
    ensure();
    if mode < 0 {
        return -1;
    }
    // SAFETY: caller contract; a user buffer must outlive the stream.
    let f = unsafe { &mut *f };
    f.lock.lock();
    let r = f.setvbuf(buf, size, mode as u32);
    f.lock.unlock();
    r
}

/// # Safety
/// C contract of setbuf.
#[no_mangle]
pub unsafe extern "C" fn steelc_setbuf(f: *mut File, buf: *mut u8) {
    let mode = if buf.is_null() { 2 } else { 0 }; // _IONBF : _IOFBF
                                                  // SAFETY: caller contract; BUFSIZ-sized buffer when non-null.
    unsafe { steelc_setvbuf(f, buf, mode, 1024) };
}

/// # Safety
/// C contract of fileno.
#[no_mangle]
pub unsafe extern "C" fn steelc_fileno(f: *mut File) -> i32 {
    // SAFETY: caller contract.
    unsafe { (*f).fileno() }
}

/// # Safety
/// C contract of feof.
#[no_mangle]
pub unsafe extern "C" fn steelc_feof(f: *mut File) -> i32 {
    // SAFETY: caller contract.
    i32::from(unsafe { (*f).eof() })
}

/// # Safety
/// C contract of ferror.
#[no_mangle]
pub unsafe extern "C" fn steelc_ferror(f: *mut File) -> i32 {
    // SAFETY: caller contract.
    i32::from(unsafe { (*f).error() })
}

/// # Safety
/// C contract of clearerr.
#[no_mangle]
pub unsafe extern "C" fn steelc_clearerr(f: *mut File) {
    // SAFETY: caller contract.
    unsafe { (*f).clearerr() }
}

/// # Safety
/// C contract of fdopen (mode string is accepted but only buffering
/// matters until fopen lands, TODO phase D).
#[no_mangle]
pub unsafe extern "C" fn steelc_fdopen(fd: i32, _mode: *const u8) -> *mut File {
    ensure();
    if fd < 0 {
        return core::ptr::null_mut();
    }
    File::open(fd, steelc_stdio::FULL)
}

/// # Safety
/// C contract of fclose.
#[no_mangle]
pub unsafe extern "C" fn steelc_fclose(f: *mut File) -> i32 {
    if f.is_null() {
        return EOF;
    }
    // SAFETY: caller contract.
    unsafe { File::close(f) }
}

/// # Safety
/// C contract of flockfile (recursive).
#[no_mangle]
pub unsafe extern "C" fn steelc_flockfile(f: *mut File) {
    // SAFETY: caller contract.
    unsafe { (*f).lock.lock() }
}

/// # Safety
/// C contract of ftrylockfile: 0 when acquired.
#[no_mangle]
pub unsafe extern "C" fn steelc_ftrylockfile(f: *mut File) -> i32 {
    // SAFETY: caller contract.
    if unsafe { (*f).lock.try_lock() } {
        0
    } else {
        1
    }
}

/// # Safety
/// C contract of funlockfile.
#[no_mangle]
pub unsafe extern "C" fn steelc_funlockfile(f: *mut File) {
    // SAFETY: caller contract.
    unsafe { (*f).lock.unlock() }
}

/// steelc extension: make `f` an async-writer stream with a ring of
/// `ring_bytes`. fwrite then never waits on the fd's peer until the ring
/// is full (lossless backpressure). 0 on success, -1 on failure.
///
/// # Safety
/// `f` is an open, writable stream.
#[no_mangle]
pub unsafe extern "C" fn steelc_stdio_async(f: *mut File, ring_bytes: usize) -> i32 {
    ensure();
    // SAFETY: caller contract.
    let f = unsafe { &mut *f };
    f.lock.lock();
    let r = f.set_async(ring_bytes);
    f.lock.unlock();
    r
}

const _: () = assert!(core::mem::offset_of!(File, lock) == 0);

// ---- printf / scanf families ----

use core::ffi::VaList;
use steelc_stdio::fmt::{self as sfmt, Args, Sink};
use steelc_stdio::scan::{self, ScanArgs, Source};

struct VaArgs<'a, 'b>(&'a mut VaList<'b>);
impl Args for VaArgs<'_, '_> {
    fn int(&mut self) -> u64 {
        // SAFETY: the format string promises an integer here (C contract).
        unsafe { self.0.next_arg::<u64>() }
    }
    fn float(&mut self) -> f64 {
        // SAFETY: as above, a double.
        unsafe { self.0.next_arg::<f64>() }
    }
    fn ptr(&mut self) -> usize {
        // SAFETY: as above, a pointer.
        unsafe { self.0.next_arg::<usize>() }
    }
}

impl ScanArgs for VaArgs<'_, '_> {
    fn ptr(&mut self) -> Option<*mut u8> {
        // SAFETY: the format string promises a destination pointer.
        Some(unsafe { self.0.next_arg::<usize>() } as *mut u8)
    }
}

/// Sink into a locked FILE.
struct FileSink<'a>(&'a mut File);
impl Sink for FileSink<'_> {
    fn put(&mut self, s: &[u8]) -> bool {
        self.0.write(s) == s.len()
    }
}

/// Bounded buffer sink (snprintf): copies up to cap bytes, keeps
/// counting beyond (C returns the would-be length).
struct BufSink {
    dst: *mut u8,
    cap: usize,
    at: usize,
}
impl Sink for BufSink {
    fn put(&mut self, s: &[u8]) -> bool {
        let room = self.cap.saturating_sub(self.at);
        let n = room.min(s.len());
        if n > 0 {
            // SAFETY: dst has cap bytes (C contract); at + n <= cap.
            unsafe {
                core::ptr::copy_nonoverlapping(s.as_ptr(), self.dst.add(self.at), n);
            }
        }
        self.at += s.len();
        true
    }
}

fn to_c_count(n: Option<usize>) -> i32 {
    match n {
        Some(n) if n <= i32::MAX as usize => n as i32,
        _ => -1,
    }
}

fn cstr_len(s: *const u8) -> usize {
    // SAFETY: C contract — NUL-terminated.
    unsafe { crate::string::steelc_strlen(s) }
}

/// # Safety
/// C contract of vfprintf.
#[no_mangle]
pub unsafe extern "C" fn steelc_vfprintf(f: *mut File, fmt: *const u8, mut ap: VaList) -> i32 {
    ensure();
    // SAFETY: caller contract.
    let (fmt, f) = unsafe { (core::slice::from_raw_parts(fmt, cstr_len(fmt)), &mut *f) };
    f.lock.lock();
    let r = sfmt::format(fmt, &mut VaArgs(&mut ap), &mut FileSink(f));
    f.lock.unlock();
    to_c_count(r)
}

/// # Safety
/// C contract of fprintf.
#[no_mangle]
pub unsafe extern "C" fn steelc_fprintf(f: *mut File, fmt: *const u8, ap: ...) -> i32 {
    // SAFETY: caller contract.
    unsafe { steelc_vfprintf(f, fmt, ap) }
}

/// # Safety
/// C contract of printf.
#[no_mangle]
pub unsafe extern "C" fn steelc_printf(fmt: *const u8, ap: ...) -> i32 {
    // SAFETY: caller contract; stdout is open.
    unsafe { steelc_vfprintf(steelc_stdout.0, fmt, ap) }
}

/// # Safety
/// C contract of vprintf.
#[no_mangle]
pub unsafe extern "C" fn steelc_vprintf(fmt: *const u8, ap: VaList) -> i32 {
    // SAFETY: caller contract; stdout is open.
    unsafe { steelc_vfprintf(steelc_stdout.0, fmt, ap) }
}

/// # Safety
/// C contract of vsprintf (unbounded destination — prefer vsnprintf).
#[no_mangle]
pub unsafe extern "C" fn steelc_vsprintf(s: *mut u8, fmt: *const u8, ap: VaList) -> i32 {
    // SAFETY: caller contract.
    unsafe { steelc_vsnprintf(s, usize::MAX, fmt, ap) }
}

/// # Safety
/// C contract of vscanf.
#[no_mangle]
pub unsafe extern "C" fn steelc_vscanf(fmt: *const u8, ap: VaList) -> i32 {
    // SAFETY: caller contract; stdin is open.
    unsafe { steelc_vfscanf(steelc_stdin.0, fmt, ap) }
}

/// # Safety
/// C contract of vsnprintf (`s` has room for `n` bytes; NUL always
/// written when n > 0).
#[no_mangle]
pub unsafe extern "C" fn steelc_vsnprintf(
    s: *mut u8,
    n: usize,
    fmt: *const u8,
    mut ap: VaList,
) -> i32 {
    // SAFETY: caller contract.
    let fmt = unsafe { core::slice::from_raw_parts(fmt, cstr_len(fmt)) };
    let mut sink = BufSink {
        dst: s,
        cap: n.saturating_sub(1),
        at: 0,
    };
    let r = sfmt::format(fmt, &mut VaArgs(&mut ap), &mut sink);
    if n > 0 {
        // SAFETY: caller contract — room for n bytes.
        unsafe { s.add(sink.at.min(n - 1)).write(0) };
    }
    to_c_count(r)
}

/// # Safety
/// C contract of snprintf.
#[no_mangle]
pub unsafe extern "C" fn steelc_snprintf(s: *mut u8, n: usize, fmt: *const u8, ap: ...) -> i32 {
    // SAFETY: caller contract.
    unsafe { steelc_vsnprintf(s, n, fmt, ap) }
}

/// # Safety
/// C contract of sprintf (unbounded destination — prefer snprintf).
#[no_mangle]
pub unsafe extern "C" fn steelc_sprintf(s: *mut u8, fmt: *const u8, ap: ...) -> i32 {
    // SAFETY: caller contract.
    unsafe { steelc_vsnprintf(s, usize::MAX, fmt, ap) }
}

/// FILE-backed scan source (lock held by the caller).
struct FileSource<'a>(&'a mut File);
impl Source for FileSource<'_> {
    fn next(&mut self) -> Option<u8> {
        match self.0.getc() {
            EOF => None,
            c => Some(c as u8),
        }
    }
    fn unget(&mut self, b: u8) {
        self.0.ungetc(b);
    }
}

/// String-backed scan source (sscanf).
struct StrSource {
    p: *const u8,
    at: usize,
}
impl Source for StrSource {
    fn next(&mut self) -> Option<u8> {
        // SAFETY: C contract — NUL-terminated string.
        let b = unsafe { *self.p.add(self.at) };
        if b == 0 {
            None
        } else {
            self.at += 1;
            Some(b)
        }
    }
    fn unget(&mut self, _b: u8) {
        self.at -= 1;
    }
}

/// # Safety
/// C contract of vfscanf.
#[no_mangle]
pub unsafe extern "C" fn steelc_vfscanf(f: *mut File, fmt: *const u8, mut ap: VaList) -> i32 {
    ensure();
    // SAFETY: caller contract.
    let (fmt, f) = unsafe { (core::slice::from_raw_parts(fmt, cstr_len(fmt)), &mut *f) };
    f.lock.lock();
    let r = scan::scan(fmt, &mut FileSource(f), &mut VaArgs(&mut ap));
    f.lock.unlock();
    r.unwrap_or(EOF)
}

/// # Safety
/// C contract of fscanf.
#[no_mangle]
pub unsafe extern "C" fn steelc_fscanf(f: *mut File, fmt: *const u8, ap: ...) -> i32 {
    // SAFETY: caller contract.
    unsafe { steelc_vfscanf(f, fmt, ap) }
}

/// # Safety
/// C contract of scanf.
#[no_mangle]
pub unsafe extern "C" fn steelc_scanf(fmt: *const u8, ap: ...) -> i32 {
    // SAFETY: caller contract; stdin is open.
    unsafe { steelc_vfscanf(steelc_stdin.0, fmt, ap) }
}

/// # Safety
/// C contract of vsscanf.
#[no_mangle]
pub unsafe extern "C" fn steelc_vsscanf(s: *const u8, fmt: *const u8, mut ap: VaList) -> i32 {
    // SAFETY: caller contract.
    let fmt = unsafe { core::slice::from_raw_parts(fmt, cstr_len(fmt)) };
    let mut src = StrSource { p: s, at: 0 };
    scan::scan(fmt, &mut src, &mut VaArgs(&mut ap)).unwrap_or(EOF)
}

/// # Safety
/// C contract of sscanf.
#[no_mangle]
pub unsafe extern "C" fn steelc_sscanf(s: *const u8, fmt: *const u8, ap: ...) -> i32 {
    // SAFETY: caller contract.
    unsafe { steelc_vsscanf(s, fmt, ap) }
}

// ---- fopen / seek / ungetc ----

/// # Safety
/// C contract of fopen (path and mode NUL-terminated).
#[no_mangle]
pub unsafe extern "C" fn steelc_fopen(path: *const u8, mode: *const u8) -> *mut File {
    ensure();
    if path.is_null() || mode.is_null() {
        return core::ptr::null_mut();
    }
    const RDONLY: usize = 0;
    const WRONLY: usize = 1;
    const RDWR: usize = 2;
    const CREAT: usize = 0o100;
    const TRUNC: usize = 0o1000;
    const APPEND: usize = 0o2000;
    const EXCL: usize = 0o200;
    const CLOEXEC: usize = 0o2000000;
    // SAFETY: caller contract.
    let first = unsafe { *mode };
    let mut flags = match first {
        b'r' => RDONLY,
        b'w' => WRONLY | CREAT | TRUNC,
        b'a' => WRONLY | CREAT | APPEND,
        _ => return core::ptr::null_mut(),
    };
    let mut k = 1usize;
    // SAFETY: caller contract (NUL-terminated).
    while unsafe { *mode.add(k) } != 0 && k < 7 {
        // SAFETY: as above.
        match unsafe { *mode.add(k) } {
            b'+' => flags = (flags & !3) | RDWR,
            b'e' => flags |= CLOEXEC,
            b'x' => flags |= EXCL,
            b'b' => {}
            _ => {}
        }
        k += 1;
    }
    // SAFETY: caller contract.
    let fd = unsafe { sys::open_at(path, flags, 0o666) };
    if fd < 0 {
        steelc_rt::errno::set(-fd);
        return core::ptr::null_mut();
    }
    File::open(fd, steelc_stdio::FULL)
}

/// tmpfile(3): an anonymous read/write file via O_TMPFILE on /tmp,
/// falling back to the current directory. Unlinked by construction.
#[no_mangle]
pub extern "C" fn steelc_tmpfile() -> *mut File {
    ensure();
    const RDWR: usize = 2;
    const O_TMPFILE: usize = 0o20000000 | 0o200000; // __O_TMPFILE | O_DIRECTORY
    const CLOEXEC: usize = 0o2000000;
    let mut fd = -1;
    for dir in [c"/tmp".as_ptr(), c".".as_ptr()] {
        // SAFETY: NUL-terminated literals.
        fd = unsafe { sys::open_at(dir.cast(), RDWR | O_TMPFILE | CLOEXEC, 0o600) };
        if fd >= 0 {
            break;
        }
    }
    if fd < 0 {
        steelc_rt::errno::set(-fd);
        return core::ptr::null_mut();
    }
    File::open(fd, steelc_stdio::FULL)
}

/// # Safety
/// C contract of ungetc.
#[no_mangle]
pub unsafe extern "C" fn steelc_ungetc(c: i32, f: *mut File) -> i32 {
    if c == EOF {
        return EOF;
    }
    ensure();
    // SAFETY: caller contract.
    let f = unsafe { &mut *f };
    f.lock.lock();
    let ok = f.ungetc(c as u8);
    f.lock.unlock();
    if ok {
        c & 0xff
    } else {
        EOF
    }
}

/// # Safety
/// C contract of fseek (whence: 0 SET, 1 CUR, 2 END).
#[no_mangle]
pub unsafe extern "C" fn steelc_fseek(f: *mut File, off: i64, whence: i32) -> i32 {
    ensure();
    if !(0..=2).contains(&whence) {
        return -1;
    }
    // SAFETY: caller contract.
    let f = unsafe { &mut *f };
    f.lock.lock();
    let r = f.seek(off, whence);
    f.lock.unlock();
    r
}

/// # Safety
/// C contract of ftell.
#[no_mangle]
pub unsafe extern "C" fn steelc_ftell(f: *mut File) -> i64 {
    ensure();
    // SAFETY: caller contract.
    let f = unsafe { &mut *f };
    f.lock.lock();
    let r = f.tell();
    f.lock.unlock();
    r
}

/// # Safety
/// C contract of rewind.
#[no_mangle]
pub unsafe extern "C" fn steelc_rewind(f: *mut File) {
    // SAFETY: caller contract.
    let f2 = unsafe { &mut *f };
    // SAFETY: as above.
    unsafe { steelc_fseek(f, 0, 0) };
    f2.clearerr();
}

/// perror(3): "msg: <strerror(errno)>\n" to stderr (msg optional).
///
/// # Safety
/// `msg` is NULL or NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_perror(msg: *const u8) {
    ensure();
    let err = crate::string::steelc_strerror(steelc_rt::errno::get());
    let f = steelc_stderr.0;
    // SAFETY: stderr is a live File; msg per contract; err is static.
    unsafe {
        if !msg.is_null() && *msg != 0 {
            steelc_fputs(msg, f);
            steelc_fputs(c": ".as_ptr().cast(), f);
        }
        steelc_fputs(err, f);
        steelc_fputs(c"\n".as_ptr().cast(), f);
    }
}
