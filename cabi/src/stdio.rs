//! stdio delegation. Interim steelc_ prefix like the rest of cabi.
//! stdin/stdout/stderr are const pointer objects (musl shape).

use core::sync::atomic::AtomicU32;
use steelc_stdio::{file, File, EOF};

/// FILE* object symbol wrapper (const pointer, like musl's `stdin`).
#[repr(transparent)]
pub struct StdFilePtr(*mut File);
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

const _: () = {
    // The lock must stay first so a futureless flockfile ABI shim could
    // alias it; cheap layout guard.
    assert!(core::mem::offset_of!(File, lock) == 0);
    let _ = AtomicU32::new(0);
};
