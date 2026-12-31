//! Hosted stdio tests over real pipes. The async test proves
//! non-blocking deterministically: it writes 4x the kernel pipe
//! capacity with nobody reading — a synchronous write MUST block there,
//! so returning at all proves the ring decoupled the program from the
//! peer.

use steelc_stdio::{File, EOF, FULL, LINE, NONE};
use steelc_sys as sys;

const O_NONBLOCK: usize = 0o4000;

fn pipe(nonblock_read: bool) -> (i32, i32) {
    sys::pipe2(if nonblock_read { O_NONBLOCK } else { 0 }).expect("pipe2")
}

fn read_fd(fd: i32, buf: &mut [u8]) -> isize {
    sys::read(fd as isize, buf)
}

/// Force a mode and keep the stream off the tty probe (pipes are never
/// ttys, so LINE would downgrade; we re-set it after first use when
/// line behavior itself is under test).
fn file_with_mode(fd: i32, mode: u32) -> *mut File {
    let f = File::open(fd, mode);
    assert!(!f.is_null());
    f
}

#[test]
fn full_buffering_defers_syscalls_until_flush() {
    let (r, w) = pipe(true);
    let f = file_with_mode(w, FULL);
    let fr = unsafe { &mut *f };
    fr.lock.lock();
    assert_eq!(fr.write(b"hello"), 5);
    fr.lock.unlock();
    let mut buf = [0u8; 16];
    assert_eq!(read_fd(r, &mut buf), -11, "nothing may hit the pipe yet"); // EAGAIN
    fr.lock.lock();
    assert_eq!(fr.flush(), 0);
    fr.lock.unlock();
    assert_eq!(read_fd(r, &mut buf), 5);
    assert_eq!(&buf[..5], b"hello");
    unsafe { File::close(f) };
    sys::close(r as isize);
}

#[test]
fn oversized_write_bypasses_buffer_in_one_batch() {
    let (r, w) = pipe(false);
    let f = file_with_mode(w, FULL);
    let fr = unsafe { &mut *f };
    // Pre-buffer a few bytes, then write > capacity: both must arrive,
    // in order (the writev path), while a reader drains.
    fr.lock.lock();
    assert_eq!(fr.write(b"head:"), 5);
    fr.lock.unlock();
    let big: Vec<u8> = (0..200_000u32).map(|i| (i % 251) as u8).collect();
    let reader = std::thread::spawn(move || {
        let mut got = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = read_fd(r, &mut buf);
            if n <= 0 {
                break;
            }
            got.extend_from_slice(&buf[..n as usize]);
        }
        sys::close(r as isize);
        got
    });
    fr.lock.lock();
    assert_eq!(fr.write(&big), big.len());
    fr.lock.unlock();
    unsafe { File::close(f) }; // closes w -> reader sees EOF
    let got = reader.join().unwrap();
    assert_eq!(&got[..5], b"head:");
    assert_eq!(&got[5..], &big[..]);
}

#[test]
fn line_buffered_flushes_to_last_newline_only() {
    let (r, w) = pipe(true);
    let f = file_with_mode(w, FULL);
    let fr = unsafe { &mut *f };
    // Trip the tty probe first (downgrades LINE on pipes), then force
    // LINE to test the mechanics themselves.
    fr.lock.lock();
    assert_eq!(fr.write(b""), 0);
    assert_eq!(fr.setvbuf(core::ptr::null_mut(), 0, LINE), 0);
    assert_eq!(fr.write(b"one\ntwo\npart"), 12);
    fr.lock.unlock();
    let mut buf = [0u8; 32];
    assert_eq!(read_fd(r, &mut buf), 8, "both complete lines, one batch");
    assert_eq!(&buf[..8], b"one\ntwo\n");
    assert_eq!(read_fd(r, &mut buf), -11, "partial line stays buffered");
    fr.lock.lock();
    assert_eq!(fr.flush(), 0);
    fr.lock.unlock();
    assert_eq!(read_fd(r, &mut buf), 4);
    assert_eq!(&buf[..4], b"part");
    unsafe { File::close(f) };
    sys::close(r as isize);
}

#[test]
fn unbuffered_writes_immediately() {
    let (r, w) = pipe(true);
    let f = file_with_mode(w, NONE);
    let fr = unsafe { &mut *f };
    fr.lock.lock();
    assert_eq!(fr.write(b"now"), 3);
    fr.lock.unlock();
    let mut buf = [0u8; 8];
    assert_eq!(read_fd(r, &mut buf), 3);
    unsafe { File::close(f) };
    sys::close(r as isize);
}

#[test]
fn read_paths_buffered_and_bypass() {
    let (r, w) = pipe(false);
    let payload: Vec<u8> = (0..150_000u32).map(|i| (i % 241) as u8).collect();
    let pw = payload.clone();
    let writer = std::thread::spawn(move || {
        let mut off = 0;
        while off < pw.len() {
            let n = sys::write(w as isize, &pw[off..]);
            assert!(n > 0);
            off += n as usize;
        }
        sys::close(w as isize);
    });
    let f = file_with_mode(r, FULL);
    let fr = unsafe { &mut *f };
    let mut got = vec![0u8; payload.len()];
    fr.lock.lock();
    // Small read: served via the buffer.
    let a = fr.read(&mut got[..10]);
    assert_eq!(a, 10);
    // Huge read: readv bypass fills caller memory directly.
    let mut off = 10;
    while off < got.len() {
        let n = fr.read(&mut got[off..]);
        if n == 0 {
            break;
        }
        off += n;
    }
    fr.lock.unlock();
    writer.join().unwrap();
    assert_eq!(off, payload.len());
    assert_eq!(got, payload);
    assert!(fr.eof() || !fr.error());
    unsafe { File::close(f) };
}

#[test]
fn gets_reads_lines() {
    let (r, w) = pipe(false);
    assert!(sys::write(w as isize, b"alpha\nbeta\ngamma") > 0);
    sys::close(w as isize);
    let f = file_with_mode(r, FULL);
    let fr = unsafe { &mut *f };
    let mut line = [0u8; 32];
    fr.lock.lock();
    assert!(fr.gets(&mut line));
    assert_eq!(&line[..6], b"alpha\n");
    assert!(fr.gets(&mut line));
    assert_eq!(&line[..5], b"beta\n");
    assert!(fr.gets(&mut line));
    assert_eq!(&line[..6], b"gamma\0");
    assert!(!fr.gets(&mut line), "EOF");
    fr.lock.unlock();
    unsafe { File::close(f) };
}

#[test]
fn recursive_lock_allows_nesting() {
    let (_r, w) = pipe(false);
    let f = file_with_mode(w, FULL);
    let fr = unsafe { &mut *f };
    fr.lock.lock(); // flockfile
    fr.lock.lock(); // fwrite's own lock, same thread
    assert_eq!(fr.write(b"x"), 1);
    fr.lock.unlock();
    fr.lock.unlock();
    assert!(fr.lock.try_lock(), "fully released");
    fr.lock.unlock();
    unsafe { File::close(f) };
    sys::close(_r as isize);
}

#[test]
fn async_writer_never_blocks_on_a_full_pipe() {
    // Kernel pipe capacity is 64 KiB. Write 256 KiB with NO reader: a
    // synchronous stream would block in write(2); the async stream must
    // return because the ring absorbed everything.
    let (r, w) = pipe(false);
    let f = file_with_mode(w, FULL);
    let fr = unsafe { &mut *f };
    fr.lock.lock();
    assert_eq!(fr.set_async(1024 * 1024), 0);
    fr.lock.unlock();
    let payload: Vec<u8> = (0..256 * 1024u32).map(|i| (i % 239) as u8).collect();
    fr.lock.lock();
    assert_eq!(fr.write(&payload), payload.len(), "must not block");
    fr.lock.unlock();
    // Now drain and verify nothing was lost or reordered (lossless).
    let reader = std::thread::spawn(move || {
        let mut got = Vec::new();
        let mut buf = [0u8; 65536];
        loop {
            let n = read_fd(r, &mut buf);
            if n <= 0 {
                break;
            }
            got.extend_from_slice(&buf[..n as usize]);
            if got.len() >= 256 * 1024 {
                break;
            }
        }
        got
    });
    fr.lock.lock();
    assert_eq!(fr.flush(), 0, "fflush waits for the ring to drain");
    fr.lock.unlock();
    let got = reader.join().unwrap();
    assert_eq!(got.len(), payload.len());
    assert_eq!(got, payload);
    unsafe { File::close(f) };
    sys::close(r as isize);
}

#[test]
fn async_backpressure_is_lossless_when_ring_is_tiny() {
    // Ring smaller than the payload: the producer must block-and-resume,
    // never drop; a slow reader drains meanwhile.
    let (r, w) = pipe(false);
    let f = file_with_mode(w, FULL);
    let fr = unsafe { &mut *f };
    fr.lock.lock();
    assert_eq!(fr.set_async(4096), 0);
    fr.lock.unlock();
    let payload: Vec<u8> = (0..512 * 1024u32).map(|i| (i % 233) as u8).collect();
    let want = payload.len();
    let reader = std::thread::spawn(move || {
        let mut got = Vec::new();
        let mut buf = [0u8; 8192];
        while got.len() < want {
            let n = read_fd(r, &mut buf);
            if n <= 0 {
                break;
            }
            got.extend_from_slice(&buf[..n as usize]);
        }
        got
    });
    fr.lock.lock();
    assert_eq!(fr.write(&payload), payload.len());
    assert_eq!(fr.flush(), 0);
    fr.lock.unlock();
    let got = reader.join().unwrap();
    assert_eq!(got, payload);
    unsafe { File::close(f) };
    sys::close(r as isize);
}

#[test]
fn write_error_is_reported_not_lost() {
    let (r, w) = pipe(false);
    sys::close(r as isize); // broken pipe target
    let f = file_with_mode(w, NONE);
    let fr = unsafe { &mut *f };
    fr.lock.lock();
    let n = fr.write(b"doomed");
    fr.lock.unlock();
    assert_eq!(n, 0);
    assert!(fr.error());
    fr.clearerr();
    assert!(!fr.error());
    unsafe { File::close(f) };
}

#[test]
fn setvbuf_user_buffer_is_used() {
    let (r, w) = pipe(true);
    let f = file_with_mode(w, FULL);
    let fr = unsafe { &mut *f };
    let mut ubuf = vec![0u8; 8];
    fr.lock.lock();
    assert_eq!(fr.setvbuf(ubuf.as_mut_ptr(), ubuf.len(), FULL), 0);
    assert_eq!(fr.write(b"abc"), 3);
    fr.lock.unlock();
    assert_eq!(&ubuf[..3], b"abc", "bytes staged in the caller's buffer");
    let mut buf = [0u8; 16];
    assert_eq!(read_fd(r, &mut buf), -11);
    // Exceeding the tiny buffer drains it with the payload in one batch.
    fr.lock.lock();
    assert_eq!(fr.write(b"0123456789"), 10);
    fr.lock.unlock();
    assert_eq!(read_fd(r, &mut buf), 13);
    assert_eq!(&buf[..13], b"abc0123456789");
    unsafe { File::close(f) };
    sys::close(r as isize);
}

#[test]
fn eof_flag_after_short_read() {
    let (r, w) = pipe(false);
    assert!(sys::write(w as isize, b"xy") > 0);
    sys::close(w as isize);
    let f = file_with_mode(r, FULL);
    let fr = unsafe { &mut *f };
    let mut buf = [0u8; 8];
    fr.lock.lock();
    assert_eq!(fr.read(&mut buf), 2);
    assert_eq!(fr.read(&mut buf), 0);
    fr.lock.unlock();
    assert!(fr.eof());
    assert_eq!(fr.getc(), EOF);
    unsafe { File::close(f) };
}

#[test]
fn file_seek_tell_ungetc_roundtrip() {
    // A real file via fdopen-style: create in /tmp through sys only.
    let path = b"/tmp/steelc_stdio_seek_test\0";
    // SAFETY: NUL-terminated path; O_RDWR|O_CREAT|O_TRUNC.
    let fd = unsafe { sys::open_at(path.as_ptr(), 0o2 | 0o100 | 0o1000, 0o600) };
    assert!(fd >= 0, "open: {fd}");
    let f = file_with_mode(fd, FULL);
    let fr = unsafe { &mut *f };
    fr.lock.lock();
    assert_eq!(fr.write(b"0123456789abcdef"), 16);
    assert_eq!(fr.tell(), 16, "tell counts unflushed write fill");
    assert_eq!(fr.seek(4, 0), 0, "SEEK_SET flushes first");
    let mut b = [0u8; 4];
    assert_eq!(fr.read(&mut b), 4);
    assert_eq!(&b, b"4567");
    assert_eq!(fr.tell(), 8, "tell subtracts buffered read-ahead");
    // ungetc: push two back, read them in LIFO order.
    assert!(fr.ungetc(b'Z'));
    assert!(fr.ungetc(b'Y'));
    assert_eq!(fr.tell(), 6);
    assert_eq!(fr.getc(), b'Y' as i32);
    assert_eq!(fr.getc(), b'Z' as i32);
    assert_eq!(fr.getc(), b'8' as i32);
    // SEEK_CUR accounts for read-ahead.
    assert_eq!(fr.seek(-2, 1), 0);
    assert_eq!(fr.getc(), b'7' as i32);
    // SEEK_END.
    assert_eq!(fr.seek(-1, 2), 0);
    assert_eq!(fr.getc(), b'f' as i32);
    assert_eq!(fr.getc(), EOF);
    assert!(fr.eof());
    assert!(fr.ungetc(b'Q'), "ungetc at EOF works and clears the flag");
    assert!(!fr.eof());
    assert_eq!(fr.getc(), b'Q' as i32);
    fr.lock.unlock();
    unsafe { File::close(f) };
}
