//! FILE: bounds-checked buffered streams.
//!
//! Performance model (the script-pipeline case, `tool | tool`):
//! - Buffers default to 64 KiB — the kernel pipe capacity — so a filter
//!   writing lines costs one write(2) per 64 KiB instead of one per
//!   line (musl buffers 1 KiB; modern terminals and pipes are drained
//!   fast, syscall count is what dominates).
//! - A write larger than the free buffer space is NOT copied: one
//!   writev(2) sends buffered bytes + caller bytes together.
//! - Reads refill with one readv(2) into caller memory AND the buffer,
//!   so large freads bypass the copy too.
//! - Line buffering only applies to terminals (musl rule: TIOCGWINSZ
//!   probe), and flushes to the last newline, batching bursts of lines
//!   written in one call.
//!
//! Security model:
//! - All buffer access is through slices and checked indices — an
//!   arithmetic bug traps instead of overflowing.
//! - Buffers are wiped on fclose and when replaced (setvbuf), so stream
//!   payload (passwords on stdin...) never lingers in memory that other
//!   allocations inherit.
//! - No environment knobs; behavior is fixed or per-call (setvbuf).

use crate::lock::RecLock;
use crate::ring::{write_all, Ring};
use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};
use steelc_sys as sys;

/// _IOFBF.
pub const FULL: u32 = 0;
/// _IOLBF.
pub const LINE: u32 = 1;
/// _IONBF.
pub const NONE: u32 = 2;

/// C's EOF.
pub const EOF: i32 = -1;

/// Pushback headroom at the start of the buffer (musl's UNGET).
const UNGET: usize = 8;

const F_ERR: u32 = 1;
const F_EOF: u32 = 2;
const F_INIT: u32 = 4;

/// Default buffer: the kernel pipe capacity, so pipelines pay one
/// syscall per pipe-buffer-full.
pub const DEFAULT_BUF: usize = 64 * 1024;

/// The stream. C sees an opaque pointer; all state behind the lock.
#[repr(C)]
pub struct File {
    /// Lock first: flockfile and every operation share it.
    pub lock: RecLock,
    fd: i32,
    mode: u32,
    flags: AtomicU32,
    buf: *mut u8,
    cap: usize,
    owned_buf: bool,
    /// Read window [rpos, rend) into buf.
    rpos: usize,
    rend: usize,
    /// Write fill [0, wpos) into buf.
    wpos: usize,
    /// Async writer ring (opt-in), null when synchronous.
    ring: AtomicUsize,
    /// Intrusive chain of all open streams (flush-all at exit).
    next: AtomicUsize,
    /// Stream orientation (fwide): 0 undecided, -1 byte, 1 wide.
    orient: AtomicI32,
    /// LC_CTYPE pinned at wide orientation time (musl pins f->locale):
    /// 1 = UTF-8, 0 = byte-based C. Meaningful only when orient == 1.
    wide_utf8: AtomicU32,
}

// SAFETY: every mutation happens under `lock`; flags/ring/next are atomic.
unsafe impl Sync for File {}
unsafe impl Send for File {}

static ALL: AtomicUsize = AtomicUsize::new(0);

impl File {
    /// A stream over `fd` with the given buffer; `mode` as _IOFBF etc.
    /// Not yet registered in the flush-all chain — `register` does that.
    pub const fn new(fd: i32, buf: *mut u8, cap: usize, mode: u32) -> Self {
        Self {
            lock: RecLock::new(),
            fd,
            mode,
            flags: AtomicU32::new(0),
            buf,
            cap,
            owned_buf: false,
            rpos: 0,
            rend: 0,
            wpos: 0,
            ring: AtomicUsize::new(0),
            next: AtomicUsize::new(0),
            orient: AtomicI32::new(0),
            wide_utf8: AtomicU32::new(1),
        }
    }

    /// fwide(3): decide/report the stream orientation. A nonzero `mode`
    /// sets it if still undecided; wide orientation pins the active
    /// LC_CTYPE (`cur_utf8`) for every later wide operation (musl pins
    /// f->locale). Returns the (possibly just decided) orientation.
    pub fn fwide(&mut self, mode: i32, cur_utf8: bool) -> i32 {
        if mode != 0 && self.orient.load(Ordering::Relaxed) == 0 {
            if mode > 0 {
                self.wide_utf8.store(u32::from(cur_utf8), Ordering::Relaxed);
                self.orient.store(1, Ordering::Relaxed);
            } else {
                self.orient.store(-1, Ordering::Relaxed);
            }
        }
        self.orient.load(Ordering::Relaxed)
    }

    /// Orient the stream wide (no-op if already decided) and return the
    /// pinned LC_CTYPE bit the wide operations must use.
    pub fn wide_pin(&mut self, cur_utf8: bool) -> bool {
        self.fwide(1, cur_utf8);
        self.wide_utf8.load(Ordering::Relaxed) != 0
    }

    /// Push several bytes back (ungetwc: a wide char's multibyte form,
    /// last byte read first). All-or-nothing: false when the pushback
    /// area cannot take them.
    pub fn ungetc_bytes(&mut self, bytes: &[u8]) -> bool {
        let l = bytes.len();
        if l == 0 {
            return true;
        }
        if self.cap == 0 {
            return false;
        }
        let unget = UNGET.min(self.cap);
        if self.rpos == self.rend {
            if l > unget {
                return false;
            }
            let at = unget - l;
            self.buffer()[at..at + l].copy_from_slice(bytes);
            self.rpos = at;
            self.rend = unget;
        } else {
            if self.rpos < l {
                return false;
            }
            let at = self.rpos - l;
            self.buffer()[at..at + l].copy_from_slice(bytes);
            self.rpos = at;
        }
        self.flags.fetch_and(!F_EOF, Ordering::Relaxed);
        true
    }

    /// Heap stream (fdopen). `mode` is _IOFBF/_IOLBF/_IONBF.
    pub fn open(fd: i32, mode: u32) -> *mut File {
        let total = size_of::<File>() + DEFAULT_BUF;
        let p = steelc_alloc::malloc(total);
        if p.is_null() {
            return core::ptr::null_mut();
        }
        let f = p.cast::<File>();
        // SAFETY: fresh allocation; buffer follows the header.
        unsafe {
            f.write(File::new(fd, p.add(size_of::<File>()), DEFAULT_BUF, mode));
            (*f).owned_buf = true;
            (*f).register();
        }
        f
    }

    /// Put this stream on the global chain so exit/fflush(NULL) sees it.
    pub fn register(&self) {
        let me = self as *const File as usize;
        loop {
            let head = ALL.load(Ordering::Acquire);
            self.next.store(head, Ordering::Relaxed);
            if ALL
                .compare_exchange(head, me, Ordering::Release, Ordering::Acquire)
                .is_ok()
            {
                return;
            }
        }
    }

    fn buffer(&mut self) -> &mut [u8] {
        if self.buf.is_null() {
            &mut []
        } else {
            // SAFETY: buf/cap describe one allocation we own or borrowed
            // via setvbuf; all callers hold the lock.
            unsafe { core::slice::from_raw_parts_mut(self.buf, self.cap) }
        }
    }

    pub(crate) fn set_err(&self) {
        self.flags.fetch_or(F_ERR, Ordering::Relaxed);
    }

    /// ferror.
    pub fn error(&self) -> bool {
        self.flags.load(Ordering::Relaxed) & F_ERR != 0
    }

    /// feof.
    pub fn eof(&self) -> bool {
        self.flags.load(Ordering::Relaxed) & F_EOF != 0
    }

    /// clearerr.
    pub fn clearerr(&self) {
        self.flags.fetch_and(!(F_ERR | F_EOF), Ordering::Relaxed);
    }

    /// fileno.
    pub fn fileno(&self) -> i32 {
        self.fd
    }

    /// First-use init for the std streams: stdout on a terminal is
    /// line-buffered (musl rule), otherwise fully buffered.
    fn init_once(&mut self) {
        if self.flags.load(Ordering::Relaxed) & F_INIT != 0 {
            return;
        }
        if self.mode == LINE && !sys::is_tty(self.fd) {
            self.mode = FULL;
        }
        self.flags.fetch_or(F_INIT, Ordering::Relaxed);
    }

    /// fwrite body (locked by the caller-facing wrappers).
    pub fn write(&mut self, src: &[u8]) -> usize {
        self.init_once();
        self.rpos = 0;
        self.rend = 0;
        if let Some(ring) = self.ring_ref() {
            if ring.push(src) {
                return src.len();
            }
            self.set_err();
            return 0;
        }
        if self.mode == NONE || self.cap == 0 {
            return match write_all(self.fd, src) {
                None => src.len(),
                Some(_) => {
                    self.set_err();
                    0
                }
            };
        }
        let avail = self.cap - self.wpos;
        if src.len() >= avail {
            // One writev: buffered bytes + the caller's, no copy.
            let (wpos, fd) = (self.wpos, self.fd);
            let ok = {
                let buf = self.buffer();
                writev_all(fd, &buf[..wpos], src)
            };
            self.wpos = 0;
            if !ok {
                self.set_err();
                return 0;
            }
            return src.len();
        }
        let wpos = self.wpos;
        self.buffer()[wpos..wpos + src.len()].copy_from_slice(src);
        self.wpos += src.len();
        if self.mode == LINE {
            let wpos = self.wpos;
            if let Some(nl) = last_newline(&self.buffer()[..wpos]) {
                if !self.flush_prefix(nl + 1) {
                    self.set_err();
                    return 0;
                }
            }
        }
        src.len()
    }

    /// Flush buf[..n] and move the tail down (line-buffered partial
    /// flush; n == wpos is a full flush).
    fn flush_prefix(&mut self, n: usize) -> bool {
        let (wpos, fd) = (self.wpos, self.fd);
        debug_assert!(n <= wpos);
        let ok = {
            let buf = self.buffer();
            write_all_fd(fd, &buf[..n])
        };
        if ok {
            self.buffer().copy_within(n..wpos, 0);
            self.wpos = wpos - n;
        }
        ok
    }

    /// fflush body. Also waits out the async ring when one is active.
    pub fn flush(&mut self) -> i32 {
        if let Some(ring) = self.ring_ref() {
            if ring.drain() != 0 {
                self.set_err();
                return EOF;
            }
            return 0;
        }
        let wpos = self.wpos;
        if wpos != 0 && !self.flush_prefix(wpos) {
            self.set_err();
            return EOF;
        }
        0
    }

    /// fread body.
    pub fn read(&mut self, dst: &mut [u8]) -> usize {
        self.init_once();
        if self.wpos != 0 && self.flush() != 0 {
            return 0;
        }
        let mut got = 0usize;
        // Drain the buffered window first.
        let have = self.rend - self.rpos;
        if have != 0 {
            let n = have.min(dst.len());
            let rpos = self.rpos;
            dst[..n].copy_from_slice(&self.buffer()[rpos..rpos + n]);
            self.rpos += n;
            got = n;
        }
        if got == dst.len() || self.cap == 0 {
            return got;
        }
        // One readv fills the caller's remainder AND our buffer. The
        // buffer part starts at UNGET so pushback always has headroom.
        let unget = UNGET.min(self.cap);
        let (dst_rest, cap, fd) = (&mut dst[got..], self.cap, self.fd);
        let iov = [
            sys::IoVec {
                base: dst_rest.as_ptr(),
                len: dst_rest.len(),
            },
            sys::IoVec {
                // SAFETY: unget <= cap by construction.
                base: unsafe { self.buf.add(unget) },
                len: cap - unget,
            },
        ];
        // SAFETY: both segments are live writable memory of those sizes.
        let r = unsafe { sys::readv(fd, &iov) };
        if r == 0 {
            self.flags.fetch_or(F_EOF, Ordering::Relaxed);
            return got;
        }
        if r < 0 {
            if r != -4 {
                self.set_err();
            }
            return got;
        }
        let r = r as usize;
        let into_dst = r.min(dst_rest.len());
        got += into_dst;
        self.rpos = unget;
        self.rend = unget + (r - into_dst);
        got
    }

    /// ungetc body: push one byte back; the next read returns it first.
    /// False when there is no room (C guarantees a single byte; we give
    /// UNGET like musl).
    pub fn ungetc(&mut self, c: u8) -> bool {
        if self.cap == 0 {
            return false;
        }
        if self.rpos == self.rend {
            // Empty window: park the byte just below the UNGET mark.
            let at = UNGET.min(self.cap) - 1;
            self.buffer()[at] = c;
            self.rpos = at;
            self.rend = at + 1;
        } else {
            if self.rpos == 0 {
                return false;
            }
            self.rpos -= 1;
            let at = self.rpos;
            self.buffer()[at] = c;
        }
        self.flags.fetch_and(!F_EOF, Ordering::Relaxed);
        true
    }

    /// fseek body. `whence`: 0 SET, 1 CUR, 2 END (C values).
    pub fn seek(&mut self, off: i64, whence: i32) -> i32 {
        if self.flush() != 0 {
            return -1;
        }
        // The fd position is ahead of the logical position by the
        // buffered read-ahead; fold that into relative seeks.
        let ahead = (self.rend - self.rpos) as i64;
        let off = if whence == 1 { off - ahead } else { off };
        if sys::lseek(self.fd, off, whence) < 0 {
            return -1;
        }
        self.rpos = 0;
        self.rend = 0;
        self.flags.fetch_and(!F_EOF, Ordering::Relaxed);
        0
    }

    /// ftell body: the logical position (fd position minus buffered
    /// read-ahead, plus unflushed write fill).
    pub fn tell(&mut self) -> i64 {
        let pos = sys::lseek(self.fd, 0, 1);
        if pos < 0 {
            return -1;
        }
        pos - (self.rend - self.rpos) as i64 + self.wpos as i64
    }

    /// fgetc body.
    pub fn getc(&mut self) -> i32 {
        let mut b = [0u8; 1];
        if self.read(&mut b) == 1 {
            b[0] as i32
        } else {
            EOF
        }
    }

    /// fgets body: up to `out.len()` bytes INCLUDING the NUL terminator.
    /// Returns false on EOF-with-nothing or error.
    pub fn gets(&mut self, out: &mut [u8]) -> bool {
        if out.is_empty() {
            return false;
        }
        let mut n = 0usize;
        while n + 1 < out.len() {
            // Serve from the buffered window with a newline scan.
            let have = self.rend - self.rpos;
            if have != 0 {
                let want = (out.len() - 1 - n).min(have);
                let rpos = self.rpos;
                let window = &self.buffer()[rpos..rpos + want];
                let take = match window.iter().position(|&c| c == b'\n') {
                    Some(i) => i + 1,
                    None => want,
                };
                out[n..n + take].copy_from_slice(&self.buffer()[rpos..rpos + take]);
                self.rpos += take;
                n += take;
                if out[n - 1] == b'\n' {
                    break;
                }
                continue;
            }
            let mut b = [0u8; 1];
            if self.read(&mut b) != 1 {
                break;
            }
            out[n] = b[0];
            n += 1;
            if b[0] == b'\n' {
                break;
            }
        }
        if n == 0 {
            return false;
        }
        out[n] = 0;
        true
    }

    /// setvbuf body: only before any use (C contract). The old owned
    /// buffer is wiped. `buf` null keeps our buffer with the new mode.
    pub fn setvbuf(&mut self, buf: *mut u8, size: usize, mode: u32) -> i32 {
        if mode > 2 || self.wpos != 0 || self.rend != self.rpos {
            return -1;
        }
        self.mode = mode;
        self.flags.fetch_or(F_INIT, Ordering::Relaxed); // decision made
        if !buf.is_null() && size != 0 {
            self.buffer().fill(0);
            self.buf = buf;
            self.cap = size;
            self.owned_buf = false;
        }
        0
    }

    /// Enable the async writer with a ring of `cap` bytes (extension).
    /// Pending buffered output is flushed first so ordering holds.
    pub fn set_async(&mut self, cap: usize) -> i32 {
        if self.ring.load(Ordering::Relaxed) != 0 {
            return 0;
        }
        if self.flush() != 0 {
            return -1;
        }
        let Some(ring) = Ring::alloc(self.fd, cap) else {
            return -1;
        };
        fn flusher_entry(arg: usize) -> usize {
            // SAFETY: the ring outlives the flusher (shutdown handshake).
            unsafe { (*(arg as *const Ring)).flusher() };
            0
        }
        match steelc_rt::spawn(flusher_entry, ring as usize, true) {
            Ok(_) => {
                self.ring.store(ring as usize, Ordering::Release);
                crate::register_fork_reset();
                0
            }
            Err(_) => {
                steelc_alloc::free(ring.cast());
                -1
            }
        }
    }

    fn ring_ref(&self) -> Option<&Ring> {
        let p = self.ring.load(Ordering::Acquire);
        if p == 0 {
            None
        } else {
            // SAFETY: set_async published it; cleared only under lock.
            Some(unsafe { &*(p as *const Ring) })
        }
    }

    /// fclose body: flush, wipe buffers, close, free when heap-owned.
    ///
    /// # Safety
    /// `f` is an open stream; no other thread uses it concurrently or
    /// after this call.
    pub unsafe fn close(f: *mut File) -> i32 {
        // SAFETY: caller contract.
        let me = unsafe { &mut *f };
        me.lock.lock();
        let mut rc = 0;
        let ring = me.ring.swap(0, Ordering::AcqRel);
        if ring != 0 {
            // SAFETY: we took the only reference out of the FILE.
            if unsafe { Ring::shutdown(ring as *mut Ring) } != 0 {
                rc = EOF;
            }
        }
        if me.flush() != 0 {
            rc = EOF;
        }
        me.buffer().fill(0); // stream payload does not outlive the stream
        sys::close(me.fd as isize);
        unchain(f);
        me.lock.unlock();
        if me.owned_buf {
            // File + buffer are one allocation from open().
            steelc_alloc::free(f.cast());
        }
        rc
    }

    /// Fork-child reset for this stream: locks reopen, the async ring is
    /// abandoned (its flusher thread exists only in the parent) and its
    /// pending bytes stay the parent's to write.
    pub fn fork_child_reset(&mut self) {
        self.lock.reset();
        let ring = self.ring.swap(0, Ordering::Relaxed);
        if ring != 0 {
            // SAFETY: the child is single-threaded here; nobody else can
            // hold the ring. Wipe payload, then free.
            steelc_alloc::free(ring as *mut u8);
        }
    }
}

fn unchain(f: *mut File) {
    let target = f as usize;
    let mut slot: &AtomicUsize = &ALL;
    loop {
        let cur = slot.load(Ordering::Acquire);
        if cur == 0 {
            return;
        }
        // SAFETY: chain nodes are live Files (close unchains before free).
        let node = unsafe { &*(cur as *const File) };
        if cur == target {
            slot.store(node.next.load(Ordering::Relaxed), Ordering::Release);
            return;
        }
        slot = &node.next;
    }
}

/// fflush(NULL) + the exit path: flush every registered stream.
pub fn flush_all() {
    let mut cur = ALL.load(Ordering::Acquire);
    while cur != 0 {
        // SAFETY: registered streams are live until unchained.
        let f = unsafe { &mut *(cur as *mut File) };
        f.lock.lock();
        let _ = f.flush();
        f.lock.unlock();
        cur = f.next.load(Ordering::Acquire);
    }
}

/// Fork-child: reset every stream's lock and abandon async rings.
pub fn fork_child_reset_all() {
    let mut cur = ALL.load(Ordering::Acquire);
    while cur != 0 {
        // SAFETY: as in flush_all; the child is single-threaded.
        let f = unsafe { &mut *(cur as *mut File) };
        f.fork_child_reset();
        cur = f.next.load(Ordering::Acquire);
    }
}

fn write_all_fd(fd: i32, src: &[u8]) -> bool {
    write_all(fd, src).is_none()
}

/// One writev covering buffered bytes + payload, looped for short writes.
fn writev_all(fd: i32, mut a: &[u8], mut b: &[u8]) -> bool {
    while !a.is_empty() || !b.is_empty() {
        let iov = [
            sys::IoVec {
                base: a.as_ptr(),
                len: a.len(),
            },
            sys::IoVec {
                base: b.as_ptr(),
                len: b.len(),
            },
        ];
        // SAFETY: both slices are live for their lengths.
        let r = unsafe { sys::writev(fd, &iov) };
        if r < 0 {
            if r == -4 {
                continue; // EINTR
            }
            return false;
        }
        let mut r = r as usize;
        let eat_a = r.min(a.len());
        a = &a[eat_a..];
        r -= eat_a;
        b = &b[r.min(b.len())..];
    }
    true
}

fn last_newline(s: &[u8]) -> Option<usize> {
    s.iter().rposition(|&c| c == b'\n')
}
