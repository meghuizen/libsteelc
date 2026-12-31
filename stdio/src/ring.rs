//! The opt-in async writer: a lossless SPSC byte ring between the stream
//! (producer, serialized by the FILE lock) and one flusher thread
//! (consumer). fwrite copies into the ring and returns — the program is
//! never throttled by how fast a terminal or pipe peer drains, until the
//! ring itself is full, and then it blocks (backpressure) rather than
//! dropping data. A modern terminal (ghostty, kitty, alacritty) drains
//! hundreds of MB/s, so with a sane ring the producer practically never
//! waits.
//!
//! Security: the ring is heap memory holding stream payload; it is wiped
//! before being freed (drop_wiped), so no stream data survives into
//! reused allocations of other code.

use core::sync::atomic::{AtomicI32, AtomicU32, AtomicUsize, Ordering};
use steelc_sys as sys;

/// Shared state between producer and flusher. Head/tail are monotonically
/// increasing byte counts (wrap math by modulo), so head == tail means
/// empty and head - tail is the fill.
#[repr(C)]
pub struct Ring {
    buf: *mut u8,
    cap: usize,
    head: AtomicUsize,
    tail: AtomicUsize,
    /// Bumped by the producer after head moves (sleep word, consumer).
    data_seq: AtomicU32,
    /// Bumped by the consumer after tail moves (sleep word, producer).
    space_seq: AtomicU32,
    /// First write(2) error seen by the flusher, 0 when none.
    err: AtomicI32,
    /// Producer asks the flusher to exit after draining.
    stop: AtomicU32,
    /// Flusher sets this on exit; shutdown waits for it before freeing.
    done: AtomicU32,
    fd: i32,
}

// SAFETY: all shared fields are atomics; buf regions are handed over by
// the head/tail protocol (SPSC).
unsafe impl Sync for Ring {}
unsafe impl Send for Ring {}

impl Ring {
    /// Allocate a ring of `cap` bytes (one malloc for Ring + buffer).
    /// None when allocation fails or cap is 0.
    pub fn alloc(fd: i32, cap: usize) -> Option<*mut Ring> {
        if cap == 0 {
            return None;
        }
        let total = size_of::<Ring>().checked_add(cap)?;
        let p = steelc_alloc::malloc(total);
        if p.is_null() {
            return None;
        }
        let ring = p.cast::<Ring>();
        // SAFETY: fresh allocation of proven size; buffer follows header.
        unsafe {
            ring.write(Ring {
                buf: p.add(size_of::<Ring>()),
                cap,
                head: AtomicUsize::new(0),
                tail: AtomicUsize::new(0),
                data_seq: AtomicU32::new(0),
                space_seq: AtomicU32::new(0),
                err: AtomicI32::new(0),
                stop: AtomicU32::new(0),
                done: AtomicU32::new(0),
                fd,
            });
        }
        Some(ring)
    }

    /// The whole ring buffer. Byte ranges are partitioned between
    /// producer and consumer by head/tail, so handing out `&mut` per
    /// call site is sound; clippy objects to `&self -> &mut`, hence raw.
    ///
    /// # Safety
    /// Caller touches only bytes its role owns per the head/tail
    /// protocol.
    #[allow(clippy::mut_from_ref)]
    unsafe fn slice(&self) -> &mut [u8] {
        // SAFETY: buf/cap describe our own allocation.
        unsafe { core::slice::from_raw_parts_mut(self.buf, self.cap) }
    }

    /// Producer: copy all of `src` in, sleeping when full (lossless
    /// backpressure). Returns false once the flusher reported an error.
    pub fn push(&self, mut src: &[u8]) -> bool {
        while !src.is_empty() {
            if self.err.load(Ordering::Acquire) != 0 {
                return false;
            }
            let head = self.head.load(Ordering::Relaxed);
            let tail = self.tail.load(Ordering::Acquire);
            let free = self.cap - (head - tail);
            if free == 0 {
                let s = self.space_seq.load(Ordering::Relaxed);
                if self.tail.load(Ordering::Acquire) == tail {
                    sys::futex_wait(&self.space_seq, s);
                }
                continue;
            }
            let n = free.min(src.len());
            let at = head % self.cap;
            let first = n.min(self.cap - at);
            // SAFETY: producer-owned free region.
            let buf = unsafe { self.slice() };
            buf[at..at + first].copy_from_slice(&src[..first]);
            buf[..n - first].copy_from_slice(&src[first..n]);
            src = &src[n..];
            self.head.store(head + n, Ordering::Release);
            self.data_seq.fetch_add(1, Ordering::Release);
            sys::futex_wake(&self.data_seq, 1);
        }
        true
    }

    /// Producer: wait until everything pushed so far hit write(2).
    /// Returns the flusher's errno (0 = clean).
    pub fn drain(&self) -> i32 {
        loop {
            let e = self.err.load(Ordering::Acquire);
            if e != 0 {
                return e;
            }
            let head = self.head.load(Ordering::Relaxed);
            if self.tail.load(Ordering::Acquire) >= head {
                return 0;
            }
            let s = self.space_seq.load(Ordering::Relaxed);
            if self.tail.load(Ordering::Acquire) < head {
                sys::futex_wait(&self.space_seq, s);
            }
        }
    }

    /// Flusher thread body: write batches until stopped and drained.
    pub fn flusher(&self) {
        loop {
            let tail = self.tail.load(Ordering::Relaxed);
            let head = self.head.load(Ordering::Acquire);
            if head == tail {
                if self.stop.load(Ordering::Acquire) != 0 {
                    self.done.store(1, Ordering::Release);
                    sys::futex_wake(&self.done, 1);
                    return;
                }
                let s = self.data_seq.load(Ordering::Relaxed);
                if self.head.load(Ordering::Acquire) == tail
                    && self.stop.load(Ordering::Acquire) == 0
                {
                    sys::futex_wait(&self.data_seq, s);
                }
                continue;
            }
            let n = head - tail;
            let at = tail % self.cap;
            let first = n.min(self.cap - at);
            // SAFETY: consumer-owned filled region.
            let buf = unsafe { self.slice() };
            if self.err.load(Ordering::Relaxed) == 0 {
                let e = write_all(self.fd, &buf[at..at + first])
                    .or_else(|| write_all(self.fd, &buf[..n - first]));
                if let Some(errno) = e {
                    self.err.store(errno, Ordering::Release);
                }
            }
            self.tail.store(head, Ordering::Release);
            self.space_seq.fetch_add(1, Ordering::Release);
            sys::futex_wake(&self.space_seq, u32::MAX);
        }
    }

    /// Producer: drain, stop the flusher, wipe and free the ring.
    ///
    /// # Safety
    /// `ring` came from `alloc` and no other reference remains.
    pub unsafe fn shutdown(ring: *mut Ring) -> i32 {
        // SAFETY: caller contract.
        let r = unsafe { &*ring };
        let e = r.drain();
        r.stop.store(1, Ordering::Release);
        r.data_seq.fetch_add(1, Ordering::Release);
        sys::futex_wake(&r.data_seq, 1);
        // Wait for the flusher to leave before touching its memory.
        while r.done.load(Ordering::Acquire) == 0 {
            sys::futex_wait(&r.done, 0);
        }
        // Wipe stream payload before the allocation is reusable elsewhere.
        // SAFETY: flusher is done; sole owner now.
        unsafe { r.slice().fill(0) };
        steelc_alloc::free(ring.cast());
        e
    }
}

/// write(2) everything, retrying short writes and EINTR. Some(errno) on a
/// real error.
pub fn write_all(fd: i32, mut src: &[u8]) -> Option<i32> {
    while !src.is_empty() {
        let r = sys::write(fd as isize, src);
        if r > 0 {
            src = &src[r as usize..];
        } else if r == -4 {
            continue; // EINTR
        } else {
            return Some(-r as i32);
        }
    }
    None
}
