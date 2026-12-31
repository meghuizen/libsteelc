//! stdio streams for libsteelc.
//!
//! Lessons applied (modern pipelines and terminal emulators — ghostty,
//! kitty, alacritty — all drain at memory speed; syscall count, not the
//! peer, is the bottleneck):
//! - 64 KiB default buffers (= kernel pipe capacity): a filter in a
//!   shell pipeline pays one write(2) per pipe-full, not per line.
//! - writev/readv coalescing: oversized writes and reads move caller
//!   memory directly, zero extra copies.
//! - Line buffering only on real terminals (TIOCGWINSZ probe, musl
//!   rule), flushed to the last newline so a burst of lines is one
//!   syscall.
//! - Opt-in async writer (steelc extension): fwrite copies into a ring
//!   and a flusher thread does the write(2); the program never waits on
//!   a slow peer until the ring is full (lossless backpressure, never
//!   dropped output). Off by default — ABI behavior stays musl's.
//!
//! Security: bounds-checked buffer handling throughout (slice indexing,
//! no pointer arithmetic on payload paths); stream buffers and rings are
//! wiped before their memory is released; no environment knobs.
//!
//! Phase D delivered: printf engine (exact big-limb float formatting,
//! %n rejected), scanf engine, fopen/ungetc/fseek/ftell.
//! Phase E delivered: strtod/strtof, correctly rounded for every input
//! (Eisel-Lemire 128-bit fast path with SWAR digit scanning; exact
//! big-int halfway walk as the rare fallback and as the oracle; hex
//! floats) and the strtol family; scanf floats route through the same
//! core.
//! Phase W delivered: wide stdio (musl model: byte-buffered streams,
//! wchar<->multibyte at the edges) — fwide/fputwc/fgetwc/fputws/
//! fgetws/ungetwc plus the wprintf family, which reuses the ONE printf
//! core through wide sinks (fmt::Sink::payload, the WideSink mirror of
//! strto's ByteSrc). TODO phase W2: the wscanf family (generify
//! scan::Source the same way). TODO phase F: %Lf (long double),
//! fmemopen/open_memstream, errno/ERANGE (take-charge __errno_location).
#![no_std]

mod big;
pub mod errstr;
pub mod file;
pub mod fmt;
pub mod lock;
mod pow5;
pub mod ring;
pub mod scan;
pub mod strto;
pub mod wide;

pub use file::{flush_all, File, DEFAULT_BUF, EOF, FULL, LINE, NONE};

use core::sync::atomic::{AtomicU32, AtomicUsize, Ordering};

/// Static buffers for the three std streams, in BSS (no heap before use;
/// pages materialize on first touch).
#[repr(align(64))]
struct StaticBuf(#[allow(dead_code)] [u8; DEFAULT_BUF]);
struct BufCell(core::cell::UnsafeCell<StaticBuf>);
// SAFETY: accessed only through the owning File's lock.
unsafe impl Sync for BufCell {}

static STDIN_BUF: BufCell = BufCell(core::cell::UnsafeCell::new(StaticBuf([0; DEFAULT_BUF])));
static STDOUT_BUF: BufCell = BufCell(core::cell::UnsafeCell::new(StaticBuf([0; DEFAULT_BUF])));

/// Cell wrapper so a static File's address can be taken in const context
/// (the File serializes itself via its lock).
pub struct FileCell(pub core::cell::UnsafeCell<File>);
// SAFETY: File serializes itself via its lock.
unsafe impl Sync for FileCell {}

/// The stdin FILE (address-stable; use std_streams() before I/O).
pub static STDIN: FileCell = FileCell(core::cell::UnsafeCell::new(File::new(
    0,
    STDIN_BUF.0.get().cast(),
    DEFAULT_BUF,
    FULL,
)));
/// The stdout FILE: starts line-buffered; first use downgrades to full
/// buffering when the fd is not a terminal (musl rule).
pub static STDOUT: FileCell = FileCell(core::cell::UnsafeCell::new(File::new(
    1,
    STDOUT_BUF.0.get().cast(),
    DEFAULT_BUF,
    LINE,
)));
/// The stderr FILE: unbuffered (C contract: errors must be visible now).
pub static STDERR: FileCell = FileCell(core::cell::UnsafeCell::new(File::new(
    2,
    core::ptr::null_mut(),
    0,
    NONE,
)));

static REGISTERED: AtomicU32 = AtomicU32::new(0);

/// The std streams, registered in the flush-all chain on first call.
pub fn std_streams() -> (*mut File, *mut File, *mut File) {
    if REGISTERED.swap(1, Ordering::AcqRel) == 0 {
        // SAFETY: registration mutates only the atomic chain fields.
        unsafe {
            (*STDIN.0.get()).register();
            (*STDOUT.0.get()).register();
            (*STDERR.0.get()).register();
        }
        steelc_rt::exit::set_stdio_flush(flush_all);
    }
    (STDIN.0.get(), STDOUT.0.get(), STDERR.0.get())
}

static FORK_HOOKED: AtomicUsize = AtomicUsize::new(0);

extern "C" fn stdio_fork_prepare() {
    // Flush everything so the child never inherits pending bytes it
    // would duplicate (the classic fork+stdio double-output bug).
    flush_all();
}

extern "C" fn stdio_fork_child() {
    file::fork_child_reset_all();
}

/// Install the fork hooks once (called when async mode first activates;
/// synchronous streams are fork-safe by the prepare-flush alone, which
/// std_streams also arranges lazily via the same hook).
pub fn register_fork_reset() {
    if FORK_HOOKED.swap(1, Ordering::AcqRel) == 0 {
        let _ = steelc_rt::fork::atfork(steelc_rt::fork::AtforkHandlers {
            prepare: Some(stdio_fork_prepare),
            parent: None,
            child: Some(stdio_fork_child),
        });
    }
}
