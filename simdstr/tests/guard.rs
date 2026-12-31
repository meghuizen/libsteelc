// Raw C-string literals on purpose: these feed *const u8 kernel APIs.
#![allow(clippy::manual_c_str_literals)]
//! Page-boundary proof tests: every kernel that may read PAST a proven
//! length does so with ALIGNED loads only, so it must never touch the
//! page after the data. These tests make that physical: strings/buffers
//! end exactly at the last byte before a PROT_NONE guard page — any
//! over-read of even one byte faults the test process.
//!
//! Runs per lane (SWAR everywhere; SSE2/AVX2 on x86_64 hosts), under
//! qemu-user for the multi-arch matrix too.

use steelc_simdstr::kernels;
use steelc_simdstr::Lanes;
use steelc_sys as sys;

const PAGE: usize = 4096;

/// Two mapped pages followed by a PROT_NONE guard page. Data placed so it
/// ends exactly at the guard boundary.
struct GuardBuf {
    base: *mut u8,
}

impl GuardBuf {
    fn new() -> GuardBuf {
        // SAFETY: fresh anonymous private mapping; we own the addressing.
        let addr = unsafe {
            sys::mmap(
                core::ptr::null_mut(),
                3 * PAGE,
                sys::mman::PROT_READ | sys::mman::PROT_WRITE,
                sys::mman::MAP_PRIVATE | sys::mman::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        assert!(addr > 0, "mmap failed: {addr}");
        let base = addr as *mut u8;
        // SAFETY: the third page of our own fresh mapping becomes the guard.
        let r = unsafe { sys::mprotect(base.wrapping_add(2 * PAGE), PAGE, sys::mman::PROT_NONE) };
        assert_eq!(r, 0, "mprotect failed");
        GuardBuf { base }
    }

    /// Pointer to the writable region: `len` bytes ending exactly at the
    /// guard page.
    fn ending_at_guard(&self, len: usize) -> *mut u8 {
        assert!(len <= 2 * PAGE);
        self.base.wrapping_add(2 * PAGE - len)
    }

    /// Fill the last `len` bytes before the guard with `fill`.
    fn fill_tail(&self, len: usize, fill: u8) -> *mut u8 {
        let p = self.ending_at_guard(len);
        // SAFETY: within the RW pages of our mapping.
        unsafe { core::ptr::write_bytes(p, fill, len) };
        p
    }
}

impl Drop for GuardBuf {
    fn drop(&mut self) {
        // SAFETY: unmapping our own mapping; no references outlive self.
        unsafe { sys::munmap(self.base, 3 * PAGE) };
    }
}

fn boundary_case<L: Lanes>() {
    let a = GuardBuf::new();
    let b = GuardBuf::new();

    // Lengths that stress the prologue, single-vector and 4*WIDTH block
    // paths at several alignments right against the guard page.
    let lens: &[usize] = &[
        0, 1, 2, 7, 8, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257, 511,
    ];

    for &n in lens {
        // --- NUL-terminated kernels: string ends exactly at the guard.
        let s = a.fill_tail(n + 1, b'x');
        // SAFETY: just wrote n+1 bytes.
        unsafe { *s.add(n) = 0 };

        // SAFETY: NUL-terminated string within mapped pages.
        unsafe {
            assert_eq!(kernels::strlen::strlen::<L>(s), n, "strlen n={n}");
            // Absent needle: scans to the NUL at the very edge.
            assert_eq!(
                kernels::strchr::strchrnul::<L>(s, b'q'),
                n,
                "strchrnul n={n}"
            );
            assert_eq!(
                kernels::strchr::strrchr::<L>(s, b'q'),
                None,
                "strrchr n={n}"
            );
            // Small set (vector fastpath) and big set (bitmap word scan).
            assert_eq!(
                kernels::strspn::strcspn::<L>(s, b"qz\0".as_ptr()),
                n,
                "strcspn n={n}"
            );
            assert_eq!(
                kernels::strspn::strcspn::<L>(s, b"qzjkw\0".as_ptr()),
                n,
                "strcspn bitmap n={n}"
            );
            assert_eq!(
                kernels::strspn::strspn(s, b"x\0".as_ptr()),
                n,
                "strspn n={n}"
            );
        }

        // strcmp/strncmp: both strings end at their guards, same content.
        let t = b.fill_tail(n + 1, b'x');
        // SAFETY: just wrote n+1 bytes.
        unsafe { *t.add(n) = 0 };
        // SAFETY: both NUL-terminated at the guard edge.
        unsafe {
            assert_eq!(kernels::strcmp::strcmp::<L>(s, t), 0, "strcmp n={n}");
            assert_eq!(
                kernels::strcmp::strncmp::<L>(s, t, n + 1),
                0,
                "strncmp n={n}"
            );
            // n-bounded compare of two UNTERMINATED buffers ending at the
            // guard (the contract's "at least n readable bytes" case).
            a.fill_tail(n, b'y');
            b.fill_tail(n, b'y');
            assert_eq!(
                kernels::strcmp::strncmp::<L>(a.ending_at_guard(n), b.ending_at_guard(n), n),
                0,
                "strncmp unterminated n={n}"
            );
        }

        // --- n-bounded kernels: buffer ends exactly at the guard.
        let p = a.fill_tail(n, 0x5a);
        let q = b.ending_at_guard(n);
        // SAFETY: n bytes valid on both sides, ending at the guards.
        unsafe {
            assert_eq!(kernels::memchr::memchr::<L>(p, 7, n), None, "memchr n={n}");
            assert_eq!(
                kernels::strchr::memrchr::<L>(p, 7, n),
                None,
                "memrchr n={n}"
            );
            kernels::memcpy::memcpy::<L>(q, p, n);
            assert_eq!(kernels::memcmp::memcmp::<L>(p, q, n), 0, "memcmp n={n}");
            kernels::memset::memset::<L>(q, 0xa5, n);
            kernels::memmove::memmove::<L>(q, p, n);
            assert_eq!(kernels::memcmp::memcmp::<L>(p, q, n), 0, "memmove n={n}");
        }

        // stpcpy: src and dst both end exactly at their guards.
        let s = a.fill_tail(n + 1, b'c');
        // SAFETY: just wrote n+1 bytes.
        unsafe { *s.add(n) = 0 };
        let d = b.ending_at_guard(n + 1);
        // SAFETY: src NUL-terminated; dst has exactly n+1 bytes.
        unsafe {
            assert_eq!(kernels::strcpy::stpcpy::<L>(d, s), n, "stpcpy n={n}");
            assert_eq!(kernels::memcmp::memcmp::<L>(d, s, n + 1), 0);
        }
    }

    // strstr/memmem: haystack ends at the guard; needle (an)other buffer.
    let hay_lens: &[usize] = &[2, 16, 33, 128, 300, 1000];
    for &hn in hay_lens {
        let h = a.fill_tail(hn + 1, b'a');
        // SAFETY: just wrote hn+1 bytes.
        unsafe { *h.add(hn) = 0 };
        // Needle that only matches at the very end (last byte before NUL).
        let nd = b.fill_tail(3, b'a');
        // SAFETY: wrote 3 bytes at nd.
        unsafe {
            *nd = b'a';
            *nd.add(1) = b'b';
            *nd.add(2) = 0;
        }
        if hn >= 2 {
            // SAFETY: wrote hn+1 bytes at h.
            unsafe { *h.add(hn - 1) = b'b' };
            // SAFETY: both NUL-terminated ending at guards.
            let got = unsafe { kernels::twoway::strstr::<L>(h, nd) };
            assert_eq!(got, Some(hn - 2), "strstr hn={hn}");
            // SAFETY: bounds proven; needle 2 bytes.
            let got = unsafe { kernels::twoway::memmem::<L>(h, hn, nd, 2) };
            assert_eq!(got, Some(hn - 2), "memmem hn={hn}");
        }
        // Absent needle: the scan runs to the guard edge and stops.
        // SAFETY: wrote hn+1 bytes at h; restore 'a'.
        unsafe { *h.add(hn - 1) = b'a' };
        // SAFETY: NUL-terminated / bounded as above.
        unsafe {
            assert_eq!(kernels::twoway::strstr::<L>(h, nd), None, "strstr absent");
            assert_eq!(
                kernels::twoway::memmem::<L>(h, hn, nd, 2),
                None,
                "memmem absent"
            );
        }
    }
}

#[test]
fn swar_at_page_boundary() {
    boundary_case::<steelc_simdstr::lanes::swar::Swar>();
}

#[cfg(target_arch = "x86_64")]
#[test]
fn sse2_at_page_boundary() {
    boundary_case::<steelc_simdstr::lanes::sse2::Sse2>();
}

#[cfg(target_arch = "x86_64")]
#[test]
fn avx2_at_page_boundary() {
    if !std::arch::is_x86_feature_detected!("avx2") {
        eprintln!("skipped: no AVX2 on this host");
        return;
    }
    boundary_case::<steelc_simdstr::lanes::avx2::Avx2>();
}

/// The dispatch front door gives the same answers as the kernels and is
/// safe at the boundary too (whatever tier the host selected).
#[test]
fn dispatch_at_page_boundary() {
    use steelc_simdstr::dispatch;
    let a = GuardBuf::new();
    let n = 257;
    let s = a.fill_tail(n + 1, b'x');
    // SAFETY: just wrote n+1 bytes.
    unsafe { *s.add(n) = 0 };
    // SAFETY: NUL-terminated string ending at the guard.
    unsafe {
        assert_eq!(dispatch::strlen(s), n);
        assert_eq!(dispatch::strchrnul(s, b'q'), n);
        assert_eq!(dispatch::memchr(s, b'q', n), None);
        assert_eq!(dispatch::strcmp(s, s), 0);
        assert_eq!(dispatch::strstr(s, b"xq\0".as_ptr()), None);
    }
}
