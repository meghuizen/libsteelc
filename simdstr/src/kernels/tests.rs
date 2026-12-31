#![allow(clippy::manual_c_str_literals)]
//! Property tests: kernels vs naive references, lengths 0..=MAX at every
//! alignment inside a padded buffer. Every lane-generic test runs per
//! tier: SWAR everywhere, SSE2 + AVX2 on x86_64 hosts (AVX2 only when the
//! CPU has it — the same qemu/multi-arch runs cover the others' tiers).
use super::*;
use crate::Lanes;

// The crate is no_std, but the test profile links std anyway (dynamic
// buffers for the wide tests, feature detection for the AVX2 lane).
extern crate std;
use std::vec::Vec;

/// Skip notice for a lane the test host cannot run.
fn note_skip() {
    std::eprintln!("skipped: lane not supported on this host");
}

const PAD: usize = 64; // > the widest lane (AVX2: 32), all alignments
const MAX: usize = 320; // > 2 blocks of 4*WIDTH for the widest lane

fn pattern(buf: &mut [u8], seed: u8) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(seed);
    }
}

fn memcpy_case<L: Lanes>() {
    let mut src = [0u8; PAD + MAX + PAD];
    let mut dst = [0u8; PAD + MAX + PAD];
    pattern(&mut src, 7);
    for off in 0..=32 {
        for n in 0..=MAX {
            dst.fill(0xAA);
            // SAFETY: disjoint buffers, n within bounds.
            unsafe {
                memcpy::memcpy::<L>(dst.as_mut_ptr().add(PAD + off), src.as_ptr().add(PAD), n)
            };
            assert_eq!(
                &dst[PAD + off..PAD + off + n],
                &src[PAD..PAD + n],
                "n={n} off={off}"
            );
            assert!(
                dst[..PAD + off].iter().all(|&b| b == 0xAA),
                "underrun n={n} off={off}"
            );
            assert!(
                dst[PAD + off + n..].iter().all(|&b| b == 0xAA),
                "overrun n={n} off={off}"
            );
        }
    }
}

fn memset_case<L: Lanes>() {
    let mut dst = [0u8; PAD + MAX + PAD];
    for off in 0..=32 {
        for n in 0..=MAX {
            dst.fill(0xAA);
            // SAFETY: n within bounds.
            unsafe { memset::memset::<L>(dst.as_mut_ptr().add(PAD + off), 0x5C, n) };
            assert!(
                dst[PAD + off..PAD + off + n].iter().all(|&b| b == 0x5C),
                "n={n} off={off}"
            );
            assert!(
                dst[..PAD + off].iter().all(|&b| b == 0xAA),
                "underrun n={n} off={off}"
            );
            assert!(
                dst[PAD + off + n..].iter().all(|&b| b == 0xAA),
                "overrun n={n} off={off}"
            );
        }
    }
}

fn memcmp_case<L: Lanes>() {
    let mut a = [0u8; PAD + MAX];
    let mut b = [0u8; PAD + MAX];
    pattern(&mut a, 3);
    b.copy_from_slice(&a);
    for n in 0..=MAX {
        // SAFETY: n within bounds.
        let r = unsafe { memcmp::memcmp::<L>(a.as_ptr(), b.as_ptr(), n) };
        assert_eq!(r, 0, "equal n={n}");
    }
    // Flip one byte at every position, including a difference that sits right
    // after an equal zero byte (the SWAR borrow false-positive case).
    a[PAD] = 0;
    b[PAD] = 0;
    for pos in 0..MAX {
        let orig = b[pos];
        b[pos] = orig.wrapping_add(1);
        // SAFETY: in bounds.
        let r = unsafe { memcmp::memcmp::<L>(a.as_ptr(), b.as_ptr(), MAX) };
        let expect = a[..MAX].cmp(&b[..MAX]);
        assert_eq!(r.signum(), expect as i32, "pos={pos}");
        b[pos] = orig;
    }
}

fn strlen_case<L: Lanes>() {
    let mut buf = [1u8; PAD + MAX + PAD];
    for off in 0..=32 {
        for n in 0..=MAX {
            buf.fill(1);
            buf[PAD + off + n] = 0;
            // SAFETY: NUL-terminated within the buffer.
            let r = unsafe { strlen::strlen::<L>(buf.as_ptr().add(PAD + off)) };
            assert_eq!(r, n, "n={n} off={off}");
        }
    }
}

fn memchr_case<L: Lanes>() {
    let mut buf = [0u8; PAD + MAX + PAD];
    pattern(&mut buf, 11);
    for off in 0..=32 {
        for n in 0..=MAX {
            let hay = &buf[PAD + off..PAD + off + n];
            for c in [0u8, 0x5C, 0xFF, hay.first().copied().unwrap_or(1)] {
                // SAFETY: n within bounds.
                let r = unsafe { memchr::memchr::<L>(hay.as_ptr(), c, n) };
                let expect = hay.iter().position(|&b| b == c);
                assert_eq!(r, expect, "n={n} off={off} c={c}");
            }
        }
    }
    // Needle present just PAST n must not be reported (also at block scale).
    for n in [10usize, 150] {
        buf.fill(1);
        buf[PAD + n] = 9;
        // SAFETY: in bounds.
        let r = unsafe { memchr::memchr::<L>(buf.as_ptr().add(PAD), 9, n) };
        assert_eq!(r, None, "n={n}");
    }
}

fn strcmp_strcpy_case<L: Lanes>() {
    use super::strcmp::{strcmp, strcpy};
    let long_a = [b'x'; 200];
    let mut long_b = [b'x'; 200];
    long_b[180] = b'y';
    // (a, b) pairs as NUL-terminated byte arrays in oversized buffers.
    let cases: &[(&[u8], &[u8])] = &[
        (b"", b""),
        (b"a", b"a"),
        (b"a", b"b"),
        (b"abc", b"abd"),
        (b"abc", b"abcd"),
        (b"abcd", b"abc"),
        (b"the quick brown fox jumps", b"the quick brown fox jumpt"),
        (
            b"same long string same long string!",
            b"same long string same long string!",
        ),
        (b"\x7f", b"\x01"),
        (&long_a, &long_b),
    ];
    for (a, b) in cases {
        let mut ba = [0u8; 256];
        let mut bb = [0u8; 256];
        ba[..a.len()].copy_from_slice(a);
        bb[..b.len()].copy_from_slice(b);
        // SAFETY: NUL-terminated (trailing zeros).
        let r = unsafe { strcmp::<L>(ba.as_ptr(), bb.as_ptr()) };
        assert_eq!(r.signum(), a.cmp(b) as i32, "{a:?} vs {b:?}");
        // misaligned variant: one side shifted by a byte
        let mut off = [0u8; 258];
        off[1..=a.len()].copy_from_slice(a);
        // SAFETY: NUL-terminated (trailing zeros).
        let r2 = unsafe { strcmp::<L>(off[1..].as_ptr(), bb.as_ptr()) };
        assert_eq!(r2.signum(), a.cmp(b) as i32, "misaligned {a:?} vs {b:?}");
        // strncmp agrees with strcmp at every bound and stops at n.
        for n in [0usize, 1, 7, 31, 32, 33, 199, 256] {
            // SAFETY: both buffers are 256 bytes, n <= 256.
            let rn = unsafe { super::strcmp::strncmp::<L>(ba.as_ptr(), bb.as_ptr(), n) };
            let la = a.len().min(n);
            let lb = b.len().min(n);
            // reference: compare the NUL-extended prefixes of length n
            let mut ra = [0u8; 256];
            let mut rb = [0u8; 256];
            ra[..la].copy_from_slice(&a[..la]);
            rb[..lb].copy_from_slice(&b[..lb]);
            let expect = ra[..n].cmp(&rb[..n]);
            assert_eq!(rn.signum(), expect as i32, "strncmp {a:?} {b:?} n={n}");
        }
    }
    let src = b"copy me exactly, please\0";
    let mut dst = [0xaau8; 64];
    // SAFETY: dst is large enough; no overlap.
    unsafe { strcpy::<L>(dst.as_mut_ptr(), src.as_ptr()) };
    assert_eq!(&dst[..24], src);
}

/// Tiny deterministic RNG (xorshift) for differential tests.
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
}

fn strchr_family_case<L: Lanes>() {
    use super::strchr::{memrchr, strchrnul, strrchr};
    let mut rng = Rng(0x5eed);
    let mut buf = [0u8; 300];
    for round in 0..2000 {
        let len = (rng.next() % 290) as usize;
        for b in buf.iter_mut().take(len) {
            // Small alphabet so matches and NULs are common.
            *b = (rng.next() % 5) as u8 + if rng.next() % 7 == 0 { 0 } else { b'a' };
        }
        buf[len] = 0;
        let c = (rng.next() % 5) as u8 + b'a';
        let s = &buf[..len];
        let nul = s.iter().position(|&b| b == 0).unwrap_or(len);
        let prefix = &s[..nul];
        // SAFETY: buf is NUL-terminated at or before index len.
        unsafe {
            let want = prefix.iter().position(|&b| b == c).unwrap_or(nul);
            assert_eq!(strchrnul::<L>(buf.as_ptr(), c), want, "round {round}");
            let wantr = prefix.iter().rposition(|&b| b == c);
            assert_eq!(strrchr::<L>(buf.as_ptr(), c), wantr, "round {round}");
            assert_eq!(strrchr::<L>(buf.as_ptr(), 0), Some(nul));
            let wantm = s.iter().rposition(|&b| b == c);
            assert_eq!(memrchr::<L>(buf.as_ptr(), c, len), wantm, "round {round}");
        }
    }
}

fn strspn_family_case<L: Lanes>() {
    use super::strspn::{strcspn, strspn};
    let cases: &[(&[u8], &[u8])] = &[
        (b"aabbccdd\0", b"ab\0"),
        (b"xyz\0", b"ab\0"),
        (b"\0", b"ab\0"),
        (b"aaaa\0", b"a\0"),
        (b"hello world\0", b" \0"),
        (b"hello\0", b"\0"),
    ];
    for (s, set) in cases {
        let str_s = &s[..s.len() - 1];
        let set_s = &set[..set.len() - 1];
        let want_spn = str_s.iter().take_while(|b| set_s.contains(b)).count();
        let want_cspn = str_s.iter().take_while(|b| !set_s.contains(b)).count();
        // SAFETY: NUL-terminated literals.
        unsafe {
            assert_eq!(strspn(s.as_ptr(), set.as_ptr()), want_spn, "{s:?} {set:?}");
            assert_eq!(
                strcspn::<L>(s.as_ptr(), set.as_ptr()),
                want_cspn,
                "{s:?} {set:?}"
            );
        }
    }
    // Long inputs cross the word-scan main loop at every alignment.
    let mut rng = Rng(0xdead);
    let mut buf = [0u8; 400];
    for round in 0..500 {
        let off = (rng.next() % 16) as usize;
        let len = (rng.next() % 350) as usize;
        for b in buf.iter_mut().skip(off).take(len) {
            *b = b'a' + (rng.next() % 6) as u8;
        }
        buf[off + len] = 0;
        let s = &buf[off..off + len];
        let sets: &[&[u8]] = &[b"ab\0", b"abcde\0", b"xyz\0", b"f\0"];
        for set in sets {
            let set_s = &set[..set.len() - 1];
            let want_spn = s.iter().take_while(|b| set_s.contains(b)).count();
            let want_cspn = s.iter().take_while(|b| !set_s.contains(b)).count();
            // SAFETY: NUL-terminated within buf.
            unsafe {
                assert_eq!(
                    strspn(buf.as_ptr().add(off), set.as_ptr()),
                    want_spn,
                    "round {round}"
                );
                assert_eq!(
                    strcspn::<L>(buf.as_ptr().add(off), set.as_ptr()),
                    want_cspn,
                    "round {round}"
                );
            }
        }
    }
}

fn memmove_case<L: Lanes>() {
    use super::memmove::memmove;
    let mut rng = Rng(0xfeed);
    for _ in 0..4000 {
        let mut a = [0u8; 400];
        for b in a.iter_mut() {
            *b = rng.next() as u8;
        }
        let mut want = a;
        let n = (rng.next() % 160) as usize;
        let s = (rng.next() % 160) as usize;
        let d = (rng.next() % 160) as usize;
        want.copy_within(s..s + n, d);
        // SAFETY: ranges within the buffer.
        unsafe { memmove::<L>(a.as_mut_ptr().add(d), a.as_ptr().add(s), n) };
        assert_eq!(a, want, "n={n} s={s} d={d}");
    }
}

fn twoway_case<L: Lanes>() {
    use super::twoway::{memmem, strstr};
    let mut rng = Rng(0xabcdef);
    let mut hay = [0u8; 257];
    let mut nee = [0u8; 17];
    for round in 0..4000 {
        let hn = (rng.next() % 250) as usize;
        let nn = (rng.next() % 12) as usize;
        for b in hay.iter_mut().take(hn) {
            *b = b'a' + (rng.next() % 3) as u8;
        }
        hay[hn] = 0;
        for b in nee.iter_mut().take(nn) {
            *b = b'a' + (rng.next() % 3) as u8;
        }
        nee[nn] = 0;
        let h = &hay[..hn];
        let n = &nee[..nn];
        let want = if nn == 0 {
            Some(0)
        } else {
            h.windows(nn).position(|w| w == n)
        };
        // SAFETY: both NUL-terminated / in bounds.
        unsafe {
            assert_eq!(
                memmem::<L>(hay.as_ptr(), hn, nee.as_ptr(), nn),
                want,
                "round {round}"
            );
            assert_eq!(
                strstr::<L>(hay.as_ptr(), nee.as_ptr()),
                want,
                "round {round}"
            );
        }
    }
    // Adversarial periodic case stays linear and correct.
    let mut h = [b'a'; 4097];
    h[4096] = 0;
    let mut n = [b'a'; 65];
    n[63] = b'b';
    n[64] = 0;
    // SAFETY: NUL-terminated.
    unsafe {
        assert_eq!(strstr::<L>(h.as_ptr(), n.as_ptr()), None);
        h[4000] = b'b';
        assert_eq!(strstr::<L>(h.as_ptr(), n.as_ptr()), Some(4000 - 63));
    }
}

fn copy_family_case<L: Lanes>() {
    use super::strcpy::{stpcpy, stpncpy, strncat};
    // SAFETY: all buffers NUL-terminated / sized per contract.
    unsafe {
        let mut d = [0xaau8; 32];
        let end = stpcpy::<L>(d.as_mut_ptr(), b"hi there\0".as_ptr());
        assert_eq!(end, 8);
        assert_eq!(&d[..9], b"hi there\0");

        let mut d2 = [0xaau8; 8];
        let e2 = stpncpy::<L>(d2.as_mut_ptr(), b"ab\0".as_ptr(), 8);
        assert_eq!(e2, 2);
        assert_eq!(&d2, b"ab\0\0\0\0\0\0");
        let mut d3 = [0xaau8; 8];
        let e3 = stpncpy::<L>(d3.as_mut_ptr(), b"abcdefgh!\0".as_ptr(), 4);
        assert_eq!(e3, 4);
        assert_eq!(&d3[..4], b"abcd");
        assert_eq!(d3[4], 0xaa, "stpncpy writes exactly n bytes");

        let mut d4 = [0u8; 16];
        d4[..3].copy_from_slice(b"ab\0");
        strncat::<L>(d4.as_mut_ptr(), b"cdef\0".as_ptr(), 3);
        assert_eq!(&d4[..6], b"abcde\0");
    }
}

/// Can the AVX2 lane run on this test host? (The dispatch table does the
/// same probe in production; here std's detection is fine.)
#[cfg(target_arch = "x86_64")]
fn has_avx2() -> bool {
    std::arch::is_x86_feature_detected!("avx2")
}

/// Instantiate every lane-generic test for one lane. `$enabled` is a
/// runtime gate (feature detection for AVX2 on test hosts without it).
macro_rules! lane_tests {
    ($mod_name:ident, $lane:ty, $enabled:expr) => {
        mod $mod_name {
            type L = $lane;

            fn enabled() -> bool {
                let on: bool = $enabled;
                if !on {
                    super::note_skip();
                }
                on
            }

            #[test]
            fn memcpy_matches_reference() {
                if enabled() {
                    super::memcpy_case::<L>();
                }
            }
            #[test]
            fn memset_matches_reference() {
                if enabled() {
                    super::memset_case::<L>();
                }
            }
            #[test]
            fn memcmp_matches_reference() {
                if enabled() {
                    super::memcmp_case::<L>();
                }
            }
            #[test]
            fn strlen_matches_reference() {
                if enabled() {
                    super::strlen_case::<L>();
                }
            }
            #[test]
            fn memchr_matches_reference() {
                if enabled() {
                    super::memchr_case::<L>();
                }
            }
            #[test]
            fn strcmp_strcpy() {
                if enabled() {
                    super::strcmp_strcpy_case::<L>();
                }
            }
            #[test]
            fn strchr_family_differential() {
                if enabled() {
                    super::strchr_family_case::<L>();
                }
            }
            #[test]
            fn strspn_family() {
                if enabled() {
                    super::strspn_family_case::<L>();
                }
            }
            #[test]
            fn memmove_overlaps() {
                if enabled() {
                    super::memmove_case::<L>();
                }
            }
            #[test]
            fn twoway_differential() {
                if enabled() {
                    super::twoway_case::<L>();
                }
            }
            #[test]
            fn copy_family() {
                if enabled() {
                    super::copy_family_case::<L>();
                }
            }
        }
    };
}

lane_tests!(lane_swar, crate::lanes::swar::Swar, true);
#[cfg(target_arch = "x86_64")]
lane_tests!(lane_sse2, crate::lanes::sse2::Sse2, true);
#[cfg(target_arch = "x86_64")]
lane_tests!(lane_avx2, crate::lanes::avx2::Avx2, super::has_avx2());

type Sw = crate::lanes::swar::Swar;

#[test]
fn strncmp_casecmp() {
    use super::strcmp::{strcasecmp, strncasecmp, strncmp};
    // SAFETY: all buffers NUL-terminated / sized per contract.
    unsafe {
        assert_eq!(strncmp::<Sw>(b"abc\0".as_ptr(), b"abd\0".as_ptr(), 2), 0);
        assert!(strncmp::<Sw>(b"abc\0".as_ptr(), b"abd\0".as_ptr(), 3) < 0);
        assert_eq!(strncmp::<Sw>(b"abc\0".as_ptr(), b"abc\0".as_ptr(), 99), 0);
        assert_eq!(strcasecmp(b"HeLLo\0".as_ptr(), b"hello\0".as_ptr()), 0);
        assert!(strcasecmp(b"Hella\0".as_ptr(), b"hello\0".as_ptr()) < 0);
        assert_eq!(
            strncasecmp(b"HeLLo!\0".as_ptr(), b"hellx!\0".as_ptr(), 4),
            0
        );
    }
}

#[test]
fn wide_kernels() {
    use super::wide::*;
    let s: &[u32] = &[0x68, 0x65, 0x6c, 0x6c, 0x6f, 0x1F600, 0];
    // SAFETY: 0-terminated.
    unsafe {
        assert_eq!(wcslen(s.as_ptr()), 6);
        assert_eq!(wcschrnul(s.as_ptr(), 0x6c), 2);
        assert_eq!(wcschrnul(s.as_ptr(), 0x7a), 6);
        assert_eq!(wcsrchr(s.as_ptr(), 0x6c), Some(3));
        assert_eq!(wcscmp(s.as_ptr(), s.as_ptr()), 0);
        let t: &[u32] = &[0x68, 0x65, 0x6d, 0];
        assert!(wcscmp(s.as_ptr(), t.as_ptr()) < 0);
        assert_eq!(wcsncmp(s.as_ptr(), t.as_ptr(), 2), 0);
        assert_eq!(wmemchr(s.as_ptr(), 0x1F600, 6), Some(5));
        assert_eq!(wmemcmp(s.as_ptr(), t.as_ptr(), 2), 0);
    }
}

#[test]
fn explicit_bzero_works() {
    let mut b = [0x5au8; 64];
    // SAFETY: in bounds.
    unsafe { super::memset::explicit_bzero(b.as_mut_ptr(), 64) };
    assert_eq!(b, [0u8; 64]);
}

/// Build a 0-terminated wide string from chars.
fn w(s: &str) -> Vec<u32> {
    s.chars().map(|c| c as u32).chain([0]).collect()
}

#[test]
fn wide_copy_cat_family() {
    use super::wide::*;
    // SAFETY: all buffers sized for the operations below.
    unsafe {
        let src = w("hello");
        assert_eq!(wcsnlen(src.as_ptr(), 3), 3);
        assert_eq!(wcsnlen(src.as_ptr(), 9), 5);

        let mut d = w("ab");
        d.resize(16, 0xAAAA_AAAA);
        wcscat(d.as_mut_ptr(), src.as_ptr());
        assert_eq!(&d[..8], &w("abhello")[..8]);

        let mut d = w("ab");
        d.resize(16, 0xAAAA_AAAA);
        wcsncat(d.as_mut_ptr(), src.as_ptr(), 3);
        assert_eq!(&d[..6], &w("abhel")[..6]);

        // wcsncpy zero-fills to n and does NOT terminate when src >= n.
        let mut d = [0xAAAA_AAAAu32; 8];
        wcsncpy(d.as_mut_ptr(), src.as_ptr(), 7);
        assert_eq!(&d[..7], &[0x68, 0x65, 0x6c, 0x6c, 0x6f, 0, 0]);
        assert_eq!(d[7], 0xAAAA_AAAA);
        let mut d = [0xAAAA_AAAAu32; 8];
        wcsncpy(d.as_mut_ptr(), src.as_ptr(), 3);
        assert_eq!(&d[..4], &[0x68, 0x65, 0x6c, 0xAAAA_AAAA]);

        let mut d = [0u32; 8];
        let end = wcpcpy(d.as_mut_ptr(), src.as_ptr());
        assert_eq!(end.offset_from(d.as_ptr()), 5);
        let mut d = [0xAAAA_AAAAu32; 8];
        let end = wcpncpy(d.as_mut_ptr(), src.as_ptr(), 3);
        assert_eq!(end.offset_from(d.as_ptr()), 3);
        let mut d = [0xAAAA_AAAAu32; 8];
        let end = wcpncpy(d.as_mut_ptr(), src.as_ptr(), 7);
        assert_eq!(end.offset_from(d.as_ptr()), 5);
    }
}

#[test]
fn wide_span_family() {
    use super::wide::*;
    let s = w("aabbaacc");
    let ab = w("ab");
    let c = w("c");
    let empty = w("");
    // SAFETY: 0-terminated vecs.
    unsafe {
        assert_eq!(wcsspn(s.as_ptr(), ab.as_ptr()), 6);
        assert_eq!(wcsspn(s.as_ptr(), c.as_ptr()), 0);
        assert_eq!(wcsspn(s.as_ptr(), empty.as_ptr()), 0);
        assert_eq!(wcscspn(s.as_ptr(), c.as_ptr()), 6);
        assert_eq!(wcscspn(s.as_ptr(), empty.as_ptr()), 8);
        assert_eq!(wcscspn(s.as_ptr(), w("xc").as_ptr()), 6);
        assert_eq!(wcspbrk(s.as_ptr(), c.as_ptr()), Some(6));
        assert_eq!(wcspbrk(s.as_ptr(), w("xy").as_ptr()), None);
    }
}

#[test]
fn wide_tok() {
    use super::wide::*;
    let mut s = w("--a-bb--c-");
    let sep = w("-");
    let mut state: *mut u32 = core::ptr::null_mut();
    // SAFETY: writable 0-terminated buffer and valid state cell.
    unsafe {
        let t1 = wcstok(s.as_mut_ptr(), sep.as_ptr(), &mut state);
        assert_eq!(wcslen(t1), 1);
        assert_eq!(*t1, 'a' as u32);
        let t2 = wcstok(core::ptr::null_mut(), sep.as_ptr(), &mut state);
        assert_eq!(wcslen(t2), 2);
        let t3 = wcstok(core::ptr::null_mut(), sep.as_ptr(), &mut state);
        assert_eq!(*t3, 'c' as u32);
        let t4 = wcstok(core::ptr::null_mut(), sep.as_ptr(), &mut state);
        assert!(t4.is_null());
        let t5 = wcstok(core::ptr::null_mut(), sep.as_ptr(), &mut state);
        assert!(t5.is_null());
    }
}

/// Naive reference for the wcsstr differential (test-only; the kernel
/// itself is two-way and never does this scan).
fn naive_wcsstr(h: &[u32], n: &[u32]) -> Option<usize> {
    let hl = h.iter().position(|&c| c == 0).unwrap();
    let nl = n.iter().position(|&c| c == 0).unwrap();
    if nl == 0 {
        return Some(0);
    }
    (0..hl.saturating_sub(nl - 1)).find(|&i| h[i..i + nl] == n[..nl])
}

#[test]
fn wcsstr_differential() {
    use super::wide::*;
    // Deterministic xorshift over a 3-letter alphabet: collision-heavy.
    let mut state = 0x9E3779B9u32;
    let mut rnd = move || {
        state ^= state << 13;
        state ^= state >> 17;
        state ^= state << 5;
        state
    };
    for round in 0..4000 {
        let hl = (rnd() % 60) as usize;
        let nl = 1 + (rnd() % 8) as usize;
        let mut h: Vec<u32> = (0..hl).map(|_| 0x61 + rnd() % 3).collect();
        h.push(0);
        let mut n: Vec<u32> = (0..nl).map(|_| 0x61 + rnd() % 3).collect();
        n.push(0);
        // SAFETY: 0-terminated vecs.
        let got = unsafe { wcsstr(h.as_ptr(), n.as_ptr()) };
        assert_eq!(got, naive_wcsstr(&h, &n), "round {round} h={h:?} n={n:?}");
    }
    // Adversarial periodic case (two-way's worst inputs) + wide chars.
    let h: Vec<u32> = core::iter::repeat_n([0x61, 0x61, 0x62], 300)
        .flatten()
        .chain([0x61, 0x61, 0x61, 0])
        .collect();
    let n: Vec<u32> = core::iter::repeat_n([0x61, 0x61, 0x62], 5)
        .flatten()
        .chain([0x61, 0x61, 0x61, 0])
        .collect();
    // SAFETY: 0-terminated vecs.
    let got = unsafe { super::wide::wcsstr(h.as_ptr(), n.as_ptr()) };
    assert_eq!(got, naive_wcsstr(&h, &n));
    let uni = w("abc\u{4e2d}\u{6587}xyz\u{1F600}!");
    let needle = w("\u{6587}xyz");
    // SAFETY: 0-terminated vecs.
    let got = unsafe { super::wide::wcsstr(uni.as_ptr(), needle.as_ptr()) };
    assert_eq!(got, Some(4));
}
