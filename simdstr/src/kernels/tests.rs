#![allow(clippy::manual_c_str_literals)]
//! Property tests: kernels vs naive references, lengths 0..=160 at every
//! alignment inside a padded buffer. The SAME tests run per tier/target
//! (qemu-user runners in .cargo/config.toml) -- one behavior definition.
use super::*;
use crate::lanes::swar::Swar;

const PAD: usize = 32;
const MAX: usize = 160;

fn pattern(buf: &mut [u8], seed: u8) {
    for (i, b) in buf.iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(31).wrapping_add(seed);
    }
}

#[test]
fn memcpy_matches_reference() {
    let mut src = [0u8; PAD + MAX + PAD];
    let mut dst = [0u8; PAD + MAX + PAD];
    pattern(&mut src, 7);
    for off in 0..8 {
        for n in 0..=MAX {
            dst.fill(0xAA);
            // SAFETY: disjoint buffers, n within bounds.
            unsafe {
                memcpy::memcpy::<Swar>(dst.as_mut_ptr().add(PAD + off), src.as_ptr().add(PAD), n)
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

#[test]
fn memset_matches_reference() {
    let mut dst = [0u8; PAD + MAX + PAD];
    for off in 0..8 {
        for n in 0..=MAX {
            dst.fill(0xAA);
            // SAFETY: n within bounds.
            unsafe { memset::memset::<Swar>(dst.as_mut_ptr().add(PAD + off), 0x5C, n) };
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

#[test]
fn memcmp_matches_reference() {
    let mut a = [0u8; PAD + MAX];
    let mut b = [0u8; PAD + MAX];
    pattern(&mut a, 3);
    b.copy_from_slice(&a);
    for n in 0..=MAX {
        // SAFETY: n within bounds.
        let r = unsafe { memcmp::memcmp::<Swar>(a.as_ptr(), b.as_ptr(), n) };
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
        let r = unsafe { memcmp::memcmp::<Swar>(a.as_ptr(), b.as_ptr(), MAX) };
        let expect = a[..MAX].cmp(&b[..MAX]);
        assert_eq!(r.signum(), expect as i32, "pos={pos}");
        b[pos] = orig;
    }
}

#[test]
fn strlen_matches_reference() {
    let mut buf = [1u8; PAD + MAX + PAD];
    for off in 0..8 {
        for n in 0..=MAX {
            buf.fill(1);
            buf[PAD + off + n] = 0;
            // SAFETY: NUL-terminated within the buffer.
            let r = unsafe { strlen::strlen::<Swar>(buf.as_ptr().add(PAD + off)) };
            assert_eq!(r, n, "n={n} off={off}");
        }
    }
}

#[test]
fn memchr_matches_reference() {
    let mut buf = [0u8; PAD + MAX + PAD];
    pattern(&mut buf, 11);
    for off in 0..8 {
        for n in 0..=MAX {
            let hay = &buf[PAD + off..PAD + off + n];
            for c in [0u8, 0x5C, 0xFF, hay.first().copied().unwrap_or(1)] {
                // SAFETY: n within bounds.
                let r = unsafe { memchr::memchr::<Swar>(hay.as_ptr(), c, n) };
                let expect = hay.iter().position(|&b| b == c);
                assert_eq!(r, expect, "n={n} off={off} c={c}");
            }
        }
    }
    // Needle present just PAST n must not be reported.
    buf.fill(1);
    buf[PAD + 10] = 9;
    // SAFETY: in bounds.
    let r = unsafe { memchr::memchr::<Swar>(buf.as_ptr().add(PAD), 9, 10) };
    assert_eq!(r, None);
}

#[test]
fn strcmp_strcpy() {
    use super::strcmp::{strcmp, strcpy};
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
    ];
    for (a, b) in cases {
        let mut ba = [0u8; 64];
        let mut bb = [0u8; 64];
        ba[..a.len()].copy_from_slice(a);
        bb[..b.len()].copy_from_slice(b);
        // SAFETY: NUL-terminated (trailing zeros).
        let r = unsafe { strcmp::<crate::lanes::swar::Swar>(ba.as_ptr(), bb.as_ptr()) };
        assert_eq!(r.signum(), a.cmp(b) as i32, "{a:?} vs {b:?}");
        // misaligned variant: one side shifted by a byte
        let mut off = [0u8; 66];
        off[1..=a.len()].copy_from_slice(a);
        // SAFETY: NUL-terminated (trailing zeros).
        let r2 = unsafe { strcmp::<crate::lanes::swar::Swar>(off[1..].as_ptr(), bb.as_ptr()) };
        assert_eq!(r2.signum(), a.cmp(b) as i32, "misaligned {a:?} vs {b:?}");
    }
    let src = b"copy me exactly, please\0";
    let mut dst = [0xaau8; 64];
    // SAFETY: dst is large enough; no overlap.
    unsafe { strcpy::<crate::lanes::swar::Swar>(dst.as_mut_ptr(), src.as_ptr()) };
    assert_eq!(&dst[..24], src);
}

type Sw = crate::lanes::swar::Swar;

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

#[test]
fn strchr_family_differential() {
    use super::strchr::{memrchr, strchrnul, strrchr};
    let mut rng = Rng(0x5eed);
    let mut buf = [0u8; 97];
    for round in 0..2000 {
        let len = (rng.next() % 90) as usize;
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
            assert_eq!(strchrnul::<Sw>(buf.as_ptr(), c), want, "round {round}");
            let wantr = prefix.iter().rposition(|&b| b == c);
            assert_eq!(strrchr::<Sw>(buf.as_ptr(), c), wantr, "round {round}");
            assert_eq!(strrchr::<Sw>(buf.as_ptr(), 0), Some(nul));
            let wantm = s.iter().rposition(|&b| b == c);
            assert_eq!(memrchr::<Sw>(buf.as_ptr(), c, len), wantm, "round {round}");
        }
    }
}

#[test]
fn strspn_family() {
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
                strcspn::<Sw>(s.as_ptr(), set.as_ptr()),
                want_cspn,
                "{s:?} {set:?}"
            );
        }
    }
}

#[test]
fn memmove_overlaps() {
    use super::memmove::memmove;
    let mut rng = Rng(0xfeed);
    for _ in 0..4000 {
        let mut a = [0u8; 160];
        for b in a.iter_mut() {
            *b = rng.next() as u8;
        }
        let mut want = a;
        let n = (rng.next() % 64) as usize;
        let s = (rng.next() % 64) as usize;
        let d = (rng.next() % 64) as usize;
        want.copy_within(s..s + n, d);
        // SAFETY: ranges within the buffer.
        unsafe { memmove::<Sw>(a.as_mut_ptr().add(d), a.as_ptr().add(s), n) };
        assert_eq!(a, want, "n={n} s={s} d={d}");
    }
}

#[test]
fn twoway_differential() {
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
                memmem::<Sw>(hay.as_ptr(), hn, nee.as_ptr(), nn),
                want,
                "round {round}"
            );
            assert_eq!(
                strstr::<Sw>(hay.as_ptr(), nee.as_ptr()),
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
        assert_eq!(strstr::<Sw>(h.as_ptr(), n.as_ptr()), None);
        h[4000] = b'b';
        assert_eq!(strstr::<Sw>(h.as_ptr(), n.as_ptr()), Some(4000 - 63));
    }
}

#[test]
fn strncmp_casecmp_copy() {
    use super::strcmp::{strcasecmp, strncasecmp, strncmp};
    use super::strcpy::{stpcpy, stpncpy, strncat};
    // SAFETY: all buffers NUL-terminated / sized per contract.
    unsafe {
        assert_eq!(strncmp(b"abc\0".as_ptr(), b"abd\0".as_ptr(), 2), 0);
        assert!(strncmp(b"abc\0".as_ptr(), b"abd\0".as_ptr(), 3) < 0);
        assert_eq!(strncmp(b"abc\0".as_ptr(), b"abc\0".as_ptr(), 99), 0);
        assert_eq!(strcasecmp(b"HeLLo\0".as_ptr(), b"hello\0".as_ptr()), 0);
        assert!(strcasecmp(b"Hella\0".as_ptr(), b"hello\0".as_ptr()) < 0);
        assert_eq!(
            strncasecmp(b"HeLLo!\0".as_ptr(), b"hellx!\0".as_ptr(), 4),
            0
        );

        let mut d = [0xaau8; 32];
        let end = stpcpy::<Sw>(d.as_mut_ptr(), b"hi there\0".as_ptr());
        assert_eq!(end, 8);
        assert_eq!(&d[..9], b"hi there\0");

        let mut d2 = [0xaau8; 8];
        let e2 = stpncpy::<Sw>(d2.as_mut_ptr(), b"ab\0".as_ptr(), 8);
        assert_eq!(e2, 2);
        assert_eq!(&d2, b"ab\0\0\0\0\0\0");
        let mut d3 = [0xaau8; 8];
        let e3 = stpncpy::<Sw>(d3.as_mut_ptr(), b"abcdefgh!\0".as_ptr(), 4);
        assert_eq!(e3, 4);
        assert_eq!(&d3[..4], b"abcd");
        assert_eq!(d3[4], 0xaa, "stpncpy writes exactly n bytes");

        let mut d4 = [0u8; 16];
        d4[..3].copy_from_slice(b"ab\0");
        strncat::<Sw>(d4.as_mut_ptr(), b"cdef\0".as_ptr(), 3);
        assert_eq!(&d4[..6], b"abcde\0");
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
