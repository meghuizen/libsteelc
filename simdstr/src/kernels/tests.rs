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
