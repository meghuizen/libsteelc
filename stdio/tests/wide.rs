//! Wide stdio: one printf core behind byte and wide sinks (the
//! WideSink mirror of ByteSrc), and the wchar<->multibyte FILE edge.

use steelc_stdio::fmt::{format, Args, Sink};
use steelc_stdio::wide::{self, FileWideSink, WideBufSink, WEOF};
use steelc_stdio::{File, FULL};
use steelc_sys as sys;

/// Scripted argument source (same model as tests/fmt.rs).
enum V {
    I(u64),
    F(f64),
    P(usize),
}
struct Script<'a>(&'a [V], usize);
impl Args for Script<'_> {
    fn int(&mut self) -> u64 {
        let v = match self.0[self.1] {
            V::I(x) => x,
            _ => panic!("script"),
        };
        self.1 += 1;
        v
    }
    fn float(&mut self) -> f64 {
        let v = match self.0[self.1] {
            V::F(x) => x,
            _ => panic!("script"),
        };
        self.1 += 1;
        v
    }
    fn ptr(&mut self) -> usize {
        let v = match self.0[self.1] {
            V::P(x) => x,
            _ => panic!("script"),
        };
        self.1 += 1;
        v
    }
}

struct ByteOut(Vec<u8>);
impl Sink for ByteOut {
    fn put(&mut self, s: &[u8]) -> bool {
        self.0.extend_from_slice(s);
        true
    }
}

fn wide(s: &str) -> Vec<u32> {
    let mut v: Vec<u32> = s.chars().map(|c| c as u32).collect();
    v.push(0);
    v
}

/// Byte formatting and wide formatting of the same directive agree:
/// the wide output is exactly the byte output after mbstowcs (UTF-8).
#[test]
fn wide_equals_byte_after_decode() {
    let ws = wide("wijde str\u{e9}am \u{1f600}");
    let bs = b"byte str\xc3\xa9am\0";
    let cases: &[(&str, Vec<V>)] = &[
        (
            "x=%d y=%08.3f z=%#x [%s] <%ls> %%",
            vec![
                V::I(-42i64 as u64),
                V::F(2.71875), // exact in binary; not a math constant
                V::I(0xbeef),
                V::P(bs.as_ptr() as usize),
                V::P(ws.as_ptr() as usize),
            ],
        ),
        (
            "%c%lc%lc",
            vec![V::I(b'a' as u64), V::I(0xe9), V::I(0x1f600)],
        ),
        ("[%12.6s]", vec![V::P(bs.as_ptr() as usize)]),
        ("%e %g %a", vec![V::F(6.02e23), V::F(0.000123), V::F(1.5)]),
    ];
    for (fmt, args) in cases {
        let mut by = ByteOut(Vec::new());
        let n_by = format(fmt.as_bytes(), &mut Script(args, 0), &mut by, true).unwrap();
        assert_eq!(n_by, by.0.len());

        let mut buf = vec![0u32; 512];
        let mut sink = WideBufSink::new(buf.as_mut_ptr(), buf.len(), true);
        let n_w = format(fmt.as_bytes(), &mut Script(args, 0), &mut sink, true).unwrap();
        let got = &buf[..sink.len()];
        assert_eq!(n_w, sink.len(), "{fmt}");

        let expect: Vec<u32> = core::str::from_utf8(&by.0)
            .unwrap()
            .chars()
            .map(|c| c as u32)
            .collect();
        assert_eq!(got, expect, "{fmt}");
    }
}

/// Width/precision units differ by sink, musl-exactly: bytes for the
/// byte printf, characters for the wide one.
#[test]
fn width_units_per_sink() {
    let ws = wide("\u{e9}\u{e9}"); // 2 chars, 4 UTF-8 bytes
    let args = [V::P(ws.as_ptr() as usize)];

    // Byte sink: %6ls pads on bytes (4 bytes -> 2 spaces).
    let mut by = ByteOut(Vec::new());
    format(b"[%6ls]", &mut Script(&args, 0), &mut by, true).unwrap();
    assert_eq!(by.0, "[  \u{e9}\u{e9}]".as_bytes());
    // Byte precision never splits a character: %.3ls fits only one
    // 2-byte char.
    let mut by = ByteOut(Vec::new());
    format(b"[%.3ls]", &mut Script(&args, 0), &mut by, true).unwrap();
    assert_eq!(by.0, "[\u{e9}]".as_bytes());

    // Wide sink: %6ls pads on characters (2 chars -> 4 spaces).
    let mut buf = vec![0u32; 64];
    let mut sink = WideBufSink::new(buf.as_mut_ptr(), buf.len(), true);
    let n = format(b"[%6ls]", &mut Script(&args, 0), &mut sink, true).unwrap();
    assert_eq!(n, 8);
    assert_eq!(&buf[..sink.len()], wide("[    \u{e9}\u{e9}]")[..8].as_ref());

    // Wide sink %s: precision counts characters of the multibyte arg.
    let mb = "\u{e9}\u{e9}\u{e9}\0";
    let args = [V::P(mb.as_ptr() as usize)];
    let mut sink = WideBufSink::new(buf.as_mut_ptr(), buf.len(), true);
    format(b"[%.2s]", &mut Script(&args, 0), &mut sink, true).unwrap();
    assert_eq!(&buf[..sink.len()], wide("[\u{e9}\u{e9}]")[..4].as_ref());
}

/// swprintf-style overflow: output that does not fit fails (-1 in C).
#[test]
fn wide_buf_overflow_fails() {
    let mut buf = vec![0u32; 4]; // room for 3 chars + NUL
    let mut sink = WideBufSink::new(buf.as_mut_ptr(), buf.len(), true);
    assert!(format(b"abc", &mut Script(&[], 0), &mut sink, true).is_some());
    let mut sink = WideBufSink::new(buf.as_mut_ptr(), buf.len(), true);
    assert!(format(b"abcd", &mut Script(&[], 0), &mut sink, true).is_none());
}

/// Invalid wide chars in %ls are EILSEQ (format fails), musl behavior.
#[test]
fn invalid_wchar_fails() {
    let bad: [u32; 2] = [0xd800, 0]; // lone surrogate
    let args = [V::P(bad.as_ptr() as usize)];
    let mut by = ByteOut(Vec::new());
    assert!(format(b"%ls", &mut Script(&args, 0), &mut by, true).is_none());
}

fn pipe_files() -> (*mut File, *mut File) {
    let (r, w) = sys::pipe2(0).expect("pipe2");
    (File::open(r, FULL), File::open(w, FULL))
}

/// FILE edge: fputwc/fputws encode into the byte stream; fgetwc/fgetws
/// decode back; ungetwc round-trips a multibyte char; orientation pins.
#[test]
fn file_wide_roundtrip() {
    let (rf, wf) = pipe_files();
    // SAFETY: fresh open files.
    let (rf_m, wf_m) = unsafe { (&mut *rf, &mut *wf) };

    assert_eq!(wf_m.fwide(0, true), 0);
    let (c, _) = wide::fputwc(wf_m, 0x1f600, true);
    assert_eq!(c, 0x1f600);
    assert_eq!(wf_m.fwide(-1, true), 1, "orientation already wide");
    let ws = wide("h\u{e9}!\n");
    // SAFETY: NUL-terminated.
    assert_eq!(unsafe { wide::fputws(wf_m, ws.as_ptr(), true) }, 0);
    assert_eq!(wf_m.flush(), 0);

    let (c, _) = wide::fgetwc(rf_m, true);
    assert_eq!(c, 0x1f600);
    // Push it back as its 4 UTF-8 bytes and read it again.
    assert_eq!(wide::ungetwc(rf_m, c, true), 0x1f600);
    let (again, _) = wide::fgetwc(rf_m, true);
    assert_eq!(again, 0x1f600);

    let mut line = [0u32; 16];
    // SAFETY: room for 16 wide chars.
    assert!(unsafe { wide::fgetws(rf_m, line.as_mut_ptr(), 16, true) });
    assert_eq!(&line[..5], &wide("h\u{e9}!\n")[..5]);

    // SAFETY: open files, no other users.
    unsafe {
        File::close(rf);
        File::close(wf);
    }
}

/// vfwprintf's sink: the formatter writes through a wide FILE, the
/// byte stream carries the UTF-8, and the return count is wide chars.
#[test]
fn file_wide_sink_formats() {
    let (rf, wf) = pipe_files();
    // SAFETY: fresh open files.
    let (rf_m, wf_m) = unsafe { (&mut *rf, &mut *wf) };

    let utf8 = wf_m.wide_pin(true);
    let ws = wide("w\u{e9}");
    let args = [V::I(7), V::P(ws.as_ptr() as usize)];
    let n = format(
        b"n=%d <%ls>\n",
        &mut Script(&args, 0),
        &mut FileWideSink { f: wf_m, utf8 },
        utf8,
    )
    .unwrap();
    assert_eq!(n, 9, "wide char count, not bytes");
    assert_eq!(wf_m.flush(), 0);

    let mut got = [0u8; 16];
    let k = rf_m.read(&mut got);
    assert_eq!(&got[..k], "n=7 <w\u{e9}>\n".as_bytes());

    // SAFETY: open files, no other users.
    unsafe {
        File::close(rf);
        File::close(wf);
    }
}

/// A byte-locale (C) wide stream rejects non-ASCII wchars (EILSEQ) but
/// round-trips musl's U+DF80 code units.
#[test]
fn c_locale_wide_stream() {
    let (rf, wf) = pipe_files();
    // SAFETY: fresh open files.
    let (rf_m, wf_m) = unsafe { (&mut *rf, &mut *wf) };

    // Pin the C locale at orientation time.
    assert_eq!(wf_m.fwide(1, false), 1);
    let (c, ilseq) = wide::fputwc(wf_m, 0x20ac, false);
    assert_eq!((c, ilseq), (WEOF, true));
    assert!(wf_m.error());
    wf_m.clearerr();
    let (c, _) = wide::fputwc(wf_m, 0xdfff, false); // code unit for 0xff
    assert_eq!(c, 0xdfff);
    assert_eq!(wf_m.flush(), 0);

    assert_eq!(rf_m.fwide(1, false), 1);
    let (c, _) = wide::fgetwc(rf_m, false);
    assert_eq!(c, 0xdfff);

    // SAFETY: open files, no other users.
    unsafe {
        File::close(rf);
        File::close(wf);
    }
}
