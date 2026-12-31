// Raw C-string literals on purpose: these feed *const u8 kernel APIs.
#![allow(clippy::manual_c_str_literals)]
//! Per-lane kernel bench: the same generic kernels instantiated with the
//! SWAR (portable default), SSE2 and AVX2 lanes, so the portable tier's
//! standalone performance and the SIMD delta on top are visible apart.
//! `cargo run -p steelc-simdstr --release --example lanebench`

use std::hint::black_box;
use std::time::Instant;
use steelc_simdstr::{kernels, Lanes};

const N: usize = 4096;

fn bench(iters: u64, mut f: impl FnMut()) -> f64 {
    // Warmup + min of 3 rounds, like tests/bench/libcbench.c.
    for _ in 0..iters / 10 {
        f();
    }
    let mut best = f64::MAX;
    for _ in 0..3 {
        let t = Instant::now();
        for _ in 0..iters {
            f();
        }
        best = best.min(t.elapsed().as_nanos() as f64 / iters as f64);
    }
    best
}

struct Bufs {
    a: Vec<u8>,
    b: Vec<u8>,
    w: Vec<u32>,
}

fn run_lane<L: Lanes>(name: &str, bufs: &mut Bufs) {
    let s = bufs.a.as_ptr();
    let d = bufs.b.as_mut_ptr();
    let w = bufs.w.as_ptr();
    // SAFETY: buffers sized/terminated in main; kernel contracts hold.
    unsafe {
        let rows: Vec<(&str, f64)> = vec![
            (
                "strlen",
                bench(2_000_000, || {
                    black_box(kernels::strlen::strlen::<L>(black_box(s)));
                }),
            ),
            (
                "memchr",
                bench(2_000_000, || {
                    black_box(kernels::memchr::memchr::<L>(black_box(s), b'!', N));
                }),
            ),
            (
                "memcpy",
                bench(2_000_000, || {
                    kernels::memcpy::memcpy::<L>(black_box(d), black_box(s), N);
                }),
            ),
            (
                "memcmp",
                bench(2_000_000, || {
                    black_box(kernels::memcmp::memcmp::<L>(black_box(s), black_box(d), N));
                }),
            ),
            (
                "strchrnul",
                bench(2_000_000, || {
                    black_box(kernels::strchr::strchrnul::<L>(black_box(s), b'!'));
                }),
            ),
            (
                "strrchr",
                bench(1_000_000, || {
                    black_box(kernels::strchr::strrchr::<L>(black_box(s), b'!'));
                }),
            ),
            (
                "strcspn",
                bench(1_000_000, || {
                    black_box(kernels::strspn::strcspn::<L>(
                        black_box(s),
                        b"!?\0".as_ptr(),
                    ));
                }),
            ),
            (
                "strcspn8",
                bench(200_000, || {
                    black_box(kernels::strspn::strcspn::<L>(
                        black_box(s),
                        b"!?#$%&*+\0".as_ptr(),
                    ));
                }),
            ),
            // Needle planted at the end, like tests/bench/libcbench.c's
            // strstr case (the adversarial periodic shapes are covered by
            // the linearity tests, not timed here).
            (
                "strstr",
                bench(500_000, || {
                    black_box(kernels::twoway::strstr::<L>(
                        black_box(s),
                        b"xy!\0".as_ptr(),
                    ));
                }),
            ),
            (
                "wcslen",
                bench(1_000_000, || {
                    black_box(kernels::wide::wcslen(black_box(w)));
                }),
            ),
        ];
        print!("{name:8}");
        for (_, v) in &rows {
            print!(" {v:9.2}");
        }
        println!();
    }
}

fn main() {
    let mut a = vec![b'a'; N + 1];
    a[N - 3] = b'x';
    a[N - 2] = b'y';
    a[N - 1] = b'!';
    a[N] = 0;
    let b = vec![0u8; N + 1];
    let mut w = vec![b'a' as u32; N + 1];
    w[N] = 0;
    let mut bufs = Bufs { a, b, w };

    print!("{:8}", "lane");
    for h in [
        "strlen",
        "memchr",
        "memcpy",
        "memcmp",
        "strchrnul",
        "strrchr",
        "strcspn",
        "strcspn8",
        "strstr",
        "wcslen",
    ] {
        print!(" {h:>9}");
    }
    println!("   (ns/op, n={N})");

    run_lane::<steelc_simdstr::lanes::swar::Swar>("swar", &mut bufs);
    // SSE2 is in the x86_64 compile-time baseline, so its intrinsics
    // inline honestly here. The AVX2 tier only gets its target_feature
    // context through the dispatch entries (see dispatch.rs), so its
    // on-top delta is measured end-to-end via `cargo xtask bench`.
    #[cfg(target_arch = "x86_64")]
    run_lane::<steelc_simdstr::lanes::sse2::Sse2>("sse2", &mut bufs);
}
