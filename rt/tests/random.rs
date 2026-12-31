//! rt::random tests, hosted: the host libc owns the main thread (its
//! calls take the syscall path), rt-spawned threads carry OUR TCB and
//! exercise the per-thread ChaCha20 buffer and, on Linux 6.11+, the
//! vDSO getrandom opaque-state path — on every arch of the qemu matrix
//! (where the vDSO is absent and the fallback must carry the tests).
//!
//! Statistical checks are SMOKE bounds (no cryptographic claim): they
//! catch a stuck, zeroed or heavily biased stream, nothing subtler.

use steelc_rt::{fork, random, spawn};

/// Draw `N` bytes from an rt thread (per-thread fast path) in small
/// reads, so the ChaCha buffer and its refills are what is sampled.
fn sample_fast_path(buf: &mut [u8]) {
    fn worker(arg: usize) -> usize {
        // SAFETY: arg is the (ptr, len) the spawner leaked for us.
        let (p, n) = unsafe { *(arg as *const (*mut u8, usize)) };
        // SAFETY: exclusive static buffer handed to this thread.
        let buf = unsafe { core::slice::from_raw_parts_mut(p, n) };
        for chunk in buf.chunks_mut(48) {
            random::fast_random_bytes(chunk);
        }
        0
    }
    let desc = Box::leak(Box::new((buf.as_mut_ptr(), buf.len())));
    let t = spawn(worker, desc as *const _ as usize, false).expect("spawn");
    t.join();
}

#[test]
fn monobit_and_chi_square_smoke() {
    const N: usize = 1 << 20;
    let mut buf = vec![0u8; N];
    sample_fast_path(&mut buf);

    // Monobit: ones over 8N bits, expect N*4 with sigma = sqrt(8N)/2.
    let ones: u64 = buf.iter().map(|b| b.count_ones() as u64).sum();
    let expect = (N as u64) * 4;
    let dev = ones.abs_diff(expect);
    assert!(dev < 30_000, "monobit: {ones} vs {expect} (dev {dev})");

    // Chi-square over byte values: df = 255, mean 255, sigma ~ 22.6.
    let mut hist = [0u64; 256];
    for &b in buf.iter() {
        hist[b as usize] += 1;
    }
    let exp = (N / 256) as f64;
    let chi2: f64 = hist.iter().map(|&h| (h as f64 - exp).powi(2) / exp).sum();
    assert!((100.0..450.0).contains(&chi2), "chi-square {chi2}");

    // And the bulk/kernel path (getentropy engine) is not stuck either.
    let mut a = [0u8; 256];
    let mut b = [0u8; 256];
    random::getrandom_fill(&mut a);
    random::getrandom_fill(&mut b);
    assert_ne!(a, b);
    assert_ne!(a, [0u8; 256]);
}

#[test]
fn uniform_is_unbiased_over_small_range() {
    // 1M draws over [0,10): each bucket expects 100_000, sigma = 300;
    // +-1500 is 5 sigma (false-failure odds ~ 1 in 10^6 per bucket).
    use core::sync::atomic::{AtomicU32, Ordering};
    static BUCKETS: [AtomicU32; 10] = [const { AtomicU32::new(0) }; 10];
    fn worker(_: usize) -> usize {
        for _ in 0..1_000_000 {
            let v = random::uniform_u32(10);
            assert!(v < 10);
            BUCKETS[v as usize].fetch_add(1, Ordering::Relaxed);
        }
        0
    }
    spawn(worker, 0, false).expect("spawn").join();
    for (i, c) in BUCKETS.iter().enumerate() {
        let c = c.load(Ordering::Relaxed);
        assert!(
            (98_500..=101_500).contains(&c),
            "bucket {i} count {c} out of 5-sigma band"
        );
    }
}

#[test]
fn streams_differ_per_thread() {
    fn worker(arg: usize) -> usize {
        // SAFETY: the spawner leaked a [u8; 32] for this thread.
        let row = unsafe { &mut *(arg as *mut [u8; 32]) };
        random::fast_random_bytes(row);
        0
    }
    let rows: [&'static mut [u8; 32]; 2] = [
        Box::leak(Box::new([0u8; 32])),
        Box::leak(Box::new([0u8; 32])),
    ];
    let args: Vec<usize> = rows.iter().map(|r| *r as *const _ as usize).collect();
    let t0 = spawn(worker, args[0], false).expect("spawn");
    let t1 = spawn(worker, args[1], false).expect("spawn");
    t0.join();
    t1.join();
    let out: [[u8; 32]; 2] = [*rows[0], *rows[1]];
    assert_ne!(out[0], out[1], "two threads produced the same 32 bytes");
    assert_ne!(out[0], [0u8; 32]);
    let mut main = [0u8; 32];
    random::fast_random_bytes(&mut main);
    assert_ne!(out[0], main);
    assert_ne!(out[1], main);
}

#[test]
fn fork_children_never_repeat_the_stream() {
    // Run on an rt thread so the pre-fork draws warm OUR per-thread
    // ChaCha buffer: a broken fork story would hand the child the
    // parent's remaining keystream. Two rounds, each compared against
    // the parent's post-fork draw and against the other child.
    fn worker(_: usize) -> usize {
        let mut warm = [0u8; 100];
        random::fast_random_bytes(&mut warm); // mid-buffer at fork time
        let mut childs = [[0u8; 32]; 2];
        for child in childs.iter_mut() {
            let (r, w) = steelc_sys::pipe2(0).expect("pipe2");
            let pid = fork();
            assert!(pid >= 0, "fork failed: {pid}");
            if pid == 0 {
                let mut b = [0u8; 32];
                random::fast_random_bytes(&mut b);
                steelc_sys::write(w as isize, &b);
                steelc_sys::exit(0);
            }
            let mut got = 0;
            while got < 32 {
                let r2 = steelc_sys::read(r as isize, &mut child[got..]);
                assert!(r2 > 0, "pipe read: {r2}");
                got += r2 as usize;
            }
            steelc_sys::close(r as isize);
            steelc_sys::close(w as isize);
            let mut status = 0;
            assert_eq!(steelc_sys::wait4(pid, &mut status, 0), pid);
            assert_eq!(status & 0x7f, 0, "child crashed: {status:#x}");
        }
        let mut parent = [0u8; 32];
        random::fast_random_bytes(&mut parent);
        assert_ne!(childs[0], childs[1], "two fork children repeated");
        assert_ne!(childs[0], parent, "child repeated the parent");
        assert_ne!(childs[1], parent, "child repeated the parent");
        assert_ne!(childs[0], [0u8; 32]);
        0
    }
    spawn(worker, 0, false).expect("spawn").join();
}

#[test]
fn getrandom_semantics_and_vdso_detection() {
    // Detection is consistent: no vDSO in auxv means no fast path
    // (qemu-user); with one it depends on the kernel (6.11+).
    if steelc_rt::auxv::get().vdso == 0 {
        assert!(!random::has_vdso_getrandom());
    }
    eprintln!("vdso getrandom active: {}", random::has_vdso_getrandom());

    // Exact-length fills, syscall-compatible return.
    for n in [1usize, 4, 32, 256, 4096] {
        let mut v = vec![0u8; n];
        let r = random::getrandom(&mut v, 0);
        assert!(r > 0 && r as usize <= n, "getrandom({n}) -> {r}");
    }
    // Any nonzero flags bypass the vDSO and hit the real syscall:
    // GRND_NONBLOCK passes through, an undefined flag is EINVAL.
    let mut v = [0u8; 8];
    assert!(random::getrandom(&mut v, 1) > 0, "GRND_NONBLOCK");
    assert_eq!(random::getrandom(&mut v, 0x4000), -22, "bogus flag");
    // Zero-length request is 0, not an error.
    assert_eq!(random::getrandom(&mut [], 0), 0);
}
