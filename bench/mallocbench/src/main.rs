//! malloc benchmarks (requirement 4: faster than musl where musl is slow).
//!
//! Runs identical scenarios against steelc-alloc and the system libc
//! allocator — glibc on the host, real musl mallocng under the
//! qemu musl targets — reporting ns/op and, where perf_event_open works,
//! instructions/op. Instructions are the regression gate (deterministic up
//! to placement randomization; the budget carries 10% headroom):
//!
//!   cargo xtask bench            print the comparison
//!   cargo xtask bench --record   write bench/insn-baseline-<arch>.txt
//!   cargo xtask bench --check    fail when a scenario exceeds baseline+10%

use std::fmt::Write as _;
use std::time::Instant;

mod insn;

/// One allocator under test.
trait Allocator: Sync {
    /// Allocate `n` bytes.
    fn alloc(&self, n: usize) -> *mut u8;
    /// Free `p`.
    fn free(&self, p: *mut u8);
    /// Reallocate `p` to `n` bytes.
    fn realloc(&self, p: *mut u8, n: usize) -> *mut u8;
    /// Allocate `n` zeroed bytes.
    fn calloc(&self, n: usize) -> *mut u8;
}

struct Steelc;

impl Allocator for Steelc {
    fn alloc(&self, n: usize) -> *mut u8 {
        steelc_alloc::malloc(n)
    }
    fn free(&self, p: *mut u8) {
        steelc_alloc::free(p)
    }
    fn realloc(&self, p: *mut u8, n: usize) -> *mut u8 {
        steelc_alloc::realloc(p, n)
    }
    fn calloc(&self, n: usize) -> *mut u8 {
        steelc_alloc::calloc(1, n)
    }
}

struct System;

use core::ffi::c_void;

extern "C" {
    fn malloc(n: usize) -> *mut c_void;
    fn free(p: *mut c_void);
    fn realloc(p: *mut c_void, n: usize) -> *mut c_void;
    fn calloc(n: usize, size: usize) -> *mut c_void;
}

impl Allocator for System {
    fn alloc(&self, n: usize) -> *mut u8 {
        // SAFETY: plain libc malloc call.
        unsafe { malloc(n).cast() }
    }
    fn free(&self, p: *mut u8) {
        // SAFETY: `p` came from this allocator.
        unsafe { free(p.cast()) }
    }
    fn realloc(&self, p: *mut u8, n: usize) -> *mut u8 {
        // SAFETY: `p` came from this allocator.
        unsafe { realloc(p.cast(), n).cast() }
    }
    fn calloc(&self, n: usize) -> *mut u8 {
        // SAFETY: plain libc calloc call.
        unsafe { calloc(n, 1).cast() }
    }
}

fn xorshift(state: &mut u64) -> u64 {
    let mut x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    x
}

/// Working-set churn: random-size allocations through a bounded live set.
fn churn(a: &dyn Allocator, max_size: u64, iters: usize) -> u64 {
    let mut live: Vec<(*mut u8, usize)> = Vec::with_capacity(64);
    let mut rng = 0x5EEDu64;
    let mut ops = 0u64;
    for _ in 0..iters {
        if live.len() < 64 && xorshift(&mut rng) % 3 != 0 {
            let n = (xorshift(&mut rng) % max_size + 1) as usize;
            let p = std::hint::black_box(a.alloc(n));
            assert!(!p.is_null());
            // Touch first and last byte: a real workload reads its memory.
            // SAFETY: n bytes were just allocated.
            unsafe {
                p.write(1);
                p.add(n - 1).write(1);
            }
            live.push((p, n));
        } else if let Some((p, _)) = live.pop() {
            a.free(p);
        }
        ops += 1;
    }
    for (p, _) in live {
        a.free(p);
        ops += 1;
    }
    ops
}

/// Bulk build-up and teardown (allocation-heavy phases).
fn bulk(a: &dyn Allocator, rounds: usize) -> u64 {
    let mut rng = 0xB16u64;
    let mut ops = 0u64;
    let mut v: Vec<*mut u8> = Vec::with_capacity(10_000);
    for _ in 0..rounds {
        for _ in 0..10_000 {
            let n = (xorshift(&mut rng) % 2048 + 1) as usize;
            let p = std::hint::black_box(a.alloc(n));
            assert!(!p.is_null());
            // SAFETY: n >= 1.
            unsafe { p.write(1) };
            v.push(p);
        }
        for p in v.drain(..) {
            a.free(p);
        }
        ops += 20_000;
    }
    ops
}

/// realloc growth chains (string/vec building patterns).
fn grow(a: &dyn Allocator, rounds: usize) -> u64 {
    let mut ops = 0u64;
    for _ in 0..rounds {
        let mut p = std::hint::black_box(a.alloc(16));
        let mut n = 16usize;
        while n < 64 * 1024 {
            n *= 2;
            p = std::hint::black_box(a.realloc(p, n));
            assert!(!p.is_null());
            // SAFETY: n bytes live.
            unsafe { p.add(n - 1).write(1) };
            ops += 1;
        }
        a.free(p);
        ops += 2;
    }
    ops
}

/// calloc of a common small size.
fn zeroed(a: &dyn Allocator, iters: usize) -> u64 {
    for _ in 0..iters {
        let p = std::hint::black_box(a.calloc(256));
        assert!(!p.is_null());
        // SAFETY: 256 zeroed bytes live; read one back through black_box.
        assert_eq!(std::hint::black_box(unsafe { p.add(128).read() }), 0);
        a.free(p);
    }
    iters as u64 * 2
}

/// Cross-thread producer/consumer: every free is remote (wall time only —
/// instruction counts across threads are not comparable).
fn pingpong(a: &'static dyn Allocator, msgs: usize) -> u64 {
    struct SendPtr(*mut u8);
    // SAFETY: ownership of the allocation moves with the message.
    unsafe impl Send for SendPtr {}
    let (txw, rxw) = std::sync::mpsc::sync_channel::<SendPtr>(256);
    let consumer = std::thread::spawn(move || {
        for m in rxw {
            a.free(m.0);
        }
    });
    for i in 0..msgs {
        let p = std::hint::black_box(a.alloc(64 + (i & 63) * 16));
        assert!(!p.is_null());
        txw.send(SendPtr(p)).unwrap();
    }
    drop(txw);
    consumer.join().unwrap();
    msgs as u64 * 2
}

struct Row {
    name: &'static str,
    ours_ns: f64,
    ours_insn: Option<f64>,
    sys_ns: f64,
}

fn run_pair(name: &'static str, f: &dyn Fn(&'static dyn Allocator) -> u64) -> Row {
    static STEELC: Steelc = Steelc;
    static SYSTEM: System = System;
    // Warm-up both (page faults, lazy init).
    f(&STEELC);
    f(&SYSTEM);

    let counter = insn::Counter::open();
    let before = counter.as_ref().map(insn::Counter::read);
    let t0 = Instant::now();
    let ops = f(&STEELC);
    let ours_ns = t0.elapsed().as_nanos() as f64 / ops as f64;
    let ours_insn = counter
        .as_ref()
        .zip(before)
        .map(|(c, b)| (c.read() - b) as f64 / ops as f64);

    let t0 = Instant::now();
    let ops = f(&SYSTEM);
    let sys_ns = t0.elapsed().as_nanos() as f64 / ops as f64;

    Row {
        name,
        ours_ns,
        ours_insn,
        sys_ns,
    }
}

fn scenarios() -> Vec<Row> {
    vec![
        run_pair("churn-small-1k", &|a| churn(a, 1024, 1_000_000)),
        run_pair("churn-mixed-16k", &|a| churn(a, 16 * 1024, 400_000)),
        run_pair("bulk-10k", &|a| bulk(a, 30)),
        run_pair("realloc-grow", &|a| grow(a, 20_000)),
        run_pair("calloc-256", &|a| zeroed(a, 400_000)),
        run_pair("xthread-pingpong", &|a| pingpong(a, 200_000)),
    ]
}

fn baseline_path() -> String {
    format!("bench/insn-baseline-{}.txt", std::env::consts::ARCH)
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let record = args.iter().any(|a| a == "--record");
    let check = args.iter().any(|a| a == "--check");

    let rows = scenarios();

    println!(
        "{:<18} {:>10} {:>10} {:>8}   {:>12}",
        "scenario", "ours ns/op", "sys ns/op", "ratio", "ours insn/op"
    );
    let mut record_out = String::new();
    for r in &rows {
        let insn = r
            .ours_insn
            .map_or("n/a (qemu?)".into(), |i| format!("{i:.0}"));
        println!(
            "{:<18} {:>10.1} {:>10.1} {:>7.2}x   {:>12}",
            r.name,
            r.ours_ns,
            r.sys_ns,
            r.ours_ns / r.sys_ns,
            insn
        );
        if let Some(i) = r.ours_insn {
            let _ = writeln!(record_out, "{} {:.0}", r.name, i);
        }
    }
    println!("(ratio < 1.00x = steelc faster; system = glibc on host, musl on musl targets)");

    if record {
        std::fs::write(baseline_path(), record_out).expect("write baseline");
        println!("baseline written to {}", baseline_path());
        return;
    }
    if check {
        let Ok(base) = std::fs::read_to_string(baseline_path()) else {
            eprintln!("no baseline at {}; run --record first", baseline_path());
            std::process::exit(2);
        };
        let mut fail = false;
        for line in base.lines() {
            let mut it = line.split_whitespace();
            let (Some(name), Some(limit)) = (it.next(), it.next()) else {
                continue;
            };
            let limit: f64 = limit.parse().unwrap_or(f64::MAX);
            if let Some(cur) = rows
                .iter()
                .find(|r| r.name == name)
                .and_then(|r| r.ours_insn)
            {
                // 10% headroom over the recorded count (placement
                // randomization makes counts near- but not fully
                // deterministic).
                if cur > limit * 1.10 {
                    eprintln!("REGRESSION {name}: {cur:.0} insn/op > baseline {limit:.0} +10%");
                    fail = true;
                }
            }
        }
        if fail {
            std::process::exit(1);
        }
        println!("instruction budget: ok");
    }
}
