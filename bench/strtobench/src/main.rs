//! strtod wall-time benchmark: ns per parse over representative input
//! classes, ours vs Rust std's parser (also correctly rounded) as the
//! reference point. Run release via `cargo xtask bench --strto`.

use std::hint::black_box;
use std::time::Instant;

fn bench(name: &str, inputs: &[String]) {
    const ROUNDS: usize = 2000;
    // Warmup + ours.
    let mut sink = 0u64;
    for s in inputs {
        sink ^= steelc_stdio::strto::strtod(s.as_bytes()).value.to_bits();
    }
    let t = Instant::now();
    for _ in 0..ROUNDS {
        for s in inputs {
            sink ^= black_box(steelc_stdio::strto::strtod(black_box(s.as_bytes())))
                .value
                .to_bits();
        }
    }
    let ours = t.elapsed().as_nanos() as f64 / (ROUNDS * inputs.len()) as f64;
    let t = Instant::now();
    for _ in 0..ROUNDS {
        for s in inputs {
            sink ^= black_box(black_box(s).parse::<f64>().unwrap()).to_bits();
        }
    }
    let std = t.elapsed().as_nanos() as f64 / (ROUNDS * inputs.len()) as f64;
    println!("{name:<28} ours {ours:7.1} ns/op   rust-std {std:7.1} ns/op   (check {sink:x})");
}

fn main() {
    let mut x = 0x1234_5678_9abc_def0u64;
    let mut rng = move || {
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        x
    };
    let short: Vec<String> = (0..512)
        .map(|_| format!("{}.{}", rng() % 1000, rng() % 100))
        .collect();
    let full17: Vec<String> = (0..512)
        .map(|_| {
            format!(
                "{:.17e}",
                f64::from_bits(rng() >> 2 | 0x3ff0_0000_0000_0000)
            )
        })
        .collect();
    let expy: Vec<String> = (0..512)
        .map(|_| format!("{}e{}", rng() % 1_000_000_000, (rng() % 600) as i64 - 300))
        .collect();
    let long: Vec<String> = (0..512)
        .map(|_| format!("{}{}e-{}", rng(), rng(), rng() % 300))
        .collect();
    bench("short (3-5 digits)", &short);
    bench("17 sig digits", &full17);
    bench("9 digits, e-300..e300", &expy);
    bench("~39 digits (truncation)", &long);
}
