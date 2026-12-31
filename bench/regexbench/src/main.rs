//! regexec wall-time: ours vs host glibc (linked directly), ns per exec.
//! Run via `cargo xtask bench --regex` (release).

use std::hint::black_box;
use std::time::Instant;

// Host libc POSIX regex (glibc on the dev box).
#[repr(C)]
struct HostRegex([u8; 512]); // opaque, generously sized
#[repr(C)]
#[derive(Clone, Copy)]
struct HostMatch {
    rm_so: i32,
    rm_eo: i32,
}
extern "C" {
    fn regcomp(preg: *mut HostRegex, pattern: *const u8, cflags: i32) -> i32;
    fn regexec(
        preg: *const HostRegex,
        s: *const u8,
        nmatch: usize,
        pmatch: *mut HostMatch,
        eflags: i32,
    ) -> i32;
}

fn bench(name: &str, pat: &str, input: &str, rounds: usize) {
    let re = steelc_regex::Regex::compile(pat.as_bytes(), steelc_regex::REG_EXTENDED).unwrap();
    let mut out = vec![(-1i64, -1i64); re.nsub() + 1];
    let mut sink = 0i64;
    let t = Instant::now();
    for _ in 0..rounds {
        let hit = re.exec(black_box(input.as_bytes()), 0, &mut out).unwrap();
        sink ^= if hit { out[0].1 } else { -7 };
    }
    let ours = t.elapsed().as_nanos() as f64 / rounds as f64;

    let mut hre = HostRegex([0; 512]);
    let cpat = format!("{pat}\0");
    let cin = format!("{input}\0");
    // SAFETY: NUL-terminated strings,opaque struct oversized.
    let rc = unsafe { regcomp(&mut hre, cpat.as_ptr(), 1) };
    assert_eq!(rc, 0);
    let mut hm = [HostMatch {
        rm_so: -1,
        rm_eo: -1,
    }; 8];
    let t = Instant::now();
    for _ in 0..rounds {
        let r = unsafe { regexec(&hre, black_box(cin.as_ptr()), 8, hm.as_mut_ptr(), 0) };
        sink ^= if r == 0 { hm[0].rm_eo as i64 } else { -7 };
    }
    let host = t.elapsed().as_nanos() as f64 / rounds as f64;
    println!("{name:<30} ours {ours:>10.0} ns/op   glibc {host:>10.0} ns/op   (check {sink})");
}

fn main() {
    let big = "the quick brown fox jumps over the lazy dog. ".repeat(23_000); // ~1 MiB
    let late = format!("{}zebra", &big[..big.len() - 5]);
    bench("literal, 1MiB, match at end", "zebra", &late, 200);
    bench("class scan, 1MiB", "[a-z]+ing", &big, 50);
    bench("alternation, 1MiB", "zebra|yak|quokka", &late, 50);
    bench("captures, short", "(a+)(b+)c", "xxaaabbcyy", 200_000);
    bench("no match, 1MiB", "(foo)(bar)qux", &big, 50);
    // The ReDoS exploder: linear for us; glibc would take exponential
    // time, so it only runs on ours.
    let evil = format!("{}b", "a".repeat(100_000));
    let re = steelc_regex::Regex::compile(b"(a+)+$", 1).unwrap();
    let mut out = vec![(-1i64, -1i64); 2];
    let t = Instant::now();
    let hit = re.exec(evil.as_bytes(), 0, &mut out).unwrap();
    println!(
        "(a+)+$ on 100k a's + b          ours {:>10.0} ns total, match={hit} (glibc: effectively forever)",
        t.elapsed().as_nanos() as f64
    );
}
