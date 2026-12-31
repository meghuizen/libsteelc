//! Thread-churn stress: reproduces (and now guards against) the
//! detached-exit CHILD_CLEARTID mapping-reuse race. Run explicitly:
//! `cargo test -p steelc-rt --test stress -- --ignored`.

use std::sync::atomic::{AtomicBool, Ordering};
use steelc_rt::thread;

fn tiny(arg: usize) -> usize {
    arg + 1
}

#[test]
#[ignore = "stress: minutes of churn; run explicitly"]
fn thread_churn_no_corruption() {
    static STOP: AtomicBool = AtomicBool::new(false);
    let joiner = std::thread::spawn(|| {
        let mut n = 0usize;
        while !STOP.load(Ordering::Relaxed) {
            let t = thread::spawn(tiny, n, false).expect("spawn");
            assert_eq!(t.join(), n + 1, "joiner got a foreign retval");
            n += 1;
        }
        n
    });
    let detacher = std::thread::spawn(|| {
        let mut n = 0usize;
        while !STOP.load(Ordering::Relaxed) {
            let _ = thread::spawn(tiny, n, true).expect("spawn detached");
            n += 1;
        }
        n
    });
    let churner = std::thread::spawn(|| {
        let mut n = 0usize;
        while !STOP.load(Ordering::Relaxed) {
            let t = thread::spawn(tiny, 1000 + n, false).expect("spawn");
            assert_eq!(t.join(), 1001 + n);
            n += 1;
        }
        n
    });
    std::thread::sleep(std::time::Duration::from_secs(8));
    STOP.store(true, Ordering::Relaxed);
    let a = joiner.join().unwrap();
    let b = detacher.join().unwrap();
    let c = churner.join().unwrap();
    assert!(a > 100 && b > 100 && c > 100, "made progress: {a} {b} {c}");
}
