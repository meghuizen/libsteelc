//! Stage-2 concurrency tests: cross-thread (cross-shard) frees through the
//! remote-free bitmaps and dirty lists, under real contention. The strict
//! shadow-map invariants stay with the single-threaded model tests; here
//! the assertions are content integrity, the zero invariant and survival.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::mpsc;
use std::thread;
use steelc_alloc::{free, malloc, malloc_usable_size, ZERO_MAX};

/// Producer/consumer: every block is allocated on one thread and freed on
/// another, so every free takes the remote path of some shard.
#[test]
fn cross_thread_free_roundtrip() {
    const PER_PRODUCER: usize = 20_000;
    const PRODUCERS: usize = 4;

    let mut senders = Vec::new();
    let mut handles = Vec::new();
    // One consumer per producer pair; channels carry (addr, size, fill).
    for _ in 0..2 {
        let (tx, rx) = mpsc::channel::<(usize, usize, u8)>();
        senders.push(tx);
        handles.push(thread::spawn(move || {
            for (addr, size, fill) in rx {
                let p = addr as *mut u8;
                let data = unsafe { std::slice::from_raw_parts(p, size) };
                assert!(data.iter().all(|&b| b == fill), "corrupted in transit");
                free(p);
            }
        }));
    }

    let done = AtomicUsize::new(0);
    thread::scope(|s| {
        for t in 0..PRODUCERS {
            let tx = senders[t % senders.len()].clone();
            let done = &done;
            s.spawn(move || {
                let mut state = 0x9E3779B9u64.wrapping_add(t as u64);
                for i in 0..PER_PRODUCER {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    let size = (state % 3000 + 1) as usize;
                    let p = malloc(size);
                    assert!(!p.is_null());
                    let usable = malloc_usable_size(p);
                    assert!(usable >= size);
                    if cfg!(not(feature = "insecure-perf")) && usable <= ZERO_MAX {
                        unsafe {
                            assert!(
                                std::slice::from_raw_parts(p, usable)
                                    .iter()
                                    .all(|&b| b == 0),
                                "fresh allocation not zero (remote frees must zero)"
                            );
                        }
                    }
                    let fill = (i % 249 + 1) as u8;
                    unsafe { std::ptr::write_bytes(p, fill, size) };
                    tx.send((p as usize, size, fill)).unwrap();
                }
                done.fetch_add(1, Ordering::Relaxed);
            });
        }
    });
    assert_eq!(done.load(Ordering::Relaxed), PRODUCERS);
    drop(senders);
    for h in handles {
        h.join().unwrap();
    }
}

/// Same-thread churn on many threads at once: exercises shard lock
/// contention and slab reuse under parallel load.
#[test]
fn parallel_local_churn() {
    thread::scope(|s| {
        for t in 0..8 {
            s.spawn(move || {
                let mut live: Vec<(*mut u8, usize, u8)> = Vec::new();
                let mut state = 0xC0FFEEu64.wrapping_add(t as u64);
                for i in 0..30_000 {
                    state ^= state << 13;
                    state ^= state >> 7;
                    state ^= state << 17;
                    if live.len() < 64 && state % 3 != 0 {
                        let size = (state % 1500 + 1) as usize;
                        let p = malloc(size);
                        assert!(!p.is_null());
                        let fill = (i % 251 + 1) as u8;
                        unsafe { std::ptr::write_bytes(p, fill, size) };
                        live.push((p, size, fill));
                    } else if !live.is_empty() {
                        let idx = (state as usize) % live.len();
                        let (p, size, fill) = live.swap_remove(idx);
                        let data = unsafe { std::slice::from_raw_parts(p, size) };
                        assert!(data.iter().all(|&b| b == fill), "corrupted");
                        free(p);
                    }
                }
                for (p, _, _) in live {
                    free(p);
                }
            });
        }
    });
}

/// Regression for the pagemap L1 install race: many threads allocating and
/// freeing huge blocks (each huge alloc registers/unregisters pagemap keys
/// concurrently). Before the CAS install, a loser's L1 store could wipe a
/// winner's L2 table and a later free trapped on "never ours".
#[test]
fn concurrent_huge_registration() {
    thread::scope(|s| {
        for t in 0..8 {
            s.spawn(move || {
                for i in 0..500 {
                    let size = 17 * 1024 + (t * 64) + (i % 7) * 4096;
                    let p = malloc(size);
                    assert!(!p.is_null());
                    unsafe {
                        p.write(0xEE);
                        p.add(size - 1).write(0xFF);
                    }
                    assert!(malloc_usable_size(p) >= size);
                    free(p);
                }
            });
        }
    });
}

/// Ping-pong pairs: blocks bounce between two threads repeatedly, forcing
/// drain -> reuse -> remote-free cycles on the same slabs.
#[test]
fn remote_free_reuse_cycles() {
    let (to_b, from_a) = mpsc::channel::<usize>();
    let (to_a, from_b) = mpsc::channel::<usize>();
    let a = thread::spawn(move || {
        for _ in 0..5_000 {
            let p = malloc(256);
            assert!(!p.is_null());
            unsafe {
                if cfg!(not(feature = "insecure-perf")) {
                    assert!(
                        std::slice::from_raw_parts(p, 256).iter().all(|&b| b == 0),
                        "reused slot not re-zeroed"
                    );
                }
                std::ptr::write_bytes(p, 0x5A, 256);
            }
            to_b.send(p as usize).unwrap();
            if let Ok(q) = from_b.recv() {
                free(q as *mut u8);
            }
        }
    });
    let b = thread::spawn(move || {
        for q in from_a {
            let p = malloc(256);
            assert!(!p.is_null());
            unsafe { std::ptr::write_bytes(p, 0xA5, 256) };
            let data = unsafe { std::slice::from_raw_parts(q as *const u8, 256) };
            assert!(data.iter().all(|&x| x == 0x5A));
            free(q as *mut u8);
            if to_a.send(p as usize).is_err() {
                free(p);
                break;
            }
        }
    });
    a.join().unwrap();
    b.join().unwrap();
}
