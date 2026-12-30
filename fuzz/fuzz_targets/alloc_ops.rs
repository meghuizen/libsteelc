//! Allocator sequence fuzzer: interprets the input as a stream of
//! malloc/free/realloc/usable_size operations over a bounded set of live
//! allocations. Any abort, overlap or lost write is a finding; the slab
//! validators (double free, interior pointer) are exercised only with valid
//! calls here — invalid-call aborts are covered by alloc/tests/hardening.rs.
#![no_main]

use libfuzzer_sys::fuzz_target;
use steelc_alloc::{free, malloc, malloc_usable_size, realloc};

const MAX_LIVE: usize = 64;

fuzz_target!(|data: &[u8]| {
    let mut live: Vec<(*mut u8, u8, usize)> = Vec::new(); // (ptr, fill, size)
    let mut bytes = data.iter().copied();
    while let Some(op) = bytes.next() {
        match op % 4 {
            0 | 3 if live.len() < MAX_LIVE => {
                let a = bytes.next().unwrap_or(1) as usize;
                let b = bytes.next().unwrap_or(0) as usize;
                let size = a + (b << 8); // 0..=65791: spans slab and huge
                let p = malloc(size);
                if !p.is_null() {
                    let fill = (live.len() as u8).wrapping_add(1);
                    unsafe { core::ptr::write_bytes(p, fill, size) };
                    live.push((p, fill, size));
                }
            }
            1 if !live.is_empty() => {
                let i = bytes.next().unwrap_or(0) as usize % live.len();
                let (p, fill, size) = live.swap_remove(i);
                let s = unsafe { core::slice::from_raw_parts(p, size) };
                assert!(s.iter().all(|&x| x == fill), "contents corrupted");
                free(p);
            }
            2 if !live.is_empty() => {
                let i = bytes.next().unwrap_or(0) as usize % live.len();
                let a = bytes.next().unwrap_or(1) as usize;
                let b = bytes.next().unwrap_or(0) as usize;
                let new_size = a + (b << 8);
                let (p, fill, size) = live.swap_remove(i);
                let q = realloc(p, new_size);
                if q.is_null() {
                    live.push((p, fill, size)); // musl: original stays valid
                } else {
                    let kept = size.min(new_size.max(1));
                    let s = unsafe { core::slice::from_raw_parts(q, kept) };
                    assert!(s.iter().all(|&x| x == fill), "realloc lost data");
                    let n = new_size.max(1);
                    unsafe { core::ptr::write_bytes(q, fill, n) };
                    assert!(malloc_usable_size(q) >= n);
                    live.push((q, fill, n));
                }
            }
            _ => {}
        }
    }
    for (p, fill, size) in live {
        let s = unsafe { core::slice::from_raw_parts(p, size) };
        assert!(s.iter().all(|&x| x == fill));
        free(p);
    }
});
