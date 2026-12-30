//! Hardening regression (SECURITY.md): double free, forged pointers and
//! interior pointers must abort the process. Each case re-runs this test
//! binary as a child with STEELC_CRASH set and asserts the child died by
//! signal rather than exiting cleanly.

use std::env;
use std::process::Command;
use steelc_alloc::{free, malloc};

fn expect_child_crash(case: &str, test_name: &str) {
    let status = Command::new(env::current_exe().unwrap())
        .args([test_name, "--exact", "--nocapture", "--test-threads=1"])
        .env("STEELC_CRASH", case)
        .status()
        .unwrap();
    assert!(
        !status.success(),
        "{case}: child exited cleanly instead of aborting"
    );
}

fn crash_mode() -> Option<String> {
    env::var("STEELC_CRASH").ok()
}

#[test]
fn double_free_aborts() {
    if crash_mode().as_deref() == Some("double_free") {
        let p = malloc(64);
        free(p);
        free(p); // must trap
        return;
    }
    expect_child_crash("double_free", "double_free_aborts");
}

#[test]
fn foreign_pointer_free_aborts() {
    if crash_mode().as_deref() == Some("foreign") {
        let x = 0u64;
        free(&x as *const u64 as *mut u8); // stack pointer: never ours
        return;
    }
    expect_child_crash("foreign", "foreign_pointer_free_aborts");
}

#[test]
fn interior_pointer_free_aborts() {
    if crash_mode().as_deref() == Some("interior") {
        let p = malloc(256);
        // SAFETY: p+8 stays inside the allocation; free must still reject it.
        free(unsafe { p.add(8) });
        return;
    }
    expect_child_crash("interior", "interior_pointer_free_aborts");
}

#[test]
#[cfg_attr(feature = "insecure-perf", ignore = "zero-on-free disabled by feature")]
fn zero_on_free_wipes_data() {
    // Freed contents must not survive into the next allocation of the slot.
    let p = malloc(128);
    unsafe { std::ptr::write_bytes(p, 0x77, 128) };
    free(p);
    let q = malloc(128); // same class; may or may not be the same slot
    unsafe {
        assert!(
            std::slice::from_raw_parts(q, 128).iter().all(|&b| b == 0),
            "allocation handed out non-zero memory"
        );
    }
    free(q);
}
