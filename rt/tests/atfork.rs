//! atfork handler ordering, in its own process: the handler table is
//! process-global, so this must not share a test binary with other
//! fork-using tests.

use core::sync::atomic::{AtomicUsize, Ordering};
use steelc_rt::fork;

static ATFORK_TRACE: AtomicUsize = AtomicUsize::new(0);

fn push_digit(d: usize) {
    // Build a base-10 trace: ordering becomes a number we can assert on.
    let _ = ATFORK_TRACE.try_update(Ordering::AcqRel, Ordering::Acquire, |v| {
        Some(v.wrapping_mul(10).wrapping_add(d))
    });
}

#[test]
fn atfork_handler_ordering() {
    use steelc_rt::fork::{atfork, AtforkHandlers};
    extern "C" fn p2() {
        push_digit(2)
    }
    extern "C" fn p3() {
        push_digit(3)
    }
    extern "C" fn p1() {
        push_digit(1)
    }
    extern "C" fn p4() {
        push_digit(4)
    }
    assert!(atfork(AtforkHandlers {
        prepare: Some(p2), // registered first: prepare runs LAST (LIFO)
        parent: Some(p3),  // parent handlers run in registration order
        child: Some(p1),
    }));
    assert!(atfork(AtforkHandlers {
        prepare: Some(p1),
        parent: Some(p4),
        child: Some(p2),
    }));
    let pid = fork();
    assert!(pid >= 0);
    if pid == 0 {
        // Child: prepare(1,2) then child(1,2) => 1212.
        let ok = ATFORK_TRACE.load(Ordering::Acquire) == 1212;
        steelc_sys::exit(if ok { 44 } else { 1 });
    }
    let mut status = 0i32;
    assert_eq!(steelc_sys::wait4(pid, &mut status, 0), pid);
    assert_eq!((status >> 8) & 0xff, 44, "child atfork ordering");
    // Parent: prepare(1,2) then parent(3,4) => 1234.
    assert_eq!(
        ATFORK_TRACE.load(Ordering::Acquire),
        1234,
        "parent atfork ordering"
    );
}
