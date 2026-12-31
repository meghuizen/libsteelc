//! Process family: delegation to steelc-rt, no logic (architecture.md).

/// # Safety
/// C contract of exit: runs atexit handlers and fini arrays, never
/// returns. Meaningful in the freestanding world; hosted, the host libc
/// owns exit.
#[no_mangle]
pub unsafe extern "C" fn steelc_exit(code: i32) -> ! {
    steelc_rt::exit::exit_process(code)
}

/// # Safety
/// C contract of atexit: `f` runs at normal exit, LIFO. Returns 0, or -1
/// when the table is full.
#[no_mangle]
pub unsafe extern "C" fn steelc_atexit(f: extern "C" fn()) -> i32 {
    if steelc_rt::exit::atexit(f) {
        0
    } else {
        -1
    }
}

/// # Safety
/// C contract of fork (with allocator quiescence, atfork handlers and
/// fork-bomb damping; SECURITY.md).
#[no_mangle]
pub unsafe extern "C" fn steelc_fork() -> i64 {
    let pid = steelc_rt::fork();
    if pid < 0 {
        -1 // TODO rt: errno once the main thread has an rt TCB everywhere
    } else {
        pid as i64
    }
}

/// abort(3): raise SIGABRT; if a handler returns, trap. Never returns.
#[no_mangle]
pub extern "C" fn steelc_abort() -> ! {
    steelc_sys::raise_sigabrt();
    steelc_sys::trap()
}
