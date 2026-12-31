//! Multi-process stdio: several processes share one write end and emit
//! lines in parallel. The contract under test: a line-buffered flush is
//! ONE write(2) ending on a newline boundary, so the kernel's pipe
//! atomicity (writes <= PIPE_BUF are indivisible) means no process ever
//! tears or interleaves another's line. The atfork prepare-flush also
//! guarantees a child never duplicates the parent's buffered bytes.
//!
//! Own test file = own process: stdio installs atfork hooks and the fork
//! here must not interfere with the other stdio tests (lesson from the
//! rt atfork tests).

use steelc_stdio::{File, FULL, LINE};
use steelc_sys as sys;

const KIDS: usize = 4;
const LINES: usize = 500;

#[test]
fn parallel_writers_never_tear_lines() {
    let (r, w) = sys::pipe2(0).expect("pipe2");
    // Parent-side buffered bytes that must NOT appear twice in children:
    // the atfork prepare hook flushes before each fork.
    let pf = File::open(w, FULL);
    assert!(!pf.is_null());
    let parent_file = unsafe { &mut *pf };
    parent_file.lock.lock();
    assert_eq!(parent_file.write(b"parent-preamble\n"), 16);
    assert_eq!(parent_file.flush(), 0);
    parent_file.lock.unlock();

    let mut pids = [0isize; KIDS];
    for (k, pid) in pids.iter_mut().enumerate() {
        let p = steelc_rt::fork();
        assert!(p >= 0, "fork failed: {p}");
        if p == 0 {
            // Child: own stream over the shared fd, line-buffered, one
            // fwrite per line (each flush = one write <= PIPE_BUF).
            sys::close(r as isize);
            let cf = File::open(w, FULL);
            if cf.is_null() {
                sys::exit_group(101)
            }
            let f = unsafe { &mut *cf };
            let mut line = *b"writer-X-line-00000\n";
            line[7] = b'0' + k as u8;
            f.lock.lock();
            let _ = f.write(b""); // trip the tty probe
            let _ = f.setvbuf(core::ptr::null_mut(), 0, LINE);
            for i in 0..LINES {
                let mut n = i;
                for d in (14..19).rev() {
                    line[d] = b'0' + (n % 10) as u8;
                    n /= 10;
                }
                if f.write(&line) != line.len() {
                    sys::exit_group(102)
                }
            }
            if f.flush() != 0 {
                sys::exit_group(103)
            }
            sys::exit_group(0);
        }
        *pid = p;
    }
    sys::close(w as isize); // parent's raw handle; pf also holds it
                            // Drain everything the children wrote.
    let mut got = Vec::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = sys::read(r as isize, &mut buf);
        if n == 0 {
            break;
        }
        if n == -4 {
            continue;
        }
        assert!(n > 0, "read failed: {n}");
        got.extend_from_slice(&buf[..n as usize]);
    }
    sys::close(r as isize);
    for pid in pids {
        let mut status = 0i32;
        assert!(sys::wait4(pid, &mut status, 0) >= 0);
        assert_eq!((status >> 8) & 0xff, 0, "child exit status");
    }

    // Every line must be exactly one writer's, intact, exactly once.
    let text = core::str::from_utf8(&got).expect("no torn multi-byte junk");
    let mut seen = [[false; LINES]; KIDS];
    let mut preamble = 0;
    for line in text.split_terminator('\n') {
        if line == "parent-preamble" {
            preamble += 1;
            continue;
        }
        let bytes = line.as_bytes();
        assert_eq!(bytes.len(), 19, "torn or merged line: {line:?}");
        assert_eq!(&bytes[..7], b"writer-");
        let k = (bytes[7] - b'0') as usize;
        assert!(k < KIDS, "bad writer id in {line:?}");
        assert_eq!(&bytes[8..14], b"-line-");
        let mut i = 0usize;
        for &d in &bytes[14..19] {
            assert!(d.is_ascii_digit(), "torn line: {line:?}");
            i = i * 10 + (d - b'0') as usize;
        }
        assert!(i < LINES);
        assert!(!seen[k][i], "duplicated line (fork inherited buffer?)");
        seen[k][i] = true;
    }
    assert_eq!(preamble, 1, "parent buffer duplicated into children");
    for (k, lines) in seen.iter().enumerate() {
        for (i, ok) in lines.iter().enumerate() {
            assert!(ok, "missing writer {k} line {i}");
        }
    }
    unsafe { File::close(pf) };
}
