//! Host tests for the raw syscall wrappers: real syscalls, raw return
//! values. These run on the host and under the qemu-user runners.

use steelc_sys::{madvise, mman::*, mmap, mprotect, munmap};

const PAGE: usize = 4096;

fn map_anon(len: usize) -> *mut u8 {
    let ret = unsafe {
        mmap(
            core::ptr::null_mut(),
            len,
            PROT_READ | PROT_WRITE,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert!(ret > 0, "mmap failed: {ret}");
    ret as *mut u8
}

#[test]
fn mmap_write_read_munmap() {
    let p = map_anon(PAGE);
    unsafe {
        p.write(0xA5);
        p.add(PAGE - 1).write(0x5A);
        assert_eq!(p.read(), 0xA5);
        assert_eq!(p.add(PAGE - 1).read(), 0x5A);
        assert_eq!(munmap(p, PAGE), 0);
    }
}

#[test]
fn mmap_is_zeroed() {
    let p = map_anon(PAGE);
    let page = unsafe { core::slice::from_raw_parts(p, PAGE) };
    assert!(page.iter().all(|&b| b == 0));
    unsafe { assert_eq!(munmap(p, PAGE), 0) };
}

#[test]
fn mprotect_none_and_back() {
    let p = map_anon(PAGE);
    unsafe {
        assert_eq!(mprotect(p, PAGE, PROT_NONE), 0);
        assert_eq!(mprotect(p, PAGE, PROT_READ | PROT_WRITE), 0);
        p.write(1); // writable again
        assert_eq!(munmap(p, PAGE), 0);
    }
}

#[test]
fn madvise_dontneed_rezeros() {
    let p = map_anon(PAGE);
    unsafe {
        p.write(0xFF);
        assert_eq!(madvise(p, PAGE, MADV_DONTNEED), 0);
        assert_eq!(p.read(), 0, "page must read back zeroed after DONTNEED");
        assert_eq!(munmap(p, PAGE), 0);
    }
}

#[test]
fn mmap_bad_args_returns_negative_errno() {
    // len 0 is EINVAL: raw -errno, no translation in sys.
    let ret = unsafe {
        mmap(
            core::ptr::null_mut(),
            0,
            PROT_READ,
            MAP_PRIVATE | MAP_ANONYMOUS,
            -1,
            0,
        )
    };
    assert_eq!(ret, -22, "expected -EINVAL");
}

#[test]
fn getrandom_fills_buffer() {
    let mut a = [0u8; 32];
    let mut b = [0u8; 32];
    assert_eq!(steelc_sys::getrandom(&mut a, 0), 32);
    assert_eq!(steelc_sys::getrandom(&mut b, 0), 32);
    assert_ne!(a, b, "two 32-byte reads must differ");
    assert_ne!(a, [0u8; 32]);
}
