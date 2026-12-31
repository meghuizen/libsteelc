//! getpwnam/getpwuid: static-storage variants over cstd::pwd's parser.
//! Reads /etc/passwd via sys. TODO phase 2: getpwnam_r/getpwuid_r,
//! getgrnam, NSS is out of scope permanently (musl doesn't have it).

use core::ffi::{c_char, c_int};
use steelc_cstd::pwd::lookup;

/// musl struct passwd.
#[repr(C)]
pub struct Passwd {
    pw_name: *mut c_char,
    pw_passwd: *mut c_char,
    pw_uid: u32,
    pw_gid: u32,
    pw_gecos: *mut c_char,
    pw_dir: *mut c_char,
    pw_shell: *mut c_char,
}

const LINE_MAX: usize = 1024;
static mut LINE: [u8; LINE_MAX] = [0; LINE_MAX];
static mut RESULT: Passwd = Passwd {
    pw_name: core::ptr::null_mut(),
    pw_passwd: core::ptr::null_mut(),
    pw_uid: 0,
    pw_gid: 0,
    pw_gecos: core::ptr::null_mut(),
    pw_dir: core::ptr::null_mut(),
    pw_shell: core::ptr::null_mut(),
};

/// Shared lookup core: read /etc/passwd whole (bounded), find, copy
/// the line into static storage and NUL-split it.
///
/// # Safety
/// Static storage: not thread-safe, per the C contract of getpwnam.
unsafe fn getpw(name: Option<&[u8]>, uid: u32) -> *mut Passwd {
    const MAX_FILE: usize = 64 * 1024;
    // SAFETY: static NUL-terminated path.
    let fd = unsafe { steelc_sys::open_ro(c"/etc/passwd".as_ptr().cast()) };
    if fd < 0 {
        steelc_rt::errno::set(-(fd as i32));
        return core::ptr::null_mut();
    }
    // Heap buffer for the file (freed before return).
    let buf = steelc_alloc::malloc(MAX_FILE);
    if buf.is_null() {
        steelc_sys::close(fd);
        steelc_rt::errno::set(crate::errno::err::ENOMEM);
        return core::ptr::null_mut();
    }
    let mut total = 0usize;
    loop {
        // SAFETY: buf has MAX_FILE bytes.
        let dst = unsafe { core::slice::from_raw_parts_mut(buf.add(total), MAX_FILE - total) };
        let n = steelc_sys::read(fd, dst);
        if n <= 0 {
            break;
        }
        total += n as usize;
        if total == MAX_FILE {
            break;
        }
    }
    steelc_sys::close(fd);
    // SAFETY: total bytes were read into buf.
    let data = unsafe { core::slice::from_raw_parts(buf, total) };
    let hit = lookup(data, name, uid);
    let out = match hit {
        Some((s, e, pw)) if e - s < LINE_MAX => {
            let line = &data[s..e];
            // SAFETY: single-threaded contract; line fits LINE_MAX.
            unsafe {
                let lp = core::ptr::addr_of_mut!(LINE).cast::<u8>();
                core::ptr::copy_nonoverlapping(line.as_ptr(), lp, line.len());
                // NUL-terminate each field in place.
                for i in 0..line.len() {
                    if *lp.add(i) == b':' {
                        *lp.add(i) = 0;
                    }
                }
                *lp.add(line.len()) = 0;
                let f = pw.fields;
                let r = core::ptr::addr_of_mut!(RESULT);
                (*r).pw_name = lp.add(f[0].0).cast();
                (*r).pw_passwd = lp.add(f[1].0).cast();
                (*r).pw_uid = pw.uid;
                (*r).pw_gid = pw.gid;
                (*r).pw_gecos = lp.add(f[2].0).cast();
                (*r).pw_dir = lp.add(f[3].0).cast();
                (*r).pw_shell = lp.add(f[4].0).cast();
                r
            }
        }
        _ => core::ptr::null_mut(),
    };
    steelc_alloc::free(buf.cast());
    out
}

/// getpwnam(3).
///
/// # Safety
/// `name` NUL-terminated; result is static storage.
#[no_mangle]
pub unsafe extern "C" fn steelc_getpwnam(name: *const c_char) -> *mut Passwd {
    if name.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: caller contract.
    let len = unsafe { crate::string::steelc_strlen(name.cast()) };
    // SAFETY: len bytes exist.
    let n = unsafe { core::slice::from_raw_parts(name.cast::<u8>(), len) };
    // SAFETY: static storage contract.
    unsafe { getpw(Some(n), 0) }
}

/// getpwuid(3).
///
/// # Safety
/// Result is static storage.
#[no_mangle]
pub unsafe extern "C" fn steelc_getpwuid(uid: u32) -> *mut Passwd {
    // SAFETY: static storage contract.
    unsafe { getpw(None, uid) }
}

/// Unused import guard.
const _: fn(c_int) = |_| {};
