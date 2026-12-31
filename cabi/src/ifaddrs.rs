//! Interface enumeration ABI: getifaddrs/freeifaddrs and the net/if.h
//! name APIs. Pure delegation to steelc-net; the only "logic" here is
//! C-string plumbing and errno translation.

use core::ffi::{c_char, c_int, c_uint};
use steelc_net::{ifaddrs, ifindex, IFNAMSIZ};

const EINVAL: c_int = 22;

/// getifaddrs(3): enumerate interfaces and addresses via rtnetlink.
///
/// # Safety
/// `ifap` must be a valid out-pointer.
#[no_mangle]
pub unsafe extern "C" fn steelc_getifaddrs(ifap: *mut *mut ifaddrs::Ifaddrs) -> c_int {
    if ifap.is_null() {
        steelc_rt::errno::set(EINVAL);
        return -1;
    }
    // SAFETY: caller contract.
    let r = unsafe { ifaddrs::getifaddrs(ifap) };
    if r < 0 {
        steelc_rt::errno::set(-r);
        return -1;
    }
    0
}

/// freeifaddrs(3).
///
/// # Safety
/// `p` must be a list head from getifaddrs (or NULL), not yet freed.
#[no_mangle]
pub unsafe extern "C" fn steelc_freeifaddrs(p: *mut ifaddrs::Ifaddrs) {
    // SAFETY: caller contract.
    unsafe { ifaddrs::freeifaddrs(p) }
}

/// if_nametoindex(3): 0 on failure (errno from the underlying call).
///
/// # Safety
/// `name` must be NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_if_nametoindex(name: *const c_char) -> c_uint {
    if name.is_null() {
        steelc_rt::errno::set(EINVAL);
        return 0;
    }
    // SAFETY: caller contract.
    let len = unsafe { crate::string::steelc_strlen(name.cast()) };
    // SAFETY: len bytes exist before the NUL.
    let n = unsafe { core::slice::from_raw_parts(name.cast::<u8>(), len) };
    match ifindex::nametoindex(n) {
        Ok(i) => i,
        Err(e) => {
            steelc_rt::errno::set(-e);
            0
        }
    }
}

/// if_indextoname(3): fills `name` (IF_NAMESIZE bytes) and returns it,
/// or NULL with errno (ENXIO when the index does not exist).
///
/// # Safety
/// `name` must be valid for IF_NAMESIZE (16) bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_if_indextoname(index: c_uint, name: *mut c_char) -> *mut c_char {
    if name.is_null() {
        steelc_rt::errno::set(EINVAL);
        return core::ptr::null_mut();
    }
    let mut buf = [0u8; IFNAMSIZ];
    match ifindex::indextoname(index, &mut buf) {
        Ok(_) => {
            // SAFETY: name is valid for IF_NAMESIZE bytes per contract;
            // buf is NUL-terminated and zero-padded (musl strncpy's it).
            unsafe { core::ptr::copy_nonoverlapping(buf.as_ptr(), name.cast(), IFNAMSIZ) };
            name
        }
        Err(e) => {
            steelc_rt::errno::set(-e);
            core::ptr::null_mut()
        }
    }
}

/// if_nameindex(3): the {index, name} array, NULL on failure. errno is
/// ENOBUFS even on success (musl sets it unconditionally; it is only
/// meaningful on a NULL return).
#[no_mangle]
pub extern "C" fn steelc_if_nameindex() -> *mut ifindex::IfNameindex {
    let r = ifindex::nameindex();
    steelc_rt::errno::set(steelc_net::ENOBUFS);
    match r {
        Ok(p) => p,
        Err(_) => core::ptr::null_mut(),
    }
}

/// if_freenameindex(3).
///
/// # Safety
/// `p` must come from if_nameindex (or be NULL), not yet freed.
#[no_mangle]
pub unsafe extern "C" fn steelc_if_freenameindex(p: *mut ifindex::IfNameindex) {
    // SAFETY: caller contract.
    unsafe { ifindex::freenameindex(p) }
}
