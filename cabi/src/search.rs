//! search.h delegation (interim `steelc_` prefix): tsearch family,
//! hsearch (+ the _r reentrant forms, which in musl are the real
//! implementations), lsearch/lfind, insque/remque. Logic lives in
//! cstd::search; the process-global hsearch table lives here (POSIX
//! hsearch is explicitly single-table and not thread-safe).

use core::ffi::{c_int, c_void};
use steelc_cstd::search::{self, CmpFn, Entry, HsearchData, WalkFn};

/// # Safety
/// C contract of tsearch: `rootp` is a tree root managed by this family;
/// `cmp` is a total order.
#[no_mangle]
pub unsafe extern "C" fn steelc_tsearch(
    key: *const c_void,
    rootp: *mut *mut c_void,
    cmp: CmpFn,
) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { search::tsearch(key, rootp, cmp) }
}

/// # Safety
/// C contract of tfind.
#[no_mangle]
pub unsafe extern "C" fn steelc_tfind(
    key: *const c_void,
    rootp: *const *mut c_void,
    cmp: CmpFn,
) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { search::tfind(key, rootp, cmp) }
}

/// # Safety
/// C contract of tdelete.
#[no_mangle]
pub unsafe extern "C" fn steelc_tdelete(
    key: *const c_void,
    rootp: *mut *mut c_void,
    cmp: CmpFn,
) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { search::tdelete(key, rootp, cmp) }
}

/// # Safety
/// C contract of twalk.
#[no_mangle]
pub unsafe extern "C" fn steelc_twalk(root: *const c_void, action: WalkFn) {
    // SAFETY: caller contract.
    unsafe { search::twalk(root, action) }
}

/// # Safety
/// C contract of tdestroy (GNU extension, in musl).
#[no_mangle]
pub unsafe extern "C" fn steelc_tdestroy(
    root: *mut c_void,
    freekey: Option<unsafe extern "C" fn(*mut c_void)>,
) {
    // SAFETY: caller contract.
    unsafe { search::tdestroy(root, freekey) }
}

// ---- hsearch ----

/// The process-global table behind hcreate/hsearch/hdestroy (musl's
/// static htab). POSIX: one table per process, not thread-safe.
static mut HTAB: HsearchData = HsearchData::new();

/// # Safety
/// C contract of hcreate_r: `htab` is zeroed or destroyed.
#[no_mangle]
pub unsafe extern "C" fn steelc_hcreate_r(nel: usize, htab: *mut HsearchData) -> c_int {
    // SAFETY: caller contract.
    let r = unsafe { search::hcreate_r(nel, &mut *htab) };
    if r == 0 {
        steelc_rt::errno::set(crate::errno::err::ENOMEM);
    }
    r
}

/// # Safety
/// C contract of hdestroy_r.
#[no_mangle]
pub unsafe extern "C" fn steelc_hdestroy_r(htab: *mut HsearchData) {
    // SAFETY: caller contract.
    unsafe { search::hdestroy_r(&mut *htab) }
}

/// # Safety
/// C contract of hsearch_r: live table; key NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_hsearch_r(
    item: Entry,
    action: c_int,
    retval: *mut *mut Entry,
    htab: *mut HsearchData,
) -> c_int {
    // SAFETY: caller contract.
    let r = unsafe { search::hsearch_r(item, action, &mut *retval, &mut *htab) };
    if r == 0 && action != search::FIND {
        // ENTER failed: the table could not grow (musl: calloc's ENOMEM).
        // A FIND miss sets no errno, exactly like musl.
        steelc_rt::errno::set(crate::errno::err::ENOMEM);
    }
    r
}

/// # Safety
/// C contract of hcreate (single global table).
#[no_mangle]
pub unsafe extern "C" fn steelc_hcreate(nel: usize) -> c_int {
    // SAFETY: hsearch is single-threaded by POSIX contract.
    unsafe { steelc_hcreate_r(nel, &raw mut HTAB) }
}

/// # Safety
/// C contract of hdestroy.
#[no_mangle]
pub unsafe extern "C" fn steelc_hdestroy() {
    // SAFETY: as hcreate.
    unsafe { steelc_hdestroy_r(&raw mut HTAB) }
}

/// # Safety
/// C contract of hsearch; returns the entry or NULL.
#[no_mangle]
pub unsafe extern "C" fn steelc_hsearch(item: Entry, action: c_int) -> *mut Entry {
    let mut e: *mut Entry = core::ptr::null_mut();
    // SAFETY: as hcreate.
    unsafe { steelc_hsearch_r(item, action, &raw mut e, &raw mut HTAB) };
    e
}

// ---- lsearch / lfind / insque / remque ----

/// # Safety
/// C contract of lsearch: room for one appended element.
#[no_mangle]
pub unsafe extern "C" fn steelc_lsearch(
    key: *const c_void,
    base: *mut c_void,
    nelp: *mut usize,
    width: usize,
    cmp: CmpFn,
) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { search::lsearch(key, base, &mut *nelp, width, cmp) }
}

/// # Safety
/// C contract of lfind.
#[no_mangle]
pub unsafe extern "C" fn steelc_lfind(
    key: *const c_void,
    base: *const c_void,
    nelp: *const usize,
    width: usize,
    cmp: CmpFn,
) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe { search::lfind(key, base, &*nelp, width, cmp) }
}

/// # Safety
/// C contract of insque: elements start with next/prev pointers.
#[no_mangle]
pub unsafe extern "C" fn steelc_insque(element: *mut c_void, pred: *mut c_void) {
    // SAFETY: caller contract.
    unsafe { search::insque(element, pred) }
}

/// # Safety
/// C contract of remque.
#[no_mangle]
pub unsafe extern "C" fn steelc_remque(element: *mut c_void) {
    // SAFETY: caller contract.
    unsafe { search::remque(element) }
}

// Compile-time ABI shape checks against musl's search.h.
const _: () = {
    assert!(core::mem::size_of::<Entry>() == 2 * core::mem::size_of::<*mut c_void>());
    // struct hsearch_data: pointer + two unsigned ints (padded).
    assert!(
        core::mem::size_of::<HsearchData>()
            == core::mem::size_of::<*mut c_void>() + 2 * core::mem::size_of::<u32>()
    );
    assert!(core::mem::offset_of!(Entry, key) == 0);
};
