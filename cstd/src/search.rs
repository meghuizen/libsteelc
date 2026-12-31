//! search.h: tsearch/tfind/tdelete/twalk/tdestroy (AVL tree, port of
//! musl src/search/tsearch.c — musl is MIT and the behavioral oracle),
//! hsearch(_r) (open-addressing, quadratic probing, musl port),
//! lsearch/lfind and insque/remque.
//!
//! Allocation happens only where POSIX requires it (tree nodes, the hash
//! table); everything else is in-place. The tree node keeps `key` as its
//! FIRST field: the C API lets callers dereference the returned node
//! pointer as a pointer-to-key (ABI, do not reorder).

use core::ffi::{c_char, c_int, c_void};

/// Comparison callback (C qsort-style contract).
pub type CmpFn = unsafe extern "C" fn(*const c_void, *const c_void) -> c_int;

/// AVL height bound: height < 1.44*log2(nodes+2)-0.3, so this covers any
/// address space (musl's MAXH).
const MAXH: usize = core::mem::size_of::<*mut c_void>() * 8 * 3 / 2;

/// Tree node (musl layout: key first — part of the de-facto ABI).
#[repr(C)]
pub struct Node {
    key: *const c_void,
    a: [*mut Node; 2],
    h: c_int,
}

#[inline]
fn height(n: *mut Node) -> c_int {
    if n.is_null() {
        0
    } else {
        // SAFETY: non-null nodes in the tree are live allocations.
        unsafe { (*n).h }
    }
}

/// Rotate around *p toward the shallower side; returns the height delta.
///
/// # Safety
/// `p` points at a live, non-null subtree root inside a consistent tree.
unsafe fn rot(p: *mut *mut Node, x: *mut Node, dir: usize) -> c_int {
    // SAFETY: caller contract — x and its a[dir] child are live.
    unsafe {
        let y = (*x).a[dir];
        let z = (*y).a[1 - dir];
        let hx = (*x).h;
        let hz = height(z);
        let out;
        if hz > height((*y).a[dir]) {
            // Double rotation through z.
            (*x).a[dir] = (*z).a[1 - dir];
            (*y).a[1 - dir] = (*z).a[dir];
            (*z).a[1 - dir] = x;
            (*z).a[dir] = y;
            (*x).h = hz;
            (*y).h = hz;
            (*z).h = hz + 1;
            out = z;
        } else {
            // Single rotation.
            (*x).a[dir] = z;
            (*y).a[1 - dir] = x;
            (*x).h = hz + 1;
            (*y).h = hz + 2;
            out = y;
        }
        *p = out;
        (*out).h - hx
    }
}

/// Rebalance *p; returns 0 when the subtree height is unchanged.
///
/// # Safety
/// `p` points at a live, non-null subtree root.
unsafe fn balance(p: *mut *mut Node) -> c_int {
    // SAFETY: caller contract.
    unsafe {
        let n = *p;
        let h0 = height((*n).a[0]);
        let h1 = height((*n).a[1]);
        if ((h0 - h1 + 1) as u32) < 3 {
            let old = (*n).h;
            (*n).h = if h0 < h1 { h1 + 1 } else { h0 + 1 };
            return (*n).h - old;
        }
        rot(p, n, usize::from(h0 < h1))
    }
}

/// tsearch(3): find `key`, inserting a fresh node when absent. Returns
/// the node (usable as pointer-to-key), or null on OOM / null rootp.
///
/// # Safety
/// `rootp` is null or points at a root managed only by this family;
/// `cmp` is a valid total order over the stored keys.
pub unsafe fn tsearch(key: *const c_void, rootp: *mut *mut c_void, cmp: CmpFn) -> *mut c_void {
    if rootp.is_null() {
        return core::ptr::null_mut();
    }
    let rootp = rootp.cast::<*mut Node>();
    let mut a: [*mut *mut Node; MAXH] = [core::ptr::null_mut(); MAXH];
    let mut i = 0usize;
    a[i] = rootp;
    i += 1;
    // SAFETY: tree pointers are live by the family invariant.
    unsafe {
        let mut n = *rootp;
        while !n.is_null() {
            let c = cmp(key, (*n).key);
            if c == 0 {
                return n.cast();
            }
            let dir = usize::from(c > 0);
            a[i] = &raw mut (*n).a[dir];
            i += 1;
            n = (*n).a[dir];
        }
        let r = steelc_alloc::malloc(core::mem::size_of::<Node>()).cast::<Node>();
        if r.is_null() {
            return core::ptr::null_mut();
        }
        r.write(Node {
            key,
            a: [core::ptr::null_mut(); 2],
            h: 1,
        });
        i -= 1;
        *a[i] = r;
        while i > 0 {
            i -= 1;
            if balance(a[i]) == 0 {
                break;
            }
        }
        r.cast()
    }
}

/// tfind(3): lookup without insertion.
///
/// # Safety
/// As `tsearch` (read-only).
pub unsafe fn tfind(key: *const c_void, rootp: *const *mut c_void, cmp: CmpFn) -> *mut c_void {
    if rootp.is_null() {
        return core::ptr::null_mut();
    }
    // SAFETY: family invariant.
    unsafe {
        let mut n = (*rootp).cast::<Node>();
        while !n.is_null() {
            let c = cmp(key, (*n).key);
            if c == 0 {
                break;
            }
            n = (*n).a[usize::from(c > 0)];
        }
        n.cast()
    }
}

/// tdelete(3): remove the matching node; returns the PARENT node (or an
/// arbitrary non-null pointer when the root was deleted), null when the
/// key is absent.
///
/// # Safety
/// As `tsearch`.
pub unsafe fn tdelete(key: *const c_void, rootp: *mut *mut c_void, cmp: CmpFn) -> *mut c_void {
    if rootp.is_null() {
        return core::ptr::null_mut();
    }
    let rootp = rootp.cast::<*mut Node>();
    let mut a: [*mut *mut Node; MAXH + 1] = [core::ptr::null_mut(); MAXH + 1];
    let mut i = 0usize;
    // *a[0] is an arbitrary non-null pointer returned for a deleted root.
    a[i] = rootp;
    i += 1;
    a[i] = rootp;
    i += 1;
    // SAFETY: family invariant.
    unsafe {
        let mut n = *rootp;
        loop {
            if n.is_null() {
                return core::ptr::null_mut();
            }
            let c = cmp(key, (*n).key);
            if c == 0 {
                break;
            }
            let dir = usize::from(c > 0);
            a[i] = &raw mut (*n).a[dir];
            i += 1;
            n = (*n).a[dir];
        }
        let parent = *a[i - 2];
        let child;
        if !(*n).a[0].is_null() {
            // Free the in-order predecessor instead of the found node.
            let deleted = n;
            a[i] = &raw mut (*n).a[0];
            i += 1;
            n = (*n).a[0];
            while !(*n).a[1].is_null() {
                a[i] = &raw mut (*n).a[1];
                i += 1;
                n = (*n).a[1];
            }
            (*deleted).key = (*n).key;
            child = (*n).a[0];
        } else {
            child = (*n).a[1];
        }
        steelc_alloc::free(n.cast());
        i -= 1;
        *a[i] = child;
        while i > 1 {
            i -= 1;
            if balance(a[i]) == 0 {
                break;
            }
        }
        parent.cast()
    }
}

/// VISIT values (search.h enum order).
pub const PREORDER: c_int = 0;
/// VISIT postorder.
pub const POSTORDER: c_int = 1;
/// VISIT endorder.
pub const ENDORDER: c_int = 2;
/// VISIT leaf.
pub const LEAF: c_int = 3;

/// twalk action callback.
pub type WalkFn = unsafe extern "C" fn(*const c_void, c_int, c_int);

/// # Safety
/// `r` is a consistent (sub)tree; recursion depth is the AVL height.
unsafe fn walk(r: *const Node, action: WalkFn, d: c_int) {
    if r.is_null() {
        return;
    }
    // SAFETY: caller contract.
    unsafe {
        if (*r).h == 1 {
            action(r.cast(), LEAF, d);
        } else {
            action(r.cast(), PREORDER, d);
            walk((*r).a[0], action, d + 1);
            action(r.cast(), POSTORDER, d);
            walk((*r).a[1], action, d + 1);
            action(r.cast(), ENDORDER, d);
        }
    }
}

/// twalk(3).
///
/// # Safety
/// As `tfind`; `action` must not mutate the tree.
pub unsafe fn twalk(root: *const c_void, action: WalkFn) {
    // SAFETY: caller contract.
    unsafe { walk(root.cast(), action, 0) }
}

/// tdestroy(3) (GNU extension, in musl): free the whole tree, calling
/// `freekey` (when non-null) on every stored key.
///
/// # Safety
/// `root` is a consistent tree that is not used afterwards.
pub unsafe fn tdestroy(root: *mut c_void, freekey: Option<unsafe extern "C" fn(*mut c_void)>) {
    let r = root.cast::<Node>();
    if r.is_null() {
        return;
    }
    // SAFETY: caller contract; recursion bounded by the AVL height.
    unsafe {
        tdestroy((*r).a[0].cast(), freekey);
        tdestroy((*r).a[1].cast(), freekey);
        if let Some(f) = freekey {
            f((*r).key.cast_mut());
        }
        steelc_alloc::free(r.cast());
    }
}

// ---- hsearch (musl port: open addressing, quadratic probing) ----

/// ENTRY (search.h ABI).
#[repr(C)]
#[derive(Clone, Copy)]
pub struct Entry {
    /// NUL-terminated key (owned by the caller).
    pub key: *mut c_char,
    /// Caller payload.
    pub data: *mut c_void,
}

/// The hidden table (musl struct __tab).
#[repr(C)]
struct Tab {
    entries: *mut Entry,
    mask: usize,
    used: usize,
}

/// struct hsearch_data (search.h ABI).
#[repr(C)]
pub struct HsearchData {
    tab: *mut Tab,
    unused1: u32,
    unused2: u32,
}

impl HsearchData {
    /// A zeroed, table-less descriptor (static init).
    pub const fn new() -> Self {
        Self {
            tab: core::ptr::null_mut(),
            unused1: 0,
            unused2: 0,
        }
    }
}

impl Default for HsearchData {
    fn default() -> Self {
        Self::new()
    }
}

/// ACTION::FIND.
pub const FIND: c_int = 0;

const MINSIZE: usize = 8;
const MAXSIZE: usize = usize::MAX / 2 + 1;

/// # Safety
/// `k` is NUL-terminated.
unsafe fn keyhash(k: *const c_char) -> usize {
    let mut p = k.cast::<u8>();
    let mut h = 0usize;
    // SAFETY: caller contract.
    unsafe {
        while *p != 0 {
            h = h.wrapping_mul(31).wrapping_add(*p as usize);
            p = p.add(1);
        }
    }
    h
}

/// # Safety
/// `htab` is a live descriptor with a live table (or a fresh one being
/// built); entry keys are NUL-terminated.
unsafe fn resize(nel: usize, htab: &mut HsearchData) -> bool {
    // SAFETY: caller contract.
    unsafe {
        let tab = &mut *htab.tab;
        let oldsize = tab.mask.wrapping_add(1);
        let oldtab = tab.entries;
        let nel = nel.min(MAXSIZE);
        let mut newsize = MINSIZE;
        while newsize < nel {
            newsize *= 2;
        }
        let fresh = steelc_alloc::calloc(newsize, core::mem::size_of::<Entry>()).cast::<Entry>();
        if fresh.is_null() {
            return false;
        }
        tab.entries = fresh;
        tab.mask = newsize - 1;
        if oldtab.is_null() {
            return true;
        }
        for k in 0..oldsize {
            let e = oldtab.add(k);
            if !(*e).key.is_null() {
                let mut i = keyhash((*e).key);
                let mut j = 1usize;
                loop {
                    let newe = tab.entries.add(i & tab.mask);
                    if (*newe).key.is_null() {
                        *newe = *e;
                        break;
                    }
                    i = i.wrapping_add(j);
                    j += 1;
                }
            }
        }
        steelc_alloc::free(oldtab.cast());
        true
    }
}

/// hcreate_r(3): build a table for about `nel` entries; 0 on failure.
///
/// # Safety
/// `htab` is zeroed or previously destroyed.
pub unsafe fn hcreate_r(nel: usize, htab: &mut HsearchData) -> c_int {
    htab.tab = steelc_alloc::calloc(1, core::mem::size_of::<Tab>()).cast();
    if htab.tab.is_null() {
        return 0;
    }
    // SAFETY: fresh zeroed table; caller contract.
    if unsafe { resize(nel, htab) } {
        1
    } else {
        steelc_alloc::free(htab.tab.cast());
        htab.tab = core::ptr::null_mut();
        0
    }
}

/// hdestroy_r(3).
///
/// # Safety
/// `htab` was created by `hcreate_r` (or is empty).
pub unsafe fn hdestroy_r(htab: &mut HsearchData) {
    if !htab.tab.is_null() {
        // SAFETY: caller contract.
        unsafe { steelc_alloc::free((*htab.tab).entries.cast()) };
        steelc_alloc::free(htab.tab.cast());
    }
    htab.tab = core::ptr::null_mut();
}

/// # Safety
/// Live table; key NUL-terminated.
unsafe fn lookup(key: *mut c_char, hash: usize, htab: &mut HsearchData) -> *mut Entry {
    // SAFETY: caller contract.
    unsafe {
        let tab = &*htab.tab;
        let mut i = hash;
        let mut j = 1usize;
        loop {
            let e = tab.entries.add(i & tab.mask);
            if (*e).key.is_null() || str_eq((*e).key, key) {
                return e;
            }
            i = i.wrapping_add(j);
            j += 1;
        }
    }
}

/// # Safety
/// Both NUL-terminated.
unsafe fn str_eq(a: *const c_char, b: *const c_char) -> bool {
    // SAFETY: caller contract.
    unsafe {
        steelc_simdstr::kernels::strcmp::strcmp::<steelc_simdstr::lanes::swar::Swar>(
            a.cast(),
            b.cast(),
        ) == 0
    }
}

/// hsearch_r(3): 1 with *retval set, or 0 (not found / table full).
///
/// # Safety
/// `htab` holds a live table; `item.key` is NUL-terminated and, for
/// ENTER, outlives the table.
pub unsafe fn hsearch_r(
    item: Entry,
    action: c_int,
    retval: &mut *mut Entry,
    htab: &mut HsearchData,
) -> c_int {
    // SAFETY: caller contract.
    unsafe {
        let hash = keyhash(item.key);
        let mut e = lookup(item.key, hash, htab);
        if !(*e).key.is_null() {
            *retval = e;
            return 1;
        }
        if action == FIND {
            *retval = core::ptr::null_mut();
            return 0;
        }
        *e = item;
        let tab = &mut *htab.tab;
        tab.used += 1;
        if tab.used > tab.mask - tab.mask / 4 {
            let want = 2 * tab.used;
            if !resize(want, htab) {
                let tab = &mut *htab.tab;
                tab.used -= 1;
                (*e).key = core::ptr::null_mut();
                *retval = core::ptr::null_mut();
                return 0;
            }
            e = lookup(item.key, hash, htab);
        }
        *retval = e;
        1
    }
}

// ---- lsearch / lfind ----

/// lsearch(3): linear search, appending a copy of `key` when absent
/// (the caller guarantees room; POSIX contract).
///
/// # Safety
/// `base` holds `*nelp` elements of `width` bytes with room for one
/// more; `key` is `width` bytes.
pub unsafe fn lsearch(
    key: *const c_void,
    base: *mut c_void,
    nelp: &mut usize,
    width: usize,
    cmp: CmpFn,
) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe {
        let p = base.cast::<u8>();
        let n = *nelp;
        for i in 0..n {
            let at = p.add(i * width);
            if cmp(key, at.cast()) == 0 {
                return at.cast();
            }
        }
        *nelp = n + 1;
        let dst = p.add(n * width);
        core::ptr::copy_nonoverlapping(key.cast::<u8>(), dst, width);
        dst.cast()
    }
}

/// lfind(3): linear search without insertion.
///
/// # Safety
/// `base` holds `*nelp` elements of `width` bytes.
pub unsafe fn lfind(
    key: *const c_void,
    base: *const c_void,
    nelp: &usize,
    width: usize,
    cmp: CmpFn,
) -> *mut c_void {
    // SAFETY: caller contract.
    unsafe {
        let p = base.cast::<u8>();
        for i in 0..*nelp {
            let at = p.add(i * width);
            if cmp(key, at.cast()) == 0 {
                return at.cast_mut().cast();
            }
        }
    }
    core::ptr::null_mut()
}

// ---- insque / remque ----

/// Queue node head (search.h contract: next, prev first).
#[repr(C)]
struct QNode {
    next: *mut QNode,
    prev: *mut QNode,
}

/// insque(3): insert `element` after `pred` (null pred: lone element).
///
/// # Safety
/// Both pointers are null or point at structs starting with next/prev.
pub unsafe fn insque(element: *mut c_void, pred: *mut c_void) {
    let e = element.cast::<QNode>();
    let p = pred.cast::<QNode>();
    // SAFETY: caller contract.
    unsafe {
        if p.is_null() {
            (*e).next = core::ptr::null_mut();
            (*e).prev = core::ptr::null_mut();
            return;
        }
        (*e).next = (*p).next;
        (*e).prev = p;
        (*p).next = e;
        if !(*e).next.is_null() {
            (*(*e).next).prev = e;
        }
    }
}

/// remque(3).
///
/// # Safety
/// `element` is a linked queue node.
pub unsafe fn remque(element: *mut c_void) {
    let e = element.cast::<QNode>();
    // SAFETY: caller contract.
    unsafe {
        if !(*e).next.is_null() {
            (*(*e).next).prev = (*e).prev;
        }
        if !(*e).prev.is_null() {
            (*(*e).prev).next = (*e).next;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;

    unsafe extern "C" fn cmp_u64(a: *const c_void, b: *const c_void) -> c_int {
        // SAFETY: tests store *const u64 keys.
        let (a, b) = unsafe { (*a.cast::<u64>(), *b.cast::<u64>()) };
        match a.cmp(&b) {
            core::cmp::Ordering::Less => -1,
            core::cmp::Ordering::Equal => 0,
            core::cmp::Ordering::Greater => 1,
        }
    }

    /// Validate AVL invariants; returns height.
    unsafe fn check(n: *mut Node) -> i32 {
        if n.is_null() {
            return 0;
        }
        // SAFETY: consistent tree under test.
        unsafe {
            let h0 = check((*n).a[0]);
            let h1 = check((*n).a[1]);
            assert!((h0 - h1).abs() <= 1, "AVL balance violated");
            assert_eq!((*n).h, h0.max(h1) + 1, "stored height wrong");
            (*n).h
        }
    }

    #[test]
    fn tsearch_differential_vs_btreemap() {
        // Deterministic xorshift; 1000 rounds of mixed insert/find/delete.
        let mut state = 0x9e3779b97f4a7c15u64;
        let mut rng = move || {
            state ^= state << 13;
            state ^= state >> 7;
            state ^= state << 17;
            state
        };
        let keys: Vec<u64> = (0..256).map(|i| i * 3).collect();
        let mut root: *mut c_void = core::ptr::null_mut();
        let mut model: BTreeMap<u64, ()> = BTreeMap::new();
        for _ in 0..1000 {
            let k = &keys[(rng() % keys.len() as u64) as usize];
            let kp = (k as *const u64).cast::<c_void>();
            match rng() % 3 {
                0 => {
                    // SAFETY: root managed exclusively here.
                    let n = unsafe { tsearch(kp, &mut root, cmp_u64) };
                    assert!(!n.is_null());
                    model.insert(*k, ());
                }
                1 => {
                    // SAFETY: as above.
                    let n = unsafe { tfind(kp, &root, cmp_u64) };
                    assert_eq!(!n.is_null(), model.contains_key(k), "tfind({k})");
                    if !n.is_null() {
                        // Node is dereferenceable as pointer-to-key.
                        // SAFETY: tsearch contract.
                        let stored = unsafe { **n.cast::<*const u64>() };
                        assert_eq!(stored, *k);
                    }
                }
                _ => {
                    // SAFETY: as above.
                    let r = unsafe { tdelete(kp, &mut root, cmp_u64) };
                    assert_eq!(!r.is_null(), model.remove(k).is_some(), "tdelete({k})");
                }
            }
            // SAFETY: consistent tree.
            unsafe { check(root.cast()) };
        }
        // Walk order == sorted model order.
        let mut seen: Vec<u64> = Vec::new();
        unsafe fn inorder(n: *const Node, out: &mut Vec<u64>) {
            if n.is_null() {
                return;
            }
            // SAFETY: consistent tree; keys are *const u64.
            unsafe {
                inorder((*n).a[0], out);
                out.push(*(*n).key.cast::<u64>());
                inorder((*n).a[1], out);
            }
        }
        // SAFETY: consistent tree.
        unsafe { inorder(root.cast(), &mut seen) };
        let want: Vec<u64> = model.keys().copied().collect();
        assert_eq!(seen, want);
        // SAFETY: tree not used afterwards.
        unsafe { tdestroy(root, None) };
    }

    #[test]
    fn hsearch_grows_and_finds_with_collisions() {
        let mut htab = HsearchData::new();
        // SAFETY: fresh descriptor.
        assert_eq!(unsafe { hcreate_r(4, &mut htab) }, 1);
        // Keys engineered to share low hash bits sometimes; also forces
        // several resizes (table starts at MINSIZE).
        let keys: Vec<std::ffi::CString> = (0..200)
            .map(|i| std::ffi::CString::new(format!("k{:03}", i)).unwrap())
            .collect();
        for (i, k) in keys.iter().enumerate() {
            let item = Entry {
                key: k.as_ptr().cast_mut(),
                data: (i + 1) as *mut c_void,
            };
            let mut ret: *mut Entry = core::ptr::null_mut();
            // SAFETY: live table, NUL-terminated key.
            assert_eq!(unsafe { hsearch_r(item, 1, &mut ret, &mut htab) }, 1);
        }
        for (i, k) in keys.iter().enumerate() {
            let probe = Entry {
                key: k.as_ptr().cast_mut(),
                data: core::ptr::null_mut(),
            };
            let mut ret: *mut Entry = core::ptr::null_mut();
            // SAFETY: as above.
            assert_eq!(unsafe { hsearch_r(probe, FIND, &mut ret, &mut htab) }, 1);
            // SAFETY: ret points into the table.
            assert_eq!(unsafe { (*ret).data } as usize, i + 1);
        }
        let missing = std::ffi::CString::new("nope").unwrap();
        let probe = Entry {
            key: missing.as_ptr().cast_mut(),
            data: core::ptr::null_mut(),
        };
        let mut ret: *mut Entry = core::ptr::null_mut();
        // SAFETY: as above.
        assert_eq!(unsafe { hsearch_r(probe, FIND, &mut ret, &mut htab) }, 0);
        assert!(ret.is_null());
        // SAFETY: created above.
        unsafe { hdestroy_r(&mut htab) };
        assert!(htab.tab.is_null());
    }

    #[test]
    fn lsearch_appends_lfind_does_not() {
        let mut arr = [0u64; 8];
        arr[0] = 5;
        arr[1] = 7;
        let mut n = 2usize;
        let key = 9u64;
        let kp = (&raw const key).cast::<c_void>();
        // SAFETY: room for 8 elements.
        let missing = unsafe { lfind(kp, arr.as_ptr().cast(), &n, 8, cmp_u64) };
        assert!(missing.is_null());
        // SAFETY: as above.
        let added = unsafe { lsearch(kp, arr.as_mut_ptr().cast(), &mut n, 8, cmp_u64) };
        assert_eq!(n, 3);
        // SAFETY: lsearch returns a pointer into arr.
        assert_eq!(unsafe { *added.cast::<u64>() }, 9);
        // SAFETY: as above.
        let found = unsafe { lfind(kp, arr.as_ptr().cast(), &n, 8, cmp_u64) };
        assert_eq!(found, added);
    }

    #[test]
    fn insque_remque_links() {
        #[repr(C)]
        struct Q {
            next: *mut Q,
            prev: *mut Q,
            v: i32,
        }
        let mut a = Q {
            next: core::ptr::null_mut(),
            prev: core::ptr::null_mut(),
            v: 1,
        };
        let mut b = Q {
            next: core::ptr::null_mut(),
            prev: core::ptr::null_mut(),
            v: 2,
        };
        let mut c = Q {
            next: core::ptr::null_mut(),
            prev: core::ptr::null_mut(),
            v: 3,
        };
        // SAFETY: Q starts with next/prev.
        unsafe {
            insque((&raw mut a).cast(), core::ptr::null_mut());
            insque((&raw mut c).cast(), (&raw mut a).cast());
            insque((&raw mut b).cast(), (&raw mut a).cast());
            assert_eq!((*a.next).v, 2);
            assert_eq!((*(*a.next).next).v, 3);
            assert_eq!((*c.prev).v, 2);
            remque((&raw mut b).cast());
            assert_eq!((*a.next).v, 3);
            assert_eq!((*c.prev).v, 1);
        }
    }
}
