//! glob(3): POSIX pathname expansion over fnmatch + getdents64.
//! Allocation via steelc-alloc (glob_t owns its strings; globfree
//! releases them). Sorting via our heapsort. Recursion depth is the
//! number of pattern segments (caller-bounded); each level holds only
//! indices, the path lives in one shared heap buffer.

use crate::fnmatch::{fnmatch, FNM_NOESCAPE, FNM_PERIOD};

/// Return directories with a trailing `/`.
pub const GLOB_MARK: i32 = 0x2;
/// Do not sort.
pub const GLOB_NOSORT: i32 = 0x4;
/// Return the pattern itself when nothing matches.
pub const GLOB_NOCHECK: i32 = 0x10;
/// Append to a previous glob_t.
pub const GLOB_APPEND: i32 = 0x20;
/// Backslash is literal.
pub const GLOB_NOESCAPE: i32 = 0x40;
/// Out of memory.
pub const GLOB_NOSPACE: i32 = 1;
/// Read error (with GLOB_ERR).
pub const GLOB_ABORTED: i32 = 2;
/// No matches.
pub const GLOB_NOMATCH: i32 = 3;

/// musl glob_t prefix: gl_pathc, gl_pathv, gl_offs.
#[repr(C)]
pub struct GlobT {
    /// Number of matched paths.
    pub gl_pathc: usize,
    /// NULL-terminated vector of paths.
    pub gl_pathv: *mut *mut u8,
    /// Reserved leading NULL slots (GLOB_DOOFFS; we honor existing 0).
    pub gl_offs: usize,
}

struct Paths {
    v: *mut *mut u8,
    len: usize,
    cap: usize,
}

impl Paths {
    fn new() -> Self {
        Paths {
            v: core::ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }
    fn push(&mut self, s: *mut u8) -> Result<(), ()> {
        if self.len == self.cap {
            let ncap = if self.cap == 0 { 16 } else { self.cap * 2 };
            let nv = steelc_alloc::malloc(ncap * 8).cast::<*mut u8>();
            if nv.is_null() {
                return Err(());
            }
            // SAFETY: old block holds len pointers.
            unsafe {
                core::ptr::copy_nonoverlapping(self.v, nv, self.len);
            }
            if !self.v.is_null() {
                steelc_alloc::free(self.v.cast());
            }
            self.v = nv;
            self.cap = ncap;
        }
        // SAFETY: len < cap.
        unsafe { *self.v.add(self.len) = s };
        self.len += 1;
        Ok(())
    }
}

fn heap_str(s: &[u8]) -> *mut u8 {
    let p = steelc_alloc::malloc(s.len() + 1);
    if !p.is_null() {
        // SAFETY: sized above.
        unsafe {
            core::ptr::copy_nonoverlapping(s.as_ptr(), p, s.len());
            *p.add(s.len()) = 0;
        }
    }
    p
}

/// A growable byte path on the heap.
struct PathBuf {
    p: *mut u8,
    len: usize,
    cap: usize,
}

impl PathBuf {
    fn new() -> Option<Self> {
        let p = steelc_alloc::malloc(256);
        if p.is_null() {
            return None;
        }
        Some(PathBuf {
            p,
            len: 0,
            cap: 256,
        })
    }
    fn truncate(&mut self, n: usize) {
        self.len = n;
    }
    fn push(&mut self, s: &[u8]) -> Result<(), ()> {
        if self.len + s.len() + 1 > self.cap {
            let ncap = (self.len + s.len() + 1).next_power_of_two();
            let np = steelc_alloc::malloc(ncap);
            if np.is_null() {
                return Err(());
            }
            // SAFETY: old holds len bytes.
            unsafe {
                core::ptr::copy_nonoverlapping(self.p, np, self.len);
                steelc_alloc::free(self.p.cast());
            }
            self.p = np;
            self.cap = ncap;
        }
        // SAFETY: capacity ensured.
        unsafe { core::ptr::copy_nonoverlapping(s.as_ptr(), self.p.add(self.len), s.len()) };
        self.len += s.len();
        Ok(())
    }
    fn as_cstr(&mut self) -> *const u8 {
        // SAFETY: push keeps one spare byte.
        unsafe { *self.p.add(self.len) = 0 };
        self.p
    }
    fn bytes(&self) -> &[u8] {
        // SAFETY: len bytes written.
        unsafe { core::slice::from_raw_parts(self.p, self.len) }
    }
}

impl Drop for PathBuf {
    fn drop(&mut self) {
        steelc_alloc::free(self.p.cast());
    }
}

fn is_dir(path: *const u8) -> bool {
    let mut st = [0u8; 144];
    // SAFETY: NUL-terminated path, stat-sized buffer.
    if unsafe { steelc_sys::fstatat(-100, path, st.as_mut_ptr(), 0) } != 0 {
        return false;
    }
    // st_mode at offset 24 on x86_64/aarch64/riscv64 kernel stat? No:
    // x86_64: st_mode at 24 (u32); aarch64/riscv64: at 16. Use cfg.
    #[cfg(target_arch = "x86_64")]
    const MODE_OFF: usize = 24;
    #[cfg(not(target_arch = "x86_64"))]
    const MODE_OFF: usize = 16;
    let mode = u32::from_ne_bytes([
        st[MODE_OFF],
        st[MODE_OFF + 1],
        st[MODE_OFF + 2],
        st[MODE_OFF + 3],
    ]);
    mode & 0o170000 == 0o040000
}

fn has_meta(seg: &[u8], noescape: bool) -> bool {
    let mut i = 0;
    while i < seg.len() {
        match seg[i] {
            b'*' | b'?' | b'[' => return true,
            b'\\' if !noescape => i += 1,
            _ => {}
        }
        i += 1;
    }
    false
}

/// Strip backslash escapes from a literal segment.
fn unescape(seg: &[u8], out: &mut PathBuf, noescape: bool) -> Result<(), ()> {
    if noescape {
        return out.push(seg);
    }
    let mut i = 0;
    while i < seg.len() {
        if seg[i] == b'\\' && i + 1 < seg.len() {
            i += 1;
        }
        out.push(&seg[i..=i])?;
        i += 1;
    }
    Ok(())
}

/// Recursive walk: match `segments` against the directory in `path`.
fn walk(path: &mut PathBuf, segments: &[&[u8]], flags: i32, out: &mut Paths) -> Result<(), i32> {
    let Some((seg, rest)) = segments.split_first() else {
        return Ok(());
    };
    let base = path.len;
    if !has_meta(seg, flags & GLOB_NOESCAPE != 0) {
        // Literal segment: descend without reading the directory.
        if base > 0 && path.bytes().last() != Some(&b'/') {
            path.push(b"/").map_err(|_| GLOB_NOSPACE)?;
        }
        unescape(seg, path, flags & GLOB_NOESCAPE != 0).map_err(|_| GLOB_NOSPACE)?;
        let exists = {
            let c = path.as_cstr();
            let mut st = [0u8; 144];
            // SAFETY: NUL-terminated.
            unsafe { steelc_sys::fstatat(-100, c, st.as_mut_ptr(), 0) == 0 }
        };
        if exists {
            if rest.is_empty() {
                let mark = flags & GLOB_MARK != 0 && is_dir(path.as_cstr());
                push_result(out, path, mark)?;
            } else {
                walk(path, rest, flags, out)?;
            }
        }
        path.truncate(base);
        return Ok(());
    }
    // Wildcard segment: read the directory at `path`.
    let dirfd = {
        let dirpath = if base == 0 {
            c".".as_ptr().cast::<u8>()
        } else {
            path.as_cstr()
        };
        const O_RDONLY: usize = 0;
        const O_DIRECTORY: usize = 0o200000;
        const O_CLOEXEC: usize = 0o2000000;
        // SAFETY: NUL-terminated.
        unsafe { steelc_sys::open_at(dirpath, O_RDONLY | O_DIRECTORY | O_CLOEXEC, 0) }
    };
    if dirfd < 0 {
        return Ok(()); // Unreadable dir: no matches (GLOB_ERR is TODO phase 2).
    }
    let mut buf = [0u8; 2048];
    let fm = FNM_PERIOD
        | if flags & GLOB_NOESCAPE != 0 {
            FNM_NOESCAPE
        } else {
            0
        };
    loop {
        // SAFETY: buffer above.
        let n = unsafe { steelc_sys::getdents64(dirfd, buf.as_mut_ptr(), 2048) };
        if n <= 0 {
            break;
        }
        let mut pos = 0usize;
        while pos < n as usize {
            let rec = &buf[pos..];
            let reclen = u16::from_ne_bytes([rec[16], rec[17]]) as usize;
            // Name starts at 19 (ino 8, off 8, reclen 2, type 1).
            let name_area = &rec[19..reclen];
            let name_len = name_area
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(name_area.len());
            let name = &name_area[..name_len];
            pos += reclen;
            if name == b"." || name == b".." {
                continue;
            }
            if fnmatch(seg, name, fm) != 0 {
                continue;
            }
            let save = path.len;
            if save > 0 && path.bytes().last() != Some(&b'/') {
                path.push(b"/").map_err(|_| close_err(dirfd))?;
            }
            path.push(name).map_err(|_| close_err(dirfd))?;
            if rest.is_empty() {
                let mark = flags & GLOB_MARK != 0 && is_dir(path.as_cstr());
                push_result(out, path, mark).inspect_err(|_| {
                    steelc_sys::close(dirfd as isize);
                })?;
            } else if is_dir(path.as_cstr()) {
                walk(path, rest, flags, out).inspect_err(|_| {
                    steelc_sys::close(dirfd as isize);
                })?;
            }
            path.truncate(save);
        }
    }
    steelc_sys::close(dirfd as isize);
    Ok(())
}

fn close_err(fd: i32) -> i32 {
    steelc_sys::close(fd as isize);
    GLOB_NOSPACE
}

fn push_result(out: &mut Paths, path: &mut PathBuf, mark: bool) -> Result<(), i32> {
    let bytes = path.bytes();
    let p = if mark {
        let s = steelc_alloc::malloc(bytes.len() + 2);
        if !s.is_null() {
            // SAFETY: sized above.
            unsafe {
                core::ptr::copy_nonoverlapping(bytes.as_ptr(), s, bytes.len());
                *s.add(bytes.len()) = b'/';
                *s.add(bytes.len() + 1) = 0;
            }
        }
        s
    } else {
        heap_str(bytes)
    };
    if p.is_null() {
        return Err(GLOB_NOSPACE);
    }
    out.push(p).map_err(|_| GLOB_NOSPACE)
}

/// Pointer heapsort in strcmp order (O(n log n) worst case, in place).
///
/// # Safety
/// `v` holds `n` valid NUL-terminated strings.
unsafe fn sort_paths(v: *mut *mut u8, n: usize) {
    let less = |a: *mut u8, b: *mut u8| -> bool {
        // SAFETY: NUL-terminated per contract.
        unsafe {
            steelc_simdstr::kernels::strcmp::strcmp::<steelc_simdstr::lanes::swar::Swar>(a, b) < 0
        }
    };
    let sift = |v: *mut *mut u8, mut root: usize, len: usize| {
        loop {
            let l = 2 * root + 1;
            if l >= len {
                break;
            }
            let mut big = l;
            // SAFETY: indices < len.
            unsafe {
                if l + 1 < len && less(*v.add(l), *v.add(l + 1)) {
                    big = l + 1;
                }
                if !less(*v.add(root), *v.add(big)) {
                    break;
                }
                core::ptr::swap(v.add(root), v.add(big));
            }
            root = big;
        }
    };
    for i in (0..n / 2).rev() {
        sift(v, i, n);
    }
    for end in (1..n).rev() {
        // SAFETY: indices < n.
        unsafe { core::ptr::swap(v, v.add(end)) };
        sift(v, 0, end);
    }
}

/// glob(3) core. `pattern` is a byte slice without NUL.
pub fn glob(pattern: &[u8], flags: i32, g: &mut GlobT) -> i32 {
    let mut out = Paths::new();
    let absolute = pattern.first() == Some(&b'/');
    let mut path = match PathBuf::new() {
        Some(p) => p,
        None => return GLOB_NOSPACE,
    };
    if absolute && path.push(b"/").is_err() {
        return GLOB_NOSPACE;
    }
    // Split into segments; cap segment count to bound recursion.
    let mut segs: [&[u8]; 64] = [b""; 64];
    let mut nsegs = 0;
    for seg in pattern.split(|&b| b == b'/') {
        if seg.is_empty() {
            continue;
        }
        if nsegs == 64 {
            return GLOB_NOSPACE;
        }
        segs[nsegs] = seg;
        nsegs += 1;
    }
    let rc = if nsegs == 0 {
        Ok(())
    } else {
        walk(&mut path, &segs[..nsegs], flags, &mut out)
    };
    if let Err(e) = rc {
        return e;
    }
    if out.len == 0 {
        if flags & GLOB_NOCHECK != 0 {
            let p = heap_str(pattern);
            if p.is_null() || out.push(p).is_err() {
                return GLOB_NOSPACE;
            }
        } else {
            return GLOB_NOMATCH;
        }
    }
    // Sort (heapsort; strcmp order) unless NOSORT.
    if flags & GLOB_NOSORT == 0 && out.len > 1 {
        // SAFETY: out.v holds len valid pointers.
        unsafe { sort_paths(out.v, out.len) };
    }
    // Build gl_pathv with gl_offs leading NULLs + NULL terminator.
    let prev = if flags & GLOB_APPEND != 0 {
        g.gl_pathc
    } else {
        0
    };
    let offs = g.gl_offs;
    let total = offs + prev + out.len + 1;
    let nv = steelc_alloc::malloc(total * 8).cast::<*mut u8>();
    if nv.is_null() {
        return GLOB_NOSPACE;
    }
    // SAFETY: nv sized for total pointers.
    unsafe {
        for i in 0..offs {
            *nv.add(i) = core::ptr::null_mut();
        }
        if prev > 0 && !g.gl_pathv.is_null() {
            core::ptr::copy_nonoverlapping(g.gl_pathv.add(offs), nv.add(offs), prev);
        }
        core::ptr::copy_nonoverlapping(out.v, nv.add(offs + prev), out.len);
        *nv.add(offs + prev + out.len) = core::ptr::null_mut();
        if flags & GLOB_APPEND != 0 && !g.gl_pathv.is_null() {
            steelc_alloc::free(g.gl_pathv.cast());
        }
        if !out.v.is_null() {
            steelc_alloc::free(out.v.cast());
        }
    }
    g.gl_pathc = prev + out.len;
    g.gl_pathv = nv;
    0
}

/// globfree(3).
///
/// # Safety
/// `g` was filled by glob and is not reused without re-globbing.
pub unsafe fn globfree(g: &mut GlobT) {
    if g.gl_pathv.is_null() {
        return;
    }
    // SAFETY: glob built this vector: offs NULLs, pathc strings, NULL.
    unsafe {
        for i in 0..g.gl_pathc {
            let p = *g.gl_pathv.add(g.gl_offs + i);
            if !p.is_null() {
                steelc_alloc::free(p.cast());
            }
        }
        steelc_alloc::free(g.gl_pathv.cast());
    }
    g.gl_pathv = core::ptr::null_mut();
    g.gl_pathc = 0;
}
