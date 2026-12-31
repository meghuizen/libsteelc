//! Library path resolution policy.
//!
//! No environment influence, ever, in this phase: LD_LIBRARY_PATH and
//! LD_PRELOAD are not read (TODO phase 2: an opt-in, AT_SECURE-scrubbed
//! search-path extension if a real need appears). The rules:
//!
//! - A name containing '/' is used as-is (absolute, or relative to the
//!   CWD — the caller asked for that exact file).
//! - A bare name searches the requesting object's DT_RUNPATH (DT_NEEDED
//!   resolution only; validated components: absolute, no '$'-expansion,
//!   no empty entries), then the fixed [`crate::FIXED_SEARCH`] list.
//! - musl's own soname aliases (libc/libm/libpthread/... and the glibc
//!   equivalents) are satisfied by the main program itself: the
//!   take-charge binary IS libc.

use crate::error::DlError;
use crate::{FIXED_SEARCH, MAX_PATH};
use steelc_sys as sys;

/// Library names that resolve to the main program (our libc.a already
/// provides them): musl's alias set plus the glibc sonames, so existing
/// binaries' DT_NEEDED entries are satisfied without loading foreign
/// libc code.
pub const LIBC_NAMES: &[&[u8]] = &[
    b"libc.so",
    b"libc.so.6",
    b"libm.so.6",
    b"libpthread.so.0",
    b"libdl.so.2",
    b"librt.so.1",
    b"libutil.so.1",
    b"libresolv.so.2",
];

/// Arch-specific musl/glibc loader+libc sonames, same treatment.
#[cfg(target_arch = "x86_64")]
pub const LIBC_NAMES_ARCH: &[&[u8]] = &[
    b"libc.musl-x86_64.so.1",
    b"ld-musl-x86_64.so.1",
    b"ld-linux-x86-64.so.2",
];
/// Arch-specific musl/glibc loader+libc sonames, same treatment.
#[cfg(target_arch = "aarch64")]
pub const LIBC_NAMES_ARCH: &[&[u8]] = &[
    b"libc.musl-aarch64.so.1",
    b"ld-musl-aarch64.so.1",
    b"ld-linux-aarch64.so.1",
];
/// Arch-specific musl/glibc loader+libc sonames, same treatment.
#[cfg(target_arch = "riscv64")]
pub const LIBC_NAMES_ARCH: &[&[u8]] = &[
    b"libc.musl-riscv64.so.1",
    b"ld-musl-riscv64.so.1",
    b"ld-linux-riscv64-lp64d.so.1",
];

/// Does `name` denote the libc the main program already is?
pub fn is_libc_name(name: &[u8]) -> bool {
    LIBC_NAMES.iter().any(|n| *n == name) || LIBC_NAMES_ARCH.iter().any(|n| *n == name)
}

/// A NUL-terminated path buffer.
pub struct PathBuf {
    /// The bytes (NUL at `len`).
    pub buf: [u8; MAX_PATH],
    /// Length excluding the NUL.
    pub len: usize,
}

impl PathBuf {
    fn from_parts(dir: &[u8], name: &[u8]) -> Option<PathBuf> {
        let need = dir.len() + 1 + name.len();
        if need >= MAX_PATH {
            return None;
        }
        let mut p = PathBuf {
            buf: [0; MAX_PATH],
            len: 0,
        };
        p.buf[..dir.len()].copy_from_slice(dir);
        p.buf[dir.len()] = b'/';
        p.buf[dir.len() + 1..need].copy_from_slice(name);
        p.len = need;
        Some(p)
    }

    /// The path bytes (no NUL).
    pub fn bytes(&self) -> &[u8] {
        &self.buf[..self.len]
    }
}

/// Is `comp` acceptable as a RUNPATH component? Absolute, non-empty,
/// and no '$' ($ORIGIN and friends are not expanded in phase 1 —
/// skipping beats misinterpreting).
fn runpath_component_ok(comp: &[u8]) -> bool {
    !comp.is_empty() && comp[0] == b'/' && !comp.contains(&b'$')
}

fn try_open(dir: &[u8], name: &[u8]) -> Option<(isize, PathBuf)> {
    let p = PathBuf::from_parts(dir, name)?;
    // SAFETY: p.buf is NUL-terminated at p.len.
    let fd = unsafe { sys::open_ro(p.buf.as_ptr()) };
    if fd >= 0 {
        Some((fd, p))
    } else {
        None
    }
}

/// Resolve `name` per the policy above and open it O_RDONLY|O_CLOEXEC.
/// `runpath` is the requesting object's DT_RUNPATH (colon list), only
/// set for DT_NEEDED resolution.
pub fn open_lib(name: &[u8], runpath: Option<&[u8]>) -> Result<(isize, PathBuf), DlError> {
    if name.is_empty() || name.len() >= MAX_PATH - 1 {
        return Err(DlError::BadPath);
    }
    if name.contains(&b'/') {
        let mut p = PathBuf {
            buf: [0; MAX_PATH],
            len: name.len(),
        };
        p.buf[..name.len()].copy_from_slice(name);
        // SAFETY: NUL-terminated by construction (buf zero-filled).
        let fd = unsafe { sys::open_ro(p.buf.as_ptr()) };
        return if fd >= 0 {
            Ok((fd, p))
        } else {
            Err(DlError::Open)
        };
    }
    if let Some(rp) = runpath {
        for comp in rp.split(|&b| b == b':') {
            if !runpath_component_ok(comp) {
                continue;
            }
            if let Some(hit) = try_open(comp, name) {
                return Ok(hit);
            }
        }
    }
    for dir in FIXED_SEARCH {
        if let Some(hit) = try_open(dir, name) {
            return Ok(hit);
        }
    }
    Err(DlError::Open)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn libc_names_match() {
        assert!(is_libc_name(b"libc.so.6"));
        assert!(is_libc_name(b"libc.so"));
        assert!(!is_libc_name(b"libz.so.1"));
    }

    #[test]
    fn runpath_components_validated() {
        assert!(runpath_component_ok(b"/usr/lib/x"));
        assert!(!runpath_component_ok(b""));
        assert!(!runpath_component_ok(b"relative/dir"));
        assert!(!runpath_component_ok(b"/opt/$ORIGIN/lib"));
    }

    #[test]
    fn join_bounds() {
        assert!(PathBuf::from_parts(&[b'a'; MAX_PATH], b"x").is_none());
        let p = PathBuf::from_parts(b"/lib", b"libz.so").unwrap();
        assert_eq!(p.bytes(), b"/lib/libz.so");
        assert_eq!(p.buf[p.len], 0);
    }
}
