//! Filesystem logic behind the cabi path surface: realpath's
//! O_PATH + /proc/self/fd resolution, POSIX shm name mapping (the
//! security-critical sanitation), temp-name randomization and the
//! statfs -> statvfs conversion. Syscalls via steelc-sys; errno values
//! are returned, never stored (cabi owns errno).

use steelc_sys as sys;

/// PATH_MAX (musl limits.h).
pub const PATH_MAX: usize = 4096;
/// NAME_MAX (musl limits.h).
pub const NAME_MAX: usize = 255;

const EINVAL: i32 = 22;
const ENAMETOOLONG: i32 = 36;
const ELOOP: i32 = 40;
const EIO: i32 = 5;

const AT_FDCWD: i32 = -100;
const AT_EMPTY_PATH: i32 = 0x1000;

/// Build "/proc/self/fd/<fd>" into `buf`; returns the length (a NUL
/// follows, buf is zero-initialized by the caller).
pub fn proc_fd_path(fd: i32, buf: &mut [u8; 32]) -> usize {
    let mut p = 0;
    for &b in b"/proc/self/fd/" {
        buf[p] = b;
        p += 1;
    }
    let mut v = fd as u32;
    let start = p;
    loop {
        buf[p] = b'0' + (v % 10) as u8;
        p += 1;
        v /= 10;
        if v == 0 {
            break;
        }
    }
    buf[start..p].reverse();
    buf[p] = 0;
    p
}

/// (st_dev, st_ino) of a stat buffer: the first two u64 fields on all
/// our 64-bit arches (x86_64, aarch64, riscv64 — kernel == musl layout).
fn stat_dev_ino(st: &[u8; 144]) -> (u64, u64) {
    let dev = u64::from_ne_bytes(st[0..8].try_into().unwrap());
    let ino = u64::from_ne_bytes(st[8..16].try_into().unwrap());
    (dev, ino)
}

/// realpath core (musl's modern O_PATH approach): the caller already
/// opened `fd` with O_PATH|O_CLOEXEC|O_NONBLOCK; resolve it by reading
/// the /proc/self/fd symlink, then verify that the returned path still
/// names the same object (st_dev, st_ino) — a racing rename/unlink
/// cannot smuggle in a different file. Returns the resolved length;
/// `out[len]` is NUL.
pub fn realpath_fd(fd: i32, out: &mut [u8; PATH_MAX]) -> Result<usize, i32> {
    let mut proc = [0u8; 32];
    proc_fd_path(fd, &mut proc);
    // SAFETY: proc is NUL-terminated; out is PATH_MAX writable bytes.
    let r = unsafe { sys::readlinkat(AT_FDCWD, proc.as_ptr(), out.as_mut_ptr(), out.len()) };
    if r < 0 {
        return Err(-(r as i32));
    }
    let len = r as usize;
    if len >= PATH_MAX {
        return Err(ENAMETOOLONG);
    }
    out[len] = 0;
    // /proc gives absolute paths for fs objects; anything else
    // (anon inodes, "(deleted)" suffixes resolve to a non-path) must
    // not be returned as a canonical path.
    if out[0] != b'/' {
        return Err(EIO);
    }
    let mut st1 = [0u8; 144];
    let mut st2 = [0u8; 144];
    // SAFETY: empty path + AT_EMPTY_PATH stats fd itself; 144-byte stat.
    let r = unsafe { sys::fstatat(fd, c"".as_ptr().cast(), st1.as_mut_ptr(), AT_EMPTY_PATH) };
    if r < 0 {
        return Err(-(r as i32));
    }
    // SAFETY: out is NUL-terminated at len.
    let r = unsafe { sys::fstatat(AT_FDCWD, out.as_ptr(), st2.as_mut_ptr(), 0) };
    if r < 0 {
        return Err(-(r as i32));
    }
    if stat_dev_ino(&st1) != stat_dev_ino(&st2) {
        return Err(ELOOP);
    }
    Ok(len)
}

/// POSIX shm name -> "/dev/shm/<name>" (musl's __shm_mapname rules).
/// Security-critical sanitation: leading slashes are stripped, the
/// remainder must be one single non-empty component — no '/', no "."
/// or ".." — so a hostile name can never traverse out of /dev/shm.
/// `name` is the name without its NUL. On success `buf` holds the
/// NUL-terminated path.
pub fn shm_mapname(name: &[u8], buf: &mut [u8; NAME_MAX + 10]) -> Result<(), i32> {
    let mut s = name;
    while let Some((b'/', rest)) = s.split_first() {
        s = rest;
    }
    if s.is_empty() || s.contains(&b'/') || s == b"." || s == b".." {
        return Err(EINVAL);
    }
    if s.len() > NAME_MAX {
        return Err(ENAMETOOLONG);
    }
    buf[..9].copy_from_slice(b"/dev/shm/");
    buf[9..9 + s.len()].copy_from_slice(s);
    buf[9 + s.len()] = 0;
    Ok(())
}

/// Fill a template's X region with random alphanumerics. Entropy from
/// the kernel CSPRNG via the per-thread fast path (rt::random) — never
/// musl's clock mix, and no syscall per name (SECURITY.md, Randomness).
pub fn randname(xs: &mut [u8]) {
    const ALPHA: &[u8; 62] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    let mut rnd = [0u8; 16];
    let n = xs.len().min(rnd.len());
    steelc_rt::random::fast_random_bytes(&mut rnd[..n]);
    for (x, r) in xs.iter_mut().zip(rnd) {
        *x = ALPHA[(r % 62) as usize];
    }
}

/// struct statfs: musl's generic bits/statfs.h, which on our 64-bit
/// arches is exactly the kernel's statfs layout (the syscall writes it
/// in place).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct StatFs {
    /// Filesystem type magic.
    pub f_type: u64,
    /// Optimal transfer block size.
    pub f_bsize: u64,
    /// Total/free/available blocks.
    pub f_blocks: u64,
    /// Free blocks.
    pub f_bfree: u64,
    /// Blocks available to unprivileged users.
    pub f_bavail: u64,
    /// Total/free file nodes.
    pub f_files: u64,
    /// Free file nodes.
    pub f_ffree: u64,
    /// Filesystem id (fsid_t: two ints).
    pub f_fsid: [i32; 2],
    /// Maximum name length.
    pub f_namelen: u64,
    /// Fragment size.
    pub f_frsize: u64,
    /// Mount flags.
    pub f_flags: u64,
    /// Padding.
    pub f_spare: [u64; 4],
}

/// struct statvfs: musl's sys/statvfs.h on 64-bit little-endian (the
/// alignment bitfield next to f_fsid is zero-width there).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct StatVfs {
    /// Block size.
    pub f_bsize: u64,
    /// Fragment size.
    pub f_frsize: u64,
    /// Total blocks (in f_frsize units).
    pub f_blocks: u64,
    /// Free blocks.
    pub f_bfree: u64,
    /// Blocks available to unprivileged users.
    pub f_bavail: u64,
    /// Total inodes.
    pub f_files: u64,
    /// Free inodes.
    pub f_ffree: u64,
    /// Inodes available to unprivileged users.
    pub f_favail: u64,
    /// Filesystem id.
    pub f_fsid: u64,
    /// Mount flags.
    pub f_flag: u64,
    /// Maximum filename length.
    pub f_namemax: u64,
    /// Filesystem type magic (musl extension field).
    pub f_type: u32,
    /// Reserved.
    pub __reserved: [i32; 5],
}

/// The statfs -> statvfs conversion, field for field as musl's fixup().
pub fn statvfs_from_statfs(k: &StatFs) -> StatVfs {
    StatVfs {
        f_bsize: k.f_bsize,
        f_frsize: if k.f_frsize != 0 {
            k.f_frsize
        } else {
            k.f_bsize
        },
        f_blocks: k.f_blocks,
        f_bfree: k.f_bfree,
        f_bavail: k.f_bavail,
        f_files: k.f_files,
        f_ffree: k.f_ffree,
        f_favail: k.f_ffree,
        f_fsid: k.f_fsid[0] as u32 as u64,
        f_flag: k.f_flags,
        f_namemax: k.f_namelen,
        f_type: k.f_type as u32,
        __reserved: [0; 5],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use core::mem::{align_of, offset_of, size_of};

    #[test]
    fn statfs_layout_matches_musl() {
        // musl generic bits/statfs.h on 64-bit: 120 bytes.
        assert_eq!(size_of::<StatFs>(), 120);
        assert_eq!(align_of::<StatFs>(), 8);
        assert_eq!(offset_of!(StatFs, f_files), 40);
        assert_eq!(offset_of!(StatFs, f_fsid), 56);
        assert_eq!(offset_of!(StatFs, f_namelen), 64);
        assert_eq!(offset_of!(StatFs, f_spare), 88);
    }

    #[test]
    fn statvfs_layout_matches_musl() {
        // musl sys/statvfs.h on 64-bit LE: 112 bytes.
        assert_eq!(size_of::<StatVfs>(), 112);
        assert_eq!(align_of::<StatVfs>(), 8);
        assert_eq!(offset_of!(StatVfs, f_fsid), 64);
        assert_eq!(offset_of!(StatVfs, f_flag), 72);
        assert_eq!(offset_of!(StatVfs, f_namemax), 80);
        assert_eq!(offset_of!(StatVfs, f_type), 88);
    }

    #[test]
    fn statvfs_fixup_matches_musl() {
        let k = StatFs {
            f_type: 0x9123_683e,
            f_bsize: 4096,
            f_frsize: 0, // musl: frsize falls back to bsize when 0
            f_blocks: 100,
            f_bfree: 60,
            f_bavail: 50,
            f_files: 10,
            f_ffree: 7,
            f_fsid: [3, 4],
            f_namelen: 255,
            f_flags: 0x1001,
            f_spare: [0; 4],
        };
        let v = statvfs_from_statfs(&k);
        assert_eq!(v.f_frsize, 4096);
        assert_eq!(v.f_favail, 7); // musl maps favail from ffree
        assert_eq!(v.f_fsid, 3);
        assert_eq!(v.f_flag, 0x1001);
        assert_eq!(v.f_namemax, 255);
        assert_eq!(v.f_type, 0x9123_683e);
    }

    #[test]
    fn shm_mapname_accepts_and_rejects() {
        let mut buf = [0u8; NAME_MAX + 10];
        assert!(shm_mapname(b"/queue", &mut buf).is_ok());
        assert_eq!(&buf[..16], b"/dev/shm/queue\0\0");
        assert!(shm_mapname(b"///multi", &mut buf).is_ok());
        // Traversal and multi-component names must be rejected.
        assert_eq!(shm_mapname(b"", &mut buf), Err(EINVAL));
        assert_eq!(shm_mapname(b"/", &mut buf), Err(EINVAL));
        assert_eq!(shm_mapname(b".", &mut buf), Err(EINVAL));
        assert_eq!(shm_mapname(b"..", &mut buf), Err(EINVAL));
        assert_eq!(shm_mapname(b"/../etc", &mut buf), Err(EINVAL));
        assert_eq!(shm_mapname(b"a/b", &mut buf), Err(EINVAL));
        assert_eq!(shm_mapname(b"a/../b", &mut buf), Err(EINVAL));
        let long = [b'x'; NAME_MAX + 1];
        assert_eq!(shm_mapname(&long, &mut buf), Err(ENAMETOOLONG));
        // Exactly NAME_MAX fits.
        let edge = [b'x'; NAME_MAX];
        assert!(shm_mapname(&edge, &mut buf).is_ok());
    }

    #[test]
    fn randname_is_alnum_and_varies() {
        let mut a = [0u8; 6];
        let mut b = [0u8; 6];
        randname(&mut a);
        randname(&mut b);
        for &c in a.iter().chain(b.iter()) {
            assert!(c.is_ascii_alphanumeric());
        }
        // 62^-6 collision chance: a repeat means getrandom is broken.
        assert_ne!(a, b);
    }

    #[test]
    fn proc_fd_path_formats() {
        let mut buf = [0u8; 32];
        let n = proc_fd_path(0, &mut buf);
        assert_eq!(&buf[..n], b"/proc/self/fd/0");
        let n = proc_fd_path(1234, &mut buf);
        assert_eq!(&buf[..n], b"/proc/self/fd/1234");
    }

    #[test]
    fn realpath_fd_resolves_and_verifies() {
        // Hosted test: use std to set the scene, our code to resolve.
        let dir = std::env::temp_dir().join(format!("steelc-rp-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("target.txt");
        std::fs::write(&file, b"x").unwrap();
        let link = dir.join("link");
        let _ = std::fs::remove_file(&link);
        std::os::unix::fs::symlink(&file, &link).unwrap();

        use std::os::unix::ffi::OsStringExt;
        let mut p = std::path::PathBuf::from(&link).into_os_string().into_vec();
        p.push(0);
        const O_PATH: usize = 0o10000000;
        const O_CLOEXEC: usize = 0o2000000;
        const O_NONBLOCK: usize = 0o4000;
        // SAFETY: p is NUL-terminated.
        let fd = unsafe { sys::open_at(p.as_ptr(), O_PATH | O_CLOEXEC | O_NONBLOCK, 0) };
        assert!(fd >= 0);
        let mut out = [0u8; PATH_MAX];
        let len = realpath_fd(fd, &mut out).unwrap();
        sys::close(fd as isize);
        let resolved = std::str::from_utf8(&out[..len]).unwrap();
        let expect = std::fs::canonicalize(&file).unwrap();
        assert_eq!(resolved, expect.to_str().unwrap());

        std::fs::remove_file(&link).unwrap();
        std::fs::remove_file(&file).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }
}
