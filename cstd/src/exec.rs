//! execvp/posix_spawnp PATH search: musl's algorithm, allocation-free.
//!
//! The search is designed to run inside posix_spawn's CLONE_VM child,
//! so it must not allocate, lock or touch errno — all state lives in a
//! caller-provided buffer and the result travels as a -errno return
//! value. musl's rules, verbatim: a name containing '/' is executed
//! directly; otherwise every PATH entry is tried in order, an entry too
//! long for the buffer is skipped, EACCES is remembered (and reported
//! when nothing else ran), ENOENT/ENOTDIR continue the scan, any other
//! errno stops it. No ENOEXEC /bin/sh fallback: current musl has none,
//! and silently reinterpreting a binary as a shell script is an
//! injection hazard (SECURITY.md).

/// musl NAME_MAX.
pub const NAME_MAX: usize = 255;
/// musl PATH_MAX (including the NUL).
pub const PATH_MAX: usize = 4096;
/// Buffer size that fits every candidate: dir (< PATH_MAX) + '/' +
/// name (<= NAME_MAX) + NUL.
pub const EXEC_BUF: usize = PATH_MAX + NAME_MAX + 2;

/// musl's default PATH when the variable is unset.
pub const DEFAULT_PATH: &[u8] = b"/usr/local/bin:/bin:/usr/bin";

const ENOENT: i32 = 2;
const EACCES: i32 = 13;
const ENOTDIR: i32 = 20;
const ENAMETOOLONG: i32 = 36;

/// Search `path` (colon-separated, no NUL) for `file` (no NUL) and call
/// `exec` with each NUL-terminated candidate built in `buf`. `exec`
/// returns -errno on failure (execve semantics: success never returns).
/// Returns the final -errno per musl's rules.
pub fn search<F: FnMut(&[u8]) -> isize>(
    file: &[u8],
    path: &[u8],
    buf: &mut [u8; EXEC_BUF],
    mut exec: F,
) -> isize {
    if file.is_empty() {
        return -(ENOENT as isize);
    }
    if file.len() > NAME_MAX {
        return -(ENAMETOOLONG as isize);
    }
    // musl bounds the usable PATH prefix at PATH_MAX-1; a longer entry
    // is skipped by the per-entry length check below.
    let l = path.len().min(PATH_MAX - 1) + 1;
    let mut seen_eacces = false;
    let mut rest = path;
    loop {
        let (dir, more) = match rest.iter().position(|&b| b == b':') {
            Some(i) => (&rest[..i], Some(&rest[i + 1..])),
            None => (rest, None),
        };
        if dir.len() < l {
            // Build "dir/file\0" ("" means the current directory: "file").
            let mut at = dir.len();
            buf[..at].copy_from_slice(dir);
            if !dir.is_empty() {
                buf[at] = b'/';
                at += 1;
            }
            buf[at..at + file.len()].copy_from_slice(file);
            at += file.len();
            buf[at] = 0;
            let r = exec(&buf[..=at]);
            match -(r as i32) {
                EACCES => seen_eacces = true,
                ENOENT | ENOTDIR => {}
                e => return -(e as isize),
            }
        }
        match more {
            Some(m) => rest = m,
            None => break,
        }
    }
    -((if seen_eacces { EACCES } else { ENOENT }) as isize)
}

/// Full execvp-style driver: direct exec when `file` contains '/',
/// otherwise a PATH search with musl's default when `path` is None.
/// `exec` receives the NUL-terminated candidate; returns -errno.
pub fn execvp_with<F: FnMut(&[u8]) -> isize>(
    file: &[u8],
    path: Option<&[u8]>,
    buf: &mut [u8; EXEC_BUF],
    mut exec: F,
) -> isize {
    if file.is_empty() {
        return -(ENOENT as isize);
    }
    if file.contains(&b'/') {
        if file.len() + 1 > buf.len() {
            return -(ENAMETOOLONG as isize);
        }
        buf[..file.len()].copy_from_slice(file);
        buf[file.len()] = 0;
        return exec(&buf[..=file.len()]);
    }
    search(file, path.unwrap_or(DEFAULT_PATH), buf, exec)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(file: &[u8], path: &[u8], fail: &[(&[u8], i32)]) -> (isize, Vec<Vec<u8>>) {
        let mut buf = [0u8; EXEC_BUF];
        let mut tried = Vec::new();
        let r = search(file, path, &mut buf, |cand| {
            assert_eq!(*cand.last().unwrap(), 0);
            let c = &cand[..cand.len() - 1];
            tried.push(c.to_vec());
            for (p, e) in fail {
                if *p == c {
                    return -(*e as isize);
                }
            }
            -(ENOENT as isize)
        });
        (r, tried)
    }

    #[test]
    fn tries_entries_in_order() {
        let (r, tried) = run(b"prog", b"/a:/b/c:", &[]);
        assert_eq!(r, -(ENOENT as isize));
        assert_eq!(tried, [&b"/a/prog"[..], b"/b/c/prog", b"prog"]);
    }

    #[test]
    fn eacces_is_remembered() {
        let (r, _) = run(b"prog", b"/a:/b", &[(b"/a/prog", EACCES)]);
        assert_eq!(r, -(EACCES as isize));
    }

    #[test]
    fn hard_error_stops_the_scan() {
        const EIO: i32 = 5;
        let (r, tried) = run(b"prog", b"/a:/b", &[(b"/a/prog", EIO)]);
        assert_eq!(r, -(EIO as isize));
        assert_eq!(tried.len(), 1);
    }

    #[test]
    fn enotdir_continues() {
        let (r, tried) = run(b"prog", b"/a:/b", &[(b"/a/prog", ENOTDIR)]);
        assert_eq!(r, -(ENOENT as isize));
        assert_eq!(tried.len(), 2);
    }

    #[test]
    fn oversized_entry_is_skipped() {
        let long = vec![b'x'; PATH_MAX + 8];
        let mut path = long.clone();
        path.extend_from_slice(b":/ok");
        let (r, tried) = run(b"prog", &path, &[]);
        assert_eq!(r, -(ENOENT as isize));
        assert_eq!(tried, [b"/ok/prog"]);
    }

    #[test]
    fn name_too_long() {
        let name = [b'n'; NAME_MAX + 1];
        let (r, tried) = run(&name, b"/a", &[]);
        assert_eq!(r, -(ENAMETOOLONG as isize));
        assert!(tried.is_empty());
    }

    #[test]
    fn slash_goes_direct() {
        let mut buf = [0u8; EXEC_BUF];
        let mut tried = Vec::new();
        let r = execvp_with(b"./x/prog", Some(b"/ignored"), &mut buf, |cand| {
            tried.push(cand.to_vec());
            -(EACCES as isize)
        });
        assert_eq!(r, -(EACCES as isize));
        assert_eq!(tried, [&b"./x/prog\0"[..]]);
    }

    #[test]
    fn default_path_when_unset() {
        let mut buf = [0u8; EXEC_BUF];
        let mut tried = Vec::new();
        let r = execvp_with(b"prog", None, &mut buf, |cand| {
            tried.push(cand[..cand.len() - 1].to_vec());
            -(ENOENT as isize)
        });
        assert_eq!(r, -(ENOENT as isize));
        assert_eq!(
            tried,
            [&b"/usr/local/bin/prog"[..], b"/bin/prog", b"/usr/bin/prog"]
        );
    }

    #[test]
    fn empty_file_is_enoent() {
        let mut buf = [0u8; EXEC_BUF];
        assert_eq!(
            execvp_with(b"", None, &mut buf, |_| unreachable!()),
            -(ENOENT as isize)
        );
    }
}
