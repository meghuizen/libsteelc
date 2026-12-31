//! getopt(3): musl's semantics (POSIXLY_CORRECT-style: stop at the
//! first non-option; no argv permutation — matching musl exactly).
//! The optind/optarg/opterr/optopt data symbols live in cabi; this is
//! the pure state machine. TODO phase 2: getopt_long.

use core::ffi::c_char;

/// Mutable getopt state, mirrored to the public data symbols by cabi.
pub struct State {
    /// Public optind: next argv index.
    pub optind: i32,
    /// Position inside a clustered option argument (musl __optpos).
    pub optpos: usize,
    /// Public optarg.
    pub optarg: *mut c_char,
    /// Public optopt: the failing option char.
    pub optopt: i32,
}

/// One getopt step. Returns the option char, -1 at the end, '?' on an
/// unknown option or (':' when optstring starts with ':') on a missing
/// argument. `error` output: Some(unknown char) when a diagnostic
/// should be printed (opterr handling is cabi's).
///
/// # Safety
/// `argv` is the NULL-terminated argv of length >= argc; strings are
/// NUL-terminated.
pub unsafe fn getopt_step(
    st: &mut State,
    argc: i32,
    argv: *const *mut c_char,
    optstring: &[u8],
) -> (i32, Option<(u8, bool)>) {
    st.optarg = core::ptr::null_mut();
    if st.optind >= argc {
        return (-1, None);
    }
    // SAFETY: optind < argc.
    let arg = unsafe { *argv.offset(st.optind as isize) };
    if arg.is_null() {
        return (-1, None);
    }
    // SAFETY: NUL-terminated per contract.
    let a = |i: usize| unsafe { *arg.add(i) as u8 };
    if a(0) != b'-' || a(1) == 0 {
        return (-1, None);
    }
    if a(1) == b'-' && a(2) == 0 {
        st.optind += 1;
        return (-1, None);
    }
    if st.optpos == 0 {
        st.optpos = 1;
    }
    let c = a(st.optpos);
    st.optpos += 1;
    let next_arg = a(st.optpos) == 0;
    if next_arg {
        st.optind += 1;
        st.optpos = 0;
    }
    let colon = optstring.first() == Some(&b':');
    let spec = optstring.iter().position(|&s| s == c && c != b':');
    let Some(si) = spec else {
        st.optopt = i32::from(c);
        if !next_arg {
            // Stay within this cluster.
        }
        return (i32::from(b'?'), Some((c, colon)));
    };
    let wants_arg = optstring.get(si + 1) == Some(&b':');
    if wants_arg {
        if !next_arg {
            // Rest of this argv word is the argument.
            // SAFETY: inside the same NUL-terminated string.
            st.optarg = unsafe { arg.add(st.optpos) };
            st.optind += 1;
            st.optpos = 0;
        } else if st.optind < argc {
            // SAFETY: optind < argc.
            st.optarg = unsafe { *argv.offset(st.optind as isize) };
            st.optind += 1;
        } else {
            st.optopt = i32::from(c);
            let r = if colon {
                i32::from(b':')
            } else {
                i32::from(b'?')
            };
            return (r, if colon { None } else { Some((c, colon)) });
        }
    }
    (i32::from(c), None)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(args: &[&str], optstring: &str) -> (Vec<i32>, Vec<Option<String>>, i32) {
        let mut storage: Vec<Vec<u8>> = args
            .iter()
            .map(|a| {
                let mut v = a.as_bytes().to_vec();
                v.push(0);
                v
            })
            .collect();
        let mut ptrs: Vec<*mut c_char> = storage
            .iter_mut()
            .map(|v| v.as_mut_ptr().cast::<c_char>())
            .collect();
        ptrs.push(core::ptr::null_mut());
        let mut st = State {
            optind: 1,
            optpos: 0,
            optarg: core::ptr::null_mut(),
            optopt: 0,
        };
        let mut codes = Vec::new();
        let mut argsv = Vec::new();
        loop {
            // SAFETY: ptrs built above, NULL-terminated.
            let (c, _) = unsafe {
                getopt_step(
                    &mut st,
                    args.len() as i32,
                    ptrs.as_ptr(),
                    optstring.as_bytes(),
                )
            };
            if c == -1 {
                break;
            }
            codes.push(c);
            argsv.push(if st.optarg.is_null() {
                None
            } else {
                let mut s = String::new();
                let mut p = st.optarg;
                // SAFETY: test strings NUL-terminated.
                unsafe {
                    while *p != 0 {
                        s.push(*p as u8 as char);
                        p = p.add(1);
                    }
                }
                Some(s)
            });
        }
        (codes, argsv, st.optind)
    }

    #[test]
    fn parses_clusters_and_args() {
        let (c, a, optind) = run(&["prog", "-ab", "-o", "out", "file"], "abo:");
        assert_eq!(c, vec![i32::from(b'a'), i32::from(b'b'), i32::from(b'o')]);
        assert_eq!(a[2].as_deref(), Some("out"));
        assert_eq!(optind, 4);
        // Attached argument.
        let (c, a, _) = run(&["prog", "-oout"], "o:");
        assert_eq!(c, vec![i32::from(b'o')]);
        assert_eq!(a[0].as_deref(), Some("out"));
        // Unknown option.
        let (c, _, _) = run(&["prog", "-x"], "a");
        assert_eq!(c, vec![i32::from(b'?')]);
        // Missing argument with leading colon.
        let (c, _, _) = run(&["prog", "-o"], ":o:");
        assert_eq!(c, vec![i32::from(b':')]);
        // "--" terminator.
        let (c, _, optind) = run(&["prog", "--", "-a"], "a");
        assert!(c.is_empty());
        assert_eq!(optind, 2);
    }
}
