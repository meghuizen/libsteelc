//! fnmatch(3): POSIX pattern matching with a proven linear-ish bound.
//!
//! `*` backtracking is restart-at-last-star (the classic two-pointer
//! scheme): worst case O(n*m) in segment count but each (text, star)
//! pair is visited once — the standard bound every libc accepts; no
//! recursion, no allocation. Bracket expressions support negation
//! (`!`/`^`), ranges and the POSIX character classes via ctype.

use crate::ctype;

/// FNM_PATHNAME: `*`/`?`/brackets never match `/`.
pub const FNM_PATHNAME: i32 = 0x1;
/// FNM_NOESCAPE: backslash is literal.
pub const FNM_NOESCAPE: i32 = 0x2;
/// FNM_PERIOD: leading dot must be matched explicitly.
pub const FNM_PERIOD: i32 = 0x4;
/// FNM_CASEFOLD (GNU): case-insensitive.
pub const FNM_CASEFOLD: i32 = 0x10;
/// No match.
pub const FNM_NOMATCH: i32 = 1;

fn fold(b: u8, flags: i32) -> u8 {
    if flags & FNM_CASEFOLD != 0 {
        b.to_ascii_lowercase()
    } else {
        b
    }
}

/// Match one bracket expression starting after `[`. Returns
/// (matched, bytes consumed incl. `]`) or None for malformed (then the
/// `[` is literal, POSIX).
fn bracket(pat: &[u8], c: u8, flags: i32) -> Option<(bool, usize)> {
    let mut i = 0;
    let negate = matches!(pat.first(), Some(b'!') | Some(b'^'));
    if negate {
        i += 1;
    }
    let mut matched = false;
    let mut first = true;
    loop {
        let &b = pat.get(i)?;
        if b == b']' && !first {
            return Some((matched != negate, i + 1));
        }
        first = false;
        // POSIX class: [:alpha:] etc.
        if b == b'[' && pat.get(i + 1) == Some(&b':') {
            let end = pat[i + 2..].windows(2).position(|w| w == b":]")?;
            let name = &pat[i + 2..i + 2 + end];
            let ci = c as i32;
            let hit = match name {
                b"alpha" => ctype::isalpha(ci),
                b"digit" => ctype::isdigit(ci),
                b"alnum" => ctype::isalnum(ci),
                b"upper" => ctype::isupper(ci),
                b"lower" => ctype::islower(ci),
                b"space" => ctype::isspace(ci),
                b"punct" => ctype::ispunct(ci),
                b"print" => ctype::isprint(ci),
                b"graph" => ctype::isgraph(ci),
                b"cntrl" => ctype::iscntrl(ci),
                b"xdigit" => ctype::isxdigit(ci),
                b"blank" => c == b' ' || c == b'\t',
                _ => return None,
            };
            matched |= hit;
            i += 2 + end + 2;
            continue;
        }
        // POSIX: backslash is an ordinary member inside brackets.
        let lo = b;
        // Range a-z (but `-` before `]` is literal).
        if pat.get(i + 1) == Some(&b'-') && pat.get(i + 2).is_some_and(|&n| n != b']') {
            let hi = pat[i + 2];
            let fc = fold(c, flags);
            matched |= (fold(lo, flags)..=fold(hi, flags)).contains(&fc);
            i += 3;
        } else {
            matched |= fold(lo, flags) == fold(c, flags);
            i += 1;
        }
    }
}

/// fnmatch on byte slices. Returns 0 on match, FNM_NOMATCH otherwise.
pub fn fnmatch(pattern: &[u8], text: &[u8], flags: i32) -> i32 {
    // FNM_PATHNAME: match each /-separated segment independently.
    // Pattern slashes split only when unescaped (an escaped slash is a
    // literal path separator match, still a segment boundary in text).
    if flags & FNM_PATHNAME != 0 {
        let mut p_segs: [(usize, usize); 64] = [(0, 0); 64];
        let mut np = 0;
        let (mut start, mut i) = (0usize, 0usize);
        while i <= pattern.len() {
            let boundary = if i == pattern.len() {
                true
            } else if pattern[i] == b'\\' && flags & FNM_NOESCAPE == 0 && i + 1 < pattern.len() {
                if pattern[i + 1] == b'/' {
                    // Escaped slash: treat as segment boundary; drop the
                    // backslash from the segment (it matched a literal /).
                    if np == 64 {
                        return FNM_NOMATCH;
                    }
                    p_segs[np] = (start, i);
                    np += 1;
                    i += 2;
                    start = i;
                    continue;
                }
                i += 2;
                continue;
            } else {
                pattern[i] == b'/'
            };
            if boundary {
                if np == 64 {
                    return FNM_NOMATCH;
                }
                p_segs[np] = (start, i);
                np += 1;
                i += 1;
                start = i;
            } else {
                i += 1;
            }
        }
        let mut t_iter = text.split(|&b| b == b'/');
        let mut pi = 0;
        loop {
            match (p_segs.get(pi).filter(|_| pi < np), t_iter.next()) {
                (None, None) => return 0,
                (Some(&(s, e)), Some(t)) => {
                    if segment(&pattern[s..e], t, flags) != 0 {
                        return FNM_NOMATCH;
                    }
                }
                _ => return FNM_NOMATCH,
            }
            pi += 1;
        }
    }
    segment(pattern, text, flags)
}

/// Match one segment (no `/` handling; PATHNAME handled by caller).
fn segment(pat: &[u8], text: &[u8], flags: i32) -> i32 {
    // FNM_PERIOD: leading dot only matched by a literal dot.
    if flags & FNM_PERIOD != 0 && text.first() == Some(&b'.') && pat.first() != Some(&b'.') {
        return FNM_NOMATCH;
    }
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<(usize, usize)> = None; // (pat after *, text pos)
    loop {
        if t == text.len() {
            // Consume trailing stars.
            while pat.get(p) == Some(&b'*') {
                p += 1;
            }
            return if p == pat.len() { 0 } else { FNM_NOMATCH };
        }
        let c = text[t];
        let step: Option<()> = match pat.get(p) {
            Some(b'*') => {
                star = Some((p + 1, t));
                p += 1;
                continue;
            }
            Some(b'?') => {
                p += 1;
                t += 1;
                continue;
            }
            Some(b'[') => match bracket(&pat[p + 1..], c, flags) {
                Some((ok, used)) => {
                    if ok {
                        p += 1 + used;
                        t += 1;
                        continue;
                    }
                    None
                }
                // Malformed bracket: literal '['.
                None => {
                    if c == b'[' {
                        p += 1;
                        t += 1;
                        continue;
                    }
                    None
                }
            },
            Some(&pb) => {
                let lit = if pb == b'\\' && flags & FNM_NOESCAPE == 0 {
                    // A lone trailing backslash matches a literal one.
                    match pat.get(p + 1) {
                        Some(&n) => Some((n, 2usize)),
                        None => Some((b'\\', 1)),
                    }
                } else {
                    Some((pb, 1))
                };
                match lit {
                    Some((lb, adv)) if fold(lb, flags) == fold(c, flags) => {
                        p += adv;
                        t += 1;
                        continue;
                    }
                    _ => None,
                }
            }
            None => None,
        };
        let _ = step;
        // Mismatch: backtrack to the last star, advance text by one.
        match star {
            Some((sp, st)) => {
                p = sp;
                t = st + 1;
                star = Some((sp, st + 1));
            }
            None => return FNM_NOMATCH,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn m(p: &str, t: &str) -> bool {
        fnmatch(p.as_bytes(), t.as_bytes(), 0) == 0
    }

    #[test]
    fn basics() {
        assert!(m("*.c", "foo.c"));
        assert!(!m("*.c", "foo.h"));
        assert!(m("a?c", "abc"));
        assert!(m("[a-c]x", "bx"));
        assert!(!m("[!a-c]x", "bx"));
        assert!(m("[[:digit:]]*", "7z"));
        assert!(m("a*b*c", "aXXbYYc"));
        assert!(!m("a*b*c", "aXXbYY"));
        assert!(m("\\*", "*"));
        assert!(!m("\\*", "x"));
        // PATHNAME: * does not cross /.
        assert_eq!(fnmatch(b"*/bar", b"foo/bar", FNM_PATHNAME), 0);
        assert_eq!(fnmatch(b"*", b"foo/bar", FNM_PATHNAME), FNM_NOMATCH);
        // PERIOD: hidden files need explicit dot.
        assert_eq!(fnmatch(b"*", b".hidden", FNM_PERIOD), FNM_NOMATCH);
        assert_eq!(fnmatch(b".*", b".hidden", FNM_PERIOD), 0);
        // CASEFOLD.
        assert_eq!(fnmatch(b"FOO", b"foo", FNM_CASEFOLD), 0);
        // Adversarial star pattern terminates fast.
        let pat = b"*a*a*a*a*a*a*a*a*a*b";
        let txt = [b'a'; 4000];
        assert_eq!(fnmatch(pat, &txt, 0), FNM_NOMATCH);
    }
}
