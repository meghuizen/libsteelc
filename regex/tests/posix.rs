//! POSIX regcomp/regexec behavior tests. The dist smoke test runs a
//! differential battery against host glibc on top of these.

use steelc_regex::*;

fn m(pat: &str, flags: i32, input: &str) -> Option<Vec<(i64, i64)>> {
    let re = Regex::compile(pat.as_bytes(), flags).expect("compile");
    let mut out = vec![(-1i64, -1i64); re.nsub() + 1];
    match re.exec(input.as_bytes(), 0, &mut out) {
        Ok(true) => Some(out),
        Ok(false) => None,
        Err(e) => panic!("exec error {e}"),
    }
}

fn comp_err(pat: &str, flags: i32) -> i32 {
    match Regex::compile(pat.as_bytes(), flags) {
        Ok(_) => 0,
        Err(e) => e,
    }
}

const E: i32 = REG_EXTENDED;

#[test]
fn literals_and_leftmost() {
    assert_eq!(m("abc", E, "xxabcxx").unwrap()[0], (2, 5));
    assert_eq!(m("abc", E, "ab"), None);
    // Leftmost wins even when a later match would be longer.
    assert_eq!(m("a+", E, "xaxxaaaa").unwrap()[0], (1, 2));
    // Longest at the leftmost start.
    assert_eq!(m("a*", E, "aaab").unwrap()[0], (0, 3));
    assert_eq!(m("", E, "abc").unwrap()[0], (0, 0));
}

#[test]
fn alternation_longest() {
    // POSIX: longest alternative, not first.
    assert_eq!(m("a|ab|abc", E, "abcd").unwrap()[0], (0, 3));
    assert_eq!(m("abc|ab|a", E, "abcd").unwrap()[0], (0, 3));
    assert_eq!(m("x|", E, "y").unwrap()[0], (0, 0));
}

#[test]
fn classes_and_ranges() {
    assert_eq!(m("[a-c]+", E, "zzabcabd").unwrap()[0], (2, 7));
    assert_eq!(m("[^a-c]+", E, "abxyza").unwrap()[0], (2, 5));
    assert_eq!(m("[]x]+", E, "a]x]b").unwrap()[0], (1, 4));
    assert_eq!(m("[a-]+", E, "b-a-c").unwrap()[0], (1, 4));
    assert_eq!(m("[[:digit:][:space:]]+", E, "ab1 2c").unwrap()[0], (2, 5));
    assert_eq!(m("[[.a.]-c]+", E, "zabcz").unwrap()[0], (1, 4));
    assert_eq!(comp_err("[[:bogus:]]", E), REG_ECTYPE);
    assert_eq!(comp_err("[z-a]", E), REG_ERANGE);
    assert_eq!(comp_err("[abc", E), REG_EBRACK);
}

#[test]
fn groups_and_captures() {
    let g = m("(a+)(b+)", E, "xxaaabbyy").unwrap();
    assert_eq!(g[0], (2, 7));
    assert_eq!(g[1], (2, 5));
    assert_eq!(g[2], (5, 7));
    // Unmatched optional group reports -1.
    let g = m("(a)|(b)", E, "b").unwrap();
    assert_eq!(g[0], (0, 1));
    assert_eq!(g[1], (-1, -1));
    assert_eq!(g[2], (0, 1));
}

#[test]
fn repetition_bounds() {
    assert_eq!(m("a{3}", E, "aaaa").unwrap()[0], (0, 3));
    assert_eq!(m("a{2,}", E, "aaaa").unwrap()[0], (0, 4));
    assert_eq!(m("a{2,3}", E, "aaaa").unwrap()[0], (0, 3));
    assert_eq!(m("a{0,1}b", E, "b").unwrap()[0], (0, 1));
    assert_eq!(m("a{4}", E, "aaa"), None);
    assert_eq!(comp_err("a{3,2}", E), REG_BADBR);
    assert_eq!(comp_err("a{300}", E), REG_BADBR);
    assert_eq!(comp_err("a{2", E), REG_EBRACE);
    // '{' with no digit is a literal in ERE (GNU behavior).
    assert_eq!(m("a{x", E, "a{x").unwrap()[0], (0, 3));
}

#[test]
fn anchors_and_newline() {
    assert_eq!(m("^abc$", E, "abc").unwrap()[0], (0, 3));
    assert_eq!(m("^bc", E, "abc"), None);
    let re = Regex::compile(b"^b", REG_EXTENDED | REG_NEWLINE).unwrap();
    let mut out = [(-1i64, -1i64); 1];
    assert!(re.exec(b"a\nb", 0, &mut out).unwrap());
    assert_eq!(out[0], (2, 3));
    // REG_NEWLINE: '.' does not cross \n.
    let re = Regex::compile(b"a.b", REG_EXTENDED | REG_NEWLINE).unwrap();
    assert!(!re.exec(b"a\nb", 0, &mut out).unwrap());
    // NOTBOL suppresses ^ at the very start.
    let re = Regex::compile(b"^a", REG_EXTENDED).unwrap();
    assert!(!re.exec(b"abc", REG_NOTBOL, &mut out).unwrap());
}

#[test]
fn icase() {
    let re = Regex::compile(b"aBc[d-f]", REG_EXTENDED | REG_ICASE).unwrap();
    let mut out = [(-1i64, -1i64); 1];
    assert!(re.exec(b"xAbCEy", 0, &mut out).unwrap());
    assert_eq!(out[0], (1, 5));
}

#[test]
fn bre_syntax() {
    // BRE: ( ) { } + ? | are literals; \( \) group; \{ \} bounds.
    assert_eq!(m("a(b", 0, "xa(b").unwrap()[0], (1, 4));
    assert_eq!(m("a+b", 0, "xa+b").unwrap()[0], (1, 4));
    let g = m(r"\(ab\)*c", 0, "ababc").unwrap();
    assert_eq!(g[0], (0, 5));
    assert_eq!(g[1], (2, 4)); // last iteration's capture
    assert_eq!(m(r"a\{2,3\}", 0, "aaaa").unwrap()[0], (0, 3));
    // ^ literal mid-pattern, anchor at start.
    assert_eq!(m("a^b", 0, "xa^b").unwrap()[0], (1, 4));
    assert_eq!(m("^ab", 0, "ab").unwrap()[0], (0, 2));
    // $ literal mid-pattern, anchor at end.
    assert_eq!(m("a$b", 0, "a$b").unwrap()[0], (0, 3));
    assert_eq!(m("ab$", 0, "xab").unwrap()[0], (1, 3));
    // '*' literal at branch start.
    assert_eq!(m("*a", 0, "*a").unwrap()[0], (0, 2));
    // GNU \| alternation in BRE.
    assert_eq!(m(r"ab\|cd", 0, "zcd").unwrap()[0], (1, 3));
}

#[test]
fn backrefs() {
    let g = m(r"\(a*\)b\1", 0, "aabaa").unwrap();
    assert_eq!(g[0], (0, 5));
    assert_eq!(g[1], (0, 2));
    // Backref forces the group to shrink to make the whole match work.
    let g = m(r"\(a*\)\1", 0, "aaa").unwrap();
    assert_eq!(g[0], (0, 2)); // "a" + "a"; longest even split
    assert_eq!(m(r"\(abc\)\1", 0, "abcabd"), None);
    assert_eq!(comp_err(r"\1", 0), REG_ESUBREG);
    // ERE backrefs (GNU extension) work too.
    let g = m(r"(ab)\1", E, "xabab").unwrap();
    assert_eq!(g[0], (1, 5));
    // ICASE backref comparison.
    let re = Regex::compile(br"(ab)\1", REG_EXTENDED | REG_ICASE).unwrap();
    let mut out = [(-1i64, -1i64); 2];
    assert!(re.exec(b"aBAb", 0, &mut out).unwrap());
}

#[test]
fn word_boundaries_gnu() {
    assert_eq!(m(r"\<word\>", E, "a word here").unwrap()[0], (2, 6));
    assert_eq!(m(r"\bword\b", E, "sword word").unwrap()[0], (6, 10));
    assert_eq!(m(r"\Bord", E, "word ord").unwrap()[0], (1, 4));
    assert_eq!(m(r"\w+", E, "  ab_1  ").unwrap()[0], (2, 6));
    assert_eq!(m(r"\s+", E, "ab  cd").unwrap()[0], (2, 4));
}

#[test]
fn compile_errors() {
    assert_eq!(comp_err("(a", E), REG_EPAREN);
    assert_eq!(comp_err("a)", E), REG_EPAREN);
    assert_eq!(comp_err(r"\(a", 0), REG_EPAREN);
    assert_eq!(comp_err("a\\", E), REG_EESCAPE);
    assert_eq!(comp_err("*a", E), REG_BADRPT);
    assert_eq!(comp_err("[[.ab.]]", E), REG_ECOLLATE);
}

#[test]
fn redos_linear_time() {
    // The classic exploder: (a+)+$ on "aaaa...b". A backtracker takes
    // 2^n; the Pike VM is linear. 10k a's must return (no match) fast.
    let input = [b"a".repeat(10_000).as_slice(), b"b"].concat();
    let re = Regex::compile(b"(a+)+$", REG_EXTENDED).unwrap();
    let mut out = [(-1i64, -1i64); 2];
    let t = std::time::Instant::now();
    assert!(!re.exec(&input, 0, &mut out).unwrap());
    assert!(
        t.elapsed().as_millis() < 2_000,
        "not linear: {:?}",
        t.elapsed()
    );
    // Hostile nesting/size at compile time: errors, not crashes.
    let deep = "(".repeat(1000) + "a" + &")".repeat(1000);
    assert_eq!(comp_err(&deep, E), REG_ESPACE);
    assert_eq!(comp_err("a{250}{250}{250}", E), REG_ESPACE); // inst cap
                                                             // Backref budget: pathological pattern errors instead of hanging.
    let bomb = Regex::compile(br"\(a*\)\1*x", 0).unwrap();
    let aaa = b"a".repeat(2_000);
    let mut out2 = [(-1i64, -1i64); 2];
    let r = bomb.exec(&aaa, 0, &mut out2);
    assert!(matches!(r, Ok(false) | Err(REG_ESPACE)), "{r:?}");
}

#[test]
fn nosub_mode() {
    let re = Regex::compile(b"(a)(b)(c)", REG_EXTENDED | REG_NOSUB).unwrap();
    assert_eq!(re.nsub(), 3);
    let mut out: [(i64, i64); 0] = [];
    assert!(re.exec(b"xxabc", 0, &mut out).unwrap());
}

#[test]
fn prefilter_correctness() {
    // Prefix byte skipping must not skip valid later context.
    assert_eq!(m("q[0-9]+", E, "x q1 qq23").unwrap()[0], (2, 4));
    assert_eq!(
        m("zebra", E, &("y".repeat(5000) + "zebra")).unwrap()[0],
        (5000, 5005)
    );
}
