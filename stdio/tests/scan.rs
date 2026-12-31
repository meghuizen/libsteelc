//! scanf engine tests over string sources.

use steelc_stdio::scan::{scan, ScanArgs, Source};

struct S<'a>(&'a [u8], usize);
impl Source for S<'_> {
    fn next(&mut self) -> Option<u8> {
        let b = *self.0.get(self.1)?;
        self.1 += 1;
        Some(b)
    }
    fn unget(&mut self, _b: u8) {
        self.1 -= 1;
    }
}

struct Ptrs(Vec<*mut u8>, usize);
impl ScanArgs for Ptrs {
    fn ptr(&mut self) -> Option<*mut u8> {
        let i = self.1;
        self.1 += 1;
        self.0.get(i).copied()
    }
}

fn run(fmt: &str, input: &str, ptrs: Vec<*mut u8>) -> Option<i32> {
    scan(
        fmt.as_bytes(),
        &mut S(input.as_bytes(), 0),
        &mut Ptrs(ptrs, 0),
    )
}

#[test]
fn integers() {
    let mut a = 0i32;
    let mut b = 0u64;
    let mut c = 0i32;
    let r = run(
        "%d %lx %i",
        " 42 deadbeef 0x1f",
        vec![
            &mut a as *mut i32 as *mut u8,
            &mut b as *mut u64 as *mut u8,
            &mut c as *mut i32 as *mut u8,
        ],
    );
    assert_eq!(r, Some(3));
    assert_eq!((a, b, c), (42, 0xdead_beef, 0x1f));
}

#[test]
fn negative_and_bases() {
    let mut a = 0i64;
    let mut b = 0i32;
    let r = run(
        "%lld %i",
        "-9223372036854775808 010",
        vec![&mut a as *mut i64 as *mut u8, &mut b as *mut i32 as *mut u8],
    );
    assert_eq!(r, Some(2));
    assert_eq!(a, i64::MIN);
    assert_eq!(b, 8, "%i detects octal");
}

#[test]
fn strings_sets_chars() {
    let mut name = [0u8; 16];
    let mut word = [0u8; 16];
    let mut ch = 0u8;
    let r = run(
        "%s %[a-z] %c",
        "hello world!x",
        vec![name.as_mut_ptr(), word.as_mut_ptr(), &mut ch],
    );
    assert_eq!(r, Some(3));
    assert_eq!(&name[..6], b"hello\0");
    assert_eq!(&word[..6], b"world\0");
    assert_eq!(ch, b'!');
}

#[test]
fn width_and_suppression() {
    let mut a = 0i32;
    let mut b = 0i32;
    let r = run(
        "%2d%*d %d",
        "123456 789",
        vec![&mut a as *mut i32 as *mut u8, &mut b as *mut i32 as *mut u8],
    );
    assert_eq!(r, Some(2));
    assert_eq!((a, b), (12, 789));
}

#[test]
fn floats_and_counts() {
    let mut f = 0f32;
    let mut d = 0f64;
    let mut n = 0i32;
    let r = run(
        "%f %lf%n",
        "3.5 -1.25e2",
        vec![
            &mut f as *mut f32 as *mut u8,
            &mut d as *mut f64 as *mut u8,
            &mut n as *mut i32 as *mut u8,
        ],
    );
    assert_eq!(r, Some(2), "%n does not count");
    assert_eq!(f, 3.5);
    assert_eq!(d, -125.0);
    assert_eq!(n, 11);
}

#[test]
fn mismatch_and_eof() {
    let mut a = 0i32;
    assert_eq!(
        run("%d", "abc", vec![&mut a as *mut i32 as *mut u8]),
        Some(0)
    );
    assert_eq!(
        run("%d", "", vec![&mut a as *mut i32 as *mut u8]),
        None,
        "EOF"
    );
    let mut b = 0i32;
    let r = run(
        "%d,%d",
        "7;8",
        vec![&mut a as *mut i32 as *mut u8, &mut b as *mut i32 as *mut u8],
    );
    assert_eq!(r, Some(1), "literal mismatch stops after first");
}

#[test]
fn floats_exact_and_hex() {
    let mut d = 0f64;
    let p = vec![&mut d as *mut f64 as *mut u8];
    // Correctly rounded decimal (would be off by 1 ulp with naive pow10).
    assert_eq!(run("%lf", "2.2250738585072011e-308", p.clone()), Some(1));
    assert_eq!(d.to_bits(), 0x000f_ffff_ffff_ffffu64, "largest subnormal");
    // Hex float through scanf.
    assert_eq!(run("%lf", "0x1.8p+1", p.clone()), Some(1));
    assert_eq!(d, 3.0);
    // Dangling exponent: "2.5e" is read as the longest float-shaped
    // prefix but is not a valid float, and scanf has one byte of
    // pushback — matching failure, nothing assigned (C11 7.21.6.2p9;
    // glibc and musl both return 0 here, libc-test sscanf checks "10e").
    let mut e = 0f64;
    let mut c = 0u8;
    assert_eq!(
        run(
            "%lf%c",
            "2.5ex",
            vec![&mut e as *mut f64 as *mut u8, &mut c]
        ),
        Some(0)
    );
    assert_eq!((e, c), (0.0, 0));
}

#[test]
fn inf_nan() {
    let mut d = 0f64;
    assert_eq!(
        run("%lf", "-inf", vec![&mut d as *mut f64 as *mut u8]),
        Some(1)
    );
    assert_eq!(d, f64::NEG_INFINITY);
    assert_eq!(
        run("%lf", "nan", vec![&mut d as *mut f64 as *mut u8]),
        Some(1)
    );
    assert!(d.is_nan());
}
