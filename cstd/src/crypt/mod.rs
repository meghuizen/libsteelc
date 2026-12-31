//! crypt(3)/crypt_r(3): password hashing, musl's surface minus the
//! legacy schemes. Supported: sha256crypt ($5$), sha512crypt ($6$) and
//! bcrypt ($2a$/$2b$/$2x$/$2y$). DES, extended BSDi DES and MD5-crypt
//! ($1$) are deliberately not implemented (SECURITY.md): a request for
//! them returns musl's failure token "*", which can never compare equal
//! to a stored hash of any scheme.
//!
//! The setting-string parser is fuzzed (fuzz/fuzz_targets/crypt_setting)
//! and the engines keep musl's DoS caps: keys > 256 bytes rejected,
//! sha-crypt rounds clamped to [1000, 9999999], bcrypt cost <= 31 by
//! construction (two digits, count = 1 << cost, min cost 4).
//!
//! Hash comparison belongs to the caller (login(1) etc.); `consttime_eq`
//! is provided for in-tree users and tests so no branchy memcmp sneaks
//! into a verification path.

pub mod bcrypt;
mod bcrypt_tables;
pub mod sha2;
pub mod sha_crypt;

/// The maximum output length crypt can produce, including the NUL
/// (musl sizes its static buffer 128 for the same envelope).
pub const OUTPUT_MAX: usize = 128;

/// Bounded output writer: silently stops at capacity and reports the
/// overflow at `finish` (the engines' outputs are statically sized, so
/// an overflow is a bug, not an input property).
pub(crate) struct Writer<'a> {
    buf: &'a mut [u8],
    pos: usize,
    overflow: bool,
}

impl<'a> Writer<'a> {
    pub(crate) fn new(buf: &'a mut [u8]) -> Self {
        Writer {
            buf,
            pos: 0,
            overflow: false,
        }
    }

    pub(crate) fn push(&mut self, b: u8) {
        // Reserve one byte for the final NUL.
        if self.pos + 1 < self.buf.len() {
            self.buf[self.pos] = b;
            self.pos += 1;
        } else {
            self.overflow = true;
        }
    }

    pub(crate) fn push_slice(&mut self, s: &[u8]) {
        for &b in s {
            self.push(b);
        }
    }

    pub(crate) fn push_u32(&mut self, v: u32) {
        let mut tmp = [0u8; 10];
        let mut n = 0;
        let mut v = v;
        loop {
            tmp[n] = b'0' + (v % 10) as u8;
            n += 1;
            v /= 10;
            if v == 0 {
                break;
            }
        }
        tmp[..n].reverse();
        self.push_slice(&tmp[..n]);
    }

    /// NUL-terminate; false if anything was dropped.
    pub(crate) fn finish(self) -> bool {
        self.buf[self.pos] = 0;
        !self.overflow
    }
}

/// Constant-time byte-string equality: scans both full inputs whatever
/// the mismatch position; only the lengths are data-dependent.
pub fn consttime_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut acc = 0u8;
    for (x, y) in a.iter().zip(b) {
        acc |= x ^ y;
    }
    acc == 0
}

/// crypt engine dispatch on the setting prefix (musl __crypt_r's order,
/// with DES/MD5 removed). Writes the NUL-terminated hash into `out`
/// (>= OUTPUT_MAX bytes) and returns true, or returns false (caller
/// yields the "*" failure token).
pub fn crypt(key: &[u8], setting: &[u8], out: &mut [u8]) -> bool {
    debug_assert!(out.len() >= OUTPUT_MAX);
    if setting.len() >= 3 && setting[0] == b'$' {
        if setting[1] == b'2' && setting.len() >= 4 && setting[3] == b'$' {
            return bcrypt::crypt_blowfish(key, setting, out);
        }
        if setting[1] == b'5' && setting[2] == b'$' {
            return sha_with_selftest::<sha2::Sha256>(
                key,
                setting,
                b"$5$",
                sha_crypt::PERM256,
                out,
            );
        }
        if setting[1] == b'6' && setting[2] == b'$' {
            return sha_with_selftest::<sha2::Sha512>(
                key,
                setting,
                b"$6$",
                sha_crypt::PERM512,
                out,
            );
        }
    }
    // DES / BSDi DES / MD5-crypt: deliberately unsupported.
    false
}

/// musl's known-answer self-tests for the sha engines: run after every
/// real hash as a miscompile guard and to scrub the real key's state.
fn sha_with_selftest<D: sha2::Digest>(
    key: &[u8],
    setting: &[u8],
    prefix: &[u8; 3],
    perm: &[[u8; 3]],
    out: &mut [u8],
) -> bool {
    const TESTKEY: &[u8] = b"Xy01@#\x01\x02\x80\x7f\xff\r\n\x81\t !";
    let (testsetting, testhash): (&[u8], &[u8]) = if D::MD_LEN == 32 {
        (
            b"$5$rounds=1234$abc0123456789$",
            b"$5$rounds=1234$abc0123456789$3VfDjPt05VHFn47C/ojFZ6KRPYrOjj1lLbH.dkF3bZ6",
        )
    } else {
        (
            b"$6$rounds=1234$abc0123456789$",
            b"$6$rounds=1234$abc0123456789$BCpt8zLrc/RcyuXmCDOE1ALqMXB2MH6n1g891HhFj8.w7LxGv.FTkqq6Vxc/km3Y0jE0j24jY5PIv/oOu6reg1",
        )
    };
    let ok = sha_crypt::sha_crypt::<D>(key, setting, prefix, perm, out);
    let mut testbuf = [0u8; OUTPUT_MAX];
    let tok = sha_crypt::sha_crypt::<D>(TESTKEY, testsetting, prefix, perm, &mut testbuf);
    let tlen = testhash.len();
    ok && tok && testbuf[..tlen] == *testhash && testbuf[tlen] == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn run(key: &[u8], setting: &[u8]) -> std::string::String {
        let mut out = [0u8; OUTPUT_MAX];
        if !crypt(key, setting, &mut out) {
            return "*".into();
        }
        let n = out.iter().position(|&b| b == 0).unwrap();
        std::str::from_utf8(&out[..n]).unwrap().into()
    }

    #[track_caller]
    fn t(hash: &str, setting: &[u8], key: &[u8]) {
        assert_eq!(run(key, setting), hash);
    }

    // Vectors from musl libc-test src/functional/crypt.c (the supported
    // schemes), i.e. the OpenWall crypt_blowfish suite and Ulrich
    // Drepper's published sha-crypt test vectors.

    #[test]
    fn bcrypt_vectors() {
        t("*", b"$2a$00$0123456789012345678901", b"");
        t("*", b"$2a$08$01234567890123456789", b"");
        t(
            "$2a$04$012345678901234567890u8auMTJmy9uQv1pCMPSGmRjXec5nzCf6",
            b"$2a$04$0123456789012345678901",
            b"",
        );
        t(
            "$2a$04$abcdefghijklmnopqrstuuEgxSMhZgdHqm5w1Iw6ZfXSn4If4J406",
            b"$2a$04$abcdefghijklmnopqrstuv",
            b"\xff\xff\xff\xa3\x33\x01\x40",
        );
        t(
            "$2a$04$abcdefghijklmnopqrstuu8J3SjO9LQpndv9O3HW/e0PB1xKk.PJu",
            b"$2a$04$abcdefghijklmnopqrstuv",
            b"Aa@\xaa 0123456789",
        );
        t(
            "$2x$04$abcdefghijklmnopqrstuubUAnPDiHn0JtKfNM4q6HN1ZsdaC1D8i",
            b"$2x$04$abcdefghijklmnopqrstuv",
            b"\xff\xff\xff\xa3\x33\x01\x40",
        );
        t(
            "$2x$04$abcdefghijklmnopqrstuuxYRr8W0rYwastFTc35iurVdXD9PtVhq",
            b"$2x$04$abcdefghijklmnopqrstuv",
            b"Aa@\xaa 0123456789",
        );
        t(
            "$2y$04$abcdefghijklmnopqrstuubUAnPDiHn0JtKfNM4q6HN1ZsdaC1D8i",
            b"$2y$04$abcdefghijklmnopqrstuv",
            b"\xff\xff\xff\xa3\x33\x01\x40",
        );
        t(
            "$2y$04$abcdefghijklmnopqrstuu8J3SjO9LQpndv9O3HW/e0PB1xKk.PJu",
            b"$2y$04$abcdefghijklmnopqrstuv",
            b"Aa@\xaa 0123456789",
        );
        // $2b$ hashes identically to $2y$ (no bug, no safety).
        t(
            "$2b$04$abcdefghijklmnopqrstuubUAnPDiHn0JtKfNM4q6HN1ZsdaC1D8i",
            b"$2b$04$abcdefghijklmnopqrstuv",
            b"\xff\xff\xff\xa3\x33\x01\x40",
        );
    }

    #[test]
    fn sha256_vectors() {
        t(
            "$5$$3c2QQ0KjIU1OLtB29cl8Fplc2WN7X89bnoEjaR7tWu.",
            b"$5$$",
            b"",
        );
        t(
            "$5$rounds=1234$abc0123456789$3VfDjPt05VHFn47C/ojFZ6KRPYrOjj1lLbH.dkF3bZ6",
            b"$5$rounds=1234$abc0123456789$",
            b"Xy01@#\x01\x02\x80\x7f\xff\r\n\x81\t !",
        );
        t(
            "$5$salt1234$1145V3OxW91Wl.LSS3pmBHvb2jV3ujiUhD7DgpoJtw9",
            b"$5$salt1234$",
            b"Aa@\xaa 0123456789",
        );
        t(
            "$5$rounds=1000$$ZIwsx59lFMWVo3Yt6IxpZVn0IhpY8Yg4gxC21zUDBI4",
            b"$5$rounds=1$",
            b"a",
        );
        t(
            "$5$rounds=1234$$i.IiuqtWmTzupHAZtfV/PB33Usz.MwGHq9BKFAEj.B3",
            b"$5$rounds=00001234$",
            b"a",
        );
        // Drepper's official vectors.
        t(
            "$5$saltstring$5B8vYYiY.CVt1RlTTf8KbXBH3hsxY/GNooZaBBGWEc5",
            b"$5$saltstring",
            b"Hello world!",
        );
        t(
            "$5$rounds=5000$toolongsaltstrin$Un/5jzAHMgOGZ5.mWJpuVolil07guHPvOW8mGRcvxa5",
            b"$5$rounds=5000$toolongsaltstring",
            b"This is just a test",
        );
        t(
            "$5$rounds=1400$anotherlongsalts$Rx.j8H.h8HjEDGomFU8bDkXm3XIUnzyxf12oP84Bnq1",
            b"$5$rounds=1400$anotherlongsaltstring",
            b"a very much longer text to encrypt.  This one even stretches over morethan one line.",
        );
    }

    #[test]
    fn sha512_vectors() {
        t(
            "$6$rounds=1234$abc0123456789$BCpt8zLrc/RcyuXmCDOE1ALqMXB2MH6n1g891HhFj8.w7LxGv.FTkqq6Vxc/km3Y0jE0j24jY5PIv/oOu6reg1",
            b"$6$rounds=1234$abc0123456789$",
            b"Xy01@#\x01\x02\x80\x7f\xff\r\n\x81\t !",
        );
        // Drepper's official vectors.
        t(
            "$6$saltstring$svn8UoSVapNtMuq1ukKS4tPQd8iKwSMHWjl/O817G3uBnIFNjnQJuesI68u4OTLiBFdcbYEdFCoEOfaS35inz1",
            b"$6$saltstring",
            b"Hello world!",
        );
        t(
            "$6$rounds=10000$saltstringsaltst$OW1/O6BYHV6BcXZu8QVeXbDWra3Oeqh0sbHbbMCVNSnCM/UrjmM0Dp8vOuZeHBy/YTBmSK6H9qs/y3RnOaw5v.",
            b"$6$rounds=10000$saltstringsaltstring",
            b"Hello world!",
        );
    }

    #[test]
    fn rejected_settings() {
        // Bad rounds strings (musl deviates from the reference and
        // rejects these; glibc absorbs some into the salt).
        for s in [
            b"$5$rounds=$".as_slice(),
            b"$5$rounds=123x$",
            b"$5$rounds=+1234$",
            b"$5$rounds= 1234$",
            b"$5$rounds=1234567890123456789012345678901234567890$",
            b"$5$rounds=10000000$",
        ] {
            t("*", s, b"a");
        }
        // Salt characters that break /etc/shadow parsing.
        t("*", b"$5$sa:lt$", b"a");
        t("*", b"$6$sa\nlt$", b"a");
        // Unsupported schemes: DES, BSDi DES, MD5-crypt, unknown ids.
        t("*", b"ab", b"key");
        t("*", b"_J9..CCCC", b"key");
        t("*", b"$1$abcd0123$", b"key");
        t("*", b"$7$something$", b"key");
        t("*", b"$2c$04$abcdefghijklmnopqrstuv", b"key");
        // Oversized key (KEY_MAX DoS cap).
        let big = [b'a'; 300];
        t("*", b"$5$salt$", &big);
        t("*", b"$6$salt$", &big);
    }

    #[test]
    fn consttime_eq_works() {
        assert!(consttime_eq(b"abc", b"abc"));
        assert!(!consttime_eq(b"abc", b"abd"));
        assert!(!consttime_eq(b"abc", b"ab"));
        assert!(consttime_eq(b"", b""));
    }
}
