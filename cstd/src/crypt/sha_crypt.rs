//! sha256crypt ($5$) and sha512crypt ($6$): port of musl
//! src/crypt/crypt_sha256.c / crypt_sha512.c (public domain, original
//! design: Ulrich Drepper's SHA-crypt specification). One generic engine,
//! parameterized over the digest; the two schemes differ only in digest
//! size and output permutation.
//!
//! musl's hardening is kept bit-for-bit: keys above KEY_MAX (256) are
//! rejected, rounds are clamped to [1000, 9999999] (DoS caps; documented
//! in SECURITY.md), bad rounds strings are rejected rather than absorbed
//! into the salt, and '\n'/':' in the salt (the /etc/shadow field
//! separators) are rejected.

use super::sha2::Digest;
use super::Writer;

const KEY_MAX: usize = 256;
const SALT_MAX: usize = 16;
const ROUNDS_DEFAULT: u32 = 5000;
const ROUNDS_MIN: u32 = 1000;
const ROUNDS_MAX: u32 = 9999999;

const B64: &[u8; 64] = b"./0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn to64(w: &mut Writer, mut u: u32, n: u32) {
    for _ in 0..n {
        w.push(B64[(u % 64) as usize]);
        u /= 64;
    }
}

/// Hash `n` bytes of the repeated digest.
fn hashmd<D: Digest>(s: &mut D, n: usize, md: &[u8]) {
    let mut i = n;
    while i > md.len() {
        s.update(md);
        i -= md.len();
    }
    s.update(&md[..i]);
}

/// Parsed setting: effective rounds, whether rounds= was present, salt.
pub struct Setting<'a> {
    /// Effective (clamped) rounds.
    pub rounds: u32,
    /// Whether rounds= appeared (echoed back into the output).
    pub explicit_rounds: bool,
    /// The salt bytes (<= SALT_MAX).
    pub salt: &'a [u8],
}

/// Parse "rounds=n$salt..." after the $id$ prefix (musl's deviation from
/// the reference: a malformed rounds= is rejected, never treated as
/// salt). Public for the setting-string fuzz target.
pub fn parse_setting(mut s: &[u8]) -> Option<Setting<'_>> {
    let mut rounds = ROUNDS_DEFAULT;
    let mut explicit_rounds = false;
    if let Some(rest) = s.strip_prefix(b"rounds=".as_slice()) {
        if rest.first().is_none_or(|b| !b.is_ascii_digit()) {
            return None;
        }
        let mut u: u64 = 0;
        let mut i = 0;
        while i < rest.len() && rest[i].is_ascii_digit() {
            u = u.saturating_mul(10).saturating_add((rest[i] - b'0') as u64);
            i += 1;
        }
        if rest.get(i) != Some(&b'$') {
            return None;
        }
        s = &rest[i + 1..];
        if u > ROUNDS_MAX as u64 {
            return None;
        }
        rounds = (u as u32).max(ROUNDS_MIN);
        explicit_rounds = true;
    }
    let mut slen = 0;
    while slen < SALT_MAX && slen < s.len() && s[slen] != b'$' && s[slen] != 0 {
        if s[slen] == b'\n' || s[slen] == b':' {
            return None;
        }
        slen += 1;
    }
    Some(Setting {
        rounds,
        explicit_rounds,
        salt: &s[..slen],
    })
}

/// The generic SHA-crypt engine. `prefix` is b"$5$" or b"$6$"; `perm` is
/// the scheme's output byte permutation (groups of 3 digest indices per
/// 4 base64 chars). Writes the full "$id$[rounds=n$]salt$hash" string +
/// NUL into `out`; returns false on a rejected key/setting.
pub fn sha_crypt<D: Digest>(
    key: &[u8],
    setting: &[u8],
    prefix: &[u8; 3],
    perm: &[[u8; 3]],
    out: &mut [u8],
) -> bool {
    // Reject large keys (DoS: the engine is O(klen^2)).
    if key.len() > KEY_MAX {
        return false;
    }
    let Some(rest) = setting.strip_prefix(prefix.as_slice()) else {
        return false;
    };
    let Some(st) = parse_setting(rest) else {
        return false;
    };
    let (r, salt) = (st.rounds, st.salt);

    let mut md = [0u8; 64];
    let mut kmd = [0u8; 64];
    let mut smd = [0u8; 64];
    let md = &mut md[..D::MD_LEN];
    let kmd = &mut kmd[..D::MD_LEN];
    let smd = &mut smd[..D::MD_LEN];

    // B = sha(key salt key)
    let mut ctx = D::new();
    ctx.update(key);
    ctx.update(salt);
    ctx.update(key);
    ctx.sum(md);

    // A = sha(key salt repeat-B alternate-B-key)
    let mut ctx = D::new();
    ctx.update(key);
    ctx.update(salt);
    hashmd(&mut ctx, key.len(), md);
    let mut i = key.len();
    while i > 0 {
        if i & 1 != 0 {
            ctx.update(md);
        } else {
            ctx.update(key);
        }
        i >>= 1;
    }
    ctx.sum(md);

    // DP = sha(repeat-key)  — O(klen^2)
    let mut ctx = D::new();
    for _ in 0..key.len() {
        ctx.update(key);
    }
    ctx.sum(kmd);

    // DS = sha(repeat-salt)
    let mut ctx = D::new();
    for _ in 0..16 + md[0] as usize {
        ctx.update(salt);
    }
    ctx.sum(smd);

    // A = f(A, DP, DS), `rounds` times — O(rounds * klen)
    for i in 0..r {
        let mut ctx = D::new();
        if i % 2 != 0 {
            hashmd(&mut ctx, key.len(), kmd);
        } else {
            ctx.update(md);
        }
        if i % 3 != 0 {
            ctx.update(&smd[..salt.len()]);
        }
        if i % 7 != 0 {
            hashmd(&mut ctx, key.len(), kmd);
        }
        if i % 2 != 0 {
            ctx.update(md);
        } else {
            hashmd(&mut ctx, key.len(), kmd);
        }
        ctx.sum(md);
    }

    // $id$[rounds=n$]salt$hash
    let mut w = Writer::new(out);
    w.push_slice(prefix);
    if st.explicit_rounds {
        w.push_slice(b"rounds=");
        w.push_u32(r);
        w.push(b'$');
    }
    w.push_slice(salt);
    w.push(b'$');
    for group in perm {
        to64(
            &mut w,
            ((md[group[0] as usize] as u32) << 16)
                | ((md[group[1] as usize] as u32) << 8)
                | md[group[2] as usize] as u32,
            4,
        );
    }
    if D::MD_LEN == 32 {
        to64(&mut w, ((md[31] as u32) << 8) | md[30] as u32, 3);
    } else {
        to64(&mut w, md[63] as u32, 2);
    }
    w.finish()
}

/// sha256crypt's output permutation.
pub const PERM256: &[[u8; 3]] = &[
    [0, 10, 20],
    [21, 1, 11],
    [12, 22, 2],
    [3, 13, 23],
    [24, 4, 14],
    [15, 25, 5],
    [6, 16, 26],
    [27, 7, 17],
    [18, 28, 8],
    [9, 19, 29],
];

/// sha512crypt's output permutation.
pub const PERM512: &[[u8; 3]] = &[
    [0, 21, 42],
    [22, 43, 1],
    [44, 2, 23],
    [3, 24, 45],
    [25, 46, 4],
    [47, 5, 26],
    [6, 27, 48],
    [28, 49, 7],
    [50, 8, 29],
    [9, 30, 51],
    [31, 52, 10],
    [53, 11, 32],
    [12, 33, 54],
    [34, 55, 13],
    [56, 14, 35],
    [15, 36, 57],
    [37, 58, 16],
    [59, 17, 38],
    [18, 39, 60],
    [40, 61, 19],
    [62, 20, 41],
];
