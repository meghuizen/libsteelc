//! bcrypt ($2a$/$2b$/$2x$/$2y$): port of musl src/crypt/crypt_blowfish.c,
//! which is Solar Designer's public-domain crypt_blowfish (openwall.com;
//! "no copyright is claimed... permitted" — see the header retained in
//! vendor/musl). The sign-extension-bug compatibility matrix, the
//! anti-collision safety measure for $2a$, and the runtime self-test
//! (miscompile guard + stack scrubbing) are all kept.

use super::bcrypt_tables::BF_INIT;
use super::Writer;

const BF_N: usize = 16;
const PS_LEN: usize = BF_N + 2 + 4 * 0x100;

/// "OrpheanBeholderScryDoubt" as big-endian words.
const BF_MAGIC_W: [u32; 6] = [
    0x4F727068, 0x65616E42, 0x65686F6C, 0x64657253, 0x63727944, 0x6F756274,
];

const BF_ITOA64: &[u8; 64] = b"./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";

const BF_ATOI64: [u8; 0x60] = [
    64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 64, 0, 1, //
    54, 55, 56, 57, 58, 59, 60, 61, 62, 63, 64, 64, 64, 64, 64, 64, //
    64, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, //
    17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 64, 64, 64, 64, 64, //
    64, 28, 29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, //
    43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 64, 64, 64, 64, 64,
];

fn atoi64(c: u8) -> Option<u32> {
    let i = c.wrapping_sub(0x20);
    if i >= 0x60 {
        return None;
    }
    let v = BF_ATOI64[i as usize];
    if v > 63 {
        return None;
    }
    Some(v as u32)
}

/// Radix-64 decode `dst.len()` bytes from `src` (bcrypt alphabet).
fn bf_decode(dst: &mut [u8], src: &[u8]) -> bool {
    let mut s = 0;
    let mut d = 0;
    let next = |s: &mut usize| -> Option<u32> {
        let c = *src.get(*s)?;
        *s += 1;
        atoi64(c)
    };
    while d < dst.len() {
        let Some(c1) = next(&mut s) else { return false };
        let Some(c2) = next(&mut s) else { return false };
        dst[d] = ((c1 << 2) | ((c2 & 0x30) >> 4)) as u8;
        d += 1;
        if d >= dst.len() {
            break;
        }
        let Some(c3) = next(&mut s) else { return false };
        dst[d] = (((c2 & 0x0f) << 4) | ((c3 & 0x3c) >> 2)) as u8;
        d += 1;
        if d >= dst.len() {
            break;
        }
        let Some(c4) = next(&mut s) else { return false };
        dst[d] = (((c3 & 0x03) << 6) | c4) as u8;
        d += 1;
    }
    true
}

/// Radix-64 encode `src` (bcrypt alphabet).
fn bf_encode(w: &mut Writer, src: &[u8]) {
    let mut i = 0;
    while i < src.len() {
        let mut c1 = src[i] as u32;
        i += 1;
        w.push(BF_ITOA64[(c1 >> 2) as usize]);
        c1 = (c1 & 0x03) << 4;
        if i >= src.len() {
            w.push(BF_ITOA64[c1 as usize]);
            break;
        }
        let c2 = src[i] as u32;
        i += 1;
        c1 |= c2 >> 4;
        w.push(BF_ITOA64[c1 as usize]);
        c1 = (c2 & 0x0f) << 2;
        if i >= src.len() {
            w.push(BF_ITOA64[c1 as usize]);
            break;
        }
        let c3 = src[i] as u32;
        i += 1;
        c1 |= c3 >> 6;
        w.push(BF_ITOA64[c1 as usize]);
        w.push(BF_ITOA64[(c3 & 0x3f) as usize]);
    }
}

/// Byte-swap words on little-endian (the engine is big-endian-worded).
fn bf_swap(x: &mut [u32]) {
    if cfg!(target_endian = "little") {
        for w in x {
            *w = w.swap_bytes();
        }
    }
}

/// The P-then-S working state, walked linearly by the key schedule.
struct BFCtx {
    ps: [u32; PS_LEN],
}

impl BFCtx {
    #[inline]
    fn s(&self, box_: usize, i: u32) -> u32 {
        self.ps[BF_N + 2 + (box_ << 8) + i as usize]
    }

    /// One Blowfish encryption of (l, r) with the current schedule
    /// (the body of musl's BF_encrypt do-while, without the store).
    #[inline]
    fn encrypt_once(&self, mut l: u32, mut r: u32) -> (u32, u32) {
        l ^= self.ps[0];
        let mut i = 0;
        while i < BF_N {
            // BF_ROUND(L, R, i); BF_ROUND(R, L, i+1);
            let f = (self.s(0, l >> 24).wrapping_add(self.s(1, (l >> 16) & 0xff))
                ^ self.s(2, (l >> 8) & 0xff))
            .wrapping_add(self.s(3, l & 0xff));
            r ^= self.ps[i + 1] ^ f;
            let f = (self.s(0, r >> 24).wrapping_add(self.s(1, (r >> 16) & 0xff))
                ^ self.s(2, (r >> 8) & 0xff))
            .wrapping_add(self.s(3, r & 0xff));
            l ^= self.ps[i + 2] ^ f;
            i += 2;
        }
        (r ^ self.ps[BF_N + 1], l)
    }
}

/// Expanded-key derivation with the $2x$ bug matrix and $2a$ safety
/// measure (musl BF_set_key; mostly-branchless on purpose — the bug
/// emulation path must not leak which bytes had the 8th bit set).
fn bf_set_key(
    key: &[u8],
    expanded: &mut [u32; BF_N + 2],
    initial: &mut [u32; BF_N + 2],
    flags: u8,
) {
    let bug = (flags & 1) as usize;
    let safety: u32 = ((flags & 2) as u32) << 15;
    let mut sign: u32 = 0;
    let mut diff: u32 = 0;
    let mut ptr = 0usize;

    for i in 0..BF_N + 2 {
        let mut tmp = [0u32; 2];
        for j in 0..4 {
            let b = key.get(ptr).copied().unwrap_or(0);
            tmp[0] = (tmp[0] << 8) | b as u32;
            tmp[1] = (tmp[1] << 8) | (b as i8 as i32 as u32); // sign-extended (the bug)
            if j > 0 {
                sign |= tmp[1] & 0x80;
            }
            if b == 0 {
                ptr = 0; // cyclic over the C string incl. its NUL
            } else {
                ptr += 1;
            }
        }
        diff |= tmp[0] ^ tmp[1];
        expanded[i] = tmp[bug];
        initial[i] = BF_INIT[i] ^ tmp[bug];
    }

    diff |= diff >> 16;
    diff &= 0xffff;
    diff = diff.wrapping_add(0xffff);
    sign <<= 9;
    sign &= !diff & safety;
    initial[0] ^= sign;
}

/// flags per subtype letter: bit0 = sign-extension bug ($2x$), bit1 =
/// $2a$ safety measure; 0 = unsupported subtype.
fn flags_by_subtype(c: u8) -> u8 {
    match c {
        b'a' => 2,
        b'b' | b'y' => 4,
        b'x' => 1,
        _ => 0,
    }
}

/// One encrypting sweep over the whole P+S schedule (musl's
/// BF_encrypt(ctx, 0, 0, &PS[0], &PS[PS_LEN]) call): l/r chain across
/// the pairs, each pair is stored before the next is computed.
fn full_pass(ctx: &mut BFCtx) {
    let mut l = 0u32;
    let mut r = 0u32;
    let mut ptr = 0usize;
    while ptr < PS_LEN {
        (l, r) = ctx.encrypt_once(l, r);
        ctx.ps[ptr] = l;
        ctx.ps[ptr + 1] = r;
        ptr += 2;
    }
}

/// Parsed and validated bcrypt setting: subtype flags, iteration count
/// (1 << cost) and the decoded salt words. Public for the setting-string
/// fuzz target (fuzz/fuzz_targets/crypt_setting).
pub fn parse_setting(setting: &[u8]) -> Option<(u8, u32, [u32; 4])> {
    let b = |i: usize| setting.get(i).copied().unwrap_or(0);
    let flags = flags_by_subtype(b(2));
    if b(0) != b'$'
        || b(1) != b'2'
        || flags == 0
        || b(3) != b'$'
        || !(b(4) == b'0' || b(4) == b'1')
        || !b(5).is_ascii_digit()
        || b(6) != b'$'
    {
        return None;
    }
    let cost = (b(4) - b'0') as u32 * 10 + (b(5) - b'0') as u32;
    if cost > 31 {
        return None;
    }
    let mut salt_bytes = [0u8; 16];
    if setting.len() < 7 + 22 || !bf_decode(&mut salt_bytes, &setting[7..7 + 22]) {
        return None;
    }
    let mut salt = [0u32; 4];
    for (i, w) in salt.iter_mut().enumerate() {
        *w = u32::from_ne_bytes(salt_bytes[4 * i..4 * i + 4].try_into().unwrap());
    }
    bf_swap(&mut salt);
    Some((flags, 1u32 << cost, salt))
}

/// The bcrypt engine (musl BF_crypt). `min` is the minimum cost's count
/// (16 == cost 04 for real hashing; the self-test runs at 1).
fn bf_crypt(key: &[u8], setting: &[u8], out: &mut [u8], min: u32) -> bool {
    let Some((flags, mut count, salt)) = parse_setting(setting) else {
        return false;
    };
    if count < min {
        return false;
    }

    let mut ctx = BFCtx { ps: BF_INIT };
    let mut expanded = [0u32; BF_N + 2];
    {
        let mut initial_p = [0u32; BF_N + 2];
        bf_set_key(key, &mut expanded, &mut initial_p, flags);
        ctx.ps[..BF_N + 2].copy_from_slice(&initial_p);
    }

    // Salted expansion of P and the S boxes.
    {
        let mut l = 0u32;
        let mut r = 0u32;
        let mut ptr = 0usize;
        while ptr < PS_LEN {
            let si = if ptr % 4 == 0 { 0 } else { 2 };
            (l, r) = ctx.encrypt_once(l ^ salt[si], r ^ salt[si + 1]);
            ctx.ps[ptr] = l;
            ctx.ps[ptr + 1] = r;
            ptr += 2;
        }
    }

    // The expensive Eksblowfish loop.
    loop {
        for i in (0..BF_N + 2).step_by(2) {
            ctx.ps[i] ^= expanded[i];
            ctx.ps[i + 1] ^= expanded[i + 1];
        }
        full_pass(&mut ctx);
        for i in (0..BF_N).step_by(4) {
            ctx.ps[i] ^= salt[0];
            ctx.ps[i + 1] ^= salt[1];
            ctx.ps[i + 2] ^= salt[2];
            ctx.ps[i + 3] ^= salt[3];
        }
        ctx.ps[16] ^= salt[0];
        ctx.ps[17] ^= salt[1];
        full_pass(&mut ctx);
        count -= 1;
        if count == 0 {
            break;
        }
    }

    // 64 encryptions of the magic IV (into a local pair, as musl's
    // LR[2] — never into the live schedule).
    let mut output_w = [0u32; 6];
    let mut i = 0;
    while i < 6 {
        let mut l = BF_MAGIC_W[i];
        let mut r = BF_MAGIC_W[i + 1];
        for _ in 0..64 {
            (l, r) = ctx.encrypt_once(l, r);
        }
        output_w[i] = l;
        output_w[i + 1] = r;
        i += 2;
    }

    let mut w = Writer::new(out);
    w.push_slice(&setting[..7 + 22 - 1]);
    // Canonicalize the salt's last char (only 4 of its 6 bits are salt).
    let last = setting[7 + 22 - 1];
    let Some(v) = atoi64(last) else { return false };
    w.push(BF_ITOA64[(v & 0x30) as usize]);

    let mut out_bytes = [0u8; 24];
    bf_swap(&mut output_w);
    for (i, word) in output_w.iter().enumerate() {
        out_bytes[4 * i..4 * i + 4].copy_from_slice(&word.to_ne_bytes());
    }
    // Bug-compatible with the original: encode 23 of the 24 bytes.
    bf_encode(&mut w, &out_bytes[..23]);
    w.finish()
}

/// crypt_blowfish with musl's runtime self-test (guards against
/// miscompiles that would produce incompatible hashes, and scrubs the
/// real computation's stack state by re-running the engine).
pub fn crypt_blowfish(key: &[u8], setting: &[u8], out: &mut [u8]) -> bool {
    let test_key: &[u8] = b"8b \xd0\xc1\xd2\xcf\xcc\xd8";
    let test_hash_aby: &[u8] = b"i1D709vfamulimlGcq0qq3UvuUasvEa";
    let test_hash_x: &[u8] = b"VUrPmXD6q/nVSSp7pNDhCR9071IfIRe";

    let ok_real = bf_crypt(key, setting, out, 16);

    // Self-test at cost 00 with the subtype under test.
    let mut test_setting = *b"$2a$00$abcdefghijklmnopqrstuu";
    let subtype = setting.get(2).copied().unwrap_or(b'a');
    let test_hash: &[u8] = if ok_real {
        test_setting[2] = subtype;
        if flags_by_subtype(subtype) & 1 != 0 {
            test_hash_x
        } else {
            test_hash_aby
        }
    } else {
        test_hash_aby
    };
    let mut test_out = [0x55u8; 7 + 22 + 31 + 2];
    let ok_test = bf_crypt(test_key, &test_setting, &mut test_out, 1)
        && test_out[..7 + 22] == test_setting[..7 + 22]
        && test_out[7 + 22..7 + 22 + 31] == *test_hash
        && test_out[7 + 22 + 31] == 0;

    // BF_set_key matrix check ($2a$ safety vs $2y$, musl's exact probe).
    // "\xff\xa3" "34" "\xff\xff\xff\xa3" "345"
    let k: [u8; 11] = [
        0xff, 0xa3, b'3', b'4', 0xff, 0xff, 0xff, 0xa3, b'3', b'4', b'5',
    ];
    let (mut ae, mut ai, mut ye, mut yi) = (
        [0u32; BF_N + 2],
        [0u32; BF_N + 2],
        [0u32; BF_N + 2],
        [0u32; BF_N + 2],
    );
    bf_set_key(&k, &mut ae, &mut ai, 2); // $2a$
    bf_set_key(&k, &mut ye, &mut yi, 4); // $2y$
    ai[0] ^= 0x10000; // undo the safety for comparison
    let ok_matrix = ai[0] == 0xdb9c59bc && ye[17] == 0x33343500 && ae == ye && ai == yi;

    ok_real && ok_test && ok_matrix
}
