//! POSIX regex (BRE + ERE) for libsteelc: regcomp/regexec semantics,
//! musl (TRE) as the behavioral oracle.
//!
//! Architecture — the RE2 / rust-regex model, sized for a libc:
//! - Thompson NFA + Pike VM: matching is GUARANTEED linear in input
//!   length times pattern size. No backtracking, so no ReDoS: hostile
//!   patterns like (a+)+$ run in linear time. This is the security
//!   headline; glibc and musl both backtrack and are exploitable.
//! - Leftmost-longest (POSIX) semantics via candidate comparison at
//!   Match, not first-accept.
//! - SIMD/SWAR prefilter: an unanchored pattern with a literal first
//!   byte skips ahead with steelc-simdstr's memchr between live states.
//! - Back-references (\1..\9) cannot be regular: those patterns — and
//!   only those — run on a bounded backtracker with a hard step budget;
//!   exhaustion reports REG_ESPACE instead of hanging (documented in
//!   SECURITY.md).
//!
//! Compile hardening: iterative-or-depth-capped parsing (no hostile
//! stack overflow), program size cap, RE_DUP_MAX 255. C locale bytes;
//! TODO regex phase 2: UTF-8 multibyte classes, a one-pass DFA tier and
//! a lazy DFA for capture-free scans.
#![no_std]

extern crate alloc;

mod btrack;
mod parse;
mod pike;
mod prog;

pub use prog::Prog;

/// cflags.
pub const REG_EXTENDED: i32 = 1;
/// Case-insensitive matching.
pub const REG_ICASE: i32 = 2;
/// Newline-sensitive: `.` and negated classes exclude \n; ^/$ match at
/// line boundaries.
pub const REG_NEWLINE: i32 = 4;
/// No submatch reporting; regexec ignores nmatch/pmatch.
pub const REG_NOSUB: i32 = 8;

/// eflags.
pub const REG_NOTBOL: i32 = 1;
/// End of input is not end-of-line for `$`.
pub const REG_NOTEOL: i32 = 2;

/// Error codes (musl values).
pub const REG_NOMATCH: i32 = 1;
/// Invalid pattern.
pub const REG_BADPAT: i32 = 2;
/// Invalid collating element.
pub const REG_ECOLLATE: i32 = 3;
/// Invalid character class name.
pub const REG_ECTYPE: i32 = 4;
/// Trailing backslash.
pub const REG_EESCAPE: i32 = 5;
/// Invalid back-reference number.
pub const REG_ESUBREG: i32 = 6;
/// Unbalanced brackets.
pub const REG_EBRACK: i32 = 7;
/// Unbalanced parentheses.
pub const REG_EPAREN: i32 = 8;
/// Unbalanced braces.
pub const REG_EBRACE: i32 = 9;
/// Invalid repetition bound.
pub const REG_BADBR: i32 = 10;
/// Invalid range endpoint.
pub const REG_ERANGE: i32 = 11;
/// Out of memory / resource budget exhausted.
pub const REG_ESPACE: i32 = 12;
/// Repetition with nothing to repeat.
pub const REG_BADRPT: i32 = 13;

/// A compiled pattern.
pub struct Regex {
    prog: Prog,
}

impl Regex {
    /// regcomp: compile `pattern` (bytes, no NUL) under cflags.
    pub fn compile(pattern: &[u8], cflags: i32) -> Result<Regex, i32> {
        let ast = parse::parse(pattern, cflags)?;
        let prog = prog::compile(&ast, cflags)?;
        Ok(Regex { prog })
    }

    /// Number of capturing subexpressions (re_nsub).
    pub fn nsub(&self) -> usize {
        self.prog.ngroups as usize
    }

    /// Was the pattern compiled with REG_NOSUB?
    pub fn nosub(&self) -> bool {
        self.prog.nosub
    }

    /// regexec: leftmost-longest match. `out[i] = (rm_so, rm_eo)` per
    /// group (0 = whole match), -1/-1 for unmatched groups. Returns
    /// Ok(true) on match, Ok(false) on no match, Err(REG_ESPACE) when
    /// the back-reference budget runs out.
    pub fn exec(&self, input: &[u8], eflags: i32, out: &mut [(i64, i64)]) -> Result<bool, i32> {
        for s in out.iter_mut() {
            *s = (-1, -1);
        }
        if self.prog.has_backref {
            btrack::exec(&self.prog, input, eflags, out)
        } else {
            Ok(pike::exec(&self.prog, input, eflags, out))
        }
    }
}

/// memchr over a slice via the simdstr kernel (SWAR tier, like cabi).
pub(crate) fn memchr(hay: &[u8], b: u8) -> Option<usize> {
    // SAFETY: pointer/len come from a live slice.
    unsafe {
        steelc_simdstr::kernels::memchr::memchr::<steelc_simdstr::lanes::swar::Swar>(
            hay.as_ptr(),
            b,
            hay.len(),
        )
    }
}
