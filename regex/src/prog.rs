//! AST -> Thompson NFA program. Repetitions expand by re-emitting the
//! subtree (bounded by DUP_MAX and the instruction cap), REG_ICASE folds
//! at compile time, REG_NEWLINE shapes `.` and negated classes here so
//! the engines stay branch-free.

use crate::parse::{get_bit, set_bit, Ast, Node};
use crate::{REG_ESPACE, REG_ICASE, REG_NEWLINE, REG_NOSUB};
use alloc::vec::Vec;

const MAX_INSTS: usize = 1 << 16;

/// One NFA instruction.
#[derive(Clone, Copy)]
pub enum Inst {
    /// Match one exact byte.
    Byte(u8),
    /// Match a byte in the bitmap class.
    Class(u16),
    /// Try `a` first (greedy arm), then `b`.
    Split(u32, u32),
    /// Unconditional jump.
    Jmp(u32),
    /// Record the current position in capture slot `n`.
    Save(u16),
    /// Beginning-of-line assertion.
    Bol,
    /// End-of-line assertion.
    Eol,
    /// Word boundary.
    WordB,
    /// Not a word boundary.
    NWordB,
    /// Start of a word.
    WordStart,
    /// End of a word.
    WordEnd,
    /// Back-reference to group n (backtracker only).
    Backref(u16),
    /// Accept.
    Match,
}

/// A compiled program.
pub struct Prog {
    /// The instruction stream (entry at 0, ends in Match).
    pub insts: Vec<Inst>,
    /// Byte-class bitmaps referenced by Inst::Class.
    pub classes: Vec<[u8; 32]>,
    /// Number of capturing groups.
    pub ngroups: u16,
    /// Capture slots: 2 * (ngroups + 1).
    pub nslots: usize,
    /// REG_NEWLINE was set.
    pub newline: bool,
    /// REG_ICASE was set (backref comparison folds case).
    pub icase: bool,
    /// REG_NOSUB was set: no Save instructions were emitted.
    pub nosub: bool,
    /// Pattern contains \1..\9 (routes to the backtracker).
    pub has_backref: bool,
    /// Literal first byte (prefilter), when the pattern can only start
    /// with exactly this byte.
    pub prefix: Option<u8>,
    /// All bytes a match can possibly start with (prefilter skip set),
    /// None when the pattern can match empty or starts with a complex
    /// assertion.
    pub first_bytes: Option<[u8; 32]>,
    /// Pattern can only match at the start of a line/string.
    pub anchored: bool,
}

struct C<'a> {
    ast: &'a Ast,
    insts: Vec<Inst>,
    classes: Vec<[u8; 32]>,
    icase: bool,
    newline: bool,
}

pub fn compile(ast: &Ast, cflags: i32) -> Result<Prog, i32> {
    let nosub = cflags & REG_NOSUB != 0;
    let mut c = C {
        ast,
        insts: Vec::new(),
        classes: ast.classes.clone(),
        icase: cflags & REG_ICASE != 0,
        newline: cflags & REG_NEWLINE != 0,
    };
    // (REG_NEWLINE class negation is handled in the parser; '.' here.)
    c.emit(ast.root, nosub)?;
    c.push(Inst::Match)?;
    // Slot 0/1 (the whole match) is recorded by the engines themselves.
    let (prefix, anchored) = scan_prefix(&c.insts, &c.classes);
    let first_bytes = first_byte_set(&c.insts, &c.classes);
    Ok(Prog {
        nslots: 2 * (ast.ngroups as usize + 1),
        ngroups: ast.ngroups,
        newline: c.newline,
        icase: c.icase,
        nosub,
        has_backref: ast.has_backref,
        insts: c.insts,
        classes: c.classes,
        prefix,
        first_bytes,
        anchored,
    })
}

impl C<'_> {
    fn push(&mut self, i: Inst) -> Result<u32, i32> {
        if self.insts.len() >= MAX_INSTS {
            return Err(REG_ESPACE);
        }
        self.insts.push(i);
        Ok((self.insts.len() - 1) as u32)
    }

    fn add_class(&mut self, bits: [u8; 32]) -> Result<u16, i32> {
        if let Some(i) = self.classes.iter().position(|c| *c == bits) {
            return Ok(i as u16);
        }
        if self.classes.len() >= u16::MAX as usize {
            return Err(REG_ESPACE);
        }
        self.classes.push(bits);
        Ok((self.classes.len() - 1) as u16)
    }

    /// Emit code for node; control flows off the end.
    fn emit(&mut self, node: u32, nosub: bool) -> Result<(), i32> {
        match self.ast.nodes[node as usize] {
            Node::Empty => Ok(()),
            Node::Byte(b) => {
                if self.icase && b.is_ascii_alphabetic() {
                    let mut bits = [0u8; 32];
                    set_bit(&mut bits, b.to_ascii_lowercase());
                    set_bit(&mut bits, b.to_ascii_uppercase());
                    let cls = self.add_class(bits)?;
                    self.push(Inst::Class(cls))?;
                } else {
                    self.push(Inst::Byte(b))?;
                }
                Ok(())
            }
            Node::Class(idx) => {
                let mut bits = self.classes[idx as usize];
                if self.icase {
                    for b in 0..=255u8 {
                        if get_bit(&bits, b) && b.is_ascii_alphabetic() {
                            set_bit(&mut bits, b ^ 0x20);
                        }
                    }
                }
                let cls = self.add_class(bits)?;
                self.push(Inst::Class(cls))?;
                Ok(())
            }
            Node::Any => {
                // '.' never matches NUL (string API); under REG_NEWLINE
                // it does not match \n either (POSIX).
                let mut bits = [0xffu8; 32];
                bits[0] &= !1; // NUL out
                if self.newline {
                    bits[b'\n' as usize / 8] &= !(1 << (b'\n' % 8));
                }
                let cls = self.add_class(bits)?;
                self.push(Inst::Class(cls))?;
                Ok(())
            }
            Node::Bol => self.push(Inst::Bol).map(|_| ()),
            Node::Eol => self.push(Inst::Eol).map(|_| ()),
            Node::WordB => self.push(Inst::WordB).map(|_| ()),
            Node::NWordB => self.push(Inst::NWordB).map(|_| ()),
            Node::WordStart => self.push(Inst::WordStart).map(|_| ()),
            Node::WordEnd => self.push(Inst::WordEnd).map(|_| ()),
            Node::Backref(n) => self.push(Inst::Backref(n as u16)).map(|_| ()),
            Node::Cat(a, b) => {
                self.emit(a, nosub)?;
                self.emit(b, nosub)
            }
            Node::Alt(a, b) => {
                let sp = self.push(Inst::Split(0, 0))?;
                self.emit(a, nosub)?;
                let jp = self.push(Inst::Jmp(0))?;
                let b_at = self.insts.len() as u32;
                self.emit(b, nosub)?;
                let end = self.insts.len() as u32;
                self.insts[sp as usize] = Inst::Split(sp + 1, b_at);
                self.insts[jp as usize] = Inst::Jmp(end);
                Ok(())
            }
            Node::Group { child, idx } => {
                if nosub {
                    return self.emit(child, nosub);
                }
                self.push(Inst::Save(2 * idx))?;
                self.emit(child, nosub)?;
                self.push(Inst::Save(2 * idx + 1))?;
                Ok(())
            }
            Node::Rep { child, min, max } => {
                // min required copies.
                for _ in 0..min {
                    self.emit(child, nosub)?;
                }
                if max == u32::MAX {
                    // (child)*: split over a loop.
                    let sp = self.push(Inst::Split(0, 0))?;
                    self.emit(child, nosub)?;
                    self.push(Inst::Jmp(sp))?;
                    let end = self.insts.len() as u32;
                    self.insts[sp as usize] = Inst::Split(sp + 1, end);
                } else {
                    // (max - min) optional copies: nested splits.
                    let mut splits = Vec::new();
                    for _ in min..max {
                        let sp = self.push(Inst::Split(0, 0))?;
                        splits.push(sp);
                        self.emit(child, nosub)?;
                    }
                    let end = self.insts.len() as u32;
                    for sp in splits {
                        self.insts[sp as usize] = Inst::Split(sp + 1, end);
                    }
                }
                Ok(())
            }
        }
    }
}

/// The set of bytes a match can start with: the union over the epsilon
/// closure of pc 0. None (no prefilter) when Match is epsilon-reachable
/// (empty match anywhere) or a non-Bol assertion guards the start.
fn first_byte_set(insts: &[Inst], classes: &[[u8; 32]]) -> Option<[u8; 32]> {
    let mut bits = [0u8; 32];
    let mut seen = alloc::vec![false; insts.len()];
    let mut stack = alloc::vec![0u32];
    while let Some(pc) = stack.pop() {
        if core::mem::replace(&mut seen[pc as usize], true) {
            continue;
        }
        match insts[pc as usize] {
            Inst::Jmp(t) => stack.push(t),
            Inst::Split(a, b) => {
                stack.push(a);
                stack.push(b);
            }
            Inst::Save(_) | Inst::Bol => stack.push(pc + 1),
            Inst::Byte(b) => set_bit(&mut bits, b),
            Inst::Class(ci) => {
                for (k, chunk) in classes[ci as usize].iter().enumerate() {
                    bits[k] |= chunk;
                }
            }
            // Empty match possible, or an assertion we cannot skip over.
            Inst::Match
            | Inst::Backref(_)
            | Inst::Eol
            | Inst::WordB
            | Inst::NWordB
            | Inst::WordStart
            | Inst::WordEnd => return None,
        }
    }
    Some(bits)
}

/// Literal first byte + anchoring, skipping saves/assertion-free paths.
fn scan_prefix(insts: &[Inst], classes: &[[u8; 32]]) -> (Option<u8>, bool) {
    let mut pc = 0usize;
    loop {
        match insts[pc] {
            Inst::Save(_) => pc += 1,
            Inst::Bol => return (None, true),
            Inst::Byte(b) => return (Some(b), false),
            Inst::Class(c) => {
                // A one-byte class is as good as a literal.
                let bits = &classes[c as usize];
                let mut found = None;
                let mut n = 0;
                for v in 0..=255u8 {
                    if get_bit(bits, v) {
                        n += 1;
                        found = Some(v);
                    }
                }
                return if n == 1 {
                    (found, false)
                } else {
                    (None, false)
                };
            }
            _ => return (None, false),
        }
    }
}
