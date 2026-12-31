//! POSIX BRE and ERE parser -> AST arena. Hardened: recursion depth is
//! capped (hostile nesting cannot overflow the stack), node count is
//! capped, RE_DUP_MAX bounds every repetition.

use crate::{
    REG_BADBR, REG_BADPAT, REG_BADRPT, REG_EBRACE, REG_EBRACK, REG_ECOLLATE, REG_ECTYPE,
    REG_EESCAPE, REG_EPAREN, REG_ERANGE, REG_ESPACE, REG_ESUBREG, REG_EXTENDED, REG_NEWLINE,
};
use alloc::vec::Vec;

pub const DUP_MAX: u32 = 255;
const MAX_DEPTH: u32 = 64;
const MAX_NODES: usize = 1 << 15;

/// AST node; children are arena indices.
pub enum Node {
    /// Matches the empty string.
    Empty,
    /// One exact byte.
    Byte(u8),
    /// Bitmap class (index into Ast::classes).
    Class(u16),
    /// `.`
    Any,
    /// `^` anchor.
    Bol,
    /// `$` anchor.
    Eol,
    /// GNU \b, \B, \<, \>.
    WordB,
    /// Negated word boundary.
    NWordB,
    /// Start-of-word.
    WordStart,
    /// End-of-word.
    WordEnd,
    /// \1..\9 (1-based group number).
    Backref(u8),
    /// Concatenation.
    Cat(u32, u32),
    /// Alternation.
    Alt(u32, u32),
    /// Repetition: min..=max copies (max == u32::MAX means unbounded).
    Rep { child: u32, min: u32, max: u32 },
    /// Capturing group (1-based idx).
    Group { child: u32, idx: u16 },
}

/// Parsed pattern: node arena (root last), class bitmaps, group count.
pub struct Ast {
    pub nodes: Vec<Node>,
    pub classes: Vec<[u8; 32]>,
    pub root: u32,
    pub ngroups: u16,
    pub has_backref: bool,
}

struct P<'a> {
    s: &'a [u8],
    i: usize,
    ere: bool,
    newline: bool,
    nodes: Vec<Node>,
    classes: Vec<[u8; 32]>,
    ngroups: u16,
    has_backref: bool,
}

pub fn parse(pattern: &[u8], cflags: i32) -> Result<Ast, i32> {
    let mut p = P {
        s: pattern,
        i: 0,
        ere: cflags & REG_EXTENDED != 0,
        newline: cflags & REG_NEWLINE != 0,
        nodes: Vec::new(),
        classes: Vec::new(),
        ngroups: 0,
        has_backref: false,
    };
    let root = p.alt(0)?;
    if p.i < p.s.len() {
        // Leftover input: an unmatched ')' in ERE, else a bug.
        return Err(if p.s[p.i] == b')' {
            REG_EPAREN
        } else {
            REG_BADPAT
        });
    }
    Ok(Ast {
        nodes: p.nodes,
        classes: p.classes,
        root,
        ngroups: p.ngroups,
        has_backref: p.has_backref,
    })
}

impl P<'_> {
    fn push(&mut self, n: Node) -> Result<u32, i32> {
        if self.nodes.len() >= MAX_NODES {
            return Err(REG_ESPACE);
        }
        self.nodes.push(n);
        Ok((self.nodes.len() - 1) as u32)
    }

    fn peek(&self) -> Option<u8> {
        self.s.get(self.i).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.i += 1;
        Some(b)
    }

    /// Two-byte lookahead for BRE's \x metacharacters.
    fn at_bre(&self, c: u8) -> bool {
        self.s.get(self.i) == Some(&b'\\') && self.s.get(self.i + 1) == Some(&c)
    }

    /// alternation: cat ('|' cat)* — ERE '|', BRE GNU '\|'. Branches
    /// fold into a BALANCED tree so a 10k-branch pattern compiles with
    /// log-depth recursion, not a hostile left spine.
    fn alt(&mut self, depth: u32) -> Result<u32, i32> {
        if depth > MAX_DEPTH {
            return Err(REG_ESPACE);
        }
        let mut branches = Vec::new();
        branches.push(self.cat(depth)?);
        loop {
            if self.ere && self.peek() == Some(b'|') {
                self.i += 1;
            } else if !self.ere && self.at_bre(b'|') {
                self.i += 2;
            } else {
                break;
            }
            branches.push(self.cat(depth)?);
        }
        self.fold(&branches, true)
    }

    /// Balanced fold of parts into Alt (alt=true) or Cat nodes;
    /// left-to-right order is preserved.
    fn fold(&mut self, parts: &[u32], alt: bool) -> Result<u32, i32> {
        match parts {
            [] => self.push(Node::Empty),
            [one] => Ok(*one),
            _ => {
                let mid = parts.len() / 2;
                let l = self.fold(&parts[..mid], alt)?;
                let r = self.fold(&parts[mid..], alt)?;
                self.push(if alt {
                    Node::Alt(l, r)
                } else {
                    Node::Cat(l, r)
                })
            }
        }
    }

    /// concatenation of repeated atoms; empty is allowed (matches "").
    /// Balanced fold: recursion depth stays logarithmic in length.
    fn cat(&mut self, depth: u32) -> Result<u32, i32> {
        let mut parts = Vec::new();
        loop {
            match self.peek() {
                None => break,
                Some(b')') if self.ere => break,
                Some(b'|') if self.ere => break,
                _ if !self.ere && (self.at_bre(b')') || self.at_bre(b'|')) => break,
                _ => {}
            }
            let first_in_branch = parts.is_empty();
            let atom = self.repeated(depth, first_in_branch)?;
            parts.push(atom);
        }
        self.fold(&parts, false)
    }

    /// atom with its repetition postfixes.
    fn repeated(&mut self, depth: u32, first_in_branch: bool) -> Result<u32, i32> {
        let anchor_ok = first_in_branch;
        let atom = self.atom(depth, anchor_ok)?;
        let mut node = atom;
        let mut chained = 0u32;
        let anchor = matches!(
            self.nodes[node as usize],
            Node::Bol | Node::Eol | Node::WordB | Node::NWordB | Node::WordStart | Node::WordEnd
        );
        loop {
            let (min, max) = if self.ere {
                match self.peek() {
                    Some(b'*') => {
                        self.i += 1;
                        (0, u32::MAX)
                    }
                    Some(b'+') => {
                        self.i += 1;
                        (1, u32::MAX)
                    }
                    Some(b'?') => {
                        self.i += 1;
                        (0, 1)
                    }
                    Some(b'{') if self.s.get(self.i + 1).is_some_and(|b| b.is_ascii_digit()) => {
                        self.i += 1;
                        self.bound()?
                    }
                    _ => break,
                }
            } else {
                // BRE: '*', GNU '\+', '\?', and '\{m,n\}'.
                match self.peek() {
                    // '*' as the very first char of a branch is literal
                    // (handled in atom); here it always repeats.
                    Some(b'*') => {
                        self.i += 1;
                        (0, u32::MAX)
                    }
                    _ if self.at_bre(b'+') => {
                        self.i += 2;
                        (1, u32::MAX)
                    }
                    _ if self.at_bre(b'?') => {
                        self.i += 2;
                        (0, 1)
                    }
                    _ if self.at_bre(b'{') => {
                        self.i += 2;
                        self.bound_bre()?
                    }
                    _ => break,
                }
            };
            if anchor {
                return Err(REG_BADRPT);
            }
            chained += 1;
            if chained > 16 {
                return Err(REG_BADRPT); // hostile quantifier chain
            }
            node = self.push(Node::Rep {
                child: node,
                min,
                max,
            })?;
        }
        Ok(node)
    }

    /// ERE {m}, {m,}, {m,n} — '{' consumed; consumes '}'.
    fn bound(&mut self) -> Result<(u32, u32), i32> {
        let min = self.number()?;
        let max = match self.peek() {
            Some(b',') => {
                self.i += 1;
                if self.peek() == Some(b'}') {
                    u32::MAX
                } else {
                    self.number()?
                }
            }
            _ => min,
        };
        if self.bump() != Some(b'}') {
            return Err(REG_EBRACE);
        }
        if max != u32::MAX && (min > max || max > DUP_MAX) || min > DUP_MAX {
            return Err(REG_BADBR);
        }
        Ok((min, max))
    }

    /// BRE \{m,n\} — '\{' consumed; consumes '\}'.
    fn bound_bre(&mut self) -> Result<(u32, u32), i32> {
        let min = self.number()?;
        let max = match self.peek() {
            Some(b',') => {
                self.i += 1;
                if self.at_bre(b'}') {
                    u32::MAX
                } else {
                    self.number()?
                }
            }
            _ => min,
        };
        if !self.at_bre(b'}') {
            return Err(REG_EBRACE);
        }
        self.i += 2;
        if max != u32::MAX && (min > max || max > DUP_MAX) || min > DUP_MAX {
            return Err(REG_BADBR);
        }
        Ok((min, max))
    }

    fn number(&mut self) -> Result<u32, i32> {
        let mut v: u32 = 0;
        let mut any = false;
        while let Some(d) = self.peek() {
            if !d.is_ascii_digit() {
                break;
            }
            any = true;
            v = (v * 10 + (d - b'0') as u32).min(100_000);
            self.i += 1;
        }
        if any {
            Ok(v)
        } else {
            Err(REG_BADBR)
        }
    }

    fn atom(&mut self, depth: u32, anchor_ok: bool) -> Result<u32, i32> {
        let Some(b) = self.bump() else {
            return Err(REG_BADPAT);
        };
        match b {
            b'.' => self.push(Node::Any),
            b'[' => self.bracket(),
            b'^' if self.ere => self.push(Node::Bol),
            b'$' if self.ere => self.push(Node::Eol),
            b'^' if anchor_ok && self.first_of_expr() => self.push(Node::Bol),
            b'^' => self.push(Node::Byte(b'^')),
            b'$' if !self.ere && self.last_of_expr() => self.push(Node::Eol),
            b'$' => self.push(Node::Byte(b'$')),
            b'(' if self.ere => self.group(depth),
            b')' if self.ere => Err(REG_EPAREN), // cat() never sends us one
            b'*' if !self.ere => self.push(Node::Byte(b'*')), // literal at branch start
            b'*' | b'+' | b'?' if self.ere => Err(REG_BADRPT),
            b'{' if self.ere => self.push(Node::Byte(b'{')), // no digit after: literal
            b'\\' => self.escape(depth),
            _ => self.push(Node::Byte(b)),
        }
    }

    /// Is the (just consumed) '^' at the very start of the BRE or of a
    /// \( subexpression / \| branch? (Position already past the '^'.)
    fn first_of_expr(&self) -> bool {
        let j = self.i - 1;
        j == 0
            || (j >= 2
                && self.s[j - 2] == b'\\'
                && (self.s[j - 1] == b'(' || self.s[j - 1] == b'|'))
    }

    /// Is the (just consumed) '$' the last of the BRE or right before \)
    /// or \|?
    fn last_of_expr(&self) -> bool {
        self.i == self.s.len()
            || (self.s.get(self.i) == Some(&b'\\')
                && matches!(self.s.get(self.i + 1), Some(b')') | Some(b'|')))
    }

    fn group(&mut self, depth: u32) -> Result<u32, i32> {
        if self.ngroups >= 255 {
            return Err(REG_ESPACE);
        }
        self.ngroups += 1;
        let idx = self.ngroups;
        let child = self.alt(depth + 1)?;
        let closed = if self.ere {
            self.bump() == Some(b')')
        } else if self.at_bre(b')') {
            self.i += 2;
            true
        } else {
            false
        };
        if !closed {
            return Err(REG_EPAREN);
        }
        self.push(Node::Group { child, idx })
    }

    fn escape(&mut self, depth: u32) -> Result<u32, i32> {
        let Some(c) = self.bump() else {
            return Err(REG_EESCAPE);
        };
        match c {
            b'(' if !self.ere => self.group(depth),
            b')' if !self.ere => Err(REG_EPAREN),
            b'{' if !self.ere => Err(REG_BADRPT), // nothing to repeat
            b'}' if !self.ere => Err(REG_EBRACE),
            b'1'..=b'9' => {
                let n = c - b'0';
                if n as u16 > self.ngroups {
                    return Err(REG_ESUBREG);
                }
                self.has_backref = true;
                self.push(Node::Backref(n))
            }
            b'w' => {
                let cls = self.named_bits(b"alnum", false)?;
                self.push(Node::Class(cls))
            }
            b'W' => {
                let cls = self.named_bits(b"alnum", true)?;
                self.push(Node::Class(cls))
            }
            b's' => {
                let cls = self.named_bits(b"space", false)?;
                self.push(Node::Class(cls))
            }
            b'S' => {
                let cls = self.named_bits(b"space", true)?;
                self.push(Node::Class(cls))
            }
            b'b' => self.push(Node::WordB),
            b'B' => self.push(Node::NWordB),
            b'<' => self.push(Node::WordStart),
            b'>' => self.push(Node::WordEnd),
            _ => self.push(Node::Byte(c)), // \. \* \\ \[ etc: the literal
        }
    }

    /// A named class (+ '_' for \w) as a registered bitmap.
    fn named_bits(&mut self, name: &[u8], negate: bool) -> Result<u16, i32> {
        let mut bits = [0u8; 32];
        fill_named(&mut bits, name).ok_or(REG_ECTYPE)?;
        if name == b"alnum" {
            set_bit(&mut bits, b'_'); // \w = [[:alnum:]_]
        }
        if negate {
            for b in bits.iter_mut() {
                *b = !*b;
            }
        }
        self.add_class(bits)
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

    /// Bracket expression; '[' consumed.
    fn bracket(&mut self) -> Result<u32, i32> {
        let mut bits = [0u8; 32];
        let negate = if self.peek() == Some(b'^') {
            self.i += 1;
            true
        } else {
            false
        };
        let mut first = true;
        loop {
            let Some(c) = self.bump() else {
                return Err(REG_EBRACK);
            };
            if c == b']' && !first {
                break;
            }
            first = false;
            // [:class:], [.coll.], [=equiv=]
            if c == b'[' && matches!(self.peek(), Some(b':') | Some(b'.') | Some(b'=')) {
                let kind = self.bump().unwrap_or(0);
                let start = self.i;
                let close = [kind, b']'];
                let end = find_sub(&self.s[self.i..], &close).ok_or(REG_EBRACK)?;
                let name = &self.s[start..start + end];
                self.i = start + end + 2;
                match kind {
                    b':' => fill_named(&mut bits, name).ok_or(REG_ECTYPE)?,
                    b'.' | b'=' => {
                        // C locale: only single-byte collating elements.
                        if name.len() != 1 {
                            return Err(REG_ECOLLATE);
                        }
                        // Range with a collating endpoint: [.x.]-y
                        let lo = name[0];
                        if self.peek() == Some(b'-')
                            && self.s.get(self.i + 1).is_some_and(|&n| n != b']')
                        {
                            self.i += 1;
                            let hi = self.range_end()?;
                            if lo > hi {
                                return Err(REG_ERANGE);
                            }
                            for v in lo..=hi {
                                set_bit(&mut bits, v);
                            }
                        } else {
                            set_bit(&mut bits, lo);
                        }
                    }
                    _ => return Err(REG_EBRACK),
                }
                continue;
            }
            // Range a-z (the '-' is literal at the end: [a-])
            if self.peek() == Some(b'-') && self.s.get(self.i + 1).is_some_and(|&n| n != b']') {
                self.i += 1;
                let hi = self.range_end()?;
                if c > hi {
                    return Err(REG_ERANGE);
                }
                for v in c..=hi {
                    set_bit(&mut bits, v);
                }
                continue;
            }
            set_bit(&mut bits, c);
        }
        if negate {
            for b in bits.iter_mut() {
                *b = !*b;
            }
            if self.newline {
                // POSIX REG_NEWLINE: a negated bracket never matches \n.
                bits[b'\n' as usize / 8] &= !(1 << (b'\n' % 8));
            }
        }
        let cls = self.add_class(bits)?;
        self.push(Node::Class(cls))
    }

    /// The byte ending a range: plain, or a [.x.] collating element.
    fn range_end(&mut self) -> Result<u8, i32> {
        let Some(c) = self.bump() else {
            return Err(REG_EBRACK);
        };
        if c == b'[' && self.peek() == Some(b'.') {
            self.i += 1;
            let start = self.i;
            let end = find_sub(&self.s[self.i..], b".]").ok_or(REG_EBRACK)?;
            if end != 1 {
                return Err(REG_ECOLLATE);
            }
            let v = self.s[start];
            self.i = start + end + 2;
            return Ok(v);
        }
        Ok(c)
    }
}

fn find_sub(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

pub(crate) fn set_bit(bits: &mut [u8; 32], b: u8) {
    bits[b as usize / 8] |= 1 << (b % 8);
}

pub(crate) fn get_bit(bits: &[u8; 32], b: u8) -> bool {
    bits[b as usize / 8] & (1 << (b % 8)) != 0
}

/// C locale [:name:] — fills (ORs) the bitmap.
fn fill_named(bits: &mut [u8; 32], name: &[u8]) -> Option<()> {
    let test: fn(u8) -> bool = match name {
        b"alpha" => |c| c.is_ascii_alphabetic(),
        b"digit" => |c| c.is_ascii_digit(),
        b"alnum" => |c| c.is_ascii_alphanumeric(),
        b"upper" => |c| c.is_ascii_uppercase(),
        b"lower" => |c| c.is_ascii_lowercase(),
        b"space" => |c| c == b' ' || (0x09..=0x0d).contains(&c),
        b"blank" => |c| c == b' ' || c == b'\t',
        b"punct" => |c| c.is_ascii_punctuation(),
        b"cntrl" => |c| c < 0x20 || c == 0x7f,
        b"graph" => |c| c.is_ascii_graphic(),
        b"print" => |c| c.is_ascii_graphic() || c == b' ',
        b"xdigit" => |c| c.is_ascii_hexdigit(),
        _ => return None,
    };
    for v in 0..=255u8 {
        if test(v) {
            set_bit(bits, v);
        }
    }
    Some(())
}
