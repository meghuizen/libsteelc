//! Pike VM: breadth-first NFA simulation with capture slots. Linear
//! time in input length — each instruction enters each position's
//! thread list at most once (sparse-set dedup), so hostile patterns
//! cannot blow up matching. That is the security headline of this
//! engine: glibc and musl both backtrack and are ReDoS-able.
//!
//! POSIX semantics: leftmost-longest. Threads carry their start
//! position in slot 0; a Match replaces the candidate only if it starts
//! earlier, or starts equally and ends later. Thread-list order carries
//! greedy priority and breaks exact (start, end) ties.

use crate::prog::{Inst, Prog};
use crate::{REG_NOTBOL, REG_NOTEOL};
use alloc::boxed::Box;
use alloc::vec;
use alloc::vec::Vec;

/// O(1) clear/insert/contains over instruction ids.
struct Sparse {
    dense: Vec<u32>,
    sparse: Box<[u32]>,
}

impl Sparse {
    fn new(n: usize) -> Self {
        Sparse {
            dense: Vec::with_capacity(16),
            sparse: vec![0u32; n].into_boxed_slice(),
        }
    }
    fn clear(&mut self) {
        self.dense.clear();
    }
    fn contains(&self, v: u32) -> bool {
        let s = self.sparse[v as usize] as usize;
        s < self.dense.len() && self.dense[s] == v
    }
    fn insert(&mut self, v: u32) -> bool {
        if self.contains(v) {
            return false;
        }
        self.sparse[v as usize] = self.dense.len() as u32;
        self.dense.push(v);
        true
    }
}

struct Thread {
    pc: u32,
    slots: Box<[i64]>,
}

struct Ctx<'a> {
    prog: &'a Prog,
    input: &'a [u8],
    notbol: bool,
    noteol: bool,
}

impl Ctx<'_> {
    fn bol(&self, pos: usize) -> bool {
        if pos == 0 {
            !self.notbol
        } else {
            self.prog.newline && self.input[pos - 1] == b'\n'
        }
    }
    fn eol(&self, pos: usize) -> bool {
        if pos == self.input.len() {
            !self.noteol
        } else {
            self.prog.newline && self.input[pos] == b'\n'
        }
    }
    fn word(&self, i: isize) -> bool {
        if i < 0 || i as usize >= self.input.len() {
            return false;
        }
        let b = self.input[i as usize];
        b.is_ascii_alphanumeric() || b == b'_'
    }
    fn assert_ok(&self, inst: &Inst, pos: usize) -> bool {
        let p = pos as isize;
        match inst {
            Inst::Bol => self.bol(pos),
            Inst::Eol => self.eol(pos),
            Inst::WordB => self.word(p - 1) != self.word(p),
            Inst::NWordB => self.word(p - 1) == self.word(p),
            Inst::WordStart => !self.word(p - 1) && self.word(p),
            Inst::WordEnd => self.word(p - 1) && !self.word(p),
            _ => true,
        }
    }
}

/// Follow epsilon transitions from `pc` at `pos`; byte-consuming
/// instructions and Match park in `list`. Iterative with an explicit
/// stack: hostile programs cannot overflow the call stack. Split pushes
/// the low-priority arm with a slot clone; LIFO pop preserves greedy
/// (depth-first) priority order in `list`.
fn add_thread(
    ctx: &Ctx,
    list: &mut Vec<Thread>,
    seen: &mut Sparse,
    pc: u32,
    pos: usize,
    slots: &[i64],
) {
    let mut stack: Vec<(u32, Box<[i64]>)> = vec![(pc, slots.into())];
    while let Some((mut pc, mut cur)) = stack.pop() {
        loop {
            if !seen.insert(pc) {
                break;
            }
            match ctx.prog.insts[pc as usize] {
                Inst::Jmp(t) => pc = t,
                Inst::Split(a, b) => {
                    if !seen.contains(b) {
                        stack.push((b, cur.clone()));
                    }
                    pc = a;
                }
                Inst::Save(n) => {
                    cur[n as usize] = pos as i64;
                    pc += 1;
                }
                ref i @ (Inst::Bol
                | Inst::Eol
                | Inst::WordB
                | Inst::NWordB
                | Inst::WordStart
                | Inst::WordEnd) => {
                    if !ctx.assert_ok(i, pos) {
                        break;
                    }
                    pc += 1;
                }
                Inst::Byte(_) | Inst::Class(_) | Inst::Match | Inst::Backref(_) => {
                    list.push(Thread { pc, slots: cur });
                    break;
                }
            }
        }
    }
}

/// Leftmost-longest: does (s2, e2) beat (s1, e1)?
fn better(s1: i64, e1: i64, s2: i64, e2: i64) -> bool {
    s2 < s1 || (s2 == s1 && e2 > e1)
}

/// Allocation-free epsilon closure for the lite engine: threads are
/// (pc, start) pairs — the shape grep-style scans (REG_NOSUB or zero
/// groups) take, where no Save instruction exists.
fn add_lite(
    ctx: &Ctx,
    list: &mut Vec<(u32, i64)>,
    seen: &mut Sparse,
    pc: u32,
    pos: usize,
    start: i64,
) {
    let mut stack: [u32; 64] = [0; 64];
    let mut sp = 0usize;
    stack[sp] = pc;
    sp += 1;
    while sp > 0 {
        sp -= 1;
        let mut pc = stack[sp];
        loop {
            if !seen.insert(pc) {
                break;
            }
            match ctx.prog.insts[pc as usize] {
                Inst::Jmp(t) => pc = t,
                Inst::Split(a, b) => {
                    if !seen.contains(b) {
                        if sp < stack.len() {
                            stack[sp] = b;
                            sp += 1;
                        } else {
                            // Stack full (pathological split fan-out):
                            // process b inline later via the list.
                            list.push((b, start));
                        }
                    }
                    pc = a;
                }
                Inst::Save(_) => pc += 1, // cannot occur, but harmless
                ref i @ (Inst::Bol
                | Inst::Eol
                | Inst::WordB
                | Inst::NWordB
                | Inst::WordStart
                | Inst::WordEnd) => {
                    if !ctx.assert_ok(i, pos) {
                        break;
                    }
                    pc += 1;
                }
                Inst::Byte(_) | Inst::Class(_) | Inst::Match | Inst::Backref(_) => {
                    list.push((pc, start));
                    break;
                }
            }
        }
    }
}

/// Lite engine: no capture slots, no per-thread allocation. Returns the
/// leftmost-longest (start, end).
fn exec_lite(prog: &Prog, input: &[u8], eflags: i32) -> Option<(i64, i64)> {
    let ctx = Ctx {
        prog,
        input,
        notbol: eflags & REG_NOTBOL != 0,
        noteol: eflags & REG_NOTEOL != 0,
    };
    let mut clist: Vec<(u32, i64)> = Vec::new();
    let mut nlist: Vec<(u32, i64)> = Vec::new();
    let mut c_seen = Sparse::new(prog.insts.len());
    let mut n_seen = Sparse::new(prog.insts.len());
    let mut cand: Option<(i64, i64)> = None;
    let inject_only_at_0 = prog.anchored && !prog.newline;
    let mut pos = 0usize;
    loop {
        if clist.is_empty() && cand.is_none() && pos < input.len() {
            if inject_only_at_0 && pos > 0 {
                break;
            }
            if let Some(b) = prog.prefix {
                match crate::memchr(&input[pos..], b) {
                    Some(off) => pos += off,
                    None => break,
                }
            } else if let Some(set) = &prog.first_bytes {
                while pos < input.len() && !crate::parse::get_bit(set, input[pos]) {
                    pos += 1;
                }
                if pos >= input.len() {
                    break;
                }
            }
        }
        if cand.is_none() && (!inject_only_at_0 || pos == 0) {
            add_lite(&ctx, &mut clist, &mut c_seen, 0, pos, pos as i64);
        }
        if clist.is_empty() && (cand.is_some() || pos >= input.len()) {
            break;
        }
        let byte = input.get(pos).copied();
        for &(pc, start) in clist.iter() {
            match prog.insts[pc as usize] {
                Inst::Match => {
                    let e = pos as i64;
                    let replace = match cand {
                        None => true,
                        Some((cs, ce)) => better(cs, ce, start, e),
                    };
                    if replace {
                        cand = Some((start, e));
                    }
                }
                Inst::Byte(b) => {
                    if byte == Some(b) {
                        add_lite(&ctx, &mut nlist, &mut n_seen, pc + 1, pos + 1, start);
                    }
                }
                Inst::Class(ci) => {
                    if let Some(x) = byte {
                        if crate::parse::get_bit(&prog.classes[ci as usize], x) {
                            add_lite(&ctx, &mut nlist, &mut n_seen, pc + 1, pos + 1, start);
                        }
                    }
                }
                _ => {}
            }
        }
        if pos >= input.len() {
            break;
        }
        pos += 1;
        core::mem::swap(&mut clist, &mut nlist);
        nlist.clear();
        core::mem::swap(&mut c_seen, &mut n_seen);
        n_seen.clear();
    }
    cand
}

pub fn exec(prog: &Prog, input: &[u8], eflags: i32, out: &mut [(i64, i64)]) -> bool {
    // Grep shape (no captures to track): the allocation-free engine.
    if prog.nosub || prog.ngroups == 0 {
        return match exec_lite(prog, input, eflags) {
            Some((s, e)) => {
                if let Some(o) = out.first_mut() {
                    *o = (s, e);
                }
                true
            }
            None => false,
        };
    }
    exec_full(prog, input, eflags, out)
}

fn exec_full(prog: &Prog, input: &[u8], eflags: i32, out: &mut [(i64, i64)]) -> bool {
    let ctx = Ctx {
        prog,
        input,
        notbol: eflags & REG_NOTBOL != 0,
        noteol: eflags & REG_NOTEOL != 0,
    };
    let nslots = if prog.nosub { 2 } else { prog.nslots };
    let mut clist: Vec<Thread> = Vec::new();
    let mut nlist: Vec<Thread> = Vec::new();
    let mut c_seen = Sparse::new(prog.insts.len());
    let mut n_seen = Sparse::new(prog.insts.len());
    let mut cand: Option<Box<[i64]>> = None;
    let empty_slots: Box<[i64]> = vec![-1i64; nslots].into_boxed_slice();
    let inject_only_at_0 = prog.anchored && !prog.newline;

    let mut pos = 0usize;
    loop {
        // Prefilter: nothing alive, no candidate, literal first byte —
        // SIMD memchr skips to the next possible start.
        if clist.is_empty() && cand.is_none() && pos < input.len() {
            if inject_only_at_0 && pos > 0 {
                break;
            }
            if let Some(b) = prog.prefix {
                match crate::memchr(&input[pos..], b) {
                    Some(off) => pos += off,
                    None => break,
                }
            } else if let Some(set) = &prog.first_bytes {
                // Multi-byte skip: scalar bitmap test, no VM machinery.
                while pos < input.len() && !crate::parse::get_bit(set, input[pos]) {
                    pos += 1;
                }
                if pos >= input.len() {
                    break;
                }
            }
        }
        // Inject a fresh start at this position (lowest priority),
        // unless a candidate already fixed the leftmost start.
        if cand.is_none() && (!inject_only_at_0 || pos == 0) {
            let mut s = empty_slots.clone();
            s[0] = pos as i64;
            add_thread(&ctx, &mut clist, &mut c_seen, 0, pos, &s);
        }
        if clist.is_empty() {
            // Nothing alive: a candidate can no longer be extended, and
            // without one, past the end there is nothing left to try.
            if cand.is_some() || pos >= input.len() {
                break;
            }
        }
        // Step every thread over input[pos].
        let byte = input.get(pos).copied();
        for t in clist.iter() {
            match prog.insts[t.pc as usize] {
                Inst::Match => {
                    let (s0, e) = (t.slots[0], pos as i64);
                    let replace = match &cand {
                        None => true,
                        Some(c) => better(c[0], c[1], s0, e),
                    };
                    if replace {
                        let mut c = t.slots.clone();
                        c[1] = e;
                        cand = Some(c);
                    }
                }
                Inst::Byte(b) => {
                    if byte == Some(b) {
                        add_thread(&ctx, &mut nlist, &mut n_seen, t.pc + 1, pos + 1, &t.slots);
                    }
                }
                Inst::Class(ci) => {
                    if let Some(x) = byte {
                        if crate::parse::get_bit(&prog.classes[ci as usize], x) {
                            add_thread(&ctx, &mut nlist, &mut n_seen, t.pc + 1, pos + 1, &t.slots);
                        }
                    }
                }
                _ => {} // Backref never reaches the Pike VM
            }
        }
        if pos >= input.len() {
            break;
        }
        pos += 1;
        core::mem::swap(&mut clist, &mut nlist);
        nlist.clear();
        // n_seen (entries for the new pos) becomes the injection guard;
        // the old c_seen is cleared for the position after.
        core::mem::swap(&mut c_seen, &mut n_seen);
        n_seen.clear();
    }

    match cand {
        None => false,
        Some(c) => {
            for (k, o) in out.iter_mut().enumerate() {
                *o = match (c.get(2 * k).copied(), c.get(2 * k + 1).copied()) {
                    (Some(x), Some(y)) if x >= 0 && y >= 0 => (x, y),
                    _ => (-1, -1),
                };
            }
            true
        }
    }
}
