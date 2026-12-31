//! Bounded backtracker — ONLY for patterns with back-references, which
//! no finite automaton can express. Backtracking is exponential in the
//! worst case, so a hard step budget bounds it: exhaustion returns
//! REG_ESPACE instead of hanging the process (SECURITY.md documents
//! this deviation; glibc and musl hang on the same inputs).
//!
//! Explicit choice-point stack with a slot undo log (no recursion, no
//! per-choice slot snapshots). All alternatives at the leftmost start
//! are explored and the longest kept, per POSIX.

use crate::prog::{Inst, Prog};
use crate::{REG_ESPACE, REG_NOTBOL, REG_NOTEOL};
use alloc::vec;
use alloc::vec::Vec;

const BUDGET: u64 = 1 << 22;

struct Choice {
    pc: u32,
    pos: u32,
    undo_len: u32,
}

pub fn exec(prog: &Prog, input: &[u8], eflags: i32, out: &mut [(i64, i64)]) -> Result<bool, i32> {
    let notbol = eflags & REG_NOTBOL != 0;
    let noteol = eflags & REG_NOTEOL != 0;
    let mut budget = BUDGET;
    let mut start = 0usize;
    loop {
        // Prefilter the start candidates like the Pike VM does.
        if let Some(b) = prog.prefix {
            match crate::memchr(&input[start..], b) {
                Some(off) => start += off,
                None => return Ok(false),
            }
        } else if let Some(set) = &prog.first_bytes {
            while start < input.len() && !crate::parse::get_bit(set, input[start]) {
                start += 1;
            }
        }
        if let Some(best) = try_at(prog, input, notbol, noteol, start, &mut budget)? {
            for (k, o) in out.iter_mut().enumerate() {
                *o = match (best.get(2 * k).copied(), best.get(2 * k + 1).copied()) {
                    (Some(x), Some(y)) if x >= 0 && y >= 0 => (x, y),
                    _ => (-1, -1),
                };
            }
            return Ok(true);
        }
        if start >= input.len() || (prog.anchored && !prog.newline) {
            return Ok(false);
        }
        start += 1;
    }
}

fn word(input: &[u8], i: isize) -> bool {
    if i < 0 || i as usize >= input.len() {
        return false;
    }
    let b = input[i as usize];
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Explore everything reachable from `start`; keep the longest match.
fn try_at(
    prog: &Prog,
    input: &[u8],
    notbol: bool,
    noteol: bool,
    start: usize,
    budget: &mut u64,
) -> Result<Option<Vec<i64>>, i32> {
    let nslots = prog.nslots.max(2);
    let mut slots: Vec<i64> = vec![-1; nslots];
    slots[0] = start as i64;
    let mut undo: Vec<(u16, i64)> = Vec::new();
    let mut stack: Vec<Choice> = Vec::new();
    let mut best: Option<Vec<i64>> = None;
    let mut pc = 0u32;
    let mut pos = start;

    macro_rules! backtrack {
        () => {
            match stack.pop() {
                Some(c) => {
                    while undo.len() > c.undo_len as usize {
                        let (n, v) = undo.pop().unwrap();
                        slots[n as usize] = v;
                    }
                    pc = c.pc;
                    pos = c.pos as usize;
                    continue;
                }
                None => break,
            }
        };
    }

    loop {
        if *budget == 0 {
            return Err(REG_ESPACE);
        }
        *budget -= 1;
        match prog.insts[pc as usize] {
            Inst::Match => {
                let e = pos as i64;
                let replace = match &best {
                    None => true,
                    Some(b) => e > b[1],
                };
                if replace {
                    let mut b = slots.clone();
                    b[1] = e;
                    best = Some(b);
                }
                backtrack!();
            }
            Inst::Byte(b) => {
                if input.get(pos) == Some(&b) {
                    pos += 1;
                    pc += 1;
                } else {
                    backtrack!();
                }
            }
            Inst::Class(ci) => {
                let ok = input
                    .get(pos)
                    .is_some_and(|&x| crate::parse::get_bit(&prog.classes[ci as usize], x));
                if ok {
                    pos += 1;
                    pc += 1;
                } else {
                    backtrack!();
                }
            }
            Inst::Split(a, b) => {
                // Empty-body loop guard: re-entering a loop head without
                // having consumed input would push identical choice
                // points forever; take the exit arm instead (an extra
                // empty iteration can never change the match).
                let dup = stack
                    .last()
                    .is_some_and(|c| c.pc == b && c.pos as usize == pos);
                if dup {
                    pc = b;
                } else {
                    stack.push(Choice {
                        pc: b,
                        pos: pos as u32,
                        undo_len: undo.len() as u32,
                    });
                    pc = a;
                }
            }
            Inst::Jmp(t) => pc = t,
            Inst::Save(n) => {
                undo.push((n, slots[n as usize]));
                slots[n as usize] = pos as i64;
                pc += 1;
            }
            Inst::Bol => {
                let ok = if pos == 0 {
                    !notbol
                } else {
                    prog.newline && input[pos - 1] == b'\n'
                };
                if ok {
                    pc += 1;
                } else {
                    backtrack!();
                }
            }
            Inst::Eol => {
                let ok = if pos == input.len() {
                    !noteol
                } else {
                    prog.newline && input[pos] == b'\n'
                };
                if ok {
                    pc += 1;
                } else {
                    backtrack!();
                }
            }
            Inst::WordB => {
                if word(input, pos as isize - 1) != word(input, pos as isize) {
                    pc += 1;
                } else {
                    backtrack!();
                }
            }
            Inst::NWordB => {
                if word(input, pos as isize - 1) == word(input, pos as isize) {
                    pc += 1;
                } else {
                    backtrack!();
                }
            }
            Inst::WordStart => {
                if !word(input, pos as isize - 1) && word(input, pos as isize) {
                    pc += 1;
                } else {
                    backtrack!();
                }
            }
            Inst::WordEnd => {
                if word(input, pos as isize - 1) && !word(input, pos as isize) {
                    pc += 1;
                } else {
                    backtrack!();
                }
            }
            Inst::Backref(g) => {
                let (so, eo) = (slots[2 * g as usize], slots[2 * g as usize + 1]);
                // An unmatched group back-references the empty string.
                let text: &[u8] = if so >= 0 && eo >= so {
                    &input[so as usize..eo as usize]
                } else {
                    &[]
                };
                let end = pos + text.len();
                let ok = end <= input.len()
                    && if prog.icase {
                        input[pos..end].eq_ignore_ascii_case(text)
                    } else {
                        &input[pos..end] == text
                    };
                if ok {
                    pos = end;
                    pc += 1;
                } else {
                    backtrack!();
                }
            }
        }
    }
    Ok(best)
}
