//! In-process DNS answer cache: positive and negative entries with
//! clamped TTLs in one fixed 64 KiB arena (96 slots, 4-way
//! set-associative, LRU within a set — bounded memory by construction,
//! SECURITY.md "DNS resolver").
//!
//! Readers are lock-free: a version-counted seqlock PER SLOT. A writer
//! takes the spinlock, bumps that slot's sequence to odd, mutates,
//! bumps back to even; readers copy the slot and retry when its
//! sequence moved (a bounded number of times, then treat it as a miss
//! — the cache is an accelerator, never a correctness dependency).
//! Entry writes happen under the lock, so slots are only ever mutated
//! single-writer; the LRU stamps live OUTSIDE the entries in a plain
//! atomic array, so the touch on a read hit is a single relaxed store
//! that can never fail, block, or invalidate a concurrent reader.
//!
//! TTL policy (documented choice): positive answers are clamped to
//! [1, 300] seconds — long enough to absorb the bursts that hurt
//! (a process resolving the same name in a tight loop), short enough
//! that a libc-internal cache without DNS-change notification can
//! never serve very stale data (glibc's nscd defaults to far longer;
//! systemd-resolved also caps TTLs). Negative answers are cached for a
//! fixed 10 seconds (conservative: we do not parse the SOA minimum —
//! TODO phase N4: RFC 2308 SOA-based negative TTL). The cache is
//! disabled when cabi sees STEELC_DNS_CACHE=0 (the caller then simply
//! never calls [`get`]/[`put`]).

use crate::Address;
use core::cell::UnsafeCell;
use core::sync::atomic::{AtomicU32, Ordering};

/// Positive TTL lower clamp (seconds).
pub const POS_TTL_MIN: u32 = 1;
/// Positive TTL upper clamp (seconds).
pub const POS_TTL_MAX: u32 = 300;
/// Fixed negative TTL (seconds).
pub const NEG_TTL: u32 = 10;

/// Addresses stored per cache entry (more answers than this are simply
/// not cached — the lookup still returns them, uncached).
pub const CACHE_ADDRS: usize = 8;

const WAYS: usize = 4;
const SETS: usize = 24;
const SLOTS: usize = WAYS * SETS;

const F_USED: u8 = 1;

/// Negative-entry kind: not negative (a positive answer).
pub const NEG_NONE: u8 = 0;
/// Negative-entry kind: NXDOMAIN (rcode 3; search may continue).
pub const NEG_NXDOMAIN: u8 = 1;
/// Negative-entry kind: NODATA (NOERROR with no records of the type).
pub const NEG_NODATA: u8 = 2;

#[derive(Clone, Copy)]
#[repr(C)]
struct Entry {
    tag: u64,
    expiry_ms: i64,
    qtype: u16,
    name_len: u8,
    cnt: u8,
    flags: u8,
    neg: u8,
    canon_len: u8,
    name: [u8; 254],
    canon: [u8; 254],
    /// family byte (4 or 6) + 16 address bytes.
    addrs: [[u8; 17]; CACHE_ADDRS],
}

const EMPTY: Entry = Entry {
    tag: 0,
    expiry_ms: 0,
    qtype: 0,
    name_len: 0,
    cnt: 0,
    flags: 0,
    neg: NEG_NONE,
    canon_len: 0,
    name: [0; 254],
    canon: [0; 254],
    addrs: [[0; 17]; CACHE_ADDRS],
};

struct Arena(UnsafeCell<[Entry; SLOTS]>);
// SAFETY: all mutation happens under LOCK with SEQ-odd windows; readers
// only use raw volatile copies validated against SEQ (seqlock protocol).
unsafe impl Sync for Arena {}

static ARENA: Arena = Arena(UnsafeCell::new([EMPTY; SLOTS]));
/// Per-slot seqlock sequences (odd while that slot is being written).
static SEQS: [AtomicU32; SLOTS] = [const { AtomicU32::new(0) }; SLOTS];
/// Per-slot LRU stamps; plain atomics outside the seqlock protocol so
/// a read hit can refresh recency without ever disturbing readers.
static STAMPS: [AtomicU32; SLOTS] = [const { AtomicU32::new(0) }; SLOTS];
static LOCK: AtomicU32 = AtomicU32::new(0);
static TICK: AtomicU32 = AtomicU32::new(1);

fn try_lock() -> bool {
    LOCK.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed)
        .is_ok()
}

fn lock() {
    while !try_lock() {
        core::hint::spin_loop();
    }
}

fn unlock() {
    LOCK.store(0, Ordering::Release);
}

fn fnv1a(name_lc: &[u8], qtype: u16) -> u64 {
    let mut h = 0xcbf29ce484222325u64;
    for &b in name_lc.iter().chain(&qtype.to_be_bytes()) {
        h = (h ^ u64::from(b)).wrapping_mul(0x100000001b3);
    }
    h | 1 // never 0 (0 marks an empty slot)
}

fn set_of(tag: u64) -> usize {
    (tag >> 8) as usize % SETS
}

/// Monotonic milliseconds (CLOCK_MONOTONIC), for expiry stamps and the
/// query retry loop.
pub fn now_ms() -> i64 {
    steelc_sys::clock_gettime_ns(1) / 1_000_000
}

/// One cached answer, copied out of the arena.
pub struct CachedAnswer {
    /// [`NEG_NONE`], [`NEG_NXDOMAIN`] or [`NEG_NODATA`].
    pub neg: u8,
    /// Number of addresses.
    pub cnt: usize,
    /// The addresses.
    pub addrs: [Address; CACHE_ADDRS],
    /// Canonical name.
    pub canon: [u8; 256],
    /// Canonical name length.
    pub canon_len: usize,
}

/// Seqlock-copy slot `i`; None when a writer kept interfering.
fn read_slot(i: usize) -> Option<Entry> {
    for _ in 0..64 {
        let s1 = SEQS[i].load(Ordering::Acquire);
        if s1 & 1 == 1 {
            core::hint::spin_loop();
            continue;
        }
        // SAFETY: raw copy of plain-old-data; torn reads are detected
        // and discarded by the sequence re-check below (seqlock).
        let e = unsafe { core::ptr::read_volatile((ARENA.0.get() as *const Entry).add(i)) };
        if SEQS[i].load(Ordering::Acquire) == s1 {
            return Some(e);
        }
    }
    None
}

/// Look up `(name_lc, qtype)`; `name_lc` must already be ASCII
/// lowercase. Expired entries miss. A hit refreshes the slot's LRU
/// stamp (a single atomic store; never blocks).
pub fn get(name_lc: &[u8], qtype: u16, now_ms: i64) -> Option<CachedAnswer> {
    if name_lc.len() > 254 {
        return None;
    }
    let tag = fnv1a(name_lc, qtype);
    let base = set_of(tag) * WAYS;
    for w in 0..WAYS {
        let Some(e) = read_slot(base + w) else {
            continue; // contended slot: treat as a miss, try the next way
        };
        if e.flags & F_USED == 0
            || e.tag != tag
            || e.qtype != qtype
            || usize::from(e.name_len) != name_lc.len()
            || &e.name[..name_lc.len()] != name_lc
            || e.expiry_ms <= now_ms
        {
            continue;
        }
        // LRU touch: stamps are plain atomics outside the seqlock.
        STAMPS[base + w].store(TICK.fetch_add(1, Ordering::Relaxed), Ordering::Relaxed);
        let mut out = CachedAnswer {
            neg: e.neg,
            cnt: usize::from(e.cnt).min(CACHE_ADDRS),
            addrs: [Address::default(); CACHE_ADDRS],
            canon: [0; 256],
            canon_len: usize::from(e.canon_len).min(254),
        };
        for i in 0..out.cnt {
            let a = &e.addrs[i];
            out.addrs[i] = Address {
                family: if a[0] == 6 {
                    crate::AF_INET6
                } else {
                    crate::AF_INET
                },
                scopeid: 0,
                addr: a[1..17].try_into().unwrap_or([0; 16]),
                sortkey: 0,
            };
        }
        out.canon[..out.canon_len].copy_from_slice(&e.canon[..out.canon_len]);
        return Some(out);
    }
    None
}

/// Insert an answer for `(name_lc, qtype)`. `ttl_s` is the minimum RR
/// TTL for positive answers (clamped here); ignored for negative ones
/// (`neg` != [`NEG_NONE`]). Answers with more than [`CACHE_ADDRS`]
/// addresses or oversized names are not cached (bounded arena beats
/// completeness).
pub fn put(
    name_lc: &[u8],
    qtype: u16,
    addrs: &[Address],
    canon: &[u8],
    neg: u8,
    ttl_s: u32,
    now_ms: i64,
) {
    let negative = neg != NEG_NONE;
    if name_lc.len() > 254 || canon.len() > 254 || (!negative && addrs.len() > CACHE_ADDRS) {
        return;
    }
    let ttl = if negative {
        NEG_TTL
    } else {
        ttl_s.clamp(POS_TTL_MIN, POS_TTL_MAX)
    };
    let tag = fnv1a(name_lc, qtype);
    let base = set_of(tag) * WAYS;
    lock();
    // Victim: same key > empty > expired > lowest stamp (LRU).
    let mut victim = 0usize;
    let mut best = u32::MAX;
    // SAFETY: we hold LOCK; reads of our own single-writer data.
    let arena = unsafe { &mut *ARENA.0.get() };
    for w in 0..WAYS {
        let e = &arena[base + w];
        if e.flags & F_USED != 0 && e.tag == tag && usize::from(e.name_len) == name_lc.len() {
            victim = w;
            break;
        }
        let score = if e.flags & F_USED == 0 || e.expiry_ms <= now_ms {
            0
        } else {
            STAMPS[base + w].load(Ordering::Relaxed).max(1)
        };
        if score < best {
            best = score;
            victim = w;
        }
    }
    let slot = &mut arena[base + victim];
    SEQS[base + victim].fetch_add(1, Ordering::AcqRel);
    *slot = EMPTY;
    slot.tag = tag;
    slot.qtype = qtype;
    slot.flags = F_USED;
    slot.neg = neg;
    slot.expiry_ms = now_ms + i64::from(ttl) * 1000;
    slot.name_len = name_lc.len() as u8;
    slot.name[..name_lc.len()].copy_from_slice(name_lc);
    slot.canon_len = canon.len() as u8;
    slot.canon[..canon.len()].copy_from_slice(canon);
    if !negative {
        slot.cnt = addrs.len() as u8;
        for (i, a) in addrs.iter().enumerate() {
            slot.addrs[i][0] = if a.family == crate::AF_INET6 { 6 } else { 4 };
            slot.addrs[i][1..17].copy_from_slice(&a.addr);
        }
    }
    SEQS[base + victim].fetch_add(1, Ordering::AcqRel);
    STAMPS[base + victim].store(TICK.fetch_add(1, Ordering::Relaxed), Ordering::Relaxed);
    unlock();
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{AF_INET, AF_INET6};

    fn addr4(a: u8) -> Address {
        let mut x = Address {
            family: AF_INET,
            ..Default::default()
        };
        x.addr[0] = a;
        x
    }

    #[test]
    fn roundtrip_ttl_and_negative() {
        let now = now_ms();
        put(
            b"a.example",
            1,
            &[addr4(9)],
            b"a.example",
            NEG_NONE,
            42,
            now,
        );
        let hit = get(b"a.example", 1, now + 41_999).expect("hit before expiry");
        assert_eq!(hit.neg, NEG_NONE);
        assert_eq!(hit.cnt, 1);
        assert_eq!(hit.addrs[0].family, AF_INET);
        assert_eq!(hit.addrs[0].addr[0], 9);
        assert_eq!(&hit.canon[..hit.canon_len], b"a.example");
        assert!(get(b"a.example", 1, now + 42_001).is_none(), "expired");
        assert!(get(b"a.example", 28, now).is_none(), "other qtype");

        // TTL clamping: 0 -> 1s, huge -> 300s.
        put(b"b.example", 1, &[addr4(1)], b"", NEG_NONE, 0, now);
        assert!(get(b"b.example", 1, now + 999).is_some());
        assert!(get(b"b.example", 1, now + 1001).is_none());
        put(b"c.example", 1, &[addr4(1)], b"", NEG_NONE, 86400, now);
        assert!(get(b"c.example", 1, now + 299_000).is_some());
        assert!(get(b"c.example", 1, now + 301_000).is_none());

        // Negative entries: fixed 10s.
        put(b"gone.example", 28, &[], b"", NEG_NXDOMAIN, 3600, now);
        let hit = get(b"gone.example", 28, now + 9_000).unwrap();
        assert_eq!(hit.neg, NEG_NXDOMAIN);
        assert_eq!(hit.cnt, 0);
        assert!(get(b"gone.example", 28, now + 10_001).is_none());
    }

    #[test]
    fn v6_and_replacement() {
        let now = now_ms();
        let mut a6 = Address {
            family: AF_INET6,
            ..Default::default()
        };
        a6.addr[15] = 1;
        put(b"six.example", 28, &[a6], b"six.example", NEG_NONE, 60, now);
        let hit = get(b"six.example", 28, now).unwrap();
        assert_eq!(hit.addrs[0].family, AF_INET6);
        assert_eq!(hit.addrs[0].addr[15], 1);
        // Same key replaces in place.
        put(b"six.example", 28, &[a6, a6], b"other", NEG_NONE, 60, now);
        let hit = get(b"six.example", 28, now).unwrap();
        assert_eq!(hit.cnt, 2);
        assert_eq!(&hit.canon[..hit.canon_len], b"other");
    }

    #[test]
    fn lru_eviction_within_a_set() {
        let now = now_ms();
        // Find 5 names that land in the same set — one that no other
        // (parallel) test writes to: real_dns_when_online may cache
        // example.com under qtype 1/28, so avoid those two sets.
        let avoid = [
            set_of(fnv1a(b"example.com", 1)),
            set_of(fnv1a(b"example.com", 28)),
            set_of(fnv1a(b"a.example", 1)),
            set_of(fnv1a(b"b.example", 1)),
            set_of(fnv1a(b"c.example", 1)),
            set_of(fnv1a(b"gone.example", 28)),
            set_of(fnv1a(b"six.example", 28)),
        ];
        let mut target = set_of(fnv1a(b"lru0.example", 1));
        let mut salt = 0;
        while avoid.contains(&target) {
            salt += 1;
            target = set_of(fnv1a(format!("lru{salt}.example").as_bytes(), 1));
        }
        let mut names: Vec<String> = Vec::new();
        let mut i = 0;
        while names.len() < 5 {
            let n = format!("lru{i}x{salt}.example");
            if set_of(fnv1a(n.as_bytes(), 1)) == target {
                names.push(n);
            }
            i += 1;
        }
        for n in &names[..4] {
            put(n.as_bytes(), 1, &[addr4(1)], b"", NEG_NONE, 300, now);
        }
        // Touch the first three (refreshes their LRU stamps).
        for n in &names[..3] {
            assert!(get(n.as_bytes(), 1, now).is_some());
        }
        // Inserting a fifth evicts the least recently used: names[3].
        put(names[4].as_bytes(), 1, &[addr4(2)], b"", NEG_NONE, 300, now);
        assert!(get(names[3].as_bytes(), 1, now).is_none(), "LRU evicted");
        for n in names.iter().take(3).chain([&names[4]]) {
            assert!(get(n.as_bytes(), 1, now).is_some(), "{n} kept");
        }
    }
}
