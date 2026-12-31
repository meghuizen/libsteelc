//! The randomness engine (SECURITY.md, "Randomness"). Three layers, all
//! rooted in the kernel CSPRNG:
//!
//! 1. **vDSO getrandom** (Linux 6.11+): `__vdso_getrandom` with a
//!    per-thread kernel-opaque state, allocated per the parameters the
//!    vDSO itself hands out (`mmap` prot/flags include `MAP_DROPPABLE`,
//!    so the kernel wipes every state page in a fork child and under
//!    memory pressure; the vDSO code reseeds a wiped state itself).
//!    Full getrandom(2) semantics without a syscall — this is the path
//!    for the getrandom/getentropy exports and for bulk arc4random_buf.
//! 2. **Per-thread ChaCha20 buffer** (fast-key-erasure): a 256-byte
//!    keystream buffer per thread, keyed from layer 1 (or the syscall),
//!    rekeyed from its own keystream every refill and from the kernel
//!    every `RESEED_REFILLS` refills. Small arc4random reads and the
//!    internal `fast_random_bytes` (mkstemp names, DNS query ids) are
//!    a few loads and a copy — no call into the vDSO per 4 bytes.
//!    Fork safety: the state pages carry MADV_WIPEONFORK, and a fork
//!    generation counter (bumped in rt::fork's child) forces a kernel
//!    reseed even where the madvise is unavailable. Consumed bytes are
//!    wiped as they are read; the whole state is wiped at thread exit.
//! 3. **getrandom(2) syscall**, with a bounded /dev/urandom read as the
//!    last resort (-ENOSYS only; does not exist on supported kernels).
//!    Threads without an rt-owned TCB (hosted mode) always take this.
//!
//! No entropy is ever derived from time, pids or AT_RANDOM.

use crate::tcb::Tcb;
use crate::{auxv, vdso};
use core::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use steelc_sys as sys;

const EINTR: isize = -4;
const ENOSYS: isize = -38;

// ---------------------------------------------------------------------------
// vDSO getrandom discovery
// ---------------------------------------------------------------------------

/// ssize_t (*)(void *buf, size_t len, unsigned flags, void *state, size_t
/// state_len) — the vDSO getrandom ABI (vdso/getrandom.h).
type VgetrandomFn = extern "C" fn(*mut u8, usize, u32, *mut u8, usize) -> isize;

/// 0 = unresolved, 1 = unavailable, else the function address. The
/// opaque-state parameters below are valid once this holds an address.
static VG_FN: AtomicUsize = AtomicUsize::new(0);
/// `struct vgetrandom_opaque_params`: state size and the exact mmap
/// prot/flags the kernel requires for state pages.
static VG_SIZE: AtomicUsize = AtomicUsize::new(0);
static VG_PROT: AtomicUsize = AtomicUsize::new(0);
static VG_FLAGS: AtomicUsize = AtomicUsize::new(0);

/// Resolve the vDSO getrandom and its opaque-state parameters once.
/// Returns the function address, or 1 when the fast path is unavailable.
/// Idempotent and race-free: concurrent discovery computes identical
/// values before either stores the address.
fn vg_fn() -> usize {
    let mut f = VG_FN.load(Ordering::Acquire);
    if f == 0 {
        f = vdso::getrandom_fn();
        if f > 1 {
            // Discovery call (opaque_len == ~0): fills the params struct
            // instead of generating bytes.
            let mut params = [0u32; 16];
            // SAFETY: the resolved vDSO symbol has the VgetrandomFn ABI.
            let vg: VgetrandomFn = unsafe { core::mem::transmute(f) };
            let r = vg(
                core::ptr::null_mut(),
                0,
                0,
                params.as_mut_ptr().cast(),
                usize::MAX,
            );
            let size = params[0] as usize;
            if r == 0 && size > 0 && size <= auxv::page_size() {
                VG_SIZE.store(size, Ordering::Relaxed);
                VG_PROT.store(params[1] as usize, Ordering::Relaxed);
                VG_FLAGS.store(params[2] as usize, Ordering::Relaxed);
            } else {
                f = 1;
            }
        } else {
            f = 1;
        }
        VG_FN.store(f, Ordering::Release);
    }
    f
}

/// True when the vDSO getrandom fast path is active (tests/diagnostics).
pub fn has_vdso_getrandom() -> bool {
    vg_fn() > 1
}

// ---------------------------------------------------------------------------
// Per-thread state pools
// ---------------------------------------------------------------------------
//
// States are carved from whole mmap'd pages (never crossing a page: the
// vDSO contract, and what keeps WIPEONFORK/DROPPABLE wiping atomic per
// state). Released states go on a free stack kept in one bookkeeping
// page; when that stack is full the slot is dropped (bounded, rare).

struct Pool {
    lock: AtomicU32,
    /// Bookkeeping page holding released state pointers (0 until first
    /// release needs it).
    free_page: AtomicUsize,
    free_len: AtomicUsize,
    /// Partially-carved state page + next carve offset.
    cur_page: AtomicUsize,
    cur_off: AtomicUsize,
}

impl Pool {
    const fn new() -> Self {
        Pool {
            lock: AtomicU32::new(0),
            free_page: AtomicUsize::new(0),
            free_len: AtomicUsize::new(0),
            cur_page: AtomicUsize::new(0),
            cur_off: AtomicUsize::new(0),
        }
    }

    fn raw_lock(&self) {
        while self
            .lock
            .compare_exchange_weak(0, 1, Ordering::Acquire, Ordering::Relaxed)
            .is_err()
        {
            core::hint::spin_loop();
        }
    }

    fn raw_unlock(&self) {
        self.lock.store(0, Ordering::Release);
    }

    fn locked<R>(&self, f: impl FnOnce() -> R) -> R {
        self.raw_lock();
        let r = f();
        self.raw_unlock();
        r
    }

    /// Take a state of `size` bytes; new pages come from mmap with the
    /// given prot/flags (+ best-effort MADV_WIPEONFORK when asked).
    /// Returns 0 when the kernel refuses the mapping.
    fn acquire(&self, size: usize, prot: usize, flags: usize, wipeonfork: bool) -> usize {
        let page = auxv::page_size();
        self.locked(|| {
            let n = self.free_len.load(Ordering::Relaxed);
            if n > 0 {
                let fp = self.free_page.load(Ordering::Relaxed) as *const usize;
                self.free_len.store(n - 1, Ordering::Relaxed);
                // SAFETY: free_page holds free_len valid entries.
                return unsafe { fp.add(n - 1).read() };
            }
            let mut cur = self.cur_page.load(Ordering::Relaxed);
            let mut off = self.cur_off.load(Ordering::Relaxed);
            if cur == 0 || off + size > page {
                // SAFETY: fresh anonymous mapping, kernel-chosen address.
                let m = unsafe { sys::mmap(core::ptr::null_mut(), page, prot, flags, -1, 0) };
                if m < 0 {
                    return 0;
                }
                if wipeonfork {
                    // Best-effort: the fork-generation counter is the
                    // backstop where this madvise is unsupported.
                    // SAFETY: our own fresh page.
                    unsafe { sys::madvise(m as *mut u8, page, sys::mman::MADV_WIPEONFORK) };
                }
                cur = m as usize;
                off = 0;
                self.cur_page.store(cur, Ordering::Relaxed);
            }
            self.cur_off.store(off + size, Ordering::Relaxed);
            cur + off
        })
    }

    /// Return a state to the free stack (dropped when the stack is full).
    fn release(&self, state: usize) {
        let page = auxv::page_size();
        self.locked(|| {
            let mut fp = self.free_page.load(Ordering::Relaxed);
            if fp == 0 {
                // SAFETY: fresh anonymous rw mapping for the pointer stack.
                let m = unsafe {
                    sys::mmap(
                        core::ptr::null_mut(),
                        page,
                        sys::mman::PROT_READ | sys::mman::PROT_WRITE,
                        sys::mman::MAP_PRIVATE | sys::mman::MAP_ANONYMOUS,
                        -1,
                        0,
                    )
                };
                if m < 0 {
                    return; // drop the slot
                }
                fp = m as usize;
                self.free_page.store(fp, Ordering::Relaxed);
            }
            let n = self.free_len.load(Ordering::Relaxed);
            if n < page / size_of::<usize>() {
                // SAFETY: n is within the bookkeeping page.
                unsafe { (fp as *mut usize).add(n).write(state) };
                self.free_len.store(n + 1, Ordering::Relaxed);
            }
        });
    }
}

static VG_POOL: Pool = Pool::new();
static CHA_POOL: Pool = Pool::new();

// ---------------------------------------------------------------------------
// ChaCha20 (RFC 8439 block function), fast-key-erasure output buffer
// ---------------------------------------------------------------------------

/// Keystream bytes served per refill.
const CHA_BUF: usize = 256;
/// Refills between kernel reseeds (FKE chains the key in between):
/// 64 * 256 B = 16 KiB of output per 32-byte kernel seed.
const RESEED_REFILLS: u32 = 64;
/// Carve size: layout below padded to a multiple of 64.
const CHA_CARVE: usize = 320;

/// Per-thread fast-key-erasure ChaCha20 state. Lives on WIPEONFORK pages;
/// all-zero (fresh, forked or dropped) states fail the `gen` check and
/// reseed from the kernel.
#[repr(C)]
struct ChaState {
    key: [u32; 8],
    /// Fork generation this key was seeded under (0 never matches).
    gen: u64,
    /// Next unread byte in `buf` (consumed bytes are wiped).
    pos: u32,
    /// Refills left before the next kernel reseed.
    reseed_in: u32,
    buf: [u8; CHA_BUF],
}

const _: () = assert!(size_of::<ChaState>() <= CHA_CARVE);

/// Process-wide fork generation: starts at 1 (a wiped state's 0 can
/// never match), bumped in every fork child.
static FORK_GEN: AtomicU64 = AtomicU64::new(1);

/// Fork quiescence (as the allocator's): both pool locks are held across
/// the clone, so the child — single-threaded by definition — never
/// inherits a lock a vanished thread held mid-update.
pub(crate) fn fork_prepare() {
    VG_POOL.raw_lock();
    CHA_POOL.raw_lock();
}

/// Release the pool locks in the parent after fork.
pub(crate) fn fork_parent() {
    CHA_POOL.raw_unlock();
    VG_POOL.raw_unlock();
}

/// Called in rt::fork's child: release the quiescence locks, and bump
/// the fork generation so no state keyed before the fork serves another
/// byte (SECURITY.md). The WIPEONFORK/DROPPABLE pages are already zero;
/// the counter covers kernels without that madvise.
pub(crate) fn fork_child() {
    CHA_POOL.raw_unlock();
    VG_POOL.raw_unlock();
    FORK_GEN.fetch_add(1, Ordering::Relaxed);
}

/// One ChaCha20 block: 32-byte key, 32-bit counter, 96-bit zero nonce
/// (sound here: every key produces at most 5 blocks and is then erased,
/// so a (key, counter) pair never repeats).
fn chacha20_block(key: &[u32; 8], counter: u32, out: &mut [u8; 64]) {
    let mut x = [
        0x6170_7865,
        0x3320_646e,
        0x7962_2d32,
        0x6b20_6574,
        key[0],
        key[1],
        key[2],
        key[3],
        key[4],
        key[5],
        key[6],
        key[7],
        counter,
        0,
        0,
        0,
    ];
    let s = x;
    let mut qr = |a: usize, b: usize, c: usize, d: usize| {
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(16);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(12);
        x[a] = x[a].wrapping_add(x[b]);
        x[d] = (x[d] ^ x[a]).rotate_left(8);
        x[c] = x[c].wrapping_add(x[d]);
        x[b] = (x[b] ^ x[c]).rotate_left(7);
    };
    for _ in 0..10 {
        qr(0, 4, 8, 12);
        qr(1, 5, 9, 13);
        qr(2, 6, 10, 14);
        qr(3, 7, 11, 15);
        qr(0, 5, 10, 15);
        qr(1, 6, 11, 12);
        qr(2, 7, 8, 13);
        qr(3, 4, 9, 14);
    }
    for i in 0..16 {
        out[4 * i..4 * i + 4].copy_from_slice(&x[i].wrapping_add(s[i]).to_le_bytes());
    }
}

/// Volatile wipe (the compiler may not elide it; explicit_bzero's core).
fn wipe(buf: &mut [u8]) {
    for b in buf.iter_mut() {
        // SAFETY: in-bounds volatile store.
        unsafe { core::ptr::write_volatile(b, 0) };
    }
}

/// (Re)key `st` from the kernel and reset its reseed budget.
fn cha_reseed(st: &mut ChaState) {
    let mut seed = [0u8; 32];
    kernel_fill_all(&mut seed);
    for (k, c) in st.key.iter_mut().zip(seed.as_chunks::<4>().0) {
        *k = u32::from_le_bytes(*c);
    }
    wipe(&mut seed);
    st.gen = FORK_GEN.load(Ordering::Relaxed);
    st.reseed_in = RESEED_REFILLS;
    st.pos = CHA_BUF as u32; // buffer empty
}

/// Fork/first-use check: a state whose generation does not match (fresh,
/// wiped-on-fork, dropped, or forked without the madvise) is rekeyed
/// from the kernel before serving anything.
fn cha_ensure(st: &mut ChaState) {
    if st.gen != FORK_GEN.load(Ordering::Relaxed) {
        cha_reseed(st);
    }
}

/// Refill the buffer: 5 blocks of keystream become the next key (bytes
/// 0..32, fast key erasure) and 256 output bytes; the stack copy and the
/// old key never survive the call.
fn cha_refill(st: &mut ChaState) {
    if st.reseed_in == 0 {
        cha_reseed(st);
    }
    st.reseed_in -= 1;
    let mut ks = [0u8; 320];
    for i in 0..5 {
        let mut block = [0u8; 64];
        chacha20_block(&st.key, i as u32, &mut block);
        ks[i * 64..(i + 1) * 64].copy_from_slice(&block);
        wipe(&mut block);
    }
    for (k, c) in st.key.iter_mut().zip(ks[..32].as_chunks::<4>().0) {
        *k = u32::from_le_bytes(*c);
    }
    st.buf.copy_from_slice(&ks[32..32 + CHA_BUF]);
    st.pos = 0;
    wipe(&mut ks);
}

/// Serve `out` from the per-thread buffer, wiping bytes as they leave.
fn cha_fill(st: &mut ChaState, out: &mut [u8]) {
    cha_ensure(st);
    let mut done = 0;
    while done < out.len() {
        if st.pos as usize >= CHA_BUF {
            cha_refill(st);
        }
        let pos = st.pos as usize;
        let n = (CHA_BUF - pos).min(out.len() - done);
        out[done..done + n].copy_from_slice(&st.buf[pos..pos + n]);
        wipe(&mut st.buf[pos..pos + n]);
        st.pos = (pos + n) as u32;
        done += n;
    }
}

// ---------------------------------------------------------------------------
// Kernel paths
// ---------------------------------------------------------------------------

/// Bounded /dev/urandom fill: the -ENOSYS last resort only.
fn urandom_fill(buf: &mut [u8]) -> bool {
    // SAFETY: NUL-terminated literal.
    let fd = unsafe { sys::open_ro(c"/dev/urandom".as_ptr().cast()) };
    if fd < 0 {
        return false;
    }
    let mut done = 0;
    let mut spins = 0;
    while done < buf.len() && spins < 64 {
        let r = sys::read(fd, &mut buf[done..]);
        if r > 0 {
            done += r as usize;
        } else if r != EINTR {
            break;
        }
        spins += 1;
    }
    sys::close(fd);
    done == buf.len()
}

/// Fill `buf` completely from the kernel CSPRNG (getrandom(2), retrying
/// EINTR and short reads; /dev/urandom only on -ENOSYS). Traps when no
/// entropy source exists at all — the same no-entropy-no-progress rule
/// as the stack canary (SECURITY.md).
fn kernel_fill_all(buf: &mut [u8]) {
    let mut done = 0;
    while done < buf.len() {
        let r = sys::getrandom(&mut buf[done..], 0);
        if r > 0 {
            done += r as usize;
        } else if r == ENOSYS {
            if urandom_fill(&mut buf[done..]) {
                return;
            }
            sys::trap();
        } else if r != EINTR {
            sys::trap();
        }
    }
}

/// The per-thread vDSO opaque state, acquiring one on first use. 0 when
/// the fast path is unavailable or this thread has no rt-owned TCB.
fn vg_state() -> usize {
    if vg_fn() <= 1 || !Tcb::is_ours() {
        return 0;
    }
    // SAFETY: is_ours: the TP carries our TCB; only this thread touches
    // its rand fields.
    unsafe {
        let tcb = Tcb::current();
        let mut st = (*tcb).vg_state;
        if st == 0 {
            st = VG_POOL.acquire(
                VG_SIZE.load(Ordering::Relaxed),
                VG_PROT.load(Ordering::Relaxed),
                VG_FLAGS.load(Ordering::Relaxed),
                false, // the kernel's own flags (MAP_DROPPABLE) wipe on fork
            );
            (*tcb).vg_state = st;
        }
        st
    }
}

/// The per-thread ChaCha state, acquiring one on first use.
fn cha_state() -> Option<&'static mut ChaState> {
    if !Tcb::is_ours() {
        return None;
    }
    // SAFETY: is_ours: the TP carries our TCB; only this thread touches
    // its rand fields.
    unsafe {
        let tcb = Tcb::current();
        let mut st = (*tcb).rand_state;
        if st == 0 {
            st = CHA_POOL.acquire(
                CHA_CARVE,
                sys::mman::PROT_READ | sys::mman::PROT_WRITE,
                sys::mman::MAP_PRIVATE | sys::mman::MAP_ANONYMOUS,
                true,
            );
            (*tcb).rand_state = st;
            if st == 0 {
                return None;
            }
        }
        Some(&mut *(st as *mut ChaState))
    }
}

/// getrandom(2) semantics without the syscall when possible: one shot,
/// may return short; bytes written or -errno. Only flag-less requests
/// take the vDSO (every GRND flag is forwarded to the real syscall).
pub fn getrandom(buf: &mut [u8], flags: u32) -> isize {
    if flags == 0 {
        let st = vg_state();
        if st != 0 {
            let f = VG_FN.load(Ordering::Relaxed);
            // SAFETY: resolved vDSO fn; st is this thread's opaque state
            // of the discovered size.
            let vg: VgetrandomFn = unsafe { core::mem::transmute(f) };
            let r = vg(
                buf.as_mut_ptr(),
                buf.len(),
                0,
                st as *mut u8,
                VG_SIZE.load(Ordering::Relaxed),
            );
            if r != ENOSYS {
                return r;
            }
        }
    }
    sys::getrandom(buf, flags as usize)
}

/// Fill `buf` with kernel-quality entropy, completely: the getentropy
/// engine and the bulk path. vDSO when available, else the syscall.
pub fn getrandom_fill(buf: &mut [u8]) {
    let mut done = 0;
    while done < buf.len() {
        let r = getrandom(&mut buf[done..], 0);
        if r > 0 {
            done += r as usize;
        } else if r == ENOSYS {
            kernel_fill_all(&mut buf[done..]);
            return;
        } else if r != EINTR {
            sys::trap();
        }
    }
}

// ---------------------------------------------------------------------------
// The fast internal/arc4random surface
// ---------------------------------------------------------------------------

/// Requests at or below this take the per-thread buffer; larger ones go
/// straight to the kernel fast path (the vDSO's SIMD ChaCha outruns our
/// scalar one for bulk).
const SMALL: usize = 64;

/// Fill `buf` with cryptographic randomness, fast: the engine behind
/// arc4random/arc4random_buf, mkstemp names, DNS query ids. Never fails
/// (no entropy at all traps, as for canaries). Small requests cost a few
/// loads and a copy from the per-thread buffer.
pub fn fast_random_bytes(buf: &mut [u8]) {
    if buf.len() <= SMALL {
        if let Some(st) = cha_state() {
            cha_fill(st, buf);
            return;
        }
    } else if has_vdso_getrandom() || cha_state().is_none() {
        getrandom_fill(buf);
        return;
    } else if let Some(st) = cha_state() {
        cha_fill(st, buf);
        return;
    }
    kernel_fill_all(buf);
}

/// Fast random u32 (arc4random).
pub fn fast_random_u32() -> u32 {
    let mut b = [0u8; 4];
    fast_random_bytes(&mut b);
    u32::from_le_bytes(b)
}

/// Uniform draw from [0, bound) without modulo bias (Lemire's
/// multiply-shift with rejection); bound < 2 returns 0 (musl/OpenBSD
/// arc4random_uniform contract).
pub fn uniform_u32(bound: u32) -> u32 {
    if bound < 2 {
        return 0;
    }
    let mut m = u64::from(fast_random_u32()) * u64::from(bound);
    if (m as u32) < bound {
        let t = bound.wrapping_neg() % bound;
        while (m as u32) < t {
            m = u64::from(fast_random_u32()) * u64::from(bound);
        }
    }
    (m >> 32) as u32
}

/// Thread-exit cleanup (called by rt::thread::exit_thread on the dying
/// thread): wipe and return both per-thread states. The wipe also makes
/// a reused vDSO state start from the kernel's zeroed-state reseed path.
pub(crate) fn thread_exit() {
    if !Tcb::is_ours() {
        return;
    }
    // SAFETY: the dying thread owns its TCB until sys::exit.
    unsafe {
        let tcb = Tcb::current();
        let st = (*tcb).rand_state;
        if st != 0 {
            (*tcb).rand_state = 0;
            wipe(core::slice::from_raw_parts_mut(st as *mut u8, CHA_CARVE));
            CHA_POOL.release(st);
        }
        let vg = (*tcb).vg_state;
        if vg != 0 {
            (*tcb).vg_state = 0;
            wipe(core::slice::from_raw_parts_mut(
                vg as *mut u8,
                VG_SIZE.load(Ordering::Relaxed),
            ));
            VG_POOL.release(vg);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chacha20_rfc8439_block() {
        // RFC 8439 A.1 test vector #1: key = 0^32, nonce = 0^12,
        // counter = 0 — exactly our fixed-zero-nonce configuration.
        let key = [0u32; 8];
        let mut out = [0u8; 64];
        chacha20_block(&key, 0, &mut out);
        let expect: [u8; 16] = [
            0x76, 0xb8, 0xe0, 0xad, 0xa0, 0xf1, 0x3d, 0x90, 0x40, 0x5d, 0x6a, 0xe5, 0x53, 0x86,
            0xbd, 0x28,
        ];
        assert_eq!(&out[..16], &expect);
    }

    #[test]
    fn uniform_bounds_and_degenerate() {
        assert_eq!(uniform_u32(0), 0);
        assert_eq!(uniform_u32(1), 0);
        for bound in [2u32, 3, 10, 1000, u32::MAX] {
            for _ in 0..100 {
                assert!(uniform_u32(bound) < bound);
            }
        }
    }
}
