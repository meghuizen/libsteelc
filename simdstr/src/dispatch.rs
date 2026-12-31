//! Runtime SIMD dispatch (x86_64): ONE shared table of kernel function
//! pointers, statically initialized to the SSE2 tier (always present in
//! the x86_64 baseline, so the table is correct even if no init ever
//! runs) and upgraded at most once to AVX2.
//!
//! Security model (SECURITY.md): in the freestanding/take-charge build
//! (feature `relro-dispatch`, enabled by steelc-rt's `boot`), the table
//! lives in `.data.rel.ro`. rt's bring-up fills it from hwcaps (CPUID
//! AVX2 + OS ymm state via xgetbv) in boot step 6 and then mprotects +
//! mseals the whole PT_GNU_RELRO segment — after that there are no
//! writable function pointers. In hosted builds (cargo test, where the
//! host libc booted the process and glibc's loader already re-protected
//! RELRO before constructors run) the table stays an ordinary private
//! static, upgraded once from a pre-main `.init_array` constructor —
//! single-threaded, before any user code. Entries are atomics, so even
//! an unexpected late init could not be a data race, only a benign
//! monotonic upgrade between two valid kernels of the same routine.
//!
//! On aarch64/riscv64 the functions below instantiate the SWAR tier
//! directly (NEON/RVV are a later phase); no table exists there.

#[cfg(not(target_arch = "x86_64"))]
use crate::kernels;
#[cfg(not(target_arch = "x86_64"))]
use crate::lanes::swar::Swar;

/// Fill the dispatch table for the capabilities the caller probed.
/// `avx2` must mean "CPUID leaf 7 AVX2 AND OS-enabled ymm state
/// (OSXSAVE + xgetbv XCR0 xmm|ymm)" — rt::hwcaps provides exactly that.
///
/// In `relro-dispatch` builds this must run before the RELRO seal (rt
/// boot step 6); afterwards the table page is read-only and sealed.
/// No-op on non-x86_64 targets and when `avx2` is false.
pub fn init(avx2: bool) {
    #[cfg(target_arch = "x86_64")]
    if avx2 {
        x86::upgrade_to_avx2();
    }
    #[cfg(not(target_arch = "x86_64"))]
    let _ = avx2;
}

#[cfg(target_arch = "x86_64")]
mod x86 {
    use crate::kernels;
    use crate::lanes::{avx2::Avx2, sse2::Sse2};
    use core::sync::atomic::{AtomicPtr, Ordering};

    // The signatures the table holds, spelled once.
    type MemcpyFn = unsafe fn(*mut u8, *const u8, usize);
    type MemsetFn = unsafe fn(*mut u8, u8, usize);
    type MemcmpFn = unsafe fn(*const u8, *const u8, usize) -> i32;
    type StrlenFn = unsafe fn(*const u8) -> usize;
    type MemchrFn = unsafe fn(*const u8, u8, usize) -> Option<usize>;
    type StrcmpFn = unsafe fn(*const u8, *const u8) -> i32;
    type StrncmpFn = unsafe fn(*const u8, *const u8, usize) -> i32;
    type StrchrnulFn = unsafe fn(*const u8, u8) -> usize;
    type StrrchrFn = unsafe fn(*const u8, u8) -> Option<usize>;
    type MemrchrFn = unsafe fn(*const u8, u8, usize) -> Option<usize>;
    type StrcspnFn = unsafe fn(*const u8, *const u8) -> usize;
    type StpcpyFn = unsafe fn(*mut u8, *const u8) -> usize;
    type StrstrFn = unsafe fn(*const u8, *const u8) -> Option<usize>;
    type MemmemFn = unsafe fn(*const u8, usize, *const u8, usize) -> Option<usize>;

    /// The shared table. Private to this module; readers go through the
    /// typed accessors below.
    struct Table {
        memcpy: AtomicPtr<()>,
        memset: AtomicPtr<()>,
        memmove: AtomicPtr<()>,
        memcmp: AtomicPtr<()>,
        strlen: AtomicPtr<()>,
        memchr: AtomicPtr<()>,
        strcmp: AtomicPtr<()>,
        strncmp: AtomicPtr<()>,
        strchrnul: AtomicPtr<()>,
        strrchr: AtomicPtr<()>,
        memrchr: AtomicPtr<()>,
        strcspn: AtomicPtr<()>,
        stpcpy: AtomicPtr<()>,
        strstr: AtomicPtr<()>,
        memmem: AtomicPtr<()>,
    }

    /// SSE2 is the compile-time default: correct on every x86_64 CPU, so
    /// a build where no init runs (hosted artifact booted by a host libc)
    /// is merely not upgraded, never wrong.
    #[cfg_attr(feature = "relro-dispatch", link_section = ".data.rel.ro")]
    static TABLE: Table = Table {
        memcpy: AtomicPtr::new(sse2::memcpy as *mut ()),
        memset: AtomicPtr::new(sse2::memset as *mut ()),
        memmove: AtomicPtr::new(sse2::memmove as *mut ()),
        memcmp: AtomicPtr::new(sse2::memcmp as *mut ()),
        strlen: AtomicPtr::new(sse2::strlen as *mut ()),
        memchr: AtomicPtr::new(sse2::memchr as *mut ()),
        strcmp: AtomicPtr::new(sse2::strcmp as *mut ()),
        strncmp: AtomicPtr::new(sse2::strncmp as *mut ()),
        strchrnul: AtomicPtr::new(sse2::strchrnul as *mut ()),
        strrchr: AtomicPtr::new(sse2::strrchr as *mut ()),
        memrchr: AtomicPtr::new(sse2::memrchr as *mut ()),
        strcspn: AtomicPtr::new(sse2::strcspn as *mut ()),
        stpcpy: AtomicPtr::new(sse2::stpcpy as *mut ()),
        strstr: AtomicPtr::new(sse2::strstr as *mut ()),
        memmem: AtomicPtr::new(sse2::memmem as *mut ()),
    };

    /// Declare one tier's entry set: thin monomorphic wrappers the table
    /// can point at. `$(#[$attr])*` lets the AVX2 tier put
    /// `#[target_feature(enable = "avx2")]` on every entry — that is what
    /// lets the `Avx2` lane's `#[inline(always)]` intrinsics collapse
    /// into real in-loop AVX2 code (see lanes/avx2.rs).
    macro_rules! tier {
        ($lane:ty $(, #[$attr:meta])?) => {
            /// # Safety
            /// Caller upholds the kernel contract; for the AVX2 tier the
            /// dispatcher has proven AVX2 + OS ymm support before any of
            /// these becomes reachable. Same for every entry here.
            $(#[$attr])?
            pub unsafe fn memcpy(dst: *mut u8, src: *const u8, n: usize) {
                // SAFETY: caller upholds the kernel contract.
                unsafe { kernels::memcpy::memcpy::<$lane>(dst, src, n) }
            }
            /// # Safety
            /// See [`memcpy`].
            $(#[$attr])?
            pub unsafe fn memset(dst: *mut u8, c: u8, n: usize) {
                // SAFETY: caller upholds the kernel contract.
                unsafe { kernels::memset::memset::<$lane>(dst, c, n) }
            }
            /// # Safety
            /// See [`memcpy`].
            $(#[$attr])?
            pub unsafe fn memmove(dst: *mut u8, src: *const u8, n: usize) {
                // SAFETY: caller upholds the kernel contract.
                unsafe { kernels::memmove::memmove::<$lane>(dst, src, n) }
            }
            /// # Safety
            /// See [`memcpy`].
            $(#[$attr])?
            pub unsafe fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
                // SAFETY: caller upholds the kernel contract.
                unsafe { kernels::memcmp::memcmp::<$lane>(a, b, n) }
            }
            /// # Safety
            /// See [`memcpy`].
            $(#[$attr])?
            pub unsafe fn strlen(s: *const u8) -> usize {
                // SAFETY: caller upholds the kernel contract.
                unsafe { kernels::strlen::strlen::<$lane>(s) }
            }
            /// # Safety
            /// See [`memcpy`].
            $(#[$attr])?
            pub unsafe fn memchr(s: *const u8, c: u8, n: usize) -> Option<usize> {
                // SAFETY: caller upholds the kernel contract.
                unsafe { kernels::memchr::memchr::<$lane>(s, c, n) }
            }
            /// # Safety
            /// See [`memcpy`].
            $(#[$attr])?
            pub unsafe fn strcmp(a: *const u8, b: *const u8) -> i32 {
                // SAFETY: caller upholds the kernel contract.
                unsafe { kernels::strcmp::strcmp::<$lane>(a, b) }
            }
            /// # Safety
            /// See [`memcpy`].
            $(#[$attr])?
            pub unsafe fn strncmp(a: *const u8, b: *const u8, n: usize) -> i32 {
                // SAFETY: caller upholds the kernel contract.
                unsafe { kernels::strcmp::strncmp::<$lane>(a, b, n) }
            }
            /// # Safety
            /// See [`memcpy`].
            $(#[$attr])?
            pub unsafe fn strchrnul(s: *const u8, c: u8) -> usize {
                // SAFETY: caller upholds the kernel contract.
                unsafe { kernels::strchr::strchrnul::<$lane>(s, c) }
            }
            /// # Safety
            /// See [`memcpy`].
            $(#[$attr])?
            pub unsafe fn strrchr(s: *const u8, c: u8) -> Option<usize> {
                // SAFETY: caller upholds the kernel contract.
                unsafe { kernels::strchr::strrchr::<$lane>(s, c) }
            }
            /// # Safety
            /// See [`memcpy`].
            $(#[$attr])?
            pub unsafe fn memrchr(s: *const u8, c: u8, n: usize) -> Option<usize> {
                // SAFETY: caller upholds the kernel contract.
                unsafe { kernels::strchr::memrchr::<$lane>(s, c, n) }
            }
            /// # Safety
            /// See [`memcpy`].
            $(#[$attr])?
            pub unsafe fn strcspn(s: *const u8, reject: *const u8) -> usize {
                // SAFETY: caller upholds the kernel contract.
                unsafe { kernels::strspn::strcspn::<$lane>(s, reject) }
            }
            /// # Safety
            /// See [`memcpy`].
            $(#[$attr])?
            pub unsafe fn stpcpy(dst: *mut u8, src: *const u8) -> usize {
                // SAFETY: caller upholds the kernel contract.
                unsafe { kernels::strcpy::stpcpy::<$lane>(dst, src) }
            }
            /// # Safety
            /// See [`memcpy`].
            $(#[$attr])?
            pub unsafe fn strstr(h: *const u8, n: *const u8) -> Option<usize> {
                // SAFETY: caller upholds the kernel contract.
                unsafe { kernels::twoway::strstr::<$lane>(h, n) }
            }
            /// # Safety
            /// See [`memcpy`].
            $(#[$attr])?
            pub unsafe fn memmem(h: *const u8, hn: usize, n: *const u8, nn: usize) -> Option<usize> {
                // SAFETY: caller upholds the kernel contract.
                unsafe { kernels::twoway::memmem::<$lane>(h, hn, n, nn) }
            }
        };
    }

    /// SSE2 tier: no `#[target_feature]` needed (x86_64 baseline), the
    /// intrinsics inline into these bodies under the default target.
    mod sse2 {
        use super::{kernels, Sse2};
        tier!(Sse2);
    }

    /// AVX2 tier: reachable only through the table, which only
    /// `init(avx2 = true)` fills — i.e. after the CPUID + xgetbv proof.
    mod avx2 {
        use super::{kernels, Avx2};
        tier!(Avx2, #[target_feature(enable = "avx2")]);
    }

    /// Point every entry at the AVX2 tier. Relaxed is enough: all stores
    /// happen pre-main/pre-seal (single-threaded), and any reader that
    /// raced would still load one of two valid entries for the same op.
    pub(super) fn upgrade_to_avx2() {
        macro_rules! up {
            ($($f:ident),*) => {
                $(TABLE.$f.store(avx2::$f as *mut (), Ordering::Relaxed);)*
            };
        }
        up!(
            memcpy, memset, memmove, memcmp, strlen, memchr, strcmp, strncmp, strchrnul, strrchr,
            memrchr, strcspn, stpcpy, strstr, memmem
        );
    }

    /// Load one entry as its typed function pointer.
    ///
    /// SAFETY argument for the transmute: every store into the table is
    /// either the const initializer or `upgrade_to_avx2`, and both store
    /// a function with exactly the field's signature (the `tier!` macro
    /// keeps the two tiers' signatures identical by construction).
    macro_rules! entry {
        ($field:ident, $ty:ty) => {{
            let p = TABLE.$field.load(Ordering::Relaxed);
            // SAFETY: see macro doc above — p is always a $ty.
            unsafe { core::mem::transmute::<*mut (), $ty>(p) }
        }};
    }

    /// # Safety
    /// C contract of memcpy (no overlap, n valid on both sides).
    #[inline(always)]
    pub unsafe fn memcpy(dst: *mut u8, src: *const u8, n: usize) {
        let f = entry!(memcpy, MemcpyFn);
        // SAFETY: caller contract.
        unsafe { f(dst, src, n) }
    }
    /// # Safety
    /// C contract of memset.
    #[inline(always)]
    pub unsafe fn memset(dst: *mut u8, c: u8, n: usize) {
        let f = entry!(memset, MemsetFn);
        // SAFETY: caller contract.
        unsafe { f(dst, c, n) }
    }
    /// # Safety
    /// C contract of memmove (overlap allowed).
    #[inline(always)]
    pub unsafe fn memmove(dst: *mut u8, src: *const u8, n: usize) {
        let f = entry!(memmove, MemcpyFn);
        // SAFETY: caller contract.
        unsafe { f(dst, src, n) }
    }
    /// # Safety
    /// C contract of memcmp.
    #[inline(always)]
    pub unsafe fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
        let f = entry!(memcmp, MemcmpFn);
        // SAFETY: caller contract.
        unsafe { f(a, b, n) }
    }
    /// # Safety
    /// C contract of strlen (NUL-terminated).
    #[inline(always)]
    pub unsafe fn strlen(s: *const u8) -> usize {
        let f = entry!(strlen, StrlenFn);
        // SAFETY: caller contract.
        unsafe { f(s) }
    }
    /// # Safety
    /// C contract of memchr.
    #[inline(always)]
    pub unsafe fn memchr(s: *const u8, c: u8, n: usize) -> Option<usize> {
        let f = entry!(memchr, MemchrFn);
        // SAFETY: caller contract.
        unsafe { f(s, c, n) }
    }
    /// # Safety
    /// C contract of strcmp.
    #[inline(always)]
    pub unsafe fn strcmp(a: *const u8, b: *const u8) -> i32 {
        let f = entry!(strcmp, StrcmpFn);
        // SAFETY: caller contract.
        unsafe { f(a, b) }
    }
    /// # Safety
    /// C contract of strncmp.
    #[inline(always)]
    pub unsafe fn strncmp(a: *const u8, b: *const u8, n: usize) -> i32 {
        let f = entry!(strncmp, StrncmpFn);
        // SAFETY: caller contract.
        unsafe { f(a, b, n) }
    }
    /// # Safety
    /// `s` is NUL-terminated (strchrnul offset semantics).
    #[inline(always)]
    pub unsafe fn strchrnul(s: *const u8, c: u8) -> usize {
        let f = entry!(strchrnul, StrchrnulFn);
        // SAFETY: caller contract.
        unsafe { f(s, c) }
    }
    /// # Safety
    /// `s` is NUL-terminated (strrchr offset semantics, None = absent).
    #[inline(always)]
    pub unsafe fn strrchr(s: *const u8, c: u8) -> Option<usize> {
        let f = entry!(strrchr, StrrchrFn);
        // SAFETY: caller contract.
        unsafe { f(s, c) }
    }
    /// # Safety
    /// C contract of memrchr (offset semantics, None = absent).
    #[inline(always)]
    pub unsafe fn memrchr(s: *const u8, c: u8, n: usize) -> Option<usize> {
        let f = entry!(memrchr, MemrchrFn);
        // SAFETY: caller contract.
        unsafe { f(s, c, n) }
    }
    /// # Safety
    /// C contract of strcspn.
    #[inline(always)]
    pub unsafe fn strcspn(s: *const u8, reject: *const u8) -> usize {
        let f = entry!(strcspn, StrcspnFn);
        // SAFETY: caller contract.
        unsafe { f(s, reject) }
    }
    /// # Safety
    /// stpcpy kernel contract (returns the NUL's offset in dst).
    #[inline(always)]
    pub unsafe fn stpcpy(dst: *mut u8, src: *const u8) -> usize {
        let f = entry!(stpcpy, StpcpyFn);
        // SAFETY: caller contract.
        unsafe { f(dst, src) }
    }
    /// # Safety
    /// C contract of strstr (offset semantics, None = absent).
    #[inline(always)]
    pub unsafe fn strstr(h: *const u8, n: *const u8) -> Option<usize> {
        let f = entry!(strstr, StrstrFn);
        // SAFETY: caller contract.
        unsafe { f(h, n) }
    }
    /// # Safety
    /// C contract of memmem (offset semantics, None = absent).
    #[inline(always)]
    pub unsafe fn memmem(h: *const u8, hn: usize, n: *const u8, nn: usize) -> Option<usize> {
        let f = entry!(memmem, MemmemFn);
        // SAFETY: caller contract.
        unsafe { f(h, hn, n, nn) }
    }

    /// Hosted upgrade: a pre-main constructor probes CPUID itself (no
    /// auxv needed) and fills the table before any user code runs. Only
    /// compiled when the table is NOT in RELRO: in the freestanding build
    /// rt's boot does the init BEFORE sealing, while init arrays run
    /// AFTER it (and a host-libc-booted freestanding artifact must not
    /// write the loader-protected section at all).
    #[cfg(not(feature = "relro-dispatch"))]
    mod ctor {
        extern "C" fn init_dispatch() {
            super::super::init(probe_avx2());
        }

        /// CPUID + xgetbv probe, self-contained (mirrors rt::hwcaps).
        fn probe_avx2() -> bool {
            let leaf1 = core::arch::x86_64::__cpuid_count(1, 0);
            let osxsave = leaf1.ecx >> 27 & 1 == 1;
            let avx = leaf1.ecx >> 28 & 1 == 1;
            if !(osxsave && avx) {
                return false;
            }
            // SAFETY: OSXSAVE confirmed, so xgetbv is executable.
            let xcr0 = unsafe { core::arch::x86_64::_xgetbv(0) };
            if xcr0 & 0x6 != 0x6 {
                return false; // OS does not manage xmm+ymm state
            }
            let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
            leaf7.ebx >> 5 & 1 == 1
        }

        #[used]
        #[link_section = ".init_array"]
        static INIT_DISPATCH: extern "C" fn() = init_dispatch;
    }
}

#[cfg(target_arch = "x86_64")]
pub use x86::{
    memchr, memcmp, memcpy, memmem, memmove, memrchr, memset, stpcpy, strchrnul, strcmp, strcspn,
    strlen, strncmp, strrchr, strstr,
};

/// Non-x86_64: the SWAR tier, compile-time instantiated, same signatures.
/// NEON (aarch64) / RVV (riscv64) join through the same table in a later
/// phase; until then there is nothing to dispatch on.
#[cfg(not(target_arch = "x86_64"))]
mod fallback {
    use super::{kernels, Swar};

    /// # Safety
    /// C contract of memcpy (no overlap, n valid on both sides).
    #[inline(always)]
    pub unsafe fn memcpy(dst: *mut u8, src: *const u8, n: usize) {
        // SAFETY: caller contract.
        unsafe { kernels::memcpy::memcpy::<Swar>(dst, src, n) }
    }
    /// # Safety
    /// C contract of memset.
    #[inline(always)]
    pub unsafe fn memset(dst: *mut u8, c: u8, n: usize) {
        // SAFETY: caller contract.
        unsafe { kernels::memset::memset::<Swar>(dst, c, n) }
    }
    /// # Safety
    /// C contract of memmove (overlap allowed).
    #[inline(always)]
    pub unsafe fn memmove(dst: *mut u8, src: *const u8, n: usize) {
        // SAFETY: caller contract.
        unsafe { kernels::memmove::memmove::<Swar>(dst, src, n) }
    }
    /// # Safety
    /// C contract of memcmp.
    #[inline(always)]
    pub unsafe fn memcmp(a: *const u8, b: *const u8, n: usize) -> i32 {
        // SAFETY: caller contract.
        unsafe { kernels::memcmp::memcmp::<Swar>(a, b, n) }
    }
    /// # Safety
    /// C contract of strlen (NUL-terminated).
    #[inline(always)]
    pub unsafe fn strlen(s: *const u8) -> usize {
        // SAFETY: caller contract.
        unsafe { kernels::strlen::strlen::<Swar>(s) }
    }
    /// # Safety
    /// C contract of memchr.
    #[inline(always)]
    pub unsafe fn memchr(s: *const u8, c: u8, n: usize) -> Option<usize> {
        // SAFETY: caller contract.
        unsafe { kernels::memchr::memchr::<Swar>(s, c, n) }
    }
    /// # Safety
    /// C contract of strcmp.
    #[inline(always)]
    pub unsafe fn strcmp(a: *const u8, b: *const u8) -> i32 {
        // SAFETY: caller contract.
        unsafe { kernels::strcmp::strcmp::<Swar>(a, b) }
    }
    /// # Safety
    /// C contract of strncmp.
    #[inline(always)]
    pub unsafe fn strncmp(a: *const u8, b: *const u8, n: usize) -> i32 {
        // SAFETY: caller contract.
        unsafe { kernels::strcmp::strncmp::<Swar>(a, b, n) }
    }
    /// # Safety
    /// `s` is NUL-terminated (strchrnul offset semantics).
    #[inline(always)]
    pub unsafe fn strchrnul(s: *const u8, c: u8) -> usize {
        // SAFETY: caller contract.
        unsafe { kernels::strchr::strchrnul::<Swar>(s, c) }
    }
    /// # Safety
    /// `s` is NUL-terminated (strrchr offset semantics, None = absent).
    #[inline(always)]
    pub unsafe fn strrchr(s: *const u8, c: u8) -> Option<usize> {
        // SAFETY: caller contract.
        unsafe { kernels::strchr::strrchr::<Swar>(s, c) }
    }
    /// # Safety
    /// C contract of memrchr (offset semantics, None = absent).
    #[inline(always)]
    pub unsafe fn memrchr(s: *const u8, c: u8, n: usize) -> Option<usize> {
        // SAFETY: caller contract.
        unsafe { kernels::strchr::memrchr::<Swar>(s, c, n) }
    }
    /// # Safety
    /// C contract of strcspn.
    #[inline(always)]
    pub unsafe fn strcspn(s: *const u8, reject: *const u8) -> usize {
        // SAFETY: caller contract.
        unsafe { kernels::strspn::strcspn::<Swar>(s, reject) }
    }
    /// # Safety
    /// stpcpy kernel contract (returns the NUL's offset in dst).
    #[inline(always)]
    pub unsafe fn stpcpy(dst: *mut u8, src: *const u8) -> usize {
        // SAFETY: caller contract.
        unsafe { kernels::strcpy::stpcpy::<Swar>(dst, src) }
    }
    /// # Safety
    /// C contract of strstr (offset semantics, None = absent).
    #[inline(always)]
    pub unsafe fn strstr(h: *const u8, n: *const u8) -> Option<usize> {
        // SAFETY: caller contract.
        unsafe { kernels::twoway::strstr::<Swar>(h, n) }
    }
    /// # Safety
    /// C contract of memmem (offset semantics, None = absent).
    #[inline(always)]
    pub unsafe fn memmem(h: *const u8, hn: usize, n: *const u8, nn: usize) -> Option<usize> {
        // SAFETY: caller contract.
        unsafe { kernels::twoway::memmem::<Swar>(h, hn, n, nn) }
    }
}

#[cfg(not(target_arch = "x86_64"))]
pub use fallback::{
    memchr, memcmp, memcpy, memmem, memmove, memrchr, memset, stpcpy, strchrnul, strcmp, strcspn,
    strlen, strncmp, strrchr, strstr,
};
