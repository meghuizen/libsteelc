//! Interim symbol inventory: which musl dynsym entries cabi implements,
//! maintained by hand until `abi/gen` generates the full expected list from
//! the pinned musl reference (phase 1). `verify::symbol_coverage` will diff
//! cabi's real exports against the generated list; this inventory keeps the
//! implemented set auditable until then.

/// malloc family (exported by cabi with the interim `steelc_` prefix).
pub const MALLOC_FAMILY: &[&str] = &[
    "malloc",
    "free",
    "calloc",
    "realloc",
    "reallocarray",
    "aligned_alloc",
    "memalign",
    "posix_memalign",
    "valloc",
    "malloc_usable_size",
];

/// mem*/str* kernels exported so far.
pub const STRING_FAMILY: &[&str] = &["memcpy", "memset", "memcmp", "strlen", "memchr"];
