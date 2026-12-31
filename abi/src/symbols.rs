//! Interim symbol inventory: which musl dynsym entries cabi implements,
//! maintained by hand until `abi/gen` generates the full expected list from
//! the pinned musl reference (phase 1). `verify::symbol_coverage` will diff
//! cabi's real exports against the generated list; this inventory keeps the
//! implemented set auditable until then.
//!
//! Two surfaces from one implementation: the hosted-testable staticlib
//! carries these names with a `steelc_` prefix; the take-charge libc.a
//! (dist) exports the REAL names below via assembler tail-call thunks
//! (cabi/src/take_charge.rs), plus stdin/stdout/stderr as data symbols.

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
pub const STRING_FAMILY: &[&str] = &[
    "memcpy", "memset", "memcmp", "strlen", "memchr", "strcmp", "strcpy", "strerror",
];

/// stdio family.
pub const STDIO_FAMILY: &[&str] = &[
    "fopen",
    "fdopen",
    "fclose",
    "fread",
    "fwrite",
    "fputs",
    "puts",
    "fputc",
    "putchar",
    "fgetc",
    "getchar",
    "fgets",
    "ungetc",
    "fseek",
    "ftell",
    "rewind",
    "fflush",
    "setvbuf",
    "setbuf",
    "fileno",
    "feof",
    "ferror",
    "clearerr",
    "flockfile",
    "ftrylockfile",
    "funlockfile",
    "printf",
    "fprintf",
    "sprintf",
    "snprintf",
    "vprintf",
    "vfprintf",
    "vsprintf",
    "vsnprintf",
    "scanf",
    "fscanf",
    "sscanf",
    "vscanf",
    "vfscanf",
    "vsscanf",
    "stdin",
    "stdout",
    "stderr",
];

/// stdlib conversions + process.
pub const STDLIB_FAMILY: &[&str] = &[
    "strtod", "strtof", "strtol", "strtoll", "strtoul", "strtoull", "atoi", "atol", "atoll",
    "atof", "exit", "atexit", "fork",
];

/// unistd / process.
pub const UNISTD_FAMILY: &[&str] = &[
    "write", "read", "close", "lseek", "getpid", "_exit", "abort",
];

/// POSIX regex.
pub const REGEX_FAMILY: &[&str] = &["regcomp", "regexec", "regerror", "regfree"];

/// errno.
pub const ERRNO_FAMILY: &[&str] = &["__errno_location"];

/// pthread (the implemented subset; see cabi/src/pthread.rs).
pub const PTHREAD_FAMILY: &[&str] = &[
    "pthread_create",
    "pthread_join",
    "pthread_detach",
    "pthread_exit",
    "pthread_self",
    "pthread_equal",
    "pthread_atfork",
    "pthread_once",
    "pthread_key_create",
    "pthread_key_delete",
    "pthread_getspecific",
    "pthread_setspecific",
    "pthread_mutex_init",
    "pthread_mutex_lock",
    "pthread_mutex_trylock",
    "pthread_mutex_timedlock",
    "pthread_mutex_unlock",
    "pthread_mutex_destroy",
    "pthread_mutex_consistent",
    "pthread_mutexattr_init",
    "pthread_mutexattr_destroy",
    "pthread_mutexattr_settype",
    "pthread_mutexattr_setrobust",
    "pthread_mutexattr_setprotocol",
    "pthread_cond_init",
    "pthread_cond_wait",
    "pthread_cond_timedwait",
    "pthread_cond_signal",
    "pthread_cond_broadcast",
    "pthread_cond_destroy",
    "pthread_condattr_init",
    "pthread_condattr_destroy",
    "pthread_condattr_setclock",
    "pthread_rwlock_init",
    "pthread_rwlock_rdlock",
    "pthread_rwlock_wrlock",
    "pthread_rwlock_tryrdlock",
    "pthread_rwlock_trywrlock",
    "pthread_rwlock_timedrdlock",
    "pthread_rwlock_timedwrlock",
    "pthread_rwlock_unlock",
    "pthread_rwlock_destroy",
    "pthread_barrier_init",
    "pthread_barrier_wait",
    "pthread_barrier_destroy",
    "pthread_spin_init",
    "pthread_spin_lock",
    "pthread_spin_trylock",
    "pthread_spin_unlock",
    "pthread_spin_destroy",
    "pthread_attr_init",
    "pthread_attr_destroy",
    "pthread_attr_setdetachstate",
    "pthread_attr_setstacksize",
    "pthread_attr_setguardsize",
    "pthread_cancel",
    "pthread_setcancelstate",
    "pthread_testcancel",
    "_pthread_cleanup_push",
    "_pthread_cleanup_pop",
];
