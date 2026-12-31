//! Take-charge surface: the REAL musl symbol names, as assembler
//! tail-call thunks onto the steelc_-prefixed implementations (musl's
//! weak_alias technique; one jump, no signature duplication so the two
//! surfaces can never drift). Only built with the `take-charge` feature:
//! these names collide with a host libc, so the hosted smoke artifact
//! never contains them.
//!
//! Data symbols (stdin/stdout/stderr) are real Rust statics instead —
//! an asm alias cannot cross object files for data.

// memcpy/memset/memcmp/strlen are NOT aliased here: freestanding's
// compiler_mem module already exports them under their real names (the
// compiler contract symbols), and take-charge implies freestanding.

/// One tail jump: real name -> steelc_ implementation.
macro_rules! alias {
    ($($real:ident => $target:ident;)*) => {$(
        #[cfg(target_arch = "x86_64")]
        core::arch::global_asm!(concat!(
            ".globl ", stringify!($real), "\n",
            stringify!($real), ": jmp ", stringify!($target)
        ));
        #[cfg(target_arch = "aarch64")]
        core::arch::global_asm!(concat!(
            ".globl ", stringify!($real), "\n",
            stringify!($real), ": b ", stringify!($target)
        ));
        #[cfg(target_arch = "riscv64")]
        core::arch::global_asm!(concat!(
            ".globl ", stringify!($real), "\n",
            stringify!($real), ": tail ", stringify!($target)
        ));
    )*};
}

alias! {
    aligned_alloc => steelc_aligned_alloc;
    atexit => steelc_atexit;
    atof => steelc_atof;
    atoi => steelc_atoi;
    atol => steelc_atol;
    atoll => steelc_atoll;
    calloc => steelc_calloc;
    clearerr => steelc_clearerr;
    exit => steelc_exit;
    fclose => steelc_fclose;
    fdopen => steelc_fdopen;
    feof => steelc_feof;
    ferror => steelc_ferror;
    fflush => steelc_fflush;
    fgetc => steelc_fgetc;
    fgets => steelc_fgets;
    fileno => steelc_fileno;
    flockfile => steelc_flockfile;
    fopen => steelc_fopen;
    fork => steelc_fork;
    fprintf => steelc_fprintf;
    fputc => steelc_fputc;
    fputs => steelc_fputs;
    fread => steelc_fread;
    free => steelc_free;
    fscanf => steelc_fscanf;
    fseek => steelc_fseek;
    ftell => steelc_ftell;
    ftrylockfile => steelc_ftrylockfile;
    funlockfile => steelc_funlockfile;
    fwrite => steelc_fwrite;
    getchar => steelc_getchar;
    malloc => steelc_malloc;
    malloc_usable_size => steelc_malloc_usable_size;
    memalign => steelc_memalign;
    memchr => steelc_memchr;
    write => steelc_write;
    read => steelc_read;
    close => steelc_close;
    lseek => steelc_lseek;
    getpid => steelc_getpid;
    _exit => steelc__exit;
    strcmp => steelc_strcmp;
    strcpy => steelc_strcpy;
    strerror => steelc_strerror;
    abort => steelc_abort;
    tmpfile => steelc_tmpfile;
    posix_memalign => steelc_posix_memalign;
    printf => steelc_printf;
    pthread_atfork => steelc_pthread_atfork;
    pthread_attr_destroy => steelc_pthread_attr_destroy;
    pthread_attr_init => steelc_pthread_attr_init;
    pthread_attr_setdetachstate => steelc_pthread_attr_setdetachstate;
    pthread_attr_setguardsize => steelc_pthread_attr_setguardsize;
    pthread_attr_setstacksize => steelc_pthread_attr_setstacksize;
    pthread_barrier_destroy => steelc_pthread_barrier_destroy;
    pthread_barrier_init => steelc_pthread_barrier_init;
    pthread_barrier_wait => steelc_pthread_barrier_wait;
    pthread_cancel => steelc_pthread_cancel;
    pthread_cond_broadcast => steelc_pthread_cond_broadcast;
    pthread_cond_destroy => steelc_pthread_cond_destroy;
    pthread_cond_init => steelc_pthread_cond_init;
    pthread_cond_signal => steelc_pthread_cond_signal;
    pthread_cond_timedwait => steelc_pthread_cond_timedwait;
    pthread_cond_wait => steelc_pthread_cond_wait;
    pthread_condattr_destroy => steelc_pthread_condattr_destroy;
    pthread_condattr_init => steelc_pthread_condattr_init;
    pthread_condattr_setclock => steelc_pthread_condattr_setclock;
    pthread_create => steelc_pthread_create;
    pthread_detach => steelc_pthread_detach;
    pthread_equal => steelc_pthread_equal;
    pthread_exit => steelc_pthread_exit;
    pthread_getspecific => steelc_pthread_getspecific;
    pthread_join => steelc_pthread_join;
    pthread_key_create => steelc_pthread_key_create;
    pthread_key_delete => steelc_pthread_key_delete;
    pthread_mutex_consistent => steelc_pthread_mutex_consistent;
    pthread_mutex_destroy => steelc_pthread_mutex_destroy;
    pthread_mutex_init => steelc_pthread_mutex_init;
    pthread_mutex_lock => steelc_pthread_mutex_lock;
    pthread_mutex_timedlock => steelc_pthread_mutex_timedlock;
    pthread_mutex_trylock => steelc_pthread_mutex_trylock;
    pthread_mutex_unlock => steelc_pthread_mutex_unlock;
    pthread_mutexattr_destroy => steelc_pthread_mutexattr_destroy;
    pthread_mutexattr_init => steelc_pthread_mutexattr_init;
    pthread_mutexattr_setprotocol => steelc_pthread_mutexattr_setprotocol;
    pthread_mutexattr_setrobust => steelc_pthread_mutexattr_setrobust;
    pthread_mutexattr_settype => steelc_pthread_mutexattr_settype;
    pthread_once => steelc_pthread_once;
    pthread_rwlock_destroy => steelc_pthread_rwlock_destroy;
    pthread_rwlock_init => steelc_pthread_rwlock_init;
    pthread_rwlock_rdlock => steelc_pthread_rwlock_rdlock;
    pthread_rwlock_timedrdlock => steelc_pthread_rwlock_timedrdlock;
    pthread_rwlock_timedwrlock => steelc_pthread_rwlock_timedwrlock;
    pthread_rwlock_tryrdlock => steelc_pthread_rwlock_tryrdlock;
    pthread_rwlock_trywrlock => steelc_pthread_rwlock_trywrlock;
    pthread_rwlock_unlock => steelc_pthread_rwlock_unlock;
    pthread_rwlock_wrlock => steelc_pthread_rwlock_wrlock;
    pthread_self => steelc_pthread_self;
    pthread_setcancelstate => steelc_pthread_setcancelstate;
    pthread_setspecific => steelc_pthread_setspecific;
    pthread_spin_destroy => steelc_pthread_spin_destroy;
    pthread_spin_init => steelc_pthread_spin_init;
    pthread_spin_lock => steelc_pthread_spin_lock;
    pthread_spin_trylock => steelc_pthread_spin_trylock;
    pthread_spin_unlock => steelc_pthread_spin_unlock;
    pthread_testcancel => steelc_pthread_testcancel;
    putchar => steelc_putchar;
    puts => steelc_puts;
    realloc => steelc_realloc;
    reallocarray => steelc_reallocarray;
    regcomp => steelc_regcomp;
    regerror => steelc_regerror;
    regexec => steelc_regexec;
    regfree => steelc_regfree;
    rewind => steelc_rewind;
    scanf => steelc_scanf;
    setbuf => steelc_setbuf;
    setvbuf => steelc_setvbuf;
    snprintf => steelc_snprintf;
    sprintf => steelc_sprintf;
    sscanf => steelc_sscanf;
    strtod => steelc_strtod;
    strtof => steelc_strtof;
    strtol => steelc_strtol;
    strtoll => steelc_strtoll;
    strtoul => steelc_strtoul;
    strtoull => steelc_strtoull;
    ungetc => steelc_ungetc;
    valloc => steelc_valloc;
    vfprintf => steelc_vfprintf;
    vfscanf => steelc_vfscanf;
    vprintf => steelc_vprintf;
    vscanf => steelc_vscanf;
    vsnprintf => steelc_vsnprintf;
    vsprintf => steelc_vsprintf;
    vsscanf => steelc_vsscanf;
    __errno_location => steelc_errno_location;
    _pthread_cleanup_push => _steelc_pthread_cleanup_push;
    _pthread_cleanup_pop => _steelc_pthread_cleanup_pop;
}

/// The three std streams under their real names (FILE * globals).
#[no_mangle]
pub static stdin: crate::stdio::StdFilePtr = crate::stdio::StdFilePtr(steelc_stdio::STDIN.0.get());
/// stdout under its real name.
#[no_mangle]
pub static stdout: crate::stdio::StdFilePtr =
    crate::stdio::StdFilePtr(steelc_stdio::STDOUT.0.get());
/// stderr under its real name.
#[no_mangle]
pub static stderr: crate::stdio::StdFilePtr =
    crate::stdio::StdFilePtr(steelc_stdio::STDERR.0.get());
