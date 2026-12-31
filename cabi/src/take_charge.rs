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
    open => steelc_open;
    unlink => steelc_unlink;
    perror => steelc_perror;
    sigaction => steelc_sigaction;
    signal => steelc_signal;
    raise => steelc_raise;
    sigemptyset => steelc_sigemptyset;
    sigfillset => steelc_sigfillset;
    sigaddset => steelc_sigaddset;
    sigdelset => steelc_sigdelset;
    sigismember => steelc_sigismember;
    sigprocmask => steelc_sigprocmask;
    sigsuspend => steelc_sigsuspend;
    stat => steelc_stat;
    lstat => steelc_lstat;
    fstat => steelc_fstat;
    fstatat => steelc_fstatat;
    fcntl => steelc_fcntl;
    ioctl => steelc_ioctl;
    dup2 => steelc_dup2;
    pipe => steelc_pipe;
    umask => steelc_umask;
    chdir => steelc_chdir;
    fchdir => steelc_fchdir;
    chroot => steelc_chroot;
    getcwd => steelc_getcwd;
    execve => steelc_execve;
    vfork => steelc_vfork;
    waitpid => steelc_waitpid;
    rename => steelc_rename;
    mkstemp => steelc_mkstemp;
    isatty => steelc_isatty;
    ttyname_r => steelc_ttyname_r;
    poll => steelc_poll;
    getrlimit => steelc_getrlimit;
    setrlimit => steelc_setrlimit;
    mmap => steelc_mmap;
    mmap64 => steelc_mmap;
    munmap => steelc_munmap;
    socket => steelc_socket;
    bind => steelc_bind;
    listen => steelc_listen;
    sendto => steelc_sendto;
    connect => steelc_connect;
    accept => steelc_accept;
    accept4 => steelc_accept4;
    recv => steelc_recv;
    recvfrom => steelc_recvfrom;
    send => steelc_send;
    sendmsg => steelc_sendmsg;
    recvmsg => steelc_recvmsg;
    sendmmsg => steelc_sendmmsg;
    recvmmsg => steelc_recvmmsg;
    setsockopt => steelc_setsockopt;
    getsockopt => steelc_getsockopt;
    shutdown => steelc_shutdown;
    getsockname => steelc_getsockname;
    getpeername => steelc_getpeername;
    socketpair => steelc_socketpair;
    sockatmark => steelc_sockatmark;
    htons => steelc_htons;
    ntohs => steelc_ntohs;
    htonl => steelc_htonl;
    ntohl => steelc_ntohl;
    inet_pton => steelc_inet_pton;
    inet_ntop => steelc_inet_ntop;
    inet_aton => steelc_inet_aton;
    inet_addr => steelc_inet_addr;
    inet_ntoa => steelc_inet_ntoa;
    inet_network => steelc_inet_network;
    inet_makeaddr => steelc_inet_makeaddr;
    inet_lnaof => steelc_inet_lnaof;
    inet_netof => steelc_inet_netof;
    times => steelc_times;
    getuid => steelc_getuid;
    geteuid => steelc_geteuid;
    getgid => steelc_getgid;
    getegid => steelc_getegid;
    getppid => steelc_getppid;
    setuid => steelc_setuid;
    setgid => steelc_setgid;
    seteuid => steelc_seteuid;
    setegid => steelc_setegid;
    sysconf => steelc_sysconf;
    tcgetattr => steelc_tcgetattr;
    tcsetattr => steelc_tcsetattr;
    gettimeofday => steelc_gettimeofday;
    settimeofday => steelc_settimeofday;
    opendir => steelc_opendir;
    fdopendir => steelc_fdopendir;
    readdir => steelc_readdir;
    readdir64 => steelc_readdir;
    closedir => steelc_closedir;
    dirfd => steelc_dirfd;
    rewinddir => steelc_rewinddir;
    time => steelc_time;
    gmtime => steelc_gmtime;
    gmtime_r => steelc_gmtime_r;
    localtime => steelc_localtime;
    localtime_r => steelc_localtime_r;
    mktime => steelc_mktime;
    timegm => steelc_timegm;
    strftime => steelc_strftime;
    clock => steelc_clock;
    clock_gettime => steelc_clock_gettime;
    nanosleep => steelc_nanosleep;
    tzset => steelc_tzset;
    getopt => steelc_getopt;
    getpwnam => steelc_getpwnam;
    getpwuid => steelc_getpwuid;
    glob => steelc_glob;
    glob64 => steelc_glob;
    globfree => steelc_globfree;
    globfree64 => steelc_globfree;
    fnmatch => steelc_fnmatch;
    dprintf => steelc_dprintf;
    vdprintf => steelc_vdprintf;
    asprintf => steelc_asprintf;
    vasprintf => steelc_vasprintf;
    fputs_unlocked => steelc_fputs_unlocked;
    getc_unlocked => steelc_getc_unlocked;
    fgetc_unlocked => steelc_getc_unlocked;
    putc_unlocked => steelc_putc_unlocked;
    fputc_unlocked => steelc_putc_unlocked;
    putchar_unlocked => steelc_putchar_unlocked;
    ferror_unlocked => steelc_ferror_unlocked;
    fileno_unlocked => steelc_fileno_unlocked;
    feof_unlocked => steelc_feof_unlocked;
    strcmp => steelc_strcmp;
    strcpy => steelc_strcpy;
    strerror => steelc_strerror;
    abort => steelc_abort;
    tmpfile => steelc_tmpfile;
    mempcpy => steelc_mempcpy;
    strncmp => steelc_strncmp;
    strcasecmp => steelc_strcasecmp;
    strncasecmp => steelc_strncasecmp;
    strchr => steelc_strchr;
    strchrnul => steelc_strchrnul;
    strrchr => steelc_strrchr;
    memrchr => steelc_memrchr;
    strspn => steelc_strspn;
    strcspn => steelc_strcspn;
    strpbrk => steelc_strpbrk;
    stpcpy => steelc_stpcpy;
    stpncpy => steelc_stpncpy;
    strncpy => steelc_strncpy;
    strcat => steelc_strcat;
    strncat => steelc_strncat;
    strstr => steelc_strstr;
    memmem => steelc_memmem;
    strtok_r => steelc_strtok_r;
    strtok => steelc_strtok;
    explicit_bzero => steelc_explicit_bzero;
    strdup => steelc_strdup;
    strndup => steelc_strndup;
    strerror_r => steelc_strerror_r;
    strsignal => steelc_strsignal;
    bzero => steelc_bzero;
    bcopy => steelc_bcopy;
    index => steelc_index;
    rindex => steelc_rindex;
    swab => steelc_swab;
    isalnum => steelc_isalnum;
    isalpha => steelc_isalpha;
    isblank => steelc_isblank;
    iscntrl => steelc_iscntrl;
    isdigit => steelc_isdigit;
    isgraph => steelc_isgraph;
    islower => steelc_islower;
    isprint => steelc_isprint;
    ispunct => steelc_ispunct;
    isspace => steelc_isspace;
    isupper => steelc_isupper;
    isxdigit => steelc_isxdigit;
    tolower => steelc_tolower;
    toupper => steelc_toupper;
    wcslen => steelc_wcslen;
    wcscmp => steelc_wcscmp;
    wcsncmp => steelc_wcsncmp;
    wcschr => steelc_wcschr;
    wcsrchr => steelc_wcsrchr;
    wcscpy => steelc_wcscpy;
    wmemchr => steelc_wmemchr;
    wmemcmp => steelc_wmemcmp;
    wmemcpy => steelc_wmemcpy;
    wmemmove => steelc_wmemmove;
    wmemset => steelc_wmemset;
    mbrtowc => steelc_mbrtowc;
    wcrtomb => steelc_wcrtomb;
    mbrlen => steelc_mbrlen;
    mbsinit => steelc_mbsinit;
    mbtowc => steelc_mbtowc;
    wctomb => steelc_wctomb;
    mblen => steelc_mblen;
    mbsrtowcs => steelc_mbsrtowcs;
    mbstowcs => steelc_mbstowcs;
    wcsrtombs => steelc_wcsrtombs;
    wcstombs => steelc_wcstombs;
    mbrtoc16 => steelc_mbrtoc16;
    c16rtomb => steelc_c16rtomb;
    mbrtoc32 => steelc_mbrtoc32;
    c32rtomb => steelc_c32rtomb;
    setlocale => steelc_setlocale;
    __ctype_get_mb_cur_max => steelc___ctype_get_mb_cur_max;
    wcsnlen => steelc_wcsnlen;
    wcscat => steelc_wcscat;
    wcsncat => steelc_wcsncat;
    wcsncpy => steelc_wcsncpy;
    wcpcpy => steelc_wcpcpy;
    wcpncpy => steelc_wcpncpy;
    wcsspn => steelc_wcsspn;
    wcscspn => steelc_wcscspn;
    wcspbrk => steelc_wcspbrk;
    wcsstr => steelc_wcsstr;
    wcswcs => steelc_wcsstr;
    wcstok => steelc_wcstok;
    wcsdup => steelc_wcsdup;
    wcscasecmp => steelc_wcscasecmp;
    wcsncasecmp => steelc_wcsncasecmp;
    wcstod => steelc_wcstod;
    wcstof => steelc_wcstof;
    wcstol => steelc_wcstol;
    wcstoll => steelc_wcstoll;
    wcstoul => steelc_wcstoul;
    wcstoull => steelc_wcstoull;
    wcstoimax => steelc_wcstoll;
    wcstoumax => steelc_wcstoull;
    iswalnum => steelc_iswalnum;
    iswalpha => steelc_iswalpha;
    iswblank => steelc_iswblank;
    iswcntrl => steelc_iswcntrl;
    iswdigit => steelc_iswdigit;
    iswgraph => steelc_iswgraph;
    iswlower => steelc_iswlower;
    iswprint => steelc_iswprint;
    iswpunct => steelc_iswpunct;
    iswspace => steelc_iswspace;
    iswupper => steelc_iswupper;
    iswxdigit => steelc_iswxdigit;
    iswctype => steelc_iswctype;
    wctype => steelc_wctype;
    wctrans => steelc_wctrans;
    towlower => steelc_towlower;
    towupper => steelc_towupper;
    towctrans => steelc_towctrans;
    wcwidth => steelc_wcwidth;
    wcswidth => steelc_wcswidth;
    getenv => steelc_getenv;
    setenv => steelc_setenv;
    putenv => steelc_putenv;
    unsetenv => steelc_unsetenv;
    qsort => steelc_qsort;
    qsort_r => steelc_qsort_r;
    bsearch => steelc_bsearch;
    rand => steelc_rand;
    srand => steelc_srand;
    rand_r => steelc_rand_r;
    strlcpy => steelc_strlcpy;
    strlcat => steelc_strlcat;
    random => steelc_random;
    srandom => steelc_srandom;
    initstate => steelc_initstate;
    setstate => steelc_setstate;
    posix_memalign => steelc_posix_memalign;
    printf => steelc_printf;
    pthread_atfork => steelc_pthread_atfork;
    pthread_attr_destroy => steelc_pthread_attr_destroy;
    pthread_attr_getdetachstate => steelc_pthread_attr_getdetachstate;
    pthread_attr_getguardsize => steelc_pthread_attr_getguardsize;
    pthread_attr_getstacksize => steelc_pthread_attr_getstacksize;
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
    pthread_mutexattr_gettype => steelc_pthread_mutexattr_gettype;
    pthread_mutexattr_init => steelc_pthread_mutexattr_init;
    pthread_mutexattr_setprotocol => steelc_pthread_mutexattr_setprotocol;
    pthread_mutexattr_setpshared => steelc_pthread_mutexattr_setpshared;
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
    sem_destroy => steelc_sem_destroy;
    sem_getvalue => steelc_sem_getvalue;
    sem_init => steelc_sem_init;
    sem_post => steelc_sem_post;
    sem_timedwait => steelc_sem_timedwait;
    sem_trywait => steelc_sem_trywait;
    sem_wait => steelc_sem_wait;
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
    getaddrinfo => steelc_getaddrinfo;
    freeaddrinfo => steelc_freeaddrinfo;
    getnameinfo => steelc_getnameinfo;
    gai_strerror => steelc_gai_strerror;
    __h_errno_location => steelc___h_errno_location;
    herror => steelc_herror;
    hstrerror => steelc_hstrerror;
    gethostbyname => steelc_gethostbyname;
    gethostbyname2 => steelc_gethostbyname2;
    gethostbyname_r => steelc_gethostbyname_r;
    gethostbyname2_r => steelc_gethostbyname2_r;
    gethostbyaddr => steelc_gethostbyaddr;
    gethostbyaddr_r => steelc_gethostbyaddr_r;
    getservbyname => steelc_getservbyname;
    getservbyname_r => steelc_getservbyname_r;
    getservbyport => steelc_getservbyport;
    getservbyport_r => steelc_getservbyport_r;
    res_init => steelc_res_init;
    res_query => steelc_res_query;
    res_search => steelc_res_query;
    __res_query => steelc_res_query;
    __res_search => steelc_res_query;
    res_mkquery => steelc_res_mkquery;
    __res_mkquery => steelc_res_mkquery;
    res_send => steelc_res_send;
    __res_send => steelc_res_send;
    dn_expand => steelc_dn_expand;
    __dn_expand => steelc_dn_expand;
    getifaddrs => steelc_getifaddrs;
    freeifaddrs => steelc_freeifaddrs;
    if_nametoindex => steelc_if_nametoindex;
    if_indextoname => steelc_if_indextoname;
    if_nameindex => steelc_if_nameindex;
    if_freenameindex => steelc_if_freenameindex;
    _pthread_cleanup_push => _steelc_pthread_cleanup_push;
    _pthread_cleanup_pop => _steelc_pthread_cleanup_pop;
}

// fd/fs/event breadth (cabi/src/{fd,fs,event}.rs). pread64-style LFS
// names are not aliased: musl 1.2.5 dropped the *64 dynsym aliases.
alias! {
    pread => steelc_pread;
    pwrite => steelc_pwrite;
    readv => steelc_readv;
    writev => steelc_writev;
    preadv => steelc_preadv;
    pwritev => steelc_pwritev;
    preadv2 => steelc_preadv2;
    pwritev2 => steelc_pwritev2;
    dup => steelc_dup;
    dup3 => steelc_dup3;
    copy_file_range => steelc_copy_file_range;
    sendfile => steelc_sendfile;
    splice => steelc_splice;
    tee => steelc_tee;
    vmsplice => steelc_vmsplice;
    posix_fadvise => steelc_posix_fadvise;
    posix_fallocate => steelc_posix_fallocate;
    fallocate => steelc_fallocate;
    ftruncate => steelc_ftruncate;
    truncate => steelc_truncate;
    sync => steelc_sync;
    fsync => steelc_fsync;
    fdatasync => steelc_fdatasync;
    syncfs => steelc_syncfs;
    flock => steelc_flock;
    lockf => steelc_lockf;
    access => steelc_access;
    faccessat => steelc_faccessat;
    mkdir => steelc_mkdir;
    mkdirat => steelc_mkdirat;
    rmdir => steelc_rmdir;
    unlinkat => steelc_unlinkat;
    link => steelc_link;
    linkat => steelc_linkat;
    symlink => steelc_symlink;
    symlinkat => steelc_symlinkat;
    readlink => steelc_readlink;
    readlinkat => steelc_readlinkat;
    chmod => steelc_chmod;
    fchmod => steelc_fchmod;
    fchmodat => steelc_fchmodat;
    chown => steelc_chown;
    lchown => steelc_lchown;
    fchown => steelc_fchown;
    fchownat => steelc_fchownat;
    utimensat => steelc_utimensat;
    futimens => steelc_futimens;
    futimesat => steelc_futimesat;
    utimes => steelc_utimes;
    lutimes => steelc_lutimes;
    utime => steelc_utime;
    mknod => steelc_mknod;
    mknodat => steelc_mknodat;
    realpath => steelc_realpath;
    mkostemp => steelc_mkostemp;
    mkostemps => steelc_mkostemps;
    mkstemps => steelc_mkstemps;
    mkdtemp => steelc_mkdtemp;
    statfs => steelc_statfs;
    fstatfs => steelc_fstatfs;
    statvfs => steelc_statvfs;
    fstatvfs => steelc_fstatvfs;
    epoll_create => steelc_epoll_create;
    epoll_create1 => steelc_epoll_create1;
    epoll_ctl => steelc_epoll_ctl;
    epoll_wait => steelc_epoll_wait;
    epoll_pwait => steelc_epoll_pwait;
    eventfd => steelc_eventfd;
    eventfd_read => steelc_eventfd_read;
    eventfd_write => steelc_eventfd_write;
    timerfd_create => steelc_timerfd_create;
    timerfd_settime => steelc_timerfd_settime;
    timerfd_gettime => steelc_timerfd_gettime;
    signalfd => steelc_signalfd;
    inotify_init => steelc_inotify_init;
    inotify_init1 => steelc_inotify_init1;
    inotify_add_watch => steelc_inotify_add_watch;
    inotify_rm_watch => steelc_inotify_rm_watch;
    select => steelc_select;
    pselect => steelc_pselect;
    ppoll => steelc_ppoll;
}

// libm (steelc-math): the full double+float phase-1 surface.
alias! {
    acos => steelc_acos;
    acosf => steelc_acosf;
    acosh => steelc_acosh;
    acoshf => steelc_acoshf;
    asin => steelc_asin;
    asinf => steelc_asinf;
    asinh => steelc_asinh;
    asinhf => steelc_asinhf;
    atan => steelc_atan;
    atan2 => steelc_atan2;
    atan2f => steelc_atan2f;
    atanf => steelc_atanf;
    atanh => steelc_atanh;
    atanhf => steelc_atanhf;
    cbrt => steelc_cbrt;
    cbrtf => steelc_cbrtf;
    ceil => steelc_ceil;
    ceilf => steelc_ceilf;
    copysign => steelc_copysign;
    copysignf => steelc_copysignf;
    cos => steelc_cos;
    cosf => steelc_cosf;
    cosh => steelc_cosh;
    coshf => steelc_coshf;
    drem => steelc_drem;
    dremf => steelc_dremf;
    exp => steelc_exp;
    exp2 => steelc_exp2;
    exp2f => steelc_exp2f;
    expf => steelc_expf;
    expm1 => steelc_expm1;
    expm1f => steelc_expm1f;
    fabs => steelc_fabs;
    fabsf => steelc_fabsf;
    fdim => steelc_fdim;
    fdimf => steelc_fdimf;
    floor => steelc_floor;
    floorf => steelc_floorf;
    fmax => steelc_fmax;
    fmaxf => steelc_fmaxf;
    fmin => steelc_fmin;
    fminf => steelc_fminf;
    fmod => steelc_fmod;
    fmodf => steelc_fmodf;
    frexp => steelc_frexp;
    frexpf => steelc_frexpf;
    hypot => steelc_hypot;
    hypotf => steelc_hypotf;
    ilogb => steelc_ilogb;
    ilogbf => steelc_ilogbf;
    ldexp => steelc_ldexp;
    ldexpf => steelc_ldexpf;
    log => steelc_log;
    log10 => steelc_log10;
    log10f => steelc_log10f;
    log1p => steelc_log1p;
    log1pf => steelc_log1pf;
    log2 => steelc_log2;
    log2f => steelc_log2f;
    logb => steelc_logb;
    logbf => steelc_logbf;
    logf => steelc_logf;
    modf => steelc_modf;
    modff => steelc_modff;
    nearbyint => steelc_nearbyint;
    nearbyintf => steelc_nearbyintf;
    nextafter => steelc_nextafter;
    nextafterf => steelc_nextafterf;
    pow => steelc_pow;
    powf => steelc_powf;
    remainder => steelc_remainder;
    remainderf => steelc_remainderf;
    remquo => steelc_remquo;
    remquof => steelc_remquof;
    rint => steelc_rint;
    rintf => steelc_rintf;
    round => steelc_round;
    roundf => steelc_roundf;
    scalbln => steelc_scalbln;
    scalblnf => steelc_scalblnf;
    scalbn => steelc_scalbn;
    scalbnf => steelc_scalbnf;
    sin => steelc_sin;
    sincos => steelc_sincos;
    sincosf => steelc_sincosf;
    sinf => steelc_sinf;
    sinh => steelc_sinh;
    sinhf => steelc_sinhf;
    sqrt => steelc_sqrt;
    sqrtf => steelc_sqrtf;
    tan => steelc_tan;
    tanf => steelc_tanf;
    tanh => steelc_tanh;
    tanhf => steelc_tanhf;
    trunc => steelc_trunc;
    truncf => steelc_truncf;
    __fpclassify => steelc_fpclassify;
    __fpclassifyf => steelc_fpclassifyf;
    __signbit => steelc_signbit;
    __signbitf => steelc_signbitf;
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

/// The C `environ` variable: the real exported data symbol. Pointed at
/// the kernel envp from the init array, before main.
#[no_mangle]
pub static mut environ: *mut *mut core::ffi::c_char = core::ptr::null_mut();

// musl also exports __environ (alias of environ).
core::arch::global_asm!(".globl __environ", ".set __environ, environ");

pub(crate) fn environ_cell() -> *mut *mut *mut core::ffi::c_char {
    &raw mut environ
}

unsafe extern "C" fn env_setup() {
    // SAFETY: boot published envp before running the init array; the
    // kernel array is NULL-terminated and lives for the process.
    unsafe { environ = steelc_rt::boot::startup_envp() as *mut *mut core::ffi::c_char };
}

/// Runs before main (rt boot step 7).
#[used]
#[link_section = ".init_array"]
static ENV_SETUP: unsafe extern "C" fn() = env_setup;
