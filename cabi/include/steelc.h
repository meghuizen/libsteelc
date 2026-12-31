/* libsteelc C API — interim steelc_-prefixed surface (phase 1 drops the
 * prefix when the dist sysroot takes charge as libc). Generated artifacts
 * copy this header; the source of truth for the symbol set is
 * abi/src/symbols.rs. MIT licensed. */
#ifndef STEELC_H
#define STEELC_H

#include <stddef.h>

#ifdef __cplusplus
extern "C" {
#endif

/* malloc family (steelc-alloc: hardened by default, see SECURITY.md) */
void *steelc_malloc(size_t size);
void steelc_free(void *p);
void *steelc_calloc(size_t n, size_t size);
void *steelc_realloc(void *p, size_t size);
void *steelc_reallocarray(void *p, size_t n, size_t size);
void *steelc_aligned_alloc(size_t align, size_t size);
void *steelc_memalign(size_t align, size_t size);
int steelc_posix_memalign(void **out, size_t align, size_t size);
void *steelc_valloc(size_t size);
size_t steelc_malloc_usable_size(void *p);

/* process family (steelc-rt). exit/atexit/fork are fully meaningful in
 * the freestanding (dist, -nostdlib) world; hosted, the host libc owns
 * process start and exit. */
void steelc_exit(int code) __attribute__((noreturn));
int steelc_atexit(void (*f)(void));
long long steelc_fork(void);

/* pthread family (steelc-thread). pthread_t is an opaque pointer-sized
 * id; the _t storage types match musl's sizes. pthread_self/TSD require a
 * steelc-owned thread (any steelc-created thread; the main thread in the
 * freestanding world). */
typedef unsigned long steelc_pthread_t;
typedef struct { unsigned long __op[7]; } steelc_pthread_attr_t;   /* 56 B */
typedef struct { unsigned long __om[5]; } steelc_pthread_mutex_t;  /* 40 B */
typedef struct { unsigned long __oc[6]; } steelc_pthread_cond_t;   /* 48 B */
typedef int steelc_pthread_once_t;
typedef unsigned steelc_pthread_key_t;
typedef unsigned steelc_pthread_mutexattr_t; /* settype value */
typedef unsigned steelc_pthread_condattr_t;  /* setclock value */
typedef struct { unsigned long __or[7]; } steelc_pthread_rwlock_t;   /* 56 B */
typedef struct { unsigned long __ob[4]; } steelc_pthread_barrier_t;  /* 32 B */
typedef int steelc_pthread_spinlock_t;

int steelc_pthread_create(steelc_pthread_t *t, const steelc_pthread_attr_t *attr,
                          void *(*f)(void *), void *arg);
int steelc_pthread_join(steelc_pthread_t t, void **ret);
int steelc_pthread_detach(steelc_pthread_t t);
void steelc_pthread_exit(void *ret) __attribute__((noreturn));
steelc_pthread_t steelc_pthread_self(void);
int steelc_pthread_equal(steelc_pthread_t a, steelc_pthread_t b);
int steelc_pthread_attr_init(steelc_pthread_attr_t *attr);
int steelc_pthread_attr_destroy(steelc_pthread_attr_t *attr);
int steelc_pthread_attr_setstacksize(steelc_pthread_attr_t *attr, size_t size);
int steelc_pthread_attr_setguardsize(steelc_pthread_attr_t *attr, size_t size);
int steelc_pthread_attr_setdetachstate(steelc_pthread_attr_t *attr, int state);
int steelc_pthread_mutex_init(steelc_pthread_mutex_t *m, const steelc_pthread_mutexattr_t *attr);
int steelc_pthread_mutex_lock(steelc_pthread_mutex_t *m);
int steelc_pthread_mutex_trylock(steelc_pthread_mutex_t *m);
int steelc_pthread_mutex_unlock(steelc_pthread_mutex_t *m);
int steelc_pthread_mutex_destroy(steelc_pthread_mutex_t *m);
int steelc_pthread_cond_init(steelc_pthread_cond_t *c, const steelc_pthread_condattr_t *attr);
int steelc_pthread_cond_wait(steelc_pthread_cond_t *c, steelc_pthread_mutex_t *m);
int steelc_pthread_cond_signal(steelc_pthread_cond_t *c);
int steelc_pthread_cond_broadcast(steelc_pthread_cond_t *c);
int steelc_pthread_cond_destroy(steelc_pthread_cond_t *c);
int steelc_pthread_once(steelc_pthread_once_t *ctrl, void (*init)(void));
int steelc_pthread_key_create(steelc_pthread_key_t *key, void (*dtor)(void *));
int steelc_pthread_key_delete(steelc_pthread_key_t key);
void *steelc_pthread_getspecific(steelc_pthread_key_t key);
int steelc_pthread_setspecific(steelc_pthread_key_t key, const void *value);
int steelc_pthread_atfork(void (*prepare)(void), void (*parent)(void), void (*child)(void));


#define STEELC_PTHREAD_MUTEX_NORMAL 0
#define STEELC_PTHREAD_MUTEX_RECURSIVE 1
#define STEELC_PTHREAD_MUTEX_ERRORCHECK 2
#define STEELC_PTHREAD_BARRIER_SERIAL_THREAD (-1)
#define STEELC_PTHREAD_CANCELED ((void *)-1)

struct steelc_timespec { long tv_sec; long tv_nsec; };

int steelc_pthread_mutexattr_init(steelc_pthread_mutexattr_t *attr);
int steelc_pthread_mutexattr_destroy(steelc_pthread_mutexattr_t *attr);
int steelc_pthread_mutexattr_settype(steelc_pthread_mutexattr_t *attr, int type);
int steelc_pthread_mutex_timedlock(steelc_pthread_mutex_t *m, const struct steelc_timespec *abs);
int steelc_pthread_condattr_init(steelc_pthread_condattr_t *attr);
int steelc_pthread_condattr_destroy(steelc_pthread_condattr_t *attr);
int steelc_pthread_condattr_setclock(steelc_pthread_condattr_t *attr, int clock);
int steelc_pthread_cond_timedwait(steelc_pthread_cond_t *c, steelc_pthread_mutex_t *m,
                                  const struct steelc_timespec *abs);
int steelc_pthread_rwlock_init(steelc_pthread_rwlock_t *rw, const void *attr);
int steelc_pthread_rwlock_rdlock(steelc_pthread_rwlock_t *rw);
int steelc_pthread_rwlock_tryrdlock(steelc_pthread_rwlock_t *rw);
int steelc_pthread_rwlock_wrlock(steelc_pthread_rwlock_t *rw);
int steelc_pthread_rwlock_trywrlock(steelc_pthread_rwlock_t *rw);
int steelc_pthread_rwlock_unlock(steelc_pthread_rwlock_t *rw);
int steelc_pthread_rwlock_destroy(steelc_pthread_rwlock_t *rw);
int steelc_pthread_barrier_init(steelc_pthread_barrier_t *b, const void *attr, unsigned count);
int steelc_pthread_barrier_wait(steelc_pthread_barrier_t *b);
int steelc_pthread_barrier_destroy(steelc_pthread_barrier_t *b);
int steelc_pthread_spin_init(steelc_pthread_spinlock_t *s, int pshared);
int steelc_pthread_spin_lock(steelc_pthread_spinlock_t *s);
int steelc_pthread_spin_trylock(steelc_pthread_spinlock_t *s);
int steelc_pthread_spin_unlock(steelc_pthread_spinlock_t *s);
int steelc_pthread_spin_destroy(steelc_pthread_spinlock_t *s);
int steelc_pthread_mutexattr_setrobust(steelc_pthread_mutexattr_t *attr, int robust);
int steelc_pthread_mutexattr_getrobust(const steelc_pthread_mutexattr_t *attr, int *robust);
int steelc_pthread_mutexattr_setprotocol(steelc_pthread_mutexattr_t *attr, int protocol);
int steelc_pthread_mutexattr_getprotocol(const steelc_pthread_mutexattr_t *attr, int *protocol);
int steelc_pthread_mutexattr_getpshared(const steelc_pthread_mutexattr_t *attr, int *pshared);
int steelc_pthread_mutex_consistent(steelc_pthread_mutex_t *m);
int steelc_pthread_rwlock_timedrdlock(steelc_pthread_rwlock_t *rw, const struct steelc_timespec *abs);
int steelc_pthread_rwlock_timedwrlock(steelc_pthread_rwlock_t *rw, const struct steelc_timespec *abs);

#define STEELC_PTHREAD_MUTEX_STALLED 0
#define STEELC_PTHREAD_MUTEX_ROBUST 1
#define STEELC_PTHREAD_PRIO_NONE 0
#define STEELC_PTHREAD_PRIO_INHERIT 1

/* Cleanup handlers: macro pair placing the node on the caller's stack
 * (must nest as a brace pair, like musl/glibc). */
struct _steelc_ptcb { void (*__f)(void *); void *__x; void *__next; };
void _steelc_pthread_cleanup_push(struct _steelc_ptcb *cb, void (*f)(void *), void *arg);
void _steelc_pthread_cleanup_pop(struct _steelc_ptcb *cb, int run);
#define steelc_pthread_cleanup_push(f, arg) \
    do { struct _steelc_ptcb __cb; _steelc_pthread_cleanup_push(&__cb, (f), (arg));
#define steelc_pthread_cleanup_pop(run) \
    _steelc_pthread_cleanup_pop(&__cb, (run)); } while (0);

int steelc_pthread_cancel(steelc_pthread_t t);
int steelc_pthread_setcancelstate(int state, int *old);
void steelc_pthread_testcancel(void);

/* stdio family (steelc-stdio) */

typedef struct steelc_FILE steelc_FILE;
extern steelc_FILE *const steelc_stdin;
extern steelc_FILE *const steelc_stdout;
extern steelc_FILE *const steelc_stderr;

#define STEELC_EOF (-1)
#define STEELC_IOFBF 0
#define STEELC_IOLBF 1
#define STEELC_IONBF 2

unsigned long steelc_fwrite(const void *ptr, unsigned long size, unsigned long nmemb, steelc_FILE *f);
unsigned long steelc_fread(void *ptr, unsigned long size, unsigned long nmemb, steelc_FILE *f);
int steelc_fputs(const char *s, steelc_FILE *f);
int steelc_puts(const char *s);
int steelc_fputc(int c, steelc_FILE *f);
int steelc_putchar(int c);
int steelc_fgetc(steelc_FILE *f);
int steelc_getchar(void);
char *steelc_fgets(char *s, int n, steelc_FILE *f);
int steelc_fflush(steelc_FILE *f); /* NULL flushes all */
int steelc_setvbuf(steelc_FILE *f, char *buf, int mode, unsigned long size);
void steelc_setbuf(steelc_FILE *f, char *buf);
int steelc_fileno(steelc_FILE *f);
int steelc_feof(steelc_FILE *f);
int steelc_ferror(steelc_FILE *f);
void steelc_clearerr(steelc_FILE *f);
steelc_FILE *steelc_fdopen(int fd, const char *mode);
int steelc_fclose(steelc_FILE *f);
void steelc_flockfile(steelc_FILE *f);
int steelc_ftrylockfile(steelc_FILE *f);
void steelc_funlockfile(steelc_FILE *f);
/* steelc extension: async writer; fwrite never blocks on the peer until
 * the ring is full (lossless backpressure, never dropped output). */
int steelc_stdio_async(steelc_FILE *f, unsigned long ring_bytes);

#include <stdarg.h>
/* printf family. %n is rejected by design (see SECURITY.md); %Lf is
 * TODO phase E. Floats are exactly rounded (half-even). */
int steelc_printf(const char *fmt, ...);
int steelc_fprintf(steelc_FILE *f, const char *fmt, ...);
int steelc_sprintf(char *s, const char *fmt, ...);
int steelc_snprintf(char *s, unsigned long n, const char *fmt, ...);
int steelc_vfprintf(steelc_FILE *f, const char *fmt, va_list ap);
int steelc_vsnprintf(char *s, unsigned long n, const char *fmt, va_list ap);
int steelc_scanf(const char *fmt, ...);
int steelc_fscanf(steelc_FILE *f, const char *fmt, ...);
int steelc_sscanf(const char *s, const char *fmt, ...);
int steelc_vfscanf(steelc_FILE *f, const char *fmt, va_list ap);
int steelc_vsscanf(const char *s, const char *fmt, va_list ap);

steelc_FILE *steelc_fopen(const char *path, const char *mode);
int steelc_ungetc(int c, steelc_FILE *f);
int steelc_fseek(steelc_FILE *f, long off, int whence);
long steelc_ftell(steelc_FILE *f);
void steelc_rewind(steelc_FILE *f);
#define STEELC_SEEK_SET 0
#define STEELC_SEEK_CUR 1
#define STEELC_SEEK_END 2

/* errno: per-thread cell (__errno_location contract). The real symbol
 * name ships with the take-charge build. */
int *steelc_errno_location(void);
#define steelc_errno (*steelc_errno_location())

/* stdlib conversions: strtod/strtof are correctly rounded for EVERY
 * input (exact halfway comparisons), hex floats included; strtof rounds
 * once on the float grid. errno/ERANGE is TODO (take-charge phase). */
double steelc_strtod(const char *s, char **endptr);
float steelc_strtof(const char *s, char **endptr);
double steelc_atof(const char *s);
long steelc_strtol(const char *s, char **endptr, int base);
long long steelc_strtoll(const char *s, char **endptr, int base);
unsigned long steelc_strtoul(const char *s, char **endptr, int base);
unsigned long long steelc_strtoull(const char *s, char **endptr, int base);
int steelc_atoi(const char *s);
long steelc_atol(const char *s);
long long steelc_atoll(const char *s);

/* POSIX regex (musl layout). Matching is linear-time (Pike VM) — no
 * ReDoS; back-reference patterns run on a step-budgeted backtracker
 * that returns STEELC_REG_ESPACE instead of hanging (see SECURITY.md). */
typedef long steelc_regoff_t;
typedef struct {
    unsigned long re_nsub;
    void *__opaque, *__padding[4];
    unsigned long __nsub2;
    char __padding2;
} steelc_regex_t;
typedef struct {
    steelc_regoff_t rm_so;
    steelc_regoff_t rm_eo;
} steelc_regmatch_t;

#define STEELC_REG_EXTENDED 1
#define STEELC_REG_ICASE    2
#define STEELC_REG_NEWLINE  4
#define STEELC_REG_NOSUB    8
#define STEELC_REG_NOTBOL   1
#define STEELC_REG_NOTEOL   2
#define STEELC_REG_NOMATCH  1
#define STEELC_REG_ESPACE   12

int steelc_regcomp(steelc_regex_t *preg, const char *pattern, int cflags);
int steelc_regexec(const steelc_regex_t *preg, const char *string,
                   unsigned long nmatch, steelc_regmatch_t *pmatch, int eflags);
unsigned long steelc_regerror(int errcode, const steelc_regex_t *preg,
                              char *buf, unsigned long size);
void steelc_regfree(steelc_regex_t *preg);

/* string family (steelc-simdstr) */
void *steelc_memcpy(void *dst, const void *src, size_t n);
void *steelc_memset(void *dst, int c, size_t n);
int steelc_memcmp(const void *a, const void *b, size_t n);
size_t steelc_strlen(const char *s);
void *steelc_memchr(const void *s, int c, size_t n);

#ifdef __cplusplus
}
#endif

#endif /* STEELC_H */
