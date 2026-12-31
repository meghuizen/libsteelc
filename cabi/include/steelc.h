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
int steelc_pthread_mutex_init(steelc_pthread_mutex_t *m, const void *attr);
int steelc_pthread_mutex_lock(steelc_pthread_mutex_t *m);
int steelc_pthread_mutex_trylock(steelc_pthread_mutex_t *m);
int steelc_pthread_mutex_unlock(steelc_pthread_mutex_t *m);
int steelc_pthread_mutex_destroy(steelc_pthread_mutex_t *m);
int steelc_pthread_cond_init(steelc_pthread_cond_t *c, const void *attr);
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
