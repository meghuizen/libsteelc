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
