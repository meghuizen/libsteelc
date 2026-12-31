/* Take-charge smoke: a freestanding C program against dist's libc.a
 * using the REAL musl symbol names — no host libc anywhere. Our _start
 * runs bring-up and calls main; exit code 42 means every check passed.
 * Declarations are spelled out by hand until the sysroot ships musl's
 * headers (xtask libc-test, phase 1). */

typedef unsigned long size_t;
typedef long ssize_t;

void *malloc(size_t);
void free(void *);
void *memset(void *, int, size_t);
int memcmp(const void *, const void *, size_t);
size_t strlen(const char *);
int printf(const char *, ...);
int snprintf(char *, size_t, const char *, ...);
int puts(const char *);
int fflush(void *);
double strtod(const char *, char **);
long strtol(const char *, char **, int);
int *__errno_location(void);
#define errno (*__errno_location())
#define ERANGE 34

typedef struct {
    size_t re_nsub;
    void *__opaque, *__padding[4];
    size_t __nsub2;
    char __padding2;
} regex_t;
typedef struct { long rm_so, rm_eo; } regmatch_t;
int regcomp(regex_t *, const char *, int);
int regexec(const regex_t *, const char *, size_t, regmatch_t *, int);
void regfree(regex_t *);

typedef unsigned long pthread_t;
int pthread_create(pthread_t *, const void *, void *(*)(void *), void *);
int pthread_join(pthread_t, void **);

static int fail(int code) { return code; }

static void *thread_fn(void *arg) {
    /* errno is thread-local: this write must not leak to main. */
    errno = 7777;
    return (void *)((size_t)arg + 1);
}

int main(void) {
    /* malloc under its real name. */
    unsigned char *p = malloc(64);
    if (!p) return fail(1);
    memset(p, 0xa5, 64);
    if (p[0] != 0xa5 || p[63] != 0xa5) return fail(2);
    free(p);

    /* printf family under real names. */
    char buf[64];
    if (snprintf(buf, sizeof buf, "%d|%.2f|%s", 42, 1.5, "ok") != 10)
        return fail(3);
    if (memcmp(buf, "42|1.50|ok", 11)) return fail(4);
    if (printf("takecharge: %s %d\n", "hello", 42) != 21) return fail(5);
    if (puts("takecharge: puts") < 0) return fail(6);

    /* strto + errno under real names. */
    errno = 0;
    if (strtod("1e999", 0) == 0.0) return fail(7);
    if (errno != ERANGE) return fail(8);
    errno = 0;
    if (strtol("1234xyz", 0, 10) != 1234 || errno != 0) return fail(9);

    /* errno is per-thread (real TCBs everywhere in take-charge). */
    errno = 1111;
    pthread_t t;
    void *ret = 0;
    if (pthread_create(&t, 0, thread_fn, (void *)41)) return fail(10);
    if (pthread_join(t, &ret)) return fail(11);
    if ((size_t)ret != 42) return fail(12);
    if (errno != 1111) return fail(13);

    /* regex under real names. */
    regex_t re;
    regmatch_t m[2];
    if (regcomp(&re, "(a+)b", 1)) return fail(14);
    if (regexec(&re, "xxaaab", 2, m, 0)) return fail(15);
    if (m[0].rm_so != 2 || m[0].rm_eo != 6 || m[1].rm_so != 2 || m[1].rm_eo != 5)
        return fail(16);
    regfree(&re);

    if (strlen("steelc") != 6) return fail(17);
    fflush(0);
    return 42;
}
