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

char *strcpy(char *, const char *);
int strcmp(const char *, const char *);
int strncmp(const char *, const char *, unsigned long);
int strcasecmp(const char *, const char *);
char *strstr(const char *, const char *);
char *strchr(const char *, int);
char *strrchr(const char *, int);
unsigned long strspn(const char *, const char *);
unsigned long strcspn(const char *, const char *);
int isdigit(int);
int toupper(int);
int setenv(const char *, const char *, int);
int unsetenv(const char *);
char *getenv(const char *);
void qsort(void *, unsigned long, unsigned long, int (*)(const void *, const void *));
typedef struct { unsigned __a, __b; } mbstate_t;
typedef int wchar_t;
unsigned long mbrtowc(wchar_t *, const char *, unsigned long, mbstate_t *);
void srandom(unsigned);
long random(void);

static int cmp_int(const void *a, const void *b)
{
    return *(const int *)a - *(const int *)b;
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

    /* Breadth surface: string/ctype/env/qsort/mb under real names. */
    char sb[64];
    strcpy(sb, "hello world, hello moon");
    if (strlen(sb) != 23) return fail(50);
    if (strcmp(strstr(sb, "world"), "world, hello moon")) return fail(51);
    if (strstr(sb, "mars")) return fail(52);
    if (strchr(sb, 'w') != sb + 6) return fail(53);
    if (strrchr(sb, 'h') != sb + 13) return fail(54);
    if (strspn("aabbcc", "ab") != 4) return fail(55);
    if (strcspn("aabbcc", "c") != 4) return fail(56);
    if (strncmp("abcde", "abcxx", 3) != 0) return fail(57);
    if (strcasecmp("HeLLo", "hello") != 0) return fail(58);
    if (!isdigit('7') || isdigit('x') || toupper('a') != 'A') return fail(59);

    /* environ arrived from the kernel via the init array. */
    extern char **environ;
    if (!environ) return fail(60);
    if (setenv("STEELC_SMOKE", "42x", 1) != 0) return fail(61);
    char *v = getenv("STEELC_SMOKE");
    if (!v || strcmp(v, "42x")) return fail(62);
    if (unsetenv("STEELC_SMOKE") != 0 || getenv("STEELC_SMOKE")) return fail(63);

    int arr[] = {5, 1, 4, 2, 3};
    qsort(arr, 5, sizeof(int), cmp_int);
    for (int k = 0; k < 5; k++)
        if (arr[k] != k + 1) return fail(64);

    /* Strict UTF-8 through the real mbrtowc (default C.UTF-8). */
    mbstate_t st; memset(&st, 0, sizeof st);
    wchar_t wc;
    if (mbrtowc(&wc, "\xf0\x9f\x98\x80", 4, &st) != 4 || wc != 0x1f600)
        return fail(65);
    memset(&st, 0, sizeof st);
    if (mbrtowc(&wc, "\xc0\xaf", 2, &st) != (size_t)-1) return fail(66);

    srandom(1);
    long r1 = random();
    srandom(1);
    if (random() != r1) return fail(67);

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
