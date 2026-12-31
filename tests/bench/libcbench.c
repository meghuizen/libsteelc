/* Cross-libc micro-benchmark: the same C source is statically linked
 * against each libc under test (steelc, glibc, musl, relibc, ...) and
 * prints one CSV line per measurement: impl,bench,size,ns_per_op.
 *
 * Build rules that keep the comparison honest:
 *   - compile with -O2 -fno-builtin (calls really reach the libc)
 *   - link -static (no PLT dispatch differences)
 *   - identical source and flags for every implementation; only the
 *     libc differs. IMPL is passed on the command line (argv[1]).
 *
 * Measurement: for each benchmark, 3 timed rounds over a fixed
 * iteration count sized to amortize clock_gettime; the minimum
 * round (least-noise estimator) is reported as ns/op.
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <time.h>
#include <ctype.h>
#include <wchar.h>
#include <arpa/inet.h>
#include <fnmatch.h>
#include <regex.h>
#include <math.h>
#include <pthread.h>

static int cmp_int(const void *a, const void *b) {
    int x = *(const int *)a;
    int y = *(const int *)b;
    return (x > y) - (x < y);
}

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ull + (uint64_t)ts.tv_nsec;
}

/* Keep results alive without letting the optimizer see through them. */
#define SINK(x) __asm__ volatile("" : : "r"(x) : "memory")

static const char *impl = "unknown";

static void report(const char *name, size_t size, uint64_t total_ns, uint64_t iters) {
    /* Integer centi-ns to avoid float formatting differences per libc. */
    uint64_t centi = total_ns * 100 / iters;
    printf("%s,%s,%zu,%llu.%02llu\n", impl, name, size,
           (unsigned long long)(centi / 100), (unsigned long long)(centi % 100));
}

#define ROUNDS 3

#define BENCH(name, size, iters, setup, op)                      \
    do {                                                          \
        setup;                                                    \
        uint64_t best = (uint64_t)-1;                             \
        for (int r = 0; r < ROUNDS; r++) {                        \
            uint64_t t0 = now_ns();                               \
            for (uint64_t i = 0; i < (iters); i++) {              \
                op;                                               \
            }                                                     \
            uint64_t dt = now_ns() - t0;                          \
            if (dt < best)                                        \
                best = dt;                                        \
        }                                                         \
        report(name, size, best, iters);                          \
    } while (0)

static unsigned char src_buf[1 << 17];
static unsigned char dst_buf[1 << 17];
static char str_buf[1 << 13];

int main(int argc, char **argv) {
    if (argc > 1)
        impl = argv[1];
    for (size_t i = 0; i < sizeof(src_buf); i++)
        src_buf[i] = (unsigned char)(i * 131 + 7);

    /* memcpy */
    BENCH("memcpy", 64, 20000000ull, , {
        memcpy(dst_buf, src_buf, 64);
        SINK(dst_buf);
    });
    BENCH("memcpy", 4096, 2000000ull, , {
        memcpy(dst_buf, src_buf, 4096);
        SINK(dst_buf);
    });
    BENCH("memcpy", 65536, 200000ull, , {
        memcpy(dst_buf, src_buf, 65536);
        SINK(dst_buf);
    });

    /* memset */
    BENCH("memset", 4096, 2000000ull, , {
        memset(dst_buf, 0x5a, 4096);
        SINK(dst_buf);
    });

    /* memmove, overlapping forward by one cache line */
    BENCH("memmove", 4096, 2000000ull, , {
        memmove(src_buf + 64, src_buf, 4096);
        SINK(src_buf);
    });

    /* strlen */
    BENCH("strlen", 8, 20000000ull,
          { memset(str_buf, 'a', 8); str_buf[8] = 0; },
          { size_t n = strlen(str_buf); SINK(n); });
    BENCH("strlen", 4096, 2000000ull,
          { memset(str_buf, 'a', 4096); str_buf[4096] = 0; },
          { size_t n = strlen(str_buf); SINK(n); });

    /* strcmp, equal 64-byte strings (worst case for early-out) */
    static char sa[80], sb[80];
    BENCH("strcmp", 64, 20000000ull,
          { memset(sa, 'q', 64); memset(sb, 'q', 64); sa[64] = sb[64] = 0; },
          { int c = strcmp(sa, sb); SINK(c); });

    /* strchr: hit at the end of 4 KiB */
    BENCH("strchr", 4096, 2000000ull,
          { memset(str_buf, 'a', 4096); str_buf[4095] = 'z'; str_buf[4096] = 0; },
          { char *p = strchr(str_buf, 'z'); SINK(p); });

    /* strstr: 16-byte needle at the end of 4 KiB */
    BENCH("strstr", 4096, 200000ull,
          {
              memset(str_buf, 'a', 4096);
              memcpy(str_buf + 4096 - 16, "needleneedleneeX", 16);
              str_buf[4096] = 0;
          },
          { char *p = strstr(str_buf, "needleneedleneeX"); SINK(p); });

    /* malloc/free pairs */
    BENCH("malloc_free", 64, 5000000ull, , {
        void *p = malloc(64);
        SINK(p);
        free(p);
    });
    BENCH("malloc_free", 4096, 2000000ull, , {
        void *p = malloc(4096);
        SINK(p);
        free(p);
    });

    /* snprintf: int formatting */
    static char out[64];
    BENCH("snprintf_d", 0, 2000000ull, , {
        int n = snprintf(out, sizeof(out), "%d:%d", (int)12345678, (int)-42);
        SINK(n);
    });

    /* strtol */
    BENCH("strtol", 0, 5000000ull, , {
        long v = strtol("123456789", 0, 10);
        SINK(v);
    });

    /* ---- string breadth ---- */
    BENCH("memcmp", 4096, 2000000ull,
          { memcpy(dst_buf, src_buf, 4096); },
          { int c = memcmp(dst_buf, src_buf, 4096); SINK(c); });
    BENCH("memchr", 4096, 2000000ull, ,
          { void *p = memchr(src_buf, 0xff, 4096); SINK(p); });
    BENCH("strncmp", 64, 20000000ull,
          { memset(sa, 'q', 64); memset(sb, 'q', 64); sa[64] = sb[64] = 0; },
          { int c = strncmp(sa, sb, 64); SINK(c); });
    BENCH("strcpy", 4096, 2000000ull,
          { memset(str_buf, 'a', 4095); str_buf[4095] = 0; },
          { char *p = strcpy((char *)dst_buf, str_buf); SINK(p); });
    BENCH("strncpy", 64, 10000000ull,
          { memset(str_buf, 'a', 63); str_buf[63] = 0; },
          { char *p = strncpy((char *)dst_buf, str_buf, 64); SINK(p); });
    BENCH("strcat", 64, 2000000ull,
          { memset(str_buf, 'a', 63); str_buf[63] = 0; },
          { dst_buf[0] = 0; char *p = strcat((char *)dst_buf, str_buf); SINK(p); });
    BENCH("strrchr", 4096, 2000000ull,
          { memset(str_buf, 'a', 4096); str_buf[1] = 'z'; str_buf[4096] = 0; },
          { char *p = strrchr(str_buf, 'z'); SINK(p); });
    BENCH("strspn", 256, 5000000ull,
          { memset(str_buf, 'a', 255); str_buf[255] = 0; },
          { size_t n = strspn(str_buf, "abcdefgh"); SINK(n); });
    BENCH("strcspn", 4096, 2000000ull,
          { memset(str_buf, 'a', 4096); str_buf[4095] = '!'; str_buf[4096] = 0; },
          { size_t n = strcspn(str_buf, "!?"); SINK(n); });
    BENCH("strpbrk", 4096, 2000000ull, ,
          { char *p = strpbrk(str_buf, "!?"); SINK(p); });
    BENCH("strdup_free", 64, 5000000ull,
          { memset(str_buf, 'a', 63); str_buf[63] = 0; },
          { char *p = strdup(str_buf); SINK(p); free(p); });

    /* ---- ctype / case loop over 4 KiB ---- */
    BENCH("tolower_loop", 4096, 200000ull,
          { for (int i = 0; i < 4096; i++) str_buf[i] = 'A' + (i % 26); },
          {
              int acc = 0;
              for (int i = 0; i < 4096; i++) acc += tolower((unsigned char)str_buf[i]);
              SINK(acc);
          });

    /* ---- wchar ---- */
    {
        static wchar_t wsrc[4100], wdst[4100];
        for (int i = 0; i < 4096; i++) wsrc[i] = L'a';
        wsrc[4096] = 0;
        BENCH("wcslen", 4096, 2000000ull, , { size_t n = wcslen(wsrc); SINK(n); });
        BENCH("wmemcpy", 4096, 1000000ull, , { wchar_t *p = wmemcpy(wdst, wsrc, 4096); SINK(p); });
        wsrc[4090] = L'z';
        BENCH("wcschr", 4096, 1000000ull, , { wchar_t *p = wcschr(wsrc, L'z'); SINK(p); });
    }

    /* ---- multibyte ---- */
    BENCH("mbstowcs", 64, 2000000ull,
          { strcpy(str_buf, "caf\xc3\xa9 d\xc3\xa9j\xc3\xa0 vu, na\xc3\xafve r\xc3\xa9sum\xc3\xa9"); },
          {
              wchar_t wtmp[64];
              size_t n = mbstowcs(wtmp, str_buf, 64);
              SINK(n);
          });

    /* ---- stdlib ---- */
    BENCH("strtod", 0, 2000000ull, , {
        double v = strtod("3.14159265358979e-2", 0);
        SINK(v);
    });
    BENCH("atoi", 0, 10000000ull, , { int v = atoi("1234567"); SINK(v); });
    {
        static int qarr[1024];
        BENCH("qsort_1k", 1024, 20000ull, ,
              {
                  for (int i = 0; i < 1024; i++) qarr[i] = (i * 2654435761u) & 0xffff;
                  qsort(qarr, 1024, sizeof(int), cmp_int);
                  SINK(qarr);
              });
        BENCH("bsearch", 1024, 5000000ull,
              { for (int i = 0; i < 1024; i++) qarr[i] = i * 3; },
              {
                  int key = 1500;
                  void *p = bsearch(&key, qarr, 1024, sizeof(int), cmp_int);
                  SINK(p);
              });
    }

    /* ---- snprintf breadth ---- */
    BENCH("snprintf_s", 0, 2000000ull, , {
        int n = snprintf(out, sizeof(out), "%s/%s", "path", "file");
        SINK(n);
    });
    BENCH("snprintf_f", 0, 1000000ull, , {
        int n = snprintf(out, sizeof(out), "%.6f", 3.14159265358979);
        SINK(n);
    });
    BENCH("snprintf_x", 0, 2000000ull, , {
        int n = snprintf(out, sizeof(out), "%08x", 0xdeadbeefu);
        SINK(n);
    });
    BENCH("sscanf_d", 0, 1000000ull, , {
        int a = 0;
        int b = 0;
        int n = sscanf("123 456", "%d %d", &a, &b);
        SINK(n + a + b);
    });

    /* ---- time ---- */
    {
        time_t t = 1767139200; /* 2025-12-31 */
        struct tm tmv;
        BENCH("gmtime_r", 0, 2000000ull, , { gmtime_r(&t, &tmv); SINK(&tmv); });
        gmtime_r(&t, &tmv);
        BENCH("mktime", 0, 1000000ull, , { time_t r = mktime(&tmv); SINK(r); });
        BENCH("strftime", 0, 500000ull, , {
            size_t n = strftime((char *)dst_buf, 64, "%Y-%m-%dT%H:%M:%S", &tmv);
            SINK(n);
        });
    }

    /* ---- inet ---- */
    {
        unsigned char a4[4], a6[16];
        char txt[64];
        BENCH("inet_pton4", 0, 5000000ull, , {
            int r = inet_pton(2, "192.168.100.200", a4);
            SINK(r);
        });
        BENCH("inet_pton6", 0, 2000000ull, , {
            int r = inet_pton(10, "2001:db8::dead:beef", a6);
            SINK(r);
        });
        inet_pton(10, "2001:db8::dead:beef", a6);
        BENCH("inet_ntop6", 0, 2000000ull, , {
            const char *p = inet_ntop(10, a6, txt, sizeof(txt));
            SINK(p);
        });
    }

    /* ---- fnmatch + regex ---- */
    BENCH("fnmatch", 0, 2000000ull, , {
        int r = fnmatch("*.tar.gz", "backup-2026-12-31.tar.gz", 0);
        SINK(r);
    });
    {
        regex_t re;
        regcomp(&re, "^[a-z]+-[0-9]+$", REG_EXTENDED | REG_NOSUB);
        BENCH("regexec", 0, 500000ull, , {
            int r = regexec(&re, "release-20261231", 0, 0, 0);
            SINK(r);
        });
        regfree(&re);
        BENCH("regcomp_free", 0, 100000ull, , {
            regex_t r2;
            regcomp(&r2, "^[a-z]+-[0-9]+$", REG_EXTENDED | REG_NOSUB);
            regfree(&r2);
            SINK(&r2);
        });
    }

    /* ---- math (linked from libc.a or -lm) ---- */
    {
        volatile double x = 0.7391;
        BENCH("sin", 0, 5000000ull, , { double v = sin(x); SINK(v); });
        BENCH("exp", 0, 5000000ull, , { double v = exp(x); SINK(v); });
        BENCH("log", 0, 5000000ull, , { double v = log(x + 1.0); SINK(v); });
        BENCH("pow", 0, 2000000ull, , { double v = pow(x + 1.0, 3.7); SINK(v); });
        BENCH("sqrt", 0, 10000000ull, , { double v = sqrt(x); SINK(v); });
    }

    /* ---- pthread: uncontended mutex lock/unlock ---- */
    {
        static pthread_mutex_t mu = PTHREAD_MUTEX_INITIALIZER;
        BENCH("mutex_lockunlock", 0, 10000000ull, , {
            pthread_mutex_lock(&mu);
            pthread_mutex_unlock(&mu);
        });
    }

    /* ---- getenv ---- */
    BENCH("getenv", 0, 5000000ull, , { char *p = getenv("PATH"); SINK(p); });

    /* ---- whole-process footer: CPU time and peak RSS ----
     * CPU via CLOCK_PROCESS_CPUTIME_ID (portable across all libcs here);
     * RSS via /proc/self/status VmHWM (peak), read with plain open/read
     * so no libc-specific API is needed. Reported as pseudo-benchmarks:
     * cpu_total in ms, peak_rss in KiB. */
    {
        struct timespec c;
        clock_gettime(CLOCK_PROCESS_CPUTIME_ID, &c);
        uint64_t cpu_ms = (uint64_t)c.tv_sec * 1000u + (uint64_t)c.tv_nsec / 1000000u;
        printf("%s,cpu_total_ms,0,%llu.00\n", impl, (unsigned long long)cpu_ms);

        FILE *f = fopen("/proc/self/status", "r");
        if (f) {
            char line[128];
            while (fgets(line, sizeof(line), f)) {
                unsigned long kb;
                if (sscanf(line, "VmHWM: %lu", &kb) == 1) {
                    printf("%s,peak_rss_kb,0,%lu.00\n", impl, kb);
                    break;
                }
            }
            fclose(f);
        }
    }
#ifdef STEELC_BENCH_ARC4
    /* arc4random: self-declared prototypes (header exposure differs per
     * libc/feature-test macro; the symbols are the ABI under test).
     * xtask defines STEELC_BENCH_ARC4 only for libcs that export them
     * (steelc, glibc 2.36+); relibc lacks arc4random entirely. */
    {
        extern unsigned int arc4random(void);
        extern void arc4random_buf(void *, size_t);
        static unsigned char rnd_buf[256];
        BENCH("arc4random", 4, 20000000ull, , {
            unsigned int r = arc4random();
            SINK(r);
        });
        BENCH("arc4random_buf", 256, 2000000ull, , {
            arc4random_buf(rnd_buf, sizeof(rnd_buf));
            SINK(rnd_buf);
        });
    }
#endif

    return 0;
}
