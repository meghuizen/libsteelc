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
