/* Host C smoke test for the dist staticlib: every exported function is
 * called once through the real C ABI; exit 0 means pass. Run by
 * `cargo xtask dist` — not a substitute for libc-test (phase 1). */
#include <steelc.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>

static int fail(int code) { return code; }

int main(void) {
    /* malloc family */
    unsigned char *p = steelc_malloc(100);
    if (!p) return fail(1);
    for (int i = 0; i < 100; i++) p[i] = (unsigned char)i;
    if (steelc_malloc_usable_size(p) < 100) return fail(2);
    p = steelc_realloc(p, 5000);
    if (!p || p[99] != 99) return fail(3);
    steelc_free(p);

    unsigned char *z = steelc_calloc(300, 7);
    if (!z) return fail(4);
    for (int i = 0; i < 2100; i++)
        if (z[i]) return fail(5);
    steelc_free(z);

    void *a = steelc_aligned_alloc(256, 1024);
    if (!a || ((uintptr_t)a & 255)) return fail(6);
    steelc_free(a);
    a = steelc_memalign(64, 10);
    if (!a || ((uintptr_t)a & 63)) return fail(7);
    steelc_free(a);
    void *out = 0;
    if (steelc_posix_memalign(&out, 128, 50) || ((uintptr_t)out & 127)) return fail(8);
    steelc_free(out);
    if (steelc_posix_memalign(&out, 3, 50) != 22 /* EINVAL */) return fail(9);
    a = steelc_valloc(100);
    if (!a || ((uintptr_t)a & 4095)) return fail(10);
    steelc_free(a);
    a = steelc_reallocarray(0, 16, 16);
    if (!a) return fail(11);
    steelc_free(a);

    /* string family */
    char buf[64];
    steelc_memset(buf, 'x', sizeof buf);
    if (buf[0] != 'x' || buf[63] != 'x') return fail(12);
    char src[] = "steelc smoke test";
    char dst[sizeof src];
    steelc_memcpy(dst, src, sizeof src);
    if (steelc_memcmp(dst, src, sizeof src)) return fail(13);
    if (steelc_strlen(src) != sizeof src - 1) return fail(14);
    if (steelc_memchr(src, 'k', sizeof src) != src + 10) return fail(15);
    if (steelc_memchr(src, 'q', sizeof src)) return fail(16);

    /* printf family: the host libc is the oracle — identical output for
     * a case table covering ints, strings, floats, padding, %g/%e/%a. */
    {
        char ours[256], host[256];
#define CMP(...) \
        do { \
            int sn = steelc_snprintf(ours, sizeof ours, __VA_ARGS__); \
            int hn = snprintf(host, sizeof host, __VA_ARGS__); \
            if (sn != hn || strcmp(ours, host)) { \
                fprintf(stderr, "printf oracle: fmt %s\n  ours(%d): %s\n  host(%d): %s\n", \
                        #__VA_ARGS__, sn, ours, hn, host); \
                return fail(17); \
            } \
        } while (0)
        CMP("%d|%i|%u", 42, -42, 4294967295u);
        CMP("%5d|%-5d|%05d|%+d|% d", 42, 42, 42, 7, 7);
        CMP("%8.5d|%.0d|", 42, 0);
        CMP("%x|%X|%#x|%#X|%o|%#o", 0xbeef, 0xbeef, 0xbeef, 0xbeef, 8, 8);
        CMP("%ld|%lld|%zu", 123456789L, -9223372036854775807LL - 1, (size_t)77);
        CMP("%hhd|%hd", 300, 70000);
        CMP("%c%c|%s|%10s|%-10s|%.3s|", 'h', 'i', "hello", "hi", "hi", "hello");
        CMP("%*d|%-*d|%.*d", 6, 42, 6, 42, 4, 42);
        CMP("%f|%.0f|%.2f|%.10f", 1.5, 2.5, 3.14159, 0.1);
        CMP("%.20f", 0.1);
        CMP("%f", 1e20);
        CMP("%e|%.3e|%.0e|%E", 0.0, 1234.5678, 9.99, 12345.0);
        CMP("%g|%g|%g|%g|%.3g|%#g", 0.0001, 0.00001, 123456.0, 1234567.0,
            0.0001234567, 100.0);
        CMP("%a|%a|%A|%.1a", 1.0, 1.5, 255.5, 1.03125);
        CMP("%08.2f|%10.2f|%-10.2f|", -1.5, 1.5, 1.5);
        CMP("%f %f %F", 1.0 / 0.0, -1.0 / 0.0, 0.0 / 0.0);
#undef CMP
        /* sscanf round trip */
        int a = 0, b = 0;
        double d = 0;
        char w[16];
        if (steelc_sscanf("42 -17 3.5 word", "%d %d %lf %15s", &a, &b, &d, w) != 4)
            return fail(18);
        if (a != 42 || b != -17 || d != 3.5 || strcmp(w, "word")) return fail(19);
    }
    return 0;
}
