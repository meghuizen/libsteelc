/* Host C smoke test for the dist staticlib: every exported function is
 * called once through the real C ABI; exit 0 means pass. Run by
 * `cargo xtask dist` — not a substitute for libc-test (phase 1). */
#include <steelc.h>
#include <stdint.h>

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
    return 0;
}
