/* Host C smoke test for the dist staticlib: every exported function is
 * called once through the real C ABI; exit 0 means pass. Run by
 * `cargo xtask dist` — not a substitute for libc-test (phase 1). */
#include <steelc.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include <stdlib.h>
#include <regex.h>
#include <errno.h>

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

        /* strtod/strtol: host libc is the oracle, bits and endptr both. */
        static const char *const dcases[] = {
            "3.14159rest", "  +42.5e-3", "2.2250738585072011e-308",
            "9007199254740993", "1.7976931348623159e308", "4.9e-324",
            "0x1.8p+1z", "0xcafe.babep-4", "-inf", "INFINITY", "1e",
            ".5", "junk", "1e999", "-1e-999",
            "123456789012345678901234567890.5e-20",
        };
        for (unsigned k = 0; k < sizeof dcases / sizeof *dcases; k++) {
            char *oe = 0, *he = 0;
            double ov = steelc_strtod(dcases[k], &oe);
            double hv = strtod(dcases[k], &he);
            if (memcmp(&ov, &hv, 8) || (oe - dcases[k]) != (he - dcases[k])) {
                fprintf(stderr, "strtod oracle: %s -> ours %a end+%ld, host %a end+%ld\n",
                        dcases[k], ov, (long)(oe - dcases[k]), hv, (long)(he - dcases[k]));
                return fail(20);
            }
            float of = steelc_strtof(dcases[k], &oe);
            float hf = strtof(dcases[k], &he);
            if (memcmp(&of, &hf, 4) || (oe - dcases[k]) != (he - dcases[k])) {
                fprintf(stderr, "strtof oracle: %s -> ours %a, host %a\n", dcases[k], of, hf);
                return fail(21);
            }
        }
        static const char *const lcases[] = {
            "42rest", "  -42", "0x1F", "0755", "9223372036854775807",
            "9223372036854775808", "-9223372036854775809", "z", "0x",
        };
        for (unsigned k = 0; k < sizeof lcases / sizeof *lcases; k++) {
            char *oe = 0, *he = 0;
            long ov = steelc_strtol(lcases[k], &oe, 0);
            long hv = strtol(lcases[k], &he, 0);
            if (ov != hv || (oe - lcases[k]) != (he - lcases[k])) {
                fprintf(stderr, "strtol oracle: %s -> ours %ld end+%ld, host %ld end+%ld\n",
                        lcases[k], ov, (long)(oe - lcases[k]), hv, (long)(he - lcases[k]));
                return fail(22);
            }
            unsigned long ou = steelc_strtoul(lcases[k], &oe, 10);
            unsigned long hu = strtoul(lcases[k], &he, 10);
            if (ou != hu || oe - lcases[k] != he - lcases[k]) return fail(23);
        }
        if (steelc_atoi("-123x") != -123) return fail(24);
        if (steelc_atof("2.5") != 2.5) return fail(25);

        /* errno wiring: overflow -> ERANGE, bad base -> EINVAL, and a
         * successful call leaves errno alone (C contract). */
        steelc_errno = 0;
        if (steelc_strtol("9223372036854775808", 0, 10) != 9223372036854775807L)
            return fail(30);
        if (steelc_errno != ERANGE) return fail(31);
        steelc_errno = 0;
        (void)steelc_strtol("5", 0, 1);
        if (steelc_errno != EINVAL) return fail(32);
        steelc_errno = 0;
        if (steelc_strtod("1e400", 0) == 0.0) return fail(33);
        if (steelc_errno != ERANGE) return fail(34);
        steelc_errno = 0;
        (void)steelc_strtod("1e-400", 0);
        if (steelc_errno != ERANGE) return fail(35);
        steelc_errno = 0;
        if (steelc_strtol("42", 0, 10) != 42 || steelc_errno != 0) return fail(36);
        if (!steelc_fopen("/nonexistent-steelc-test", "r")) {
            if (steelc_errno != ENOENT) return fail(37);
        } else return fail(38);
    }

    /* regex: host glibc as differential oracle — same match/nomatch and
     * identical rm_so/rm_eo for every requested group. */
    {
        static const struct { const char *pat; const char *in; int cf; } rcases[] = {
            {"abc", "xxabcxx", REG_EXTENDED},
            {"a+", "xaxxaaaa", REG_EXTENDED},
            {"(a+)(b+)", "xxaaabbyy", REG_EXTENDED},
            {"a|ab|abc", "abcd", REG_EXTENDED},
            {"[a-c]+", "zzabcabd", REG_EXTENDED},
            {"[^a-c]+", "abxyza", REG_EXTENDED},
            {"[[:digit:][:space:]]+", "ab1 2c", REG_EXTENDED},
            {"^abc$", "abc", REG_EXTENDED},
            {"a{2,3}", "aaaa", REG_EXTENDED},
            {"(a)|(b)", "b", REG_EXTENDED},
            {"x?y?z?", "z", REG_EXTENDED},
            {"q[0-9]+", "x q1 qq23", REG_EXTENDED},
            {"aBc[d-f]", "xAbCEy", REG_EXTENDED | REG_ICASE},
            {"a.b", "a\nb", REG_EXTENDED | REG_NEWLINE},
            {"^b", "a\nb", REG_EXTENDED | REG_NEWLINE},
            {"\\(ab\\)*c", "ababc", 0},
            {"a\\{2,3\\}", "aaaa", 0},
            {"\\(a*\\)b\\1", "aabaa", 0},
            {"*a", "*a", 0},
            {"", "abc", REG_EXTENDED},
            {"(x)|(y)|z", "qqz", REG_EXTENDED},
        };
        for (unsigned k = 0; k < sizeof rcases / sizeof *rcases; k++) {
            steelc_regex_t ore;
            regex_t hre;
            int oc = steelc_regcomp(&ore, rcases[k].pat, rcases[k].cf);
            int hc = regcomp(&hre, rcases[k].pat, rcases[k].cf);
            if ((oc == 0) != (hc == 0)) {
                fprintf(stderr, "regcomp oracle: %s -> ours %d host %d\n",
                        rcases[k].pat, oc, hc);
                return fail(26);
            }
            if (oc != 0) continue;
            steelc_regmatch_t om[8];
            regmatch_t hm[8];
            for (int q = 0; q < 8; q++) {
                om[q].rm_so = om[q].rm_eo = -2;
                hm[q].rm_so = hm[q].rm_eo = -2;
            }
            int oe = steelc_regexec(&ore, rcases[k].in, 8, om, 0);
            int he = regexec(&hre, rcases[k].in, 8, hm, 0);
            if ((oe == 0) != (he == 0)) {
                fprintf(stderr, "regexec oracle: %s on %s -> ours %d host %d\n",
                        rcases[k].pat, rcases[k].in, oe, he);
                return fail(27);
            }
            if (oe == 0) {
                unsigned ng = ore.re_nsub < 7 ? ore.re_nsub : 7;
                for (unsigned g = 0; g <= ng; g++) {
                    if (om[g].rm_so != hm[g].rm_so || om[g].rm_eo != hm[g].rm_eo) {
                        fprintf(stderr,
                                "regexec group oracle: %s on %s group %u: ours %ld,%ld host %ld,%ld\n",
                                rcases[k].pat, rcases[k].in, g,
                                (long)om[g].rm_so, (long)om[g].rm_eo,
                                (long)hm[g].rm_so, (long)hm[g].rm_eo);
                        return fail(28);
                    }
                }
            }
            steelc_regfree(&ore);
            regfree(&hre);
        }
        char errbuf[64];
        if (steelc_regerror(STEELC_REG_NOMATCH, 0, errbuf, sizeof errbuf) == 0)
            return fail(29);
    }
    return 0;
}
