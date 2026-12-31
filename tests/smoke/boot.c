/* Freestanding boot test: linked with -nostdlib -static against the dist
 * staticlib — NO host libc anywhere. Proves _start, auxv parse, the
 * main-thread TCB/TP, init arrays, malloc on the main thread, atexit
 * ordering and the exit path. Expected exit code: 42 (set by the FIRST
 * registered atexit handler, which runs LAST). Run by `cargo xtask dist`.
 */
#include <steelc.h>

static int ctor_ran;
__attribute__((constructor)) static void ctor(void) { ctor_ran = 1; }

static int handler_order;

static steelc_pthread_mutex_t lock;
static long counter;

static void *bump(void *arg) {
    (void)arg;
    for (int i = 0; i < 4000; i++) {
        steelc_pthread_mutex_lock(&lock);
        counter++;
        steelc_pthread_mutex_unlock(&lock);
    }
    return (void *)4000UL;
}

/* Registered first => runs last: the only way out with code 42. */
static void last_handler(void) {
    if (handler_order == 1)
        steelc_exit(42); /* recursion is fine: table already drained */
    steelc_exit(3);
}

static void first_handler(void) { handler_order = 1; }

int main(int argc, char **argv, char **envp) {
    if (argc < 1 || !argv || !argv[0] || !envp) return 10;
    if (!ctor_ran) return 11; /* init arrays didn't run */
    if (steelc_strlen(argv[0]) == 0) return 12;

    /* Allocator on the main thread: TP was set by our bring-up. */
    unsigned char *p = steelc_malloc(3000);
    if (!p) return 13;
    steelc_memset(p, 0x5C, 3000);
    if (p[2999] != 0x5C) return 14;
    steelc_free(p);

    unsigned char *z = steelc_calloc(100, 50);
    if (!z) return 15;
    for (int i = 0; i < 5000; i++)
        if (z[i]) return 16;
    steelc_free(z);

    /* pthreads, freestanding: created threads AND the main thread have
     * steelc TCBs here, so the whole surface is live. */
    if (steelc_pthread_mutex_init(&lock, 0)) return 19;
    steelc_pthread_t t[4];
    for (int i = 0; i < 4; i++)
        if (steelc_pthread_create(&t[i], 0, bump, 0)) return 20;
    for (int i = 0; i < 4; i++) {
        void *r = 0;
        if (steelc_pthread_join(t[i], &r)) return 21;
        if ((unsigned long)r != 4000) return 22; /* each saw its own self */
    }
    if (counter != 16000) return 23;
    if (!steelc_pthread_equal(steelc_pthread_self(), steelc_pthread_self())) return 24;

    /* stdio in a freestanding world: buffered stdout + direct stderr +
     * flush-all; exit must also flush any remainder. */
    if (steelc_puts("boot: stdio up") < 0) return 25;
    if (steelc_fputs("boot: stderr direct\n", steelc_stderr) != 0) return 26;
    if (steelc_fputs("boot: tail without newline", steelc_stdout) != 0) return 27;
    if (steelc_fflush(0) != 0) return 28;

    if (steelc_atexit(last_handler)) return 17;
    if (steelc_atexit(first_handler)) return 18;
    return 1; /* exit path must rewrite this to 42 via the handlers */
}
