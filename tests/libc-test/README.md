# musl libc-test (gate: 100% pass)

Upstream (MIT) is fetched out-of-band, like headers/musl:

    scripts/fetch-libc-test.sh     # clones into tests/libc-test/upstream (gitignored)

`cargo xtask libc-test` builds the subset in xtask's LIBC_TEST_SUBSET against
the take-charge artifacts from `cargo xtask dist` (dist/<triple>/lib/libc.a +
the musl sysroot headers in dist/<triple>/include) with `-nostdinc -nostdlib
-static`, runs each binary, and fails on any non-zero exit. The subset only
grows (ratchet); 100% of the suite, on all arches under qemu-user, is the
phase 1 gate. `cargo xtask ci --full` runs the stage when upstream is present.

Waivers: only the ones musl itself documents, recorded in waivers.txt with a
reason per line.
