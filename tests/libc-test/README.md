# musl libc-test (gate: 100% pass)

Upstream as a submodule (MIT):

    git submodule add git://repo.or.cz/libc-test tests/libc-test/upstream

`run.sh` builds libc-test against the libsteelc sysroot (from `cargo xtask dist`;
today dist produces the interim steelc_-prefixed staticlib + header and runs the
C ABI smoke test in tests/smoke/steelc_smoke.c — the full sysroot is phase 1)
and runs it; on non-host arches under qemu-user. Waivers: only the ones musl
itself documents, recorded in waivers.txt with a reason per line.
