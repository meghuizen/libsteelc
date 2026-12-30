# Fuzzing

cargo install cargo-fuzz; run: `cargo +nightly fuzz run <target> -- -max_total_time=60`
or via `cargo xtask fuzz --budget <min>`.

Tiered: 60s per target per PR with a shared corpus (fuzz/corpus, in the repo);
long budgets in the nightly run. Every crash input found is added to the corpus
as a permanent regression test. Targets: printf format parser, strtod, DNS
answer parser, ld.so reloc parser (the parsers = the attack surface).
Additionally: Miri + ASan on the safe layer via `cargo xtask test`.
