# headers/

`scripts/fetch-musl.sh` clones the pinned musl tag into headers/musl (MIT;
COPYRIGHT preserved). Our own additions (tier-2 GNU extensions) go into
headers/steelc, never into the musl tree itself. `cargo xtask dist` installs
both into the sysroot.
