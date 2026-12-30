# glibc test suite, ABI-neutral subset

100% of the full glibc suite is only possible if you ARE glibc (internal
symbols, versioning, tunables, NSS). The gate here: the ABI-neutral subset
passes completely.

- `run.sh` builds selected glibc tests (conform/, string/, stdio-common/, math/)
  against the libsteelc sysroot and runs them.
- `nvt-list.txt` is the documented not-applicable list: each line a test dir or
  test + the by-construction reason. A failing test that is not on the list
  blocks the release.

License note: we run glibc tests against our binaries; we never copy glibc code
into the library itself (LGPL boundary, see SECURITY.md/README).
