# Lessons from distro patches on musl (surveyed 2026-12)

What Alpine/OpenWrt/Void patch into musl shows where musl's defaults
hurt real deployments. We adopt the lesson directly instead of
carrying the limitation. Survey date: December 2026.

## DNS (steelc-dns requirements, adopted)

- **No arbitrary record limits.** musl rejected answers with more than
  63 records (qdcount+ancount > 64); Alpine removed it
  (remove-dns-63-records-limit.patch, upstream post-1.2.5) because
  large k8s services and CDNs return more. Our parser accepts any
  count within packet bounds; only buffer capacity caps results, and
  that cap is documented.
- Alpine also carries dns-size/dns-pointer fixes: our TCP path accepts
  full 64 KiB answers; compression pointers are backward-only and
  jump-bounded.
- TCP fallback (musl got it only in 1.2.4 after years of Alpine pain)
  is in from day one; EDNS0 size 1232.

## qsort — CVE-2026-40200 validates our design rule

musl's smoothsort had stack corruption via a faulty ctz primitive in
the Leonardo-heap logic (musl 0.7.10-1.2.6, fixed upstream in
228da39e; ~7M elements to trigger, CVSS ~8). Our qsort is heapsort:
no working-space array, immune by construction. The CLAUDE.md rule
"both-inputs-untrusted routines need a proven worst-case bound"
exists for exactly this. **TODO phase 2 (smoothsort port): must
include upstream 228da39e and its OOB-write guards, plus a
multi-million-element test.**

## Thread stack size (action item)

musl's 128 KiB default thread stack (ours too: rt::thread::
DEFAULT_STACK) is the most-patched-around musl behavior in distros
(Blender ships 2 MiB on musl; Alpine patches apps). musl's own
answer since 1.1.21: the PT_GNU_STACK program header sets the default
(-Wl,-z,stack-size=N at link time). **TODO: rt already parses program
headers at boot — honor PT_GNU_STACK's size for DEFAULT_STACK like
musl does.** We keep 128 KiB as the base default (ABI-compatible
behavior); raising it is an app/link decision, not a libc fork.

## iconv — CVE-2025-26519

musl's iconv had an OOB write (EUC-KR decoder). Our iconv
(cstd/src/iconv.rs) builds only the Unicode charsets; EUC-KR and every
other legacy charset fails iconv_open with EINVAL, so the vulnerable
decoder is structurally absent — the unit test pins that outcome. When
the legacy tables land (`iconv-legacy` feature, TODO phase 2) the
standing rules apply (bounds-checked safe-Rust tables, fuzz target
same day) and this CVE's vector (stateful multi-byte decoders trusting
table contents) goes in that test set.

## Size hacks (OpenWrt)

OpenWrt trims musl (iconv_size_hack, crypt_size_hack) for tiny
images. Lesson for us: big optional surfaces (iconv tables, crypt,
NSS-module loading) stay behind cargo features so minimal-container
builds stay minimal.
