//! Allocator: size classes + per-thread caches (mimalloc design) for
//! throughput; hardening on by default (out-of-band metadata, double-free
//! abort, randomization, quarantine; zero-on-free for small classes).
//! Design: docs/alloc-design.md.
#![no_std]
