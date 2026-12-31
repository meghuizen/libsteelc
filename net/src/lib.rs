//! Socket passthrough. The resolver (query-ID/port/0x20 randomization,
//! DNS cookies, TCP fallback, no NSS dlopen) and getaddrinfo live in
//! the `steelc-dns` crate; its parsers are fuzz targets.
#![no_std]
