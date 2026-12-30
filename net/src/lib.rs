//! Socket passthrough + resolver (query-ID and port randomization, TCP
//! fallback, no NSS dlopen) + getaddrinfo. The DNS parser is a fuzz target.
#![no_std]
