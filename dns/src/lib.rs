//! The libsteelc stub resolver and getaddrinfo logic (network phase N2+N3).
//!
//! Design (musl's resolver model, hardened and without musl's limits):
//! - `wire`: DNS message encoder (QID from getrandom, RFC 7873 client
//!   cookies, EDNS0 with the DNS-flag-day UDP size 1232, 0x20 qname case
//!   randomization) and a pure, bounded parser over `&[u8]`.
//! - `config`: /etc/resolv.conf (up to 8 nameservers vs musl's 3),
//!   /etc/hosts, /etc/nsswitch.conf `hosts:` order and /etc/services
//!   parsers, all pure over byte slices (fuzzed in fuzz/).
//! - `query`: parallel non-blocking UDP to ALL nameservers with a
//!   ppoll retry loop and TCP fallback on truncation (musl's
//!   __res_msend shape, plus response hardening).
//! - `cache`: optional in-process positive+negative cache, lock-free
//!   seqlock reads, fixed 64 KiB arena, TTL-clamped.
//! - `lookup`/`gai`/`nameinfo`: the getaddrinfo/getnameinfo/hostent
//!   logic that cabi delegates to.
//!
//! steelc extensions over musl/glibc behavior are listed in
//! SECURITY.md ("DNS resolver") and gated by environment variables that
//! cabi reads and passes down via [`Opts`]; this crate itself never
//! touches the environment, so every path is unit-testable.
#![cfg_attr(not(test), no_std)]
// Linked into the staticlib that defines libcall-named symbols; keep
// the same discipline as the other logic crates (working rules).
#![no_builtins]
#![deny(missing_docs)]
#![warn(clippy::undocumented_unsafe_blocks)]

pub mod cache;
pub mod config;
pub mod gai;
pub mod lookup;
pub mod nameinfo;
pub mod query;
pub mod wire;

/// AF_UNSPEC.
pub const AF_UNSPEC: i32 = 0;
/// AF_INET.
pub const AF_INET: i32 = 2;
/// AF_INET6.
pub const AF_INET6: i32 = 10;

/// SOCK_STREAM.
pub const SOCK_STREAM: i32 = 1;
/// SOCK_DGRAM.
pub const SOCK_DGRAM: i32 = 2;
/// IPPROTO_TCP.
pub const IPPROTO_TCP: i32 = 6;
/// IPPROTO_UDP.
pub const IPPROTO_UDP: i32 = 17;

/// Non-sharp bound on addresses from one A + one AAAA answer (musl's).
pub const MAXADDRS: usize = 48;
/// Maximum nameservers honored from resolv.conf (musl: 3; we take 8).
pub const MAXNS: usize = 8;
/// Maximum (socktype, proto) service expansions (musl's).
pub const MAXSERVS: usize = 2;

/// One resolved address (musl's `struct address`).
#[derive(Clone, Copy, Default, Debug, PartialEq, Eq)]
pub struct Address {
    /// AF_INET or AF_INET6.
    pub family: i32,
    /// IPv6 scope id (0 for v4).
    pub scopeid: u32,
    /// The address bytes; v4 uses the first 4.
    pub addr: [u8; 16],
    /// RFC 6724 sort key (filled by lookup).
    pub sortkey: i32,
}

/// One service expansion (musl's `struct service`).
#[derive(Clone, Copy, Default, Debug)]
pub struct Service {
    /// Port in host byte order.
    pub port: u16,
    /// IPPROTO_TCP or IPPROTO_UDP.
    pub proto: u8,
    /// SOCK_STREAM or SOCK_DGRAM.
    pub socktype: u8,
}

/// getaddrinfo error codes (netdb.h; musl values).
pub mod eai {
    /// Invalid flags.
    pub const BADFLAGS: i32 = -1;
    /// Name does not resolve.
    pub const NONAME: i32 = -2;
    /// Transient failure.
    pub const AGAIN: i32 = -3;
    /// Non-recoverable failure.
    pub const FAIL: i32 = -4;
    /// Name has no usable address.
    pub const NODATA: i32 = -5;
    /// Unrecognized address family.
    pub const FAMILY: i32 = -6;
    /// Unrecognized socket type.
    pub const SOCKTYPE: i32 = -7;
    /// Unrecognized service.
    pub const SERVICE: i32 = -8;
    /// Out of memory.
    pub const MEMORY: i32 = -10;
    /// System error (errno holds detail).
    pub const SYSTEM: i32 = -11;
    /// Buffer overflow (getnameinfo).
    pub const OVERFLOW: i32 = -12;
}

/// AI_* hint flags (netdb.h; musl values).
pub mod ai {
    /// Socket address is intended for bind().
    pub const PASSIVE: i32 = 0x01;
    /// Request canonical name.
    pub const CANONNAME: i32 = 0x02;
    /// Name is a numeric address string.
    pub const NUMERICHOST: i32 = 0x04;
    /// Map v4 results onto v6 for AF_INET6 queries.
    pub const V4MAPPED: i32 = 0x08;
    /// With V4MAPPED: return both v6 and mapped v4.
    pub const ALL: i32 = 0x10;
    /// Only return families configured on this host.
    pub const ADDRCONFIG: i32 = 0x20;
    /// Service is a numeric port string.
    pub const NUMERICSERV: i32 = 0x400;
}

/// NI_* getnameinfo flags (netdb.h; musl values).
pub mod ni {
    /// Numeric host only.
    pub const NUMERICHOST: i32 = 0x01;
    /// Numeric service only.
    pub const NUMERICSERV: i32 = 0x02;
    /// Fail when the name cannot be resolved.
    pub const NAMEREQD: i32 = 0x08;
    /// Service is datagram (udp) based.
    pub const DGRAM: i32 = 0x10;
    /// Numeric scope id only.
    pub const NUMERICSCOPE: i32 = 0x100;
}

/// h_errno values (netdb.h).
pub mod herr {
    /// HOST_NOT_FOUND.
    pub const HOST_NOT_FOUND: i32 = 1;
    /// TRY_AGAIN.
    pub const TRY_AGAIN: i32 = 2;
    /// NO_RECOVERY.
    pub const NO_RECOVERY: i32 = 3;
    /// NO_DATA.
    pub const NO_DATA: i32 = 4;
}

/// Resolver options cabi passes down after reading the environment.
/// The defaults are the hardened production settings; the overrides are
/// steelc extensions documented in SECURITY.md:
/// - `STEELC_RESOLV_CONF=<path>`: alternative resolv.conf (testing).
/// - `STEELC_DNS_PORT=<1..65535>`: nameserver port override (testing).
/// - `STEELC_DNS_CACHE=0`: disable the in-process cache.
/// - `STEELC_DNS_0X20=0`: disable strict 0x20 case verification (for
///   broken middleboxes that rewrite query name casing).
#[derive(Clone, Copy)]
pub struct Opts<'a> {
    /// resolv.conf path override (NUL-free bytes), None = /etc/resolv.conf.
    pub resolv_conf: Option<&'a [u8]>,
    /// Nameserver UDP/TCP port (default 53).
    pub port: u16,
    /// In-process cache enabled.
    pub cache: bool,
    /// Strict 0x20 case verification of responses.
    pub dns0x20: bool,
}

impl Default for Opts<'_> {
    fn default() -> Self {
        Opts {
            resolv_conf: None,
            port: 53,
            cache: true,
            dns0x20: true,
        }
    }
}
