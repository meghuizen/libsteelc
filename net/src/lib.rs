//! Network interface enumeration (phase N4): the rtnetlink dump
//! protocol and the APIs built on it. The resolver (query-ID/port/0x20
//! randomization, DNS cookies, TCP fallback, no NSS dlopen) and
//! getaddrinfo live in the `steelc-dns` crate.
//!
//! Design (musl's model, hardened):
//! - `netlink`: RTM_GETLINK/RTM_GETADDR dump-request building and a
//!   pure, bounds-checked parser over `&[u8]` for nlmsghdr/ifinfomsg/
//!   ifaddrmsg/rtattr streams (fuzzed in fuzz/netlink_parse). Every
//!   length comes from the packet and is distrusted; iteration only,
//!   no recursion.
//! - `rtnl`: the dump driver — one NETLINK_ROUTE socket (bound with
//!   nl_pid 0), both dumps collected into a single heap buffer, and
//!   only datagrams whose SENDER is the kernel (nl_pid 0) are parsed
//!   (musl parses any sender).
//! - `ifaddrs`: getifaddrs/freeifaddrs over a two-pass (size, fill)
//!   build: the whole list lives in ONE allocation (musl: one calloc
//!   per record), so freeifaddrs is a single exact free of the head.
//! - `ifindex`: if_nametoindex/if_indextoname via SIOCGIFINDEX/
//!   SIOCGIFNAME on a dummy socket (musl's approach) and
//!   if_nameindex/if_freenameindex over the netlink dump, also as one
//!   allocation.
//!
//! cabi delegates the C exports here (cabi/src/ifaddrs.rs); this crate
//! never touches errno — negative errno values travel in return values.
#![cfg_attr(not(test), no_std)]
// Linked into the staticlib that defines libcall-named symbols; keep
// the same discipline as the other logic crates (working rules).
#![no_builtins]
#![deny(missing_docs)]
#![warn(clippy::undocumented_unsafe_blocks)]

pub mod ifaddrs;
pub mod ifindex;
pub mod netlink;
pub mod rtnl;

/// AF_UNSPEC.
pub const AF_UNSPEC: i32 = 0;
/// AF_UNIX (dummy-socket family for the if_* ioctls).
pub const AF_UNIX: i32 = 1;
/// AF_INET.
pub const AF_INET: i32 = 2;
/// AF_INET6.
pub const AF_INET6: i32 = 10;
/// AF_PACKET (link-level addresses in getifaddrs).
pub const AF_PACKET: i32 = 17;

/// IF_NAMESIZE/IFNAMSIZ (net/if.h): interface name buffer size
/// including the NUL.
pub const IFNAMSIZ: usize = 16;

/// ENXIO: if_indextoname's "no such interface" errno (musl maps the
/// kernel's ENODEV to this, per POSIX).
pub const ENXIO: i32 = 6;
/// ENODEV from the SIOCGIFNAME ioctl.
pub const ENODEV: i32 = 19;
/// ENOMEM for allocation failure.
pub const ENOMEM: i32 = 12;
/// ENOBUFS: if_nameindex's errno contract.
pub const ENOBUFS: i32 = 105;
/// EIO: malformed/short netlink conversation.
pub const EIO: i32 = 5;
