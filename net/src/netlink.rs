//! rtnetlink wire protocol: dump-request building and bounds-checked
//! parsing of nlmsghdr / ifinfomsg / ifaddrmsg / rtattr streams.
//!
//! Pure over byte slices: every length field comes from the packet and
//! is distrusted — a message or attribute whose claimed length does not
//! fit the remaining buffer ends iteration (musl trusts nlmsg_len past
//! the receive boundary; we never read past it). Iteration only, no
//! recursion. Fuzzed in fuzz/netlink_parse.

/// NLM_F_REQUEST.
pub const NLM_F_REQUEST: u16 = 1;
/// NLM_F_DUMP (NLM_F_ROOT | NLM_F_MATCH).
pub const NLM_F_DUMP: u16 = 0x100 | 0x200;

/// NLMSG_NOOP.
pub const NLMSG_NOOP: u16 = 1;
/// NLMSG_ERROR: payload starts with a negative errno (i32), 0 = ack.
pub const NLMSG_ERROR: u16 = 2;
/// NLMSG_DONE: end of a multi-part dump.
pub const NLMSG_DONE: u16 = 3;

/// RTM_NEWLINK (dump reply to RTM_GETLINK).
pub const RTM_NEWLINK: u16 = 16;
/// RTM_GETLINK (dump request).
pub const RTM_GETLINK: u16 = 18;
/// RTM_NEWADDR (dump reply to RTM_GETADDR).
pub const RTM_NEWADDR: u16 = 20;
/// RTM_GETADDR (dump request).
pub const RTM_GETADDR: u16 = 22;

/// IFLA_ADDRESS: link-level (hardware) address.
pub const IFLA_ADDRESS: u16 = 1;
/// IFLA_BROADCAST: link-level broadcast address.
pub const IFLA_BROADCAST: u16 = 2;
/// IFLA_IFNAME: interface name (NUL-terminated).
pub const IFLA_IFNAME: u16 = 3;
/// IFLA_STATS: struct rtnl_link_stats.
pub const IFLA_STATS: u16 = 7;

/// IFA_ADDRESS: interface address (peer address on point-to-point).
pub const IFA_ADDRESS: u16 = 1;
/// IFA_LOCAL: local interface address.
pub const IFA_LOCAL: u16 = 2;
/// IFA_LABEL: address label (IPv4 aliases).
pub const IFA_LABEL: u16 = 3;
/// IFA_BROADCAST: broadcast address.
pub const IFA_BROADCAST: u16 = 4;

/// sizeof(struct nlmsghdr).
pub const NLMSG_HDRLEN: usize = 16;
/// sizeof(struct ifinfomsg).
pub const IFINFOMSG_LEN: usize = 16;
/// sizeof(struct ifaddrmsg).
pub const IFADDRMSG_LEN: usize = 8;

/// Netlink 4-byte alignment.
#[inline]
pub const fn align4(n: usize) -> usize {
    (n + 3) & !3
}

#[inline]
fn u16n(b: &[u8], off: usize) -> u16 {
    u16::from_ne_bytes([b[off], b[off + 1]])
}

#[inline]
fn u32n(b: &[u8], off: usize) -> u32 {
    u32::from_ne_bytes([b[off], b[off + 1], b[off + 2], b[off + 3]])
}

/// One parsed netlink message: header fields plus the payload slice
/// (exactly `nlmsg_len - 16` bytes, already bounds-checked).
#[derive(Clone, Copy)]
pub struct NlMsg<'a> {
    /// nlmsg_type.
    pub ty: u16,
    /// nlmsg_flags.
    pub flags: u16,
    /// nlmsg_seq.
    pub seq: u32,
    /// nlmsg_pid (the requester's port id, NOT the sender).
    pub pid: u32,
    /// The message payload.
    pub payload: &'a [u8],
}

/// Iterator over the netlink messages in a receive buffer. Stops at the
/// first header that is truncated or claims a length that does not fit.
pub struct MsgIter<'a> {
    buf: &'a [u8],
}

/// Walk the messages in `buf`.
pub fn messages(buf: &[u8]) -> MsgIter<'_> {
    MsgIter { buf }
}

impl<'a> Iterator for MsgIter<'a> {
    type Item = NlMsg<'a>;

    fn next(&mut self) -> Option<NlMsg<'a>> {
        let b = self.buf;
        if b.len() < NLMSG_HDRLEN {
            return None;
        }
        let len = u32n(b, 0) as usize;
        if len < NLMSG_HDRLEN || len > b.len() {
            // Malformed length: stop, never read past the buffer.
            self.buf = &[];
            return None;
        }
        let msg = NlMsg {
            ty: u16n(b, 4),
            flags: u16n(b, 6),
            seq: u32n(b, 8),
            pid: u32n(b, 12),
            payload: &b[NLMSG_HDRLEN..len],
        };
        let adv = align4(len).min(b.len());
        self.buf = &b[adv..];
        Some(msg)
    }
}

/// One parsed rtattr: type and its data slice.
#[derive(Clone, Copy)]
pub struct Attr<'a> {
    /// rta_type.
    pub ty: u16,
    /// The attribute data (rta_len - 4 bytes, bounds-checked).
    pub data: &'a [u8],
}

/// Iterator over an rtattr stream. Stops at the first attribute that is
/// truncated or claims a length that does not fit.
#[derive(Clone)]
pub struct AttrIter<'a> {
    buf: &'a [u8],
}

/// Walk the attributes in `buf` (the payload after the fixed struct).
pub fn attrs(buf: &[u8]) -> AttrIter<'_> {
    AttrIter { buf }
}

impl<'a> Iterator for AttrIter<'a> {
    type Item = Attr<'a>;

    fn next(&mut self) -> Option<Attr<'a>> {
        let b = self.buf;
        if b.len() < 4 {
            return None;
        }
        let len = u16n(b, 0) as usize;
        if len < 4 || len > b.len() {
            self.buf = &[];
            return None;
        }
        let a = Attr {
            ty: u16n(b, 2),
            data: &b[4..len],
        };
        let adv = align4(len).min(b.len());
        self.buf = &b[adv..];
        Some(a)
    }
}

/// struct ifinfomsg (RTM_NEWLINK payload head).
#[derive(Clone, Copy)]
pub struct IfInfo {
    /// ifi_family.
    pub family: u8,
    /// ifi_type (ARPHRD_* hardware type).
    pub hw_type: u16,
    /// ifi_index.
    pub index: i32,
    /// ifi_flags (IFF_*).
    pub flags: u32,
}

/// Parse an RTM_NEWLINK payload: the fixed ifinfomsg plus its rtattr
/// tail. None when the payload is shorter than ifinfomsg.
pub fn ifinfo(payload: &[u8]) -> Option<(IfInfo, AttrIter<'_>)> {
    if payload.len() < IFINFOMSG_LEN {
        return None;
    }
    Some((
        IfInfo {
            family: payload[0],
            hw_type: u16n(payload, 2),
            index: u32n(payload, 4) as i32,
            flags: u32n(payload, 8),
        },
        attrs(&payload[IFINFOMSG_LEN..]),
    ))
}

/// struct ifaddrmsg (RTM_NEWADDR payload head).
#[derive(Clone, Copy)]
pub struct IfAddr {
    /// ifa_family.
    pub family: u8,
    /// ifa_prefixlen.
    pub prefixlen: u8,
    /// ifa_flags.
    pub flags: u8,
    /// ifa_scope.
    pub scope: u8,
    /// ifa_index.
    pub index: u32,
}

/// Parse an RTM_NEWADDR payload: the fixed ifaddrmsg plus its rtattr
/// tail. None when the payload is shorter than ifaddrmsg.
pub fn ifaddr(payload: &[u8]) -> Option<(IfAddr, AttrIter<'_>)> {
    if payload.len() < IFADDRMSG_LEN {
        return None;
    }
    Some((
        IfAddr {
            family: payload[0],
            prefixlen: payload[1],
            flags: payload[2],
            scope: payload[3],
            index: u32n(payload, 4),
        },
        attrs(&payload[IFADDRMSG_LEN..]),
    ))
}

/// Length of a dump request: nlmsghdr + rtgenmsg (1 byte family, padded
/// to the netlink alignment).
pub const DUMP_REQ_LEN: usize = NLMSG_HDRLEN + 4;

/// Build an RTM_GETLINK/RTM_GETADDR dump request
/// (NLM_F_REQUEST|NLM_F_DUMP) for address family `family`.
pub fn dump_request(ty: u16, seq: u32, family: u8) -> [u8; DUMP_REQ_LEN] {
    let mut b = [0u8; DUMP_REQ_LEN];
    b[0..4].copy_from_slice(&(DUMP_REQ_LEN as u32).to_ne_bytes());
    b[4..6].copy_from_slice(&ty.to_ne_bytes());
    b[6..8].copy_from_slice(&(NLM_F_REQUEST | NLM_F_DUMP).to_ne_bytes());
    b[8..12].copy_from_slice(&seq.to_ne_bytes());
    // nlmsg_pid 0: the kernel addresses replies by socket, not here.
    b[NLMSG_HDRLEN] = family; // rtgenmsg.rtgen_family
    b
}

/// The negative errno carried by an NLMSG_ERROR message (0 = ack).
/// None when the payload is too short to hold one.
pub fn error_code(payload: &[u8]) -> Option<i32> {
    if payload.len() < 4 {
        return None;
    }
    Some(u32n(payload, 0) as i32)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Test helper: one netlink message with the given type and payload.
    pub(crate) fn mk_msg(ty: u16, seq: u32, payload: &[u8]) -> Vec<u8> {
        let len = NLMSG_HDRLEN + payload.len();
        let mut b = Vec::new();
        b.extend_from_slice(&(len as u32).to_ne_bytes());
        b.extend_from_slice(&ty.to_ne_bytes());
        b.extend_from_slice(&2u16.to_ne_bytes()); // NLM_F_MULTI
        b.extend_from_slice(&seq.to_ne_bytes());
        b.extend_from_slice(&0u32.to_ne_bytes());
        b.extend_from_slice(payload);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b
    }

    /// Test helper: one rtattr.
    pub(crate) fn mk_attr(ty: u16, data: &[u8]) -> Vec<u8> {
        let mut b = Vec::new();
        b.extend_from_slice(&((4 + data.len()) as u16).to_ne_bytes());
        b.extend_from_slice(&ty.to_ne_bytes());
        b.extend_from_slice(data);
        while b.len() % 4 != 0 {
            b.push(0);
        }
        b
    }

    #[test]
    fn multipart_iteration() {
        let mut buf = mk_msg(RTM_NEWLINK, 1, &[0u8; IFINFOMSG_LEN]);
        buf.extend_from_slice(&mk_msg(RTM_NEWADDR, 2, &[0u8; IFADDRMSG_LEN]));
        buf.extend_from_slice(&mk_msg(NLMSG_DONE, 2, &0u32.to_ne_bytes()));
        let got: Vec<u16> = messages(&buf).map(|m| m.ty).collect();
        assert_eq!(got, [RTM_NEWLINK, RTM_NEWADDR, NLMSG_DONE]);
    }

    #[test]
    fn truncated_header_stops() {
        let buf = mk_msg(RTM_NEWLINK, 1, &[0u8; IFINFOMSG_LEN]);
        // Cut inside the second message's header.
        let mut cut = buf.clone();
        cut.extend_from_slice(&buf[..NLMSG_HDRLEN - 1]);
        assert_eq!(messages(&cut).count(), 1);
    }

    #[test]
    fn oversized_length_stops() {
        let mut buf = mk_msg(RTM_NEWLINK, 1, &[0u8; IFINFOMSG_LEN]);
        // Claim 4 GiB-ish length in the second message.
        let mut bad = mk_msg(RTM_NEWADDR, 1, &[0u8; IFADDRMSG_LEN]);
        bad[0..4].copy_from_slice(&u32::MAX.to_ne_bytes());
        buf.extend_from_slice(&bad);
        assert_eq!(messages(&buf).count(), 1);
    }

    #[test]
    fn undersized_length_stops() {
        let mut buf = mk_msg(NLMSG_NOOP, 1, &[]);
        buf[0..4].copy_from_slice(&8u32.to_ne_bytes()); // < NLMSG_HDRLEN
        assert_eq!(messages(&buf).count(), 0);
    }

    #[test]
    fn attr_bounds() {
        let mut a = mk_attr(IFLA_IFNAME, b"lo\0");
        a.extend_from_slice(&mk_attr(IFLA_STATS, &[0u8; 24]));
        let got: Vec<(u16, usize)> = attrs(&a).map(|x| (x.ty, x.data.len())).collect();
        assert_eq!(got, [(IFLA_IFNAME, 3), (IFLA_STATS, 24)]);
        // rta_len too small.
        let mut bad = mk_attr(IFLA_IFNAME, b"lo\0");
        bad[0..2].copy_from_slice(&3u16.to_ne_bytes());
        assert_eq!(attrs(&bad).count(), 0);
        // rta_len past the buffer.
        let mut long = mk_attr(IFLA_IFNAME, b"lo\0");
        long[0..2].copy_from_slice(&64u16.to_ne_bytes());
        assert_eq!(attrs(&long).count(), 0);
    }

    #[test]
    fn fixed_struct_parsers() {
        assert!(ifinfo(&[0u8; IFINFOMSG_LEN - 1]).is_none());
        assert!(ifaddr(&[0u8; IFADDRMSG_LEN - 1]).is_none());
        let mut p = [0u8; IFINFOMSG_LEN];
        p[4..8].copy_from_slice(&7u32.to_ne_bytes());
        p[8..12].copy_from_slice(&0x41u32.to_ne_bytes());
        let (ifi, _) = ifinfo(&p).unwrap();
        assert_eq!((ifi.index, ifi.flags), (7, 0x41));
        let mut q = [0u8; IFADDRMSG_LEN];
        q[0] = 2;
        q[1] = 8;
        q[4..8].copy_from_slice(&3u32.to_ne_bytes());
        let (ifa, _) = ifaddr(&q).unwrap();
        assert_eq!((ifa.family, ifa.prefixlen, ifa.index), (2, 8, 3));
    }

    #[test]
    fn request_layout() {
        let r = dump_request(RTM_GETLINK, 1, 0);
        assert_eq!(r.len(), 20);
        assert_eq!(u32::from_ne_bytes(r[0..4].try_into().unwrap()), 20);
        assert_eq!(u16::from_ne_bytes(r[4..6].try_into().unwrap()), RTM_GETLINK);
        assert_eq!(
            u16::from_ne_bytes(r[6..8].try_into().unwrap()),
            NLM_F_REQUEST | NLM_F_DUMP
        );
    }
}
