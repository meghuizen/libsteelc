//! rtnetlink dump driver: send RTM_GETLINK + RTM_GETADDR dump requests
//! on one NETLINK_ROUTE socket and collect the complete reply streams
//! into a single heap buffer, which the pure builders in `ifaddrs` and
//! `ifindex` then parse twice (size pass, fill pass).
//!
//! Hardening over musl's __netlink_enumerate: datagrams are accepted
//! only from the kernel (sender nl_pid 0, checked via recvfrom's source
//! address) and only messages carrying our sequence number end a dump;
//! anything else in the buffer is ignored by type during parsing.

use crate::netlink::{self, NLMSG_DONE, NLMSG_ERROR};
use crate::{EIO, ENOMEM};
use steelc_sys::netlink as snl;

/// A growable byte buffer on the steelc allocator (no_std; the libc
/// cannot use Rust's `alloc` collections in this layer).
pub struct DumpBuf {
    ptr: *mut u8,
    len: usize,
    cap: usize,
}

impl DumpBuf {
    /// An empty buffer (no allocation yet).
    pub const fn new() -> Self {
        DumpBuf {
            ptr: core::ptr::null_mut(),
            len: 0,
            cap: 0,
        }
    }

    /// The collected bytes.
    pub fn bytes(&self) -> &[u8] {
        if self.ptr.is_null() {
            return &[];
        }
        // SAFETY: ptr is a live allocation of cap >= len bytes and the
        // first len bytes have been written by recvfrom.
        unsafe { core::slice::from_raw_parts(self.ptr, self.len) }
    }

    /// Ensure room for `extra` more bytes. False on allocation failure
    /// (the old contents stay valid).
    fn reserve(&mut self, extra: usize) -> bool {
        let Some(need) = self.len.checked_add(extra) else {
            return false;
        };
        if need <= self.cap {
            return true;
        }
        let newcap = need.max(self.cap * 2).max(4096);
        let p = steelc_alloc::realloc(self.ptr, newcap);
        if p.is_null() {
            return false;
        }
        self.ptr = p;
        self.cap = newcap;
        true
    }
}

impl Default for DumpBuf {
    fn default() -> Self {
        Self::new()
    }
}

impl Drop for DumpBuf {
    fn drop(&mut self) {
        if !self.ptr.is_null() {
            steelc_alloc::free(self.ptr);
        }
    }
}

/// Run one dump (`ty` = RTM_GETLINK/RTM_GETADDR, rtgenmsg family
/// `family`), appending every kernel datagram to `buf` until NLMSG_DONE.
/// Returns 0 or -errno.
fn dump_into(fd: i32, ty: u16, seq: u32, family: u8, buf: &mut DumpBuf) -> i32 {
    let req = netlink::dump_request(ty, seq, family);
    // SAFETY: req is a valid buffer; no destination address (bound socket).
    let r = unsafe { steelc_sys::sendto(fd, req.as_ptr(), req.len(), 0, core::ptr::null(), 0) };
    if r < 0 {
        return r as i32;
    }
    loop {
        // Size the next datagram without consuming it (MSG_PEEK|MSG_TRUNC
        // returns the real length even into a 1-byte buffer).
        let mut probe = 0u8;
        // SAFETY: probe is 1 valid byte; no source address requested.
        let n = unsafe {
            steelc_sys::recvfrom(
                fd,
                &mut probe,
                1,
                snl::MSG_PEEK | snl::MSG_TRUNC | snl::MSG_DONTWAIT,
                core::ptr::null_mut(),
                core::ptr::null_mut(),
            )
        };
        if n < 0 {
            return n as i32;
        }
        if n == 0 {
            return -EIO;
        }
        let n = n as usize;
        if !buf.reserve(n) {
            return -ENOMEM;
        }
        let mut sender = [0u8; 12]; // struct sockaddr_nl
        let mut alen: u32 = sender.len() as u32;
        // SAFETY: the reserve above guarantees n writable bytes at
        // ptr+len; sender/alen are valid for a sockaddr_nl.
        let r = unsafe {
            steelc_sys::recvfrom(
                fd,
                buf.ptr.add(buf.len),
                n,
                snl::MSG_DONTWAIT,
                sender.as_mut_ptr(),
                &mut alen,
            )
        };
        if r < 0 {
            return r as i32;
        }
        let got = (r as usize).min(n);
        // Hardening: only the kernel (nl_pid 0) may feed the parsers.
        if alen as usize >= 8 {
            let pid = u32::from_ne_bytes([sender[4], sender[5], sender[6], sender[7]]);
            if pid != 0 {
                continue; // drop the datagram: len not advanced
            }
        }
        let mut done = false;
        // SAFETY: got bytes at ptr+len were just written by recvfrom.
        let region = unsafe { core::slice::from_raw_parts(buf.ptr.add(buf.len), got) };
        for msg in netlink::messages(region) {
            if msg.seq != seq {
                continue;
            }
            match msg.ty {
                NLMSG_DONE => done = true,
                NLMSG_ERROR => {
                    let e = netlink::error_code(msg.payload).unwrap_or(-EIO);
                    return if e < 0 { e } else { -EIO };
                }
                _ => {}
            }
        }
        buf.len += got;
        if done {
            return 0;
        }
    }
}

/// RTM_GETLINK (family `link_af`) followed by RTM_GETADDR (family
/// `addr_af`), both appended to one buffer: all RTM_NEWLINK messages
/// precede all RTM_NEWADDR messages. Returns the buffer or -errno.
pub fn collect(link_af: u8, addr_af: u8) -> Result<DumpBuf, i32> {
    let fd = snl::route_socket();
    if fd < 0 {
        return Err(fd as i32);
    }
    let fd = fd as i32;
    let mut buf = DumpBuf::new();
    let mut r = dump_into(fd, netlink::RTM_GETLINK, 1, link_af, &mut buf);
    if r == 0 {
        r = dump_into(fd, netlink::RTM_GETADDR, 2, addr_af, &mut buf);
    }
    steelc_sys::close(fd as isize);
    if r < 0 {
        return Err(r);
    }
    Ok(buf)
}
