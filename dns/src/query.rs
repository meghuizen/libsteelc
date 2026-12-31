//! Resolver transport: all queries go to ALL configured nameservers in
//! parallel over one non-blocking UDP socket (musl's __res_msend
//! model), with a ppoll retry loop (resolv.conf timeout/attempts), and
//! a per-query TCP fallback when a response arrives truncated.
//!
//! Response acceptance (all of, SECURITY.md "DNS resolver"):
//! - the sender is one of the configured nameservers (address compare,
//!   as in musl);
//! - the query id matches (ours comes from getrandom, not the clock);
//! - the response echoes our exact question — byte-exact when 0x20
//!   case randomization is on (the default), case-folded otherwise;
//! - rcode is NOERROR or NXDOMAIN (SERVFAIL triggers a bounded
//!   immediate retry, everything else is ignored).
//!
//! Buffering: the UDP hot path is allocation-free — answers land in
//! the caller's stack buffers (EDNS0 caps UDP answers at 1232 bytes).
//! The TCP fallback accepts the full 64 KiB the 2-byte length prefix
//! can describe: when a TCP answer exceeds the caller's buffer, the
//! slot lazily allocates one exact-size heap buffer (freed by the
//! caller/Drop). No arbitrary record-count limits anywhere — musl's
//! historic 63-record cap is exactly the kind of limitation Alpine
//! patches out, and large service deployments do return hundreds of
//! records.

use crate::config::ResolvConf;
use crate::wire;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};

/// Max parallel queries per msend call (A + AAAA).
pub const MAXQ: usize = 2;

const SOCK_CLOEXEC: i32 = 0x80000;
const SOCK_NONBLOCK: i32 = 0x800;
const IPPROTO_IPV6: i32 = 41;
const IPV6_V6ONLY: i32 = 26;
const MSG_NOSIGNAL: i32 = 0x4000;
const POLLIN: i16 = 1;
const POLLOUT: i16 = 4;
const EAGAIN: isize = -11;
const EAFNOSUPPORT: isize = -97;
const EINPROGRESS: isize = -115;

#[repr(C)]
#[derive(Clone, Copy)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}

/// Fill `buf` from getrandom (retrying short reads, bounded).
pub fn fill_random(buf: &mut [u8]) {
    let mut done = 0;
    let mut spins = 0;
    while done < buf.len() {
        let r = steelc_sys::getrandom(&mut buf[done..], 0);
        if r > 0 {
            done += r as usize;
        } else {
            // EINTR or transient failure: bounded retry, then mix in
            // the clock so identifiers are never all-zero.
            spins += 1;
            if spins > 64 {
                let t = steelc_sys::clock_gettime_ns(1) as u64;
                for (i, b) in buf[done..].iter_mut().enumerate() {
                    *b = (t >> (8 * (i % 8))) as u8 ^ (i as u8).wrapping_mul(0x9d);
                }
                return;
            }
        }
    }
}

/// Random u64 (query ids, 0x20 case bits).
pub fn random_u64() -> u64 {
    let mut b = [0u8; 8];
    fill_random(&mut b);
    u64::from_ne_bytes(b)
}

/// The per-process RFC 7873 client cookie (lazily initialized).
pub fn client_cookie() -> u64 {
    static COOKIE: AtomicU64 = AtomicU64::new(0);
    let mut c = COOKIE.load(Ordering::Relaxed);
    if c == 0 {
        c = random_u64() | 1;
        COOKIE.store(c, Ordering::Relaxed);
    }
    c
}

/// One answer slot: a caller (stack) buffer for the UDP path and an
/// optional exact-size heap buffer for oversized TCP answers.
pub struct AnswerSlot<'a> {
    /// Caller buffer (UDP answers; TCP answers that fit).
    buf: &'a mut [u8],
    /// Valid answer length (0 = none).
    pub len: usize,
    heap: *mut u8,
    heap_cap: usize,
}

impl<'a> AnswerSlot<'a> {
    /// Wrap a caller buffer.
    pub fn new(buf: &'a mut [u8]) -> Self {
        AnswerSlot {
            buf,
            len: 0,
            heap: core::ptr::null_mut(),
            heap_cap: 0,
        }
    }

    /// The accepted answer bytes (empty when none arrived).
    pub fn bytes(&self) -> &[u8] {
        if self.heap.is_null() {
            &self.buf[..self.len]
        } else {
            // SAFETY: heap holds heap_cap bytes we allocated; len <= cap.
            unsafe { core::slice::from_raw_parts(self.heap, self.len.min(self.heap_cap)) }
        }
    }

    /// Capacity of the active backing store for a TCP answer of `alen`
    /// bytes, allocating the heap buffer when needed (cold path only).
    fn ensure(&mut self, alen: usize) -> usize {
        if alen <= self.buf.len() || !self.heap.is_null() {
            return if self.heap.is_null() {
                self.buf.len().min(alen)
            } else {
                self.heap_cap.min(alen)
            };
        }
        let p = steelc_alloc::malloc(alen);
        if p.is_null() {
            return self.buf.len().min(alen); // degrade to the stack cap
        }
        self.heap = p;
        self.heap_cap = alen;
        alen
    }

    fn target(&mut self, off: usize, want: usize) -> &mut [u8] {
        if self.heap.is_null() {
            &mut self.buf[off..want]
        } else {
            // SAFETY: heap holds heap_cap bytes; off..want is in bounds
            // (want <= heap_cap enforced by ensure()).
            unsafe { core::slice::from_raw_parts_mut(self.heap.add(off), want - off) }
        }
    }
}

impl Drop for AnswerSlot<'_> {
    fn drop(&mut self) {
        if !self.heap.is_null() {
            steelc_alloc::free(self.heap);
        }
    }
}

/// Kernel sockaddr storage (sockaddr_in / sockaddr_in6).
#[derive(Clone, Copy, Default)]
struct SockAddr {
    buf: [u8; 28],
    len: u32,
}

impl SockAddr {
    fn v4(ip: &[u8; 4], port: u16) -> SockAddr {
        let mut s = SockAddr {
            len: 16,
            ..Default::default()
        };
        s.buf[0] = crate::AF_INET as u8;
        s.buf[2..4].copy_from_slice(&port.to_be_bytes());
        s.buf[4..8].copy_from_slice(ip);
        s
    }
    fn v6(ip: &[u8; 16], port: u16, scope: u32) -> SockAddr {
        let mut s = SockAddr {
            len: 28,
            ..Default::default()
        };
        s.buf[0] = crate::AF_INET6 as u8;
        s.buf[2..4].copy_from_slice(&port.to_be_bytes());
        s.buf[8..24].copy_from_slice(ip);
        s.buf[24..28].copy_from_slice(&scope.to_ne_bytes());
        s
    }
}

struct TcpState {
    fd: i32,
    /// 2-byte length prefix + query, sent from qpos.
    qbuf: [u8; wire::MAX_QUERY + 2],
    qlen: usize,
    qpos: usize,
    /// 2-byte length prefix of the reply, then the body.
    ahdr: [u8; 2],
    apos: usize,
}

impl TcpState {
    const IDLE: TcpState = TcpState {
        fd: -1,
        qbuf: [0; wire::MAX_QUERY + 2],
        qlen: 0,
        qpos: 0,
        ahdr: [0; 2],
        apos: 0,
    };
}

fn close_fd(fd: i32) {
    steelc_sys::close(fd as isize);
}

fn udp_send(fd: i32, q: &[u8], ns: &SockAddr) {
    // SAFETY: q and ns.buf are valid for the stated lengths.
    unsafe {
        steelc_sys::sendto(
            fd,
            q.as_ptr(),
            q.len(),
            MSG_NOSIGNAL,
            ns.buf.as_ptr(),
            ns.len as usize,
        )
    };
}

/// Accept the bytes in `slot` as the final answer for `query` when the
/// header validates; returns true when committed.
fn tcp_commit(slot: &mut AnswerSlot, body: usize, query: &[u8], strict0x20: bool) -> bool {
    slot.len = body;
    let b = slot.bytes();
    if body >= 12
        && b[0] == query[0]
        && b[1] == query[1]
        && matches!(b[3] & 15, 0 | 3)
        && wire::question_matches(query, b, strict0x20)
    {
        true
    } else {
        slot.len = 0;
        false
    }
}

/// res_send core: send one pre-encoded message to the configured
/// nameservers and copy the answer into `out` (truncated when it does
/// not fit). Returns the FULL answer length (musl's res_send contract:
/// a return beyond `out.len()` signals truncation), or -1.
/// Question matching is case-folded here: the caller's message was not
/// 0x20-encoded by us.
pub fn res_send(msg: &[u8], out: &mut [u8], opts: &crate::Opts) -> i32 {
    let conf = crate::config::load_resolv_conf(opts.resolv_conf);
    let mut stack = [0u8; 2048];
    let mut slots = [AnswerSlot::new(&mut stack)];
    let q: [&[u8]; 1] = [msg];
    if msend(&q, &mut slots, &conf, opts.port, false).is_err() {
        return -1;
    }
    let b = slots[0].bytes();
    if b.is_empty() {
        return -1;
    }
    let n = b.len().min(out.len());
    out[..n].copy_from_slice(&b[..n]);
    b.len() as i32
}

/// Send `queries` to every nameserver in `conf` and collect validated
/// answers into `slots` (slot.len = 0 means no answer in time).
/// `port` overrides 53 (steelc test extension), `strict0x20` selects
/// byte-exact question echo verification. Returns Err(-errno) only for
/// local failures (no usable socket at all).
pub fn msend(
    queries: &[&[u8]],
    slots: &mut [AnswerSlot],
    conf: &ResolvConf,
    port: u16,
    strict0x20: bool,
) -> Result<(), i32> {
    let nq = queries.len().min(MAXQ).min(slots.len());
    let queries = &queries[..nq];
    for s in slots.iter_mut().take(nq) {
        s.len = 0;
    }
    if conf.nns == 0 || nq == 0 {
        return Ok(());
    }

    // Build the nameserver sockaddrs; a single v6 server upgrades the
    // socket family to v6 with v4-mapped addresses (musl's model).
    let mut ns = [SockAddr::default(); crate::MAXNS];
    let mut family = crate::AF_INET;
    for a in conf.ns.iter().take(conf.nns) {
        if a.family == crate::AF_INET6 {
            family = crate::AF_INET6;
        }
    }
    let fill_ns = |ns: &mut [SockAddr], family: i32| -> usize {
        let mut j = 0;
        for a in conf.ns.iter().take(conf.nns) {
            ns[j] = if a.family == crate::AF_INET6 {
                if family == crate::AF_INET {
                    continue;
                }
                SockAddr::v6(&a.addr, port, a.scopeid)
            } else if family == crate::AF_INET6 {
                let mut m = [0u8; 16];
                m[10] = 0xff;
                m[11] = 0xff;
                m[12..16].copy_from_slice(&a.addr[..4]);
                SockAddr::v6(&m, port, 0)
            } else {
                SockAddr::v4(a.addr[..4].try_into().as_ref().unwrap_or(&[0; 4]), port)
            };
            j += 1;
        }
        j
    };
    let mut nns = fill_ns(&mut ns, family);
    let mut fd = steelc_sys::socket(family, crate::SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    if fd == EAFNOSUPPORT && family == crate::AF_INET6 {
        // No v6 support: drop v6 servers, retry with v4.
        family = crate::AF_INET;
        nns = fill_ns(&mut ns, family);
        if nns == 0 {
            return Err(-97);
        }
        fd = steelc_sys::socket(family, crate::SOCK_DGRAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0);
    }
    if fd < 0 {
        return Err(fd as i32);
    }
    let fd = fd as i32;
    if family == crate::AF_INET6 {
        let zero: i32 = 0;
        // SAFETY: val points at 4 valid bytes.
        unsafe {
            steelc_sys::setsockopt(
                fd,
                IPPROTO_IPV6,
                IPV6_V6ONLY,
                (&zero as *const i32).cast(),
                4,
            )
        };
    }
    // Bind to an ephemeral port chosen by the kernel's randomized port
    // allocator — classic anti-spoofing source-port randomization.
    let local = if family == crate::AF_INET6 {
        SockAddr::v6(&[0; 16], 0, 0)
    } else {
        SockAddr::v4(&[0; 4], 0)
    };
    // SAFETY: local.buf is a valid sockaddr of local.len bytes.
    if unsafe { steelc_sys::bind(fd, local.buf.as_ptr(), local.len as usize) } < 0 {
        close_fd(fd);
        return Err(-22);
    }

    // options rotate: shift the send order per call. With the
    // parallel-to-all model every server still gets every query; this
    // only rotates which server is hit first on the wire.
    static ROT: AtomicU32 = AtomicU32::new(0);
    let rot = if conf.rotate {
        ROT.fetch_add(1, Ordering::Relaxed) as usize % nns
    } else {
        0
    };

    let timeout = i64::from(conf.timeout_ms);
    let attempts = i64::from(conf.attempts.max(1));
    let retry_interval = (timeout / attempts).max(1);

    let mut tcp = [TcpState::IDLE, TcpState::IDLE];
    let mut pfd = [PollFd {
        fd: -1,
        events: 0,
        revents: 0,
    }; MAXQ + 1];
    pfd[nq].fd = fd;
    pfd[nq].events = POLLIN;

    let t0 = crate::cache::now_ms();
    let mut t1 = t0 - retry_interval;
    let mut servfail_retry = 0i32;
    let mut committed = [false; MAXQ];

    loop {
        let t2 = crate::cache::now_ms();
        if t2 - t0 >= timeout || committed[..nq].iter().all(|&c| c) {
            break;
        }

        if t2 - t1 >= retry_interval {
            for (i, q) in queries.iter().enumerate() {
                if committed[i] || tcp[i].fd >= 0 {
                    continue;
                }
                for k in 0..nns {
                    udp_send(fd, q, &ns[(k + rot) % nns]);
                }
            }
            t1 = t2;
            servfail_retry = 2 * nq as i32;
        }

        // ppoll until data or the next retry tick.
        let wait_ms = (t1 + retry_interval - t2).clamp(1, timeout);
        let ts = [wait_ms / 1000, (wait_ms % 1000) * 1_000_000];
        // SAFETY: pfd holds nq+1 valid pollfds; ts is a valid timespec.
        let pr = unsafe { steelc_sys::ppoll(pfd.as_mut_ptr().cast(), nq + 1, ts.as_ptr().cast()) };
        if pr <= 0 {
            continue;
        }

        // Drain UDP.
        if pfd[nq].revents & POLLIN != 0 {
            loop {
                let mut from = [0u8; 28];
                let mut flen: u32 = 28;
                // EDNS0 caps our UDP answers at 1232; margin on top.
                let mut tmp = [0u8; 2048];
                // SAFETY: tmp/from are valid for the stated lengths.
                let rlen = unsafe {
                    steelc_sys::recvfrom(
                        fd,
                        tmp.as_mut_ptr(),
                        tmp.len(),
                        0,
                        from.as_mut_ptr(),
                        &mut flen,
                    )
                };
                if rlen < 0 {
                    break;
                }
                let rlen = rlen as usize;
                if rlen < 12 {
                    continue;
                }
                // Sender must be a configured nameserver.
                let fl = flen as usize;
                let Some(j) =
                    (0..nns).find(|&j| ns[j].len == flen && ns[j].buf[..fl] == from[..fl])
                else {
                    continue;
                };
                // Match to a query: qid + exact question echo.
                let Some(i) = (0..nq).find(|&i| {
                    !committed[i]
                        && tmp[0] == queries[i][0]
                        && tmp[1] == queries[i][1]
                        && wire::question_matches(queries[i], &tmp[..rlen], strict0x20)
                }) else {
                    continue;
                };
                match tmp[3] & 15 {
                    0 | 3 => {}
                    2 => {
                        if servfail_retry > 0 {
                            servfail_retry -= 1;
                            udp_send(fd, queries[i], &ns[j]);
                        }
                        continue;
                    }
                    _ => continue,
                }
                // Truncated: fall back to TCP against the same server.
                if tmp[2] & 2 != 0 {
                    if tcp[i].fd >= 0 {
                        continue;
                    }
                    let t = steelc_sys::socket(
                        family,
                        crate::SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK,
                        0,
                    );
                    if t < 0 {
                        continue;
                    }
                    // SAFETY: ns[j] holds a valid sockaddr.
                    let c = unsafe {
                        steelc_sys::connect(t as i32, ns[j].buf.as_ptr(), ns[j].len as usize)
                    };
                    if c < 0 && c != EINPROGRESS {
                        close_fd(t as i32);
                        continue;
                    }
                    let st = &mut tcp[i];
                    st.fd = t as i32;
                    st.qlen = queries[i].len() + 2;
                    st.qbuf[0] = (queries[i].len() >> 8) as u8;
                    st.qbuf[1] = queries[i].len() as u8;
                    st.qbuf[2..2 + queries[i].len()].copy_from_slice(queries[i]);
                    st.qpos = 0;
                    st.apos = 0;
                    pfd[i].fd = st.fd;
                    pfd[i].events = POLLOUT;
                    continue;
                }
                let n = rlen.min(slots[i].buf.len());
                slots[i].buf[..n].copy_from_slice(&tmp[..n]);
                slots[i].len = n;
                committed[i] = true;
            }
        }

        // TCP progress.
        for i in 0..nq {
            if tcp[i].fd < 0 {
                continue;
            }
            if pfd[i].revents & POLLOUT != 0 && tcp[i].qpos < tcp[i].qlen {
                let st = &mut tcp[i];
                // SAFETY: sending from a valid in-bounds range.
                let r = unsafe {
                    steelc_sys::sendto(
                        st.fd,
                        st.qbuf[st.qpos..].as_ptr(),
                        st.qlen - st.qpos,
                        MSG_NOSIGNAL,
                        core::ptr::null(),
                        0,
                    )
                };
                if r < 0 && r != EAGAIN {
                    close_fd(st.fd);
                    pfd[i].fd = -1;
                    st.fd = -1;
                    continue;
                }
                if r > 0 {
                    st.qpos += r as usize;
                    if st.qpos == st.qlen {
                        pfd[i].events = POLLIN;
                    }
                }
            }
            if pfd[i].revents & POLLIN != 0 {
                loop {
                    let hdr_done = tcp[i].apos >= 2;
                    let r = if !hdr_done {
                        let st = &mut tcp[i];
                        // SAFETY: reading into the 2-byte header buffer.
                        unsafe {
                            steelc_sys::recvfrom(
                                st.fd,
                                st.ahdr[st.apos..].as_mut_ptr(),
                                2 - st.apos,
                                0,
                                core::ptr::null_mut(),
                                core::ptr::null_mut(),
                            )
                        }
                    } else {
                        let alen = usize::from(tcp[i].ahdr[0]) << 8 | usize::from(tcp[i].ahdr[1]);
                        let cap = slots[i].ensure(alen);
                        let got = tcp[i].apos - 2;
                        if got >= cap {
                            0 // backing store full (answer complete or degraded)
                        } else {
                            let dst = slots[i].target(got, cap);
                            // SAFETY: dst is a valid writable slice.
                            unsafe {
                                steelc_sys::recvfrom(
                                    tcp[i].fd,
                                    dst.as_mut_ptr(),
                                    dst.len(),
                                    0,
                                    core::ptr::null_mut(),
                                    core::ptr::null_mut(),
                                )
                            }
                        }
                    };
                    if r == EAGAIN {
                        break;
                    }
                    let st_apos = tcp[i].apos;
                    let alen = usize::from(tcp[i].ahdr[0]) << 8 | usize::from(tcp[i].ahdr[1]);
                    let cap = if st_apos >= 2 {
                        slots[i].ensure(alen)
                    } else {
                        0
                    };
                    if r <= 0 || (st_apos >= 2 && st_apos - 2 + r as usize >= cap) {
                        // Peer closed, errored, or the answer is here.
                        let total = if r > 0 { st_apos + r as usize } else { st_apos };
                        let body = total.saturating_sub(2).min(cap);
                        close_fd(tcp[i].fd);
                        pfd[i].fd = -1;
                        tcp[i].fd = -1;
                        if body > 0 && tcp_commit(&mut slots[i], body, queries[i], strict0x20) {
                            committed[i] = true;
                        }
                        break;
                    }
                    tcp[i].apos += r as usize;
                }
            }
        }
    }

    close_fd(fd);
    for st in tcp.iter().take(nq) {
        if st.fd >= 0 {
            close_fd(st.fd);
        }
    }
    Ok(())
}
