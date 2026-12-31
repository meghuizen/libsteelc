//! Minimal DNS stub server for the resolver smoke test: binds a UDP
//! socket on 127.0.0.1 (kernel-chosen high port), prints "PORT\n" on
//! stdout, then answers every A query with 127.0.0.1 and every AAAA
//! query with ::1, echoing the query id and the question section
//! byte-for-byte (so the resolver's 0x20 verification passes exactly
//! when it should). The parent (xtask smoke) kills the process.

use std::io::Write;
use std::net::UdpSocket;

fn main() {
    let sock = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let port = sock.local_addr().expect("addr").port();
    println!("{port}");
    std::io::stdout().flush().ok();

    let mut buf = [0u8; 2048];
    loop {
        let Ok((n, peer)) = sock.recv_from(&mut buf) else {
            continue;
        };
        if n < 12 || buf[4] != 0 || buf[5] != 1 {
            continue;
        }
        // Skip the qname (no compression in queries).
        let mut p = 12usize;
        while p < n && buf[p] != 0 && buf[p] & 0xc0 == 0 {
            p += 1 + buf[p] as usize;
        }
        if p + 5 > n || buf[p] != 0 {
            continue;
        }
        let qend = p + 5;
        let qtype = u16::from(buf[p + 1]) << 8 | u16::from(buf[p + 2]);
        let mut out = Vec::with_capacity(qend + 40);
        out.extend_from_slice(&buf[..2]); // qid
        out.extend_from_slice(&[0x81, 0x80]); // QR|RD|RA, rcode 0
        out.extend_from_slice(&[0, 1]); // qd
        let (ancount, rdata): (u8, &[u8]) = match qtype {
            1 => (1, &[127, 0, 0, 1]),
            28 => (1, &[0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]),
            _ => (0, &[]),
        };
        out.extend_from_slice(&[0, ancount, 0, 0, 0, 0]);
        out.extend_from_slice(&buf[12..qend]); // echo question verbatim
        if ancount == 1 {
            out.extend_from_slice(&[0xc0, 12]); // name -> question
            out.extend_from_slice(&(qtype.to_be_bytes()));
            out.extend_from_slice(&[0, 1, 0, 0, 0, 5]); // IN, ttl 5
            out.extend_from_slice(&(rdata.len() as u16).to_be_bytes());
            out.extend_from_slice(rdata);
        }
        let _ = sock.send_to(&out, peer);
    }
}
