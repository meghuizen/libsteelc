//! strerror message table, byte-for-byte musl's (src/errno/__strerror.h,
//! MIT — musl is the frozen-ABI oracle, see CLAUDE.md). Messages are
//! NUL-terminated so the C side can return them as-is.

/// (errno, message) rows, ascending. Unlisted codes get [`UNKNOWN`].
pub const MESSAGES: &[(i32, &str)] = &[
    (1, "Operation not permitted\0"),                   // EPERM
    (2, "No such file or directory\0"),                 // ENOENT
    (3, "No such process\0"),                           // ESRCH
    (4, "Interrupted system call\0"),                   // EINTR
    (5, "I/O error\0"),                                 // EIO
    (6, "No such device or address\0"),                 // ENXIO
    (7, "Argument list too long\0"),                    // E2BIG
    (8, "Exec format error\0"),                         // ENOEXEC
    (9, "Bad file descriptor\0"),                       // EBADF
    (10, "No child process\0"),                         // ECHILD
    (11, "Resource temporarily unavailable\0"),         // EAGAIN
    (12, "Out of memory\0"),                            // ENOMEM
    (13, "Permission denied\0"),                        // EACCES
    (14, "Bad address\0"),                              // EFAULT
    (15, "Block device required\0"),                    // ENOTBLK
    (16, "Resource busy\0"),                            // EBUSY
    (17, "File exists\0"),                              // EEXIST
    (18, "Cross-device link\0"),                        // EXDEV
    (19, "No such device\0"),                           // ENODEV
    (20, "Not a directory\0"),                          // ENOTDIR
    (21, "Is a directory\0"),                           // EISDIR
    (22, "Invalid argument\0"),                         // EINVAL
    (23, "Too many open files in system\0"),            // ENFILE
    (24, "No file descriptors available\0"),            // EMFILE
    (25, "Not a tty\0"),                                // ENOTTY
    (26, "Text file busy\0"),                           // ETXTBSY
    (27, "File too large\0"),                           // EFBIG
    (28, "No space left on device\0"),                  // ENOSPC
    (29, "Invalid seek\0"),                             // ESPIPE
    (30, "Read-only file system\0"),                    // EROFS
    (31, "Too many links\0"),                           // EMLINK
    (32, "Broken pipe\0"),                              // EPIPE
    (33, "Domain error\0"),                             // EDOM
    (34, "Result not representable\0"),                 // ERANGE
    (35, "Resource deadlock would occur\0"),            // EDEADLK
    (36, "Filename too long\0"),                        // ENAMETOOLONG
    (37, "No locks available\0"),                       // ENOLCK
    (38, "Function not implemented\0"),                 // ENOSYS
    (39, "Directory not empty\0"),                      // ENOTEMPTY
    (40, "Symbolic link loop\0"),                       // ELOOP
    (42, "No message of desired type\0"),               // ENOMSG
    (43, "Identifier removed\0"),                       // EIDRM
    (60, "Device not a stream\0"),                      // ENOSTR
    (61, "No data available\0"),                        // ENODATA
    (62, "Device timeout\0"),                           // ETIME
    (63, "Out of streams resources\0"),                 // ENOSR
    (67, "Link has been severed\0"),                    // ENOLINK
    (71, "Protocol error\0"),                           // EPROTO
    (72, "Multihop attempted\0"),                       // EMULTIHOP
    (74, "Bad message\0"),                              // EBADMSG
    (75, "Value too large for data type\0"),            // EOVERFLOW
    (77, "File descriptor in bad state\0"),             // EBADFD
    (84, "Illegal byte sequence\0"),                    // EILSEQ
    (88, "Not a socket\0"),                             // ENOTSOCK
    (89, "Destination address required\0"),             // EDESTADDRREQ
    (90, "Message too large\0"),                        // EMSGSIZE
    (91, "Protocol wrong type for socket\0"),           // EPROTOTYPE
    (92, "Protocol not available\0"),                   // ENOPROTOOPT
    (93, "Protocol not supported\0"),                   // EPROTONOSUPPORT
    (94, "Socket type not supported\0"),                // ESOCKTNOSUPPORT
    (96, "Protocol family not supported\0"),            // EPFNOSUPPORT
    (97, "Address family not supported by protocol\0"), // EAFNOSUPPORT
    (98, "Address in use\0"),                           // EADDRINUSE
    (99, "Address not available\0"),                    // EADDRNOTAVAIL
    (100, "Network is down\0"),                         // ENETDOWN
    (101, "Network unreachable\0"),                     // ENETUNREACH
    (102, "Connection reset by network\0"),             // ENETRESET
    (103, "Connection aborted\0"),                      // ECONNABORTED
    (104, "Connection reset by peer\0"),                // ECONNRESET
    (105, "No buffer space available\0"),               // ENOBUFS
    (106, "Socket is connected\0"),                     // EISCONN
    (107, "Socket not connected\0"),                    // ENOTCONN
    (108, "Cannot send after socket shutdown\0"),       // ESHUTDOWN
    (110, "Operation timed out\0"),                     // ETIMEDOUT
    (111, "Connection refused\0"),                      // ECONNREFUSED
    (112, "Host is down\0"),                            // EHOSTDOWN
    (113, "Host is unreachable\0"),                     // EHOSTUNREACH
    (114, "Operation already in progress\0"),           // EALREADY
    (115, "Operation in progress\0"),                   // EINPROGRESS
    (116, "Stale file handle\0"),                       // ESTALE
    (121, "Remote I/O error\0"),                        // EREMOTEIO
    (122, "Quota exceeded\0"),                          // EDQUOT
    (123, "No medium found\0"),                         // ENOMEDIUM
    (124, "Wrong medium type\0"),                       // EMEDIUMTYPE
    (125, "Operation canceled\0"),                      // ECANCELED
    (126, "Required key not available\0"),              // ENOKEY
    (127, "Key has expired\0"),                         // EKEYEXPIRED
    (128, "Key has been revoked\0"),                    // EKEYREVOKED
    (129, "Key was rejected by service\0"),             // EKEYREJECTED
    (130, "Previous owner died\0"),                     // EOWNERDEAD
    (131, "State not recoverable\0"),                   // ENOTRECOVERABLE
];

/// musl's catch-all for codes not in the table.
pub const UNKNOWN: &str = "No error information\0";

/// The message for errno `e`, NUL-terminated.
pub fn strerror(e: i32) -> &'static str {
    match MESSAGES.binary_search_by_key(&e, |&(n, _)| n) {
        Ok(i) => MESSAGES[i].1,
        Err(_) => UNKNOWN,
    }
}

/// strerror_r(3) XSI core: copy the message (truncated if needed) into
/// `buf`; returns 0, or ERANGE (34) when it did not fit, EINVAL-style
/// pass-through is the caller's concern. Always NUL-terminates when
/// buflen > 0.
pub fn strerror_r(e: i32, buf: &mut [u8]) -> i32 {
    let msg = strerror(e).as_bytes(); // includes the trailing NUL
    if buf.is_empty() {
        return 34;
    }
    if msg.len() <= buf.len() {
        buf[..msg.len()].copy_from_slice(msg);
        0
    } else {
        let n = buf.len() - 1;
        buf[..n].copy_from_slice(&msg[..n]);
        buf[n] = 0;
        34
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn known_and_unknown() {
        assert_eq!(super::strerror(2), "No such file or directory\0");
        assert_eq!(super::strerror(12), "Out of memory\0");
        assert_eq!(super::strerror(34), "Result not representable\0");
        assert_eq!(super::strerror(99999), super::UNKNOWN);
        // table must be sorted for the binary search
        assert!(super::MESSAGES.windows(2).all(|w| w[0].0 < w[1].0));
        let mut buf = [0u8; 64];
        assert_eq!(super::strerror_r(2, &mut buf), 0);
        assert_eq!(&buf[..26], b"No such file or directory\0");
        let mut tiny = [0u8; 4];
        assert_eq!(super::strerror_r(2, &mut tiny), 34);
        assert_eq!(&tiny, b"No \0");
    }
}
