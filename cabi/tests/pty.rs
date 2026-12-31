//! Hosted pty + termios tests: open/unlock/ptsname, echo through the
//! master/slave pair, and the termios field helpers.

use std::ffi::CStr;
use steelc_cabi::posix;

const O_RDWR: i32 = 0o2;
const O_NOCTTY: i32 = 0o400;

fn errno() -> i32 {
    steelc_rt::errno::get()
}

fn read_fd(fd: i32, buf: &mut [u8]) -> isize {
    steelc_sys::read(fd as isize, buf)
}

fn write_fd(fd: i32, buf: &[u8]) -> isize {
    steelc_sys::write(fd as isize, buf)
}

#[test]
fn pty_open_unlock_ptsname_echo() {
    let m = posix::steelc_posix_openpt(O_RDWR | O_NOCTTY);
    assert!(m >= 0, "posix_openpt: errno {}", errno());
    assert_eq!(posix::steelc_grantpt(m), 0);
    assert_eq!(posix::steelc_unlockpt(m), 0);

    // ptsname_r: bounds-checked.
    let mut buf = [0 as std::ffi::c_char; 32];
    assert_eq!(
        unsafe { posix::steelc_ptsname_r(m, buf.as_mut_ptr(), 32) },
        0
    );
    let name = unsafe { CStr::from_ptr(buf.as_ptr()) };
    let s = name.to_str().unwrap();
    assert!(s.starts_with("/dev/pts/"), "{s}");
    // Too-small buffer: ERANGE (34).
    assert_eq!(
        unsafe { posix::steelc_ptsname_r(m, buf.as_mut_ptr(), 4) },
        34
    );
    // NULL buffer: ERANGE, no crash.
    assert_eq!(
        unsafe { posix::steelc_ptsname_r(m, std::ptr::null_mut(), 100) },
        34
    );
    // ptsname agrees.
    let p = posix::steelc_ptsname(m);
    assert!(!p.is_null());
    assert_eq!(unsafe { CStr::from_ptr(p) }.to_str().unwrap(), s);
    // Not a pty: an error, not a stale result.
    let devnull =
        unsafe { steelc_sys::openat(-100, c"/dev/null".as_ptr().cast(), O_RDWR as usize, 0) }
            as i32;
    assert_ne!(
        unsafe { posix::steelc_ptsname_r(devnull, buf.as_mut_ptr(), 32) },
        0
    );
    steelc_sys::close(devnull as isize);

    // Open the slave, make it raw, push bytes through both directions.
    let sfd =
        unsafe { steelc_sys::openat(-100, name.as_ptr().cast(), (O_RDWR | O_NOCTTY) as usize, 0) }
            as i32;
    assert!(sfd >= 0);
    let mut tio = [0u8; 60];
    assert_eq!(unsafe { posix::steelc_tcgetattr(sfd, tio.as_mut_ptr()) }, 0);
    unsafe { posix::steelc_cfmakeraw(tio.as_mut_ptr().cast()) };
    assert_eq!(unsafe { posix::steelc_tcsetattr(sfd, 0, tio.as_ptr()) }, 0);

    assert_eq!(write_fd(m, b"ping"), 4);
    let mut rbuf = [0u8; 16];
    assert_eq!(read_fd(sfd, &mut rbuf), 4);
    assert_eq!(&rbuf[..4], b"ping");

    assert_eq!(write_fd(sfd, b"pong"), 4);
    assert_eq!(posix::steelc_tcdrain(sfd), 0);
    let mut rbuf = [0u8; 16];
    assert_eq!(read_fd(m, &mut rbuf), 4);
    assert_eq!(&rbuf[..4], b"pong");

    // tcflush on an empty queue succeeds; bad queue selector is EINVAL.
    assert_eq!(posix::steelc_tcflush(sfd, 2 /* TCIOFLUSH */), 0);
    assert_eq!(posix::steelc_tcflush(sfd, 99), -1);

    steelc_sys::close(sfd as isize);
    steelc_sys::close(m as isize);
}

#[test]
fn openpty_pair() {
    let mut m = -1;
    let mut s = -1;
    let mut name = [0 as std::ffi::c_char; 32];
    assert_eq!(
        unsafe {
            posix::steelc_openpty(
                &raw mut m,
                &raw mut s,
                name.as_mut_ptr(),
                std::ptr::null(),
                std::ptr::null(),
            )
        },
        0
    );
    assert!(m >= 0 && s >= 0);
    let n = unsafe { CStr::from_ptr(name.as_ptr()) }.to_str().unwrap();
    assert!(n.starts_with("/dev/pts/"), "{n}");

    // The pair is live: master -> slave.
    let mut tio = [0u8; 60];
    unsafe {
        posix::steelc_tcgetattr(s, tio.as_mut_ptr());
        posix::steelc_cfmakeraw(tio.as_mut_ptr().cast());
        posix::steelc_tcsetattr(s, 0, tio.as_ptr());
    }
    assert_eq!(write_fd(m, b"xy"), 2);
    let mut rbuf = [0u8; 8];
    assert_eq!(read_fd(s, &mut rbuf), 2);
    assert_eq!(&rbuf[..2], b"xy");

    steelc_sys::close(s as isize);
    steelc_sys::close(m as isize);
}

#[test]
fn termios_field_helpers() {
    const B9600: u32 = 0o15;
    const B38400: u32 = 0o17;
    let mut tio = posix::Termios {
        c_iflag: !0,
        c_oflag: !0,
        c_cflag: !0,
        c_lflag: !0,
        c_line: 0,
        c_cc: [0xff; 32],
        c_ispeed: 0,
        c_ospeed: 0,
    };
    unsafe { posix::steelc_cfmakeraw(&raw mut tio) };
    assert_eq!(tio.c_oflag & 1, 0); // OPOST cleared
    assert_eq!(tio.c_lflag & 0o10, 0); // ECHO cleared
    assert_eq!(tio.c_cflag & 0o60, 0o60); // CS8
    assert_eq!(tio.c_cc[6], 1); // VMIN
    assert_eq!(tio.c_cc[5], 0); // VTIME

    assert_eq!(unsafe { posix::steelc_cfsetospeed(&raw mut tio, B9600) }, 0);
    assert_eq!(unsafe { posix::steelc_cfgetospeed(&raw const tio) }, B9600);
    assert_eq!(unsafe { posix::steelc_cfgetispeed(&raw const tio) }, B9600);
    // ispeed 0 keeps the output speed.
    assert_eq!(unsafe { posix::steelc_cfsetispeed(&raw mut tio, 0) }, 0);
    assert_eq!(unsafe { posix::steelc_cfgetospeed(&raw const tio) }, B9600);
    assert_eq!(
        unsafe { posix::steelc_cfsetispeed(&raw mut tio, B38400) },
        0
    );
    assert_eq!(unsafe { posix::steelc_cfgetospeed(&raw const tio) }, B38400);
    // Garbage speed: EINVAL.
    assert_eq!(
        unsafe { posix::steelc_cfsetospeed(&raw mut tio, 0x1234_0000) },
        -1
    );
    assert_eq!(errno(), 22);
}
