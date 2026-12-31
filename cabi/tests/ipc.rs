//! Hosted conformance tests: POSIX mqueue and SysV IPC roundtrips
//! against the real kernel (both run unprivileged; qemu-user runners
//! exercise the per-arch syscall numbers).

use core::sync::atomic::{AtomicU32, Ordering};
use std::ffi::CString;
use steelc_cabi::{mqueue, sysvipc};

const O_RDWR: i32 = 0o2;
const O_CREAT: i32 = 0o100;
const O_EXCL: i32 = 0o200;
const O_NONBLOCK: i32 = 0o4000;
const EINVAL: i32 = 22;
const ENAMETOOLONG: i32 = 36;
const EAGAIN: i32 = 11;
const IPC_PRIVATE: i32 = 0;
const IPC_CREAT: i32 = 0o1000;
const IPC_RMID: i32 = 0;
const IPC_STAT: i32 = 2;

fn errno() -> i32 {
    steelc_rt::errno::get()
}

/// struct mq_attr: 8 longs.
#[repr(C)]
#[derive(Default, Clone, Copy)]
struct MqAttr {
    flags: i64,
    maxmsg: i64,
    msgsize: i64,
    curmsgs: i64,
    unused: [i64; 4],
}

fn uniq(tag: &str) -> CString {
    CString::new(format!("/steelc-{tag}-{}", std::process::id())).unwrap()
}

#[test]
fn mq_roundtrip_send_receive_attr() {
    let name = uniq("rt");
    let attr = MqAttr {
        maxmsg: 4,
        msgsize: 64,
        ..Default::default()
    };
    let mqd = unsafe {
        mqueue::steelc_mq_open(
            name.as_ptr(),
            O_RDWR | O_CREAT | O_EXCL | O_NONBLOCK,
            0o600,
            (&raw const attr).cast(),
        )
    };
    if mqd < 0 && errno() == 38 {
        eprintln!("mq syscalls unavailable (ENOSYS); skipping");
        return;
    }
    assert!(mqd >= 0, "mq_open failed: errno {}", errno());

    // getattr reflects what we created.
    let mut got = MqAttr::default();
    assert_eq!(
        unsafe { mqueue::steelc_mq_getattr(mqd, (&raw mut got).cast()) },
        0
    );
    assert_eq!(got.maxmsg, 4);
    assert_eq!(got.msgsize, 64);
    assert_eq!(got.curmsgs, 0);

    // send / receive with priority.
    let msg = b"steelc mqueue";
    assert_eq!(
        unsafe { mqueue::steelc_mq_send(mqd, msg.as_ptr().cast(), msg.len(), 7) },
        0
    );
    let mut got2 = MqAttr::default();
    unsafe { mqueue::steelc_mq_getattr(mqd, (&raw mut got2).cast()) };
    assert_eq!(got2.curmsgs, 1);

    let mut buf = [0u8; 64];
    let mut prio = 0u32;
    let n = unsafe {
        mqueue::steelc_mq_receive(mqd, buf.as_mut_ptr().cast(), buf.len(), &raw mut prio)
    };
    assert_eq!(n, msg.len() as isize);
    assert_eq!(&buf[..msg.len()], msg);
    assert_eq!(prio, 7);

    // Empty + O_NONBLOCK: EAGAIN.
    let n = unsafe {
        mqueue::steelc_mq_receive(
            mqd,
            buf.as_mut_ptr().cast(),
            buf.len(),
            std::ptr::null_mut(),
        )
    };
    assert_eq!(n, -1);
    assert_eq!(errno(), EAGAIN);

    // setattr: toggle O_NONBLOCK off, old attrs come back.
    let newa = MqAttr::default();
    let mut olda = MqAttr::default();
    assert_eq!(
        unsafe { mqueue::steelc_mq_setattr(mqd, (&raw const newa).cast(), (&raw mut olda).cast()) },
        0
    );
    assert_eq!(olda.flags & O_NONBLOCK as i64, O_NONBLOCK as i64);

    assert_eq!(mqueue::steelc_mq_close(mqd), 0);
    assert_eq!(unsafe { mqueue::steelc_mq_unlink(name.as_ptr()) }, 0);
}

#[test]
fn mq_name_validation() {
    // Embedded slash: EINVAL at the libc edge (shm-style validation).
    let bad = CString::new("/steelc/slash").unwrap();
    assert_eq!(
        unsafe { mqueue::steelc_mq_open(bad.as_ptr(), O_RDWR, 0, std::ptr::null()) },
        -1
    );
    assert_eq!(errno(), EINVAL);
    // "." and ".." rejected.
    for n in ["/.", "/.."] {
        let bad = CString::new(n).unwrap();
        assert_eq!(unsafe { mqueue::steelc_mq_unlink(bad.as_ptr()) }, -1);
        assert_eq!(errno(), EINVAL);
    }
    // Over NAME_MAX: ENAMETOOLONG.
    let long = CString::new(format!("/{}", "x".repeat(300))).unwrap();
    assert_eq!(
        unsafe { mqueue::steelc_mq_open(long.as_ptr(), O_RDWR, 0, std::ptr::null()) },
        -1
    );
    assert_eq!(errno(), ENAMETOOLONG);
}

static NOTIFIED: AtomicU32 = AtomicU32::new(0);

extern "C" fn on_notify(val: usize) {
    NOTIFIED.store(val as u32, Ordering::Release);
}

#[test]
fn mq_notify_sigev_thread() {
    let name = uniq("ntf");
    let attr = MqAttr {
        maxmsg: 4,
        msgsize: 32,
        ..Default::default()
    };
    let mqd = unsafe {
        mqueue::steelc_mq_open(
            name.as_ptr(),
            O_RDWR | O_CREAT | O_EXCL,
            0o600,
            (&raw const attr).cast(),
        )
    };
    if mqd < 0 {
        eprintln!("mq unavailable (errno {}); skipping", errno());
        return;
    }

    // musl-layout sigevent: value, signo, notify, fn, attrs, pad to 64.
    #[repr(C)]
    struct Sigevent {
        value: usize,
        signo: i32,
        notify: i32,
        func: usize,
        attrs: usize,
        pad: [u8; 32],
    }
    let sev = Sigevent {
        value: 42,
        signo: 0,
        notify: 2, // SIGEV_THREAD
        func: on_notify as *const () as usize,
        attrs: 0,
        pad: [0; 32],
    };
    let nr = unsafe { mqueue::steelc_mq_notify(mqd, (&raw const sev).cast()) };
    if nr == -1 && errno() == 38 {
        // qemu-user has no mq_notify; the native host run covers this.
        eprintln!("mq_notify unavailable (ENOSYS); skipping");
        mqueue::steelc_mq_close(mqd);
        unsafe { mqueue::steelc_mq_unlink(name.as_ptr()) };
        return;
    }
    assert_eq!(nr, 0, "mq_notify: errno {}", errno());

    let msg = b"wake";
    assert_eq!(
        unsafe { mqueue::steelc_mq_send(mqd, msg.as_ptr().cast(), msg.len(), 0) },
        0
    );
    // The helper thread recv()s the kernel cookie and runs the callback.
    let mut waited = 0;
    while NOTIFIED.load(Ordering::Acquire) == 0 && waited < 5000 {
        std::thread::sleep(std::time::Duration::from_millis(2));
        waited += 2;
    }
    assert_eq!(
        NOTIFIED.load(Ordering::Acquire),
        42,
        "notification never fired"
    );

    mqueue::steelc_mq_close(mqd);
    unsafe { mqueue::steelc_mq_unlink(name.as_ptr()) };
}

#[test]
fn sysv_shm_roundtrip() {
    let id = sysvipc::steelc_shmget(IPC_PRIVATE, 4096, IPC_CREAT | 0o600);
    assert!(id >= 0, "shmget: errno {}", errno());
    let p = unsafe { sysvipc::steelc_shmat(id, std::ptr::null(), 0) };
    assert_ne!(p as usize, usize::MAX, "shmat: errno {}", errno());
    unsafe {
        std::ptr::write_bytes(p.cast::<u8>(), 0xa5, 4096);
        assert_eq!(*p.cast::<u8>().add(4095), 0xa5);
    }
    // IPC_STAT sees our size.
    let mut ds = [0u8; 112]; // struct shmid_ds
    assert_eq!(
        unsafe { sysvipc::steelc_shmctl(id, IPC_STAT, ds.as_mut_ptr()) },
        0
    );
    // shm_segsz is a size_t right after the 48-byte ipc_perm.
    let segsz = usize::from_ne_bytes(ds[48..56].try_into().unwrap());
    assert_eq!(segsz, 4096);
    assert_eq!(unsafe { sysvipc::steelc_shmdt(p) }, 0);
    assert_eq!(
        unsafe { sysvipc::steelc_shmctl(id, IPC_RMID, std::ptr::null_mut()) },
        0
    );
}

#[test]
fn sysv_sem_roundtrip() {
    const GETVAL: i32 = 12;
    const SETVAL: i32 = 16;
    let id = sysvipc::steelc_semget(IPC_PRIVATE, 1, IPC_CREAT | 0o600);
    assert!(id >= 0, "semget: errno {}", errno());
    // nsems out of range: EINVAL before the syscall.
    assert_eq!(sysvipc::steelc_semget(IPC_PRIVATE, 70000, IPC_CREAT), -1);
    assert_eq!(errno(), EINVAL);

    assert_eq!(unsafe { sysvipc::steelc_semctl(id, 0, SETVAL, 3) }, 0);
    assert_eq!(unsafe { sysvipc::steelc_semctl(id, 0, GETVAL, 0) }, 3);

    // struct sembuf { u16 num; i16 op; i16 flg; } — one P operation.
    let mut op: [i16; 3] = [0, -1, 0];
    assert_eq!(
        unsafe { sysvipc::steelc_semop(id, op.as_mut_ptr().cast(), 1) },
        0
    );
    assert_eq!(unsafe { sysvipc::steelc_semctl(id, 0, GETVAL, 0) }, 2);
    // semtimedop V operation.
    op[1] = 1;
    assert_eq!(
        unsafe { sysvipc::steelc_semtimedop(id, op.as_mut_ptr().cast(), 1, std::ptr::null()) },
        0
    );
    assert_eq!(unsafe { sysvipc::steelc_semctl(id, 0, GETVAL, 0) }, 3);
    assert_eq!(unsafe { sysvipc::steelc_semctl(id, 0, IPC_RMID, 0) }, 0);
}

#[test]
fn sysv_msg_roundtrip() {
    let id = sysvipc::steelc_msgget(IPC_PRIVATE, IPC_CREAT | 0o600);
    assert!(id >= 0, "msgget: errno {}", errno());

    #[repr(C)]
    struct Msg {
        mtype: i64,
        text: [u8; 16],
    }
    let snd = Msg {
        mtype: 3,
        text: *b"steelc sysv msg\0",
    };
    assert_eq!(
        unsafe { sysvipc::steelc_msgsnd(id, (&raw const snd).cast(), 16, 0) },
        0
    );
    let mut rcv = Msg {
        mtype: 0,
        text: [0; 16],
    };
    let n = unsafe { sysvipc::steelc_msgrcv(id, (&raw mut rcv).cast(), 16, 3, 0) };
    assert_eq!(n, 16);
    assert_eq!(rcv.mtype, 3);
    assert_eq!(rcv.text, snd.text);
    assert_eq!(
        unsafe { sysvipc::steelc_msgctl(id, IPC_RMID, std::ptr::null_mut()) },
        0
    );
}

#[test]
fn ftok_matches_musl_formula() {
    use std::os::unix::fs::MetadataExt;
    let path = CString::new(".").unwrap();
    let k = unsafe { sysvipc::steelc_ftok(path.as_ptr().cast(), 0x68) };
    let md = std::fs::metadata(".").unwrap();
    let expect =
        ((md.ino() & 0xffff) | ((md.dev() & 0xff) << 16) | ((0x68u64 & 0xff) << 24)) as i32;
    assert_eq!(k, expect);
    // Nonexistent path: -1.
    let bad = CString::new("/definitely/not/here").unwrap();
    assert_eq!(unsafe { sysvipc::steelc_ftok(bad.as_ptr().cast(), 1) }, -1);
}
