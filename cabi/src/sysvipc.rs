//! SysV IPC (shm/sem/msg) + ftok: pure syscall delegation (musl src/ipc,
//! MIT). On x86_64/aarch64/riscv64 the direct syscalls exist, IPC_64 is 0
//! and the musl struct layouts (shmid_ds/semid_ds/msqid_ds, time64
//! native) equal the kernel layouts, so every ctl cmd and struct passes
//! through untouched. The only userspace logic is musl's two guards:
//! shmget clamps size > PTRDIFF_MAX to SIZE_MAX (forces the kernel's
//! ENOMEM instead of a truncated size) and semget bounds nsems to the
//! POSIX-visible unsigned short range.

use crate::errno::err;
use core::ffi::{c_int, c_void};

#[inline]
fn ret(r: isize) -> c_int {
    crate::errno::set_errno_neg(r) as c_int
}

/// ftok(3): stat-based key derivation, musl-exact
/// ((ino & 0xffff) | ((dev & 0xff) << 16) | ((id & 0xff) << 24)).
///
/// # Safety
/// `path` NUL-terminated.
#[no_mangle]
pub unsafe extern "C" fn steelc_ftok(path: *const u8, id: c_int) -> c_int {
    const AT_FDCWD: c_int = -100;
    // Kernel struct stat on our arches: st_dev u64 at 0, st_ino u64 at 8.
    let mut st = [0u64; 18];
    // SAFETY: caller contract; st is a 144-byte stat buffer.
    let r = unsafe { steelc_sys::fstatat(AT_FDCWD, path, st.as_mut_ptr().cast(), 0) };
    if r < 0 {
        steelc_rt::errno::set(-(r as i32));
        return -1;
    }
    let (dev, ino) = (st[0], st[1]);
    ((ino & 0xffff) | ((dev & 0xff) << 16) | (((id as u64) & 0xff) << 24)) as c_int
}

/// shmget(2).
#[no_mangle]
pub extern "C" fn steelc_shmget(key: c_int, mut size: usize, flag: c_int) -> c_int {
    if size > isize::MAX as usize {
        size = usize::MAX; // musl: force the kernel's ENOMEM/EINVAL path
    }
    ret(steelc_sys::shmget(key, size, flag))
}

/// shmat(2): the error window is the top SHMLBA bytes (musl's check).
///
/// # Safety
/// shmat contract.
#[no_mangle]
pub unsafe extern "C" fn steelc_shmat(id: c_int, addr: *const c_void, flag: c_int) -> *mut c_void {
    // SAFETY: caller contract.
    let r = unsafe { steelc_sys::shmat(id, addr.cast(), flag) };
    if (-4095..0).contains(&r) {
        steelc_rt::errno::set(-(r as i32));
        return usize::MAX as *mut c_void;
    }
    r as *mut c_void
}

/// shmdt(2).
///
/// # Safety
/// `addr` a previous shmat return value.
#[no_mangle]
pub unsafe extern "C" fn steelc_shmdt(addr: *const c_void) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::shmdt(addr.cast()) })
}

/// shmctl(2) (IPC_64 == 0 on our arches: cmd passes through).
///
/// # Safety
/// `buf` NULL or a valid struct shmid_ds per cmd.
#[no_mangle]
pub unsafe extern "C" fn steelc_shmctl(id: c_int, cmd: c_int, buf: *mut u8) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::shmctl(id, cmd, buf) })
}

/// semget(2). nsems above the userspace unsigned short range is EINVAL
/// before the kernel sees it (musl: the kernel's own check uses the
/// wrong type).
#[no_mangle]
pub extern "C" fn steelc_semget(key: c_int, n: c_int, flag: c_int) -> c_int {
    if n > u16::MAX as c_int {
        steelc_rt::errno::set(err::EINVAL);
        return -1;
    }
    ret(steelc_sys::semget(key, n, flag))
}

/// semop(2).
///
/// # Safety
/// `ops` valid for `n` struct sembuf entries.
#[no_mangle]
pub unsafe extern "C" fn steelc_semop(id: c_int, ops: *mut u8, n: usize) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::semop(id, ops, n) })
}

/// semtimedop(2).
///
/// # Safety
/// `ops` valid for `n` entries; `ts` NULL or a valid timespec.
#[no_mangle]
pub unsafe extern "C" fn steelc_semtimedop(
    id: c_int,
    ops: *mut u8,
    n: usize,
    ts: *const u8,
) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::semtimedop(id, ops, n, ts) })
}

/// semctl(2). Variadic in the ABI; the union semun slot passes through
/// raw (register-compatible, musl's shim does the same).
///
/// # Safety
/// `arg` per the cmd's contract.
#[no_mangle]
pub unsafe extern "C" fn steelc_semctl(id: c_int, num: c_int, cmd: c_int, arg: usize) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::semctl(id, num, cmd, arg) })
}

/// msgget(2).
#[no_mangle]
pub extern "C" fn steelc_msgget(key: c_int, flag: c_int) -> c_int {
    ret(steelc_sys::msgget(key, flag))
}

/// msgsnd(2).
///
/// # Safety
/// `msg` a valid msgbuf with `len` payload bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_msgsnd(
    q: c_int,
    msg: *const c_void,
    len: usize,
    flag: c_int,
) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::msgsnd(q, msg.cast(), len, flag) })
}

/// msgrcv(2).
///
/// # Safety
/// `msg` a valid msgbuf with room for `len` payload bytes.
#[no_mangle]
pub unsafe extern "C" fn steelc_msgrcv(
    q: c_int,
    msg: *mut c_void,
    len: usize,
    ty: isize,
    flag: c_int,
) -> isize {
    // SAFETY: caller contract.
    crate::errno::set_errno_neg(unsafe { steelc_sys::msgrcv(q, msg.cast(), len, ty, flag) })
}

/// msgctl(2).
///
/// # Safety
/// `buf` NULL or a valid struct msqid_ds per cmd.
#[no_mangle]
pub unsafe extern "C" fn steelc_msgctl(q: c_int, cmd: c_int, buf: *mut u8) -> c_int {
    // SAFETY: caller contract.
    ret(unsafe { steelc_sys::msgctl(q, cmd, buf) })
}
