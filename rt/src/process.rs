//! posix_spawn core: musl's model, ported. The child is created with
//! clone(CLONE_VM|CLONE_VFORK|SIGCHLD) on a dedicated stack — the parent
//! is suspended until the child execs or exits, so "fork" never copies
//! page tables and the child may read parent memory (request, fd-op
//! chain) without racing it. Every child-side failure is reported
//! through a CLOEXEC pipe: the child writes the positive errno (one
//! atomic <= PIPE_BUF write) and _exits 127; the parent reads either
//! the error (then reaps the corpse) or EOF (the exec succeeded).
//!
//! Safety rules inside the child (it shares the address space):
//! raw syscalls only — no allocator, no errno writes (the TCB is the
//! parent thread's), no locks. All signals are blocked across the clone
//! so no parent handler can run in the child before dispositions are
//! reset to SIG_DFL/SIG_IGN.
//!
//! Security deviation from musl (documented in SECURITY.md): musl's
//! posix_spawnp smuggles an exec-function pointer through the
//! user-visible `posix_spawnattr_t.__fn` field; we never read function
//! pointers from user-writable memory — the exec hook travels in the
//! internal request struct only, and `__fn` is dead padding.

use crate::arch;
use core::sync::atomic::{AtomicU32, AtomicU64, Ordering};
use steelc_sys as sys;

// clone(2) flag bits (linux/sched.h).
const CLONE_VM: usize = 0x100;
const CLONE_VFORK: usize = 0x4000;
const SIGCHLD: usize = 17;

// posix_spawn attr flags (spawn.h, musl values).
/// POSIX_SPAWN_RESETIDS.
pub const SPAWN_RESETIDS: i32 = 1;
/// POSIX_SPAWN_SETPGROUP.
pub const SPAWN_SETPGROUP: i32 = 2;
/// POSIX_SPAWN_SETSIGDEF.
pub const SPAWN_SETSIGDEF: i32 = 4;
/// POSIX_SPAWN_SETSIGMASK.
pub const SPAWN_SETSIGMASK: i32 = 8;
/// POSIX_SPAWN_SETSCHEDPARAM (accepted, ENOSYS at set time, as musl).
pub const SPAWN_SETSCHEDPARAM: i32 = 16;
/// POSIX_SPAWN_SETSCHEDULER.
pub const SPAWN_SETSCHEDULER: i32 = 32;
/// POSIX_SPAWN_USEVFORK (no-op: the implementation always vforks).
pub const SPAWN_USEVFORK: i32 = 64;
/// POSIX_SPAWN_SETSID.
pub const SPAWN_SETSID: i32 = 128;
/// All flag bits posix_spawnattr_setflags accepts (musl's set).
pub const SPAWN_ALL_FLAGS: i32 = SPAWN_RESETIDS
    | SPAWN_SETPGROUP
    | SPAWN_SETSIGDEF
    | SPAWN_SETSIGMASK
    | SPAWN_SETSCHEDPARAM
    | SPAWN_SETSCHEDULER
    | SPAWN_USEVFORK
    | SPAWN_SETSID;

/// fd-op commands (musl fdop.h values).
pub const FDOP_CLOSE: i32 = 1;
/// dup2(srcfd, fd).
pub const FDOP_DUP2: i32 = 2;
/// open(path, oflag, mode) onto fd.
pub const FDOP_OPEN: i32 = 3;
/// chdir(path).
pub const FDOP_CHDIR: i32 = 4;
/// fchdir(fd).
pub const FDOP_FCHDIR: i32 = 5;

const EINTR: isize = -4;
const EPIPE: isize = -32;
const EBADF: i32 = 9;
const ENOMEM: i32 = 12;
const ENOENT: i32 = 2;

/// One file action. Heap node (steelc_alloc) with the path bytes inline
/// after the header, NUL-terminated. The chain head is the NEWEST entry
/// (musl's prepend order); the child walks to the tail and applies
/// backwards, i.e. in insertion order.
#[repr(C)]
pub struct FdOp {
    /// Toward older entries.
    pub next: *mut FdOp,
    /// Toward newer entries.
    pub prev: *mut FdOp,
    /// FDOP_* command.
    pub cmd: i32,
    /// Target fd (or the fchdir fd).
    pub fd: i32,
    /// dup2 source fd.
    pub srcfd: i32,
    /// open(2) flags.
    pub oflag: i32,
    /// open(2) create mode.
    pub mode: u32,
}

/// Allocate an FdOp with `path` (no NUL) stored inline. Null on ENOMEM.
pub fn fdop_new(cmd: i32, fd: i32, srcfd: i32, oflag: i32, mode: u32, path: &[u8]) -> *mut FdOp {
    let total = size_of::<FdOp>() + path.len() + 1;
    let p = steelc_alloc::malloc(total);
    if p.is_null() {
        return core::ptr::null_mut();
    }
    let op = p.cast::<FdOp>();
    // SAFETY: fresh allocation of `total` bytes.
    unsafe {
        op.write(FdOp {
            next: core::ptr::null_mut(),
            prev: core::ptr::null_mut(),
            cmd,
            fd,
            srcfd,
            oflag,
            mode,
        });
        let dst = p.add(size_of::<FdOp>());
        core::ptr::copy_nonoverlapping(path.as_ptr(), dst, path.len());
        *dst.add(path.len()) = 0;
    }
    op
}

/// The inline path of an op (NUL-terminated).
///
/// # Safety
/// `op` came from `fdop_new`.
pub unsafe fn fdop_path(op: *const FdOp) -> *const u8 {
    // SAFETY: fdop_new placed the path right after the header.
    unsafe { op.cast::<u8>().add(size_of::<FdOp>()) }
}

/// Prepend `op` to the chain at `head` (musl's insertion order).
///
/// # Safety
/// `head` is the chain-head slot; `op` a fresh fdop_new node.
pub unsafe fn fdop_push(head: *mut *mut FdOp, op: *mut FdOp) {
    // SAFETY: caller contract.
    unsafe {
        (*op).next = *head;
        if !(*head).is_null() {
            (**head).prev = op;
        }
        *head = op;
    }
}

/// Free a whole chain.
///
/// # Safety
/// Every node came from `fdop_new`; nobody uses the chain afterwards.
pub unsafe fn fdop_free_chain(mut head: *mut FdOp) {
    while !head.is_null() {
        // SAFETY: caller contract; next read before the node dies.
        unsafe {
            let next = (*head).next;
            steelc_alloc::free(head.cast());
            head = next;
        }
    }
}

/// The exec hook the child calls: plain execve, or the PATH-searching
/// variant for posix_spawnp. Returns only on failure, with -errno.
/// Internal function pointer — never read from user memory (SECURITY.md).
pub type ExecHook =
    unsafe fn(path: *const u8, argv: *const *const u8, envp: *const *const u8) -> isize;

/// A parsed spawn request (cabi converts the musl ABI structs into this).
pub struct SpawnReq {
    /// Program path (or bare name when `exec` searches PATH).
    pub path: *const u8,
    /// argv, NULL-terminated.
    pub argv: *const *const u8,
    /// envp, NULL-terminated (NULL allowed: kernel treats it as empty).
    pub envp: *const *const u8,
    /// POSIX_SPAWN_* flags.
    pub flags: i32,
    /// Process group for SETPGROUP.
    pub pgrp: i32,
    /// First word of the SETSIGDEF sigset (signals 1..=64).
    pub def: u64,
    /// First word of the SETSIGMASK sigset.
    pub mask: u64,
    /// File-action chain head (newest first), or null.
    pub fdops: *const FdOp,
    /// How the child execs.
    pub exec: ExecHook,
}

/// Signals with a user-installed handler (not DFL/IGN), maintained by
/// sigaction (cabi). The spawn child resets exactly these to SIG_DFL —
/// musl's __get_handler_set optimization — instead of 64 blind
/// sigaction syscalls. Bits are only ever set (musl does the same).
static HANDLED: AtomicU64 = AtomicU64::new(0);

/// Record that `sig` got a real handler installed.
pub fn note_handler(sig: i32) {
    if (1..=64).contains(&sig) {
        HANDLED.fetch_or(1u64 << (sig - 1), Ordering::Relaxed);
    }
}

/// Serializes the spawn pipe window against fork: a fork between our
/// pipe2 and clone would inherit the (CLOEXEC, but fork doesn't exec)
/// read/write ends and could hold the parent's error read open forever.
/// musl guards this with __abort_lock; we use a dedicated futex lock
/// that `rt::fork` also takes around its clone.
static SPAWN_LOCK: AtomicU32 = AtomicU32::new(0);

pub(crate) fn spawn_lock() {
    loop {
        match SPAWN_LOCK.compare_exchange(0, 1, Ordering::Acquire, Ordering::Relaxed) {
            Ok(_) => return,
            Err(cur) => {
                if cur == 2
                    || SPAWN_LOCK
                        .compare_exchange(1, 2, Ordering::Acquire, Ordering::Relaxed)
                        .is_ok()
                {
                    sys::futex_wait(&SPAWN_LOCK, 2);
                }
            }
        }
    }
}

pub(crate) fn spawn_unlock() {
    if SPAWN_LOCK.swap(0, Ordering::Release) == 2 {
        sys::futex_wake(&SPAWN_LOCK, 1);
    }
}

/// Reset the lock in a fork child (single-threaded there).
pub(crate) fn spawn_lock_reset() {
    SPAWN_LOCK.store(0, Ordering::Relaxed);
}

/// What the child reads from the parent's frame (the parent is
/// vfork-suspended, so everything stays alive).
struct ChildArgs {
    pipe_r: i32,
    pipe_w: i32,
    oldmask: u64,
    req: *const SpawnReq,
}

const SIG_BLOCK: i32 = 0;
const SIG_SETMASK: i32 = 2;
const F_SETFD: i32 = 2;
const FD_CLOEXEC: usize = 1;

/// Kernel sigaction image for the child's raw disposition resets.
#[repr(C)]
struct KSig {
    handler: usize,
    flags: usize,
    #[cfg(target_arch = "x86_64")]
    restorer: usize,
    mask: u64,
}

impl KSig {
    const fn new(handler: usize) -> Self {
        KSig {
            handler,
            flags: 0,
            #[cfg(target_arch = "x86_64")]
            restorer: 0,
            mask: 0,
        }
    }
}

/// Child side: runs on the dedicated stack, raw syscalls only, never
/// returns (exec or _exit(127) after reporting through the pipe).
extern "C" fn spawn_child(argp: usize) -> ! {
    // SAFETY: the parent built a live ChildArgs/SpawnReq and is
    // suspended (CLONE_VFORK) until we exec or exit.
    let (args, req) = unsafe {
        let a = &*(argp as *const ChildArgs);
        (a, &*a.req)
    };
    let mut p = args.pipe_w;
    sys::close(args.pipe_r as isize);

    let err: i32;
    'fail: {
        // Reset dispositions BEFORE unblocking anything: a parent
        // handler must never run in the shared address space.
        let handled = HANDLED.load(Ordering::Relaxed);
        for sig in 1..=64i32 {
            let bit = 1u64 << (sig - 1);
            let set_def = req.flags & SPAWN_SETSIGDEF != 0 && req.def & bit != 0;
            if !set_def {
                if handled & bit == 0 {
                    continue;
                }
                // A handler existed at some point; keep SIG_IGN, reset
                // the rest to SIG_DFL (musl's exact dance).
                let mut old = KSig::new(0);
                // SAFETY: valid kernel sigaction out-param.
                unsafe {
                    sys::rt_sigaction(sig, core::ptr::null(), (&mut old as *mut KSig).cast())
                };
                if old.handler == 1 {
                    continue;
                }
            }
            let dfl = KSig::new(0);
            // SAFETY: valid kernel sigaction image.
            unsafe { sys::rt_sigaction(sig, (&dfl as *const KSig).cast(), core::ptr::null_mut()) };
        }

        if req.flags & SPAWN_SETSID != 0 {
            let r = sys::setsid();
            if r < 0 {
                err = -(r as i32);
                break 'fail;
            }
        }
        if req.flags & SPAWN_SETPGROUP != 0 {
            let r = sys::setpgid(0, req.pgrp);
            if r < 0 {
                err = -(r as i32);
                break 'fail;
            }
        }
        // Raw syscalls on purpose: a library setuid would try to
        // synchronize all threads and trash the suspended parent.
        if req.flags & SPAWN_RESETIDS != 0 {
            let r = sys::setgid(sys::getgid() as u32);
            let r2 = if r < 0 {
                r
            } else {
                sys::setuid(sys::getuid() as u32)
            };
            if r2 < 0 {
                err = -(r2 as i32);
                break 'fail;
            }
        }

        if !req.fdops.is_null() {
            // Walk to the oldest entry, then apply in insertion order.
            let mut op = req.fdops;
            // SAFETY: the chain is parent memory, alive and unchanged
            // while the parent is suspended.
            unsafe {
                while !(*op).next.is_null() {
                    op = (*op).next;
                }
                while !op.is_null() {
                    let o = &*op;
                    // An action on the pipe fd would clobber our error
                    // channel: move the pipe out of the way first.
                    if o.fd == p {
                        let np = sys::dup(p);
                        if np < 0 {
                            err = -(np as i32);
                            break 'fail;
                        }
                        sys::close(p as isize);
                        p = np as i32;
                    }
                    match o.cmd {
                        FDOP_CLOSE => {
                            sys::close(o.fd as isize);
                        }
                        FDOP_DUP2 => {
                            if o.srcfd == p {
                                err = EBADF;
                                break 'fail;
                            }
                            if o.srcfd != o.fd {
                                let r = sys::dup3(o.srcfd, o.fd, 0);
                                if r < 0 {
                                    err = -(r as i32);
                                    break 'fail;
                                }
                            } else {
                                // dup3 rejects equal fds; clear CLOEXEC
                                // instead (the POSIX adddup2 contract).
                                const F_GETFD: i32 = 1;
                                let fl = sys::fcntl(o.fd, F_GETFD, 0);
                                let r = if fl < 0 {
                                    fl
                                } else {
                                    sys::fcntl(o.fd, F_SETFD, fl as usize & !FD_CLOEXEC)
                                };
                                if r < 0 {
                                    err = -(r as i32);
                                    break 'fail;
                                }
                            }
                        }
                        FDOP_OPEN => {
                            let path = fdop_path(op);
                            let fd = sys::open_at(path, o.oflag as usize, o.mode as usize);
                            if fd < 0 {
                                err = -fd;
                                break 'fail;
                            }
                            if fd != o.fd {
                                let r = sys::dup3(fd, o.fd, 0);
                                sys::close(fd as isize);
                                if r < 0 {
                                    err = -(r as i32);
                                    break 'fail;
                                }
                            }
                        }
                        FDOP_CHDIR => {
                            let r = sys::chdir(fdop_path(op));
                            if r < 0 {
                                err = -(r as i32);
                                break 'fail;
                            }
                        }
                        FDOP_FCHDIR => {
                            let r = sys::fchdir(o.fd);
                            if r < 0 {
                                err = -(r as i32);
                                break 'fail;
                            }
                        }
                        _ => {}
                    }
                    op = o.prev;
                }
            }
        }

        // The dup above loses CLOEXEC; restore it (no threads here, no
        // atomicity needed — musl's reasoning).
        sys::fcntl(p, F_SETFD, FD_CLOEXEC);

        // Child signal mask: the attr's, or the parent's pre-spawn mask.
        let mask = if req.flags & SPAWN_SETSIGMASK != 0 {
            req.mask
        } else {
            args.oldmask
        };
        // SAFETY: 8-byte kernel sigset on the stack.
        unsafe { sys::rt_sigprocmask(SIG_SETMASK, &mask, core::ptr::null_mut()) };

        // SAFETY: path/argv/envp are the caller's execve contract.
        let r = unsafe { (req.exec)(req.path, req.argv, req.envp) };
        err = -(r as i32);
    }

    // sizeof(int) < PIPE_BUF: the write is atomic.
    if err != 0 {
        let buf = err.to_ne_bytes();
        loop {
            let r = sys::write(p as isize, &buf);
            if r >= 0 || r == EPIPE {
                break;
            }
            if r != EINTR {
                break;
            }
        }
    }
    sys::exit_group(127)
}

/// Dedicated child stack: lives in the suspended parent's frame.
/// 16 KiB covers the child entry, the fd-op walk and the PATH-search
/// buffer of the spawnp exec hook (musl gets by with 1024+PATH_MAX).
#[repr(align(16))]
struct ChildStack([u8; 16 * 1024]);

/// posix_spawn(3) core. Returns 0 and writes the child pid, or an errno.
///
/// # Safety
/// `req` fields follow the execve contract; `pid_out` is null or valid.
pub unsafe fn posix_spawn(pid_out: *mut i32, req: &SpawnReq) -> i32 {
    if req.path.is_null() {
        return ENOENT;
    }
    // Block ALL signals: the child starts with them blocked (no parent
    // handler can fire in the shared VM) and the parent's wait on the
    // pipe cannot be interrupted.
    let all = u64::MAX;
    let mut oldmask = 0u64;
    // SAFETY: 8-byte kernel sigsets on the stack.
    unsafe { sys::rt_sigprocmask(SIG_BLOCK, &all, &mut oldmask) };

    spawn_lock();
    let (pipe_r, pipe_w) = match sys::pipe2(0) {
        Ok(p) => p,
        Err(e) => {
            spawn_unlock();
            // SAFETY: restore the saved mask.
            unsafe { sys::rt_sigprocmask(SIG_SETMASK, &oldmask, core::ptr::null_mut()) };
            return -(e as i32);
        }
    };

    let args = ChildArgs {
        pipe_r,
        pipe_w,
        oldmask,
        req,
    };
    let mut stack = ChildStack([0; 16 * 1024]);
    let stack_top = stack.0.as_mut_ptr() as usize + stack.0.len();

    // SAFETY: fresh 16-aligned stack top; spawn_child never returns; the
    // CLONE_VFORK suspension keeps every borrowed frame alive.
    let pid = unsafe {
        arch::clone_legacy(
            CLONE_VM | CLONE_VFORK | SIGCHLD,
            stack_top,
            0,
            0,
            0,
            spawn_child,
            &args as *const ChildArgs as usize,
        )
    };
    // clone has returned: the child already execed or died. Close our
    // write end so the read below sees EOF on success.
    sys::close(pipe_w as isize);
    spawn_unlock();

    let mut ec: i32;
    if pid > 0 {
        let mut buf = [0u8; 4];
        let n = sys::read(pipe_r as isize, &mut buf);
        if n == 4 {
            ec = i32::from_ne_bytes(buf);
            // The child reported failure and _exited; reap it.
            let mut status = 0i32;
            sys::wait4(pid, &mut status, 0);
        } else {
            ec = 0;
        }
    } else {
        ec = -(pid as i32);
    }
    if ec < 0 {
        ec = ENOMEM; // defensive: never return a negative errno
    }
    sys::close(pipe_r as isize);
    // SAFETY: restore the saved mask.
    unsafe { sys::rt_sigprocmask(SIG_SETMASK, &oldmask, core::ptr::null_mut()) };

    if ec == 0 && !pid_out.is_null() {
        // SAFETY: pid_out valid per contract.
        unsafe { *pid_out = pid as i32 };
    }
    ec
}

/// Plain execve hook (posix_spawn).
///
/// # Safety
/// execve contract.
pub unsafe fn exec_plain(path: *const u8, argv: *const *const u8, envp: *const *const u8) -> isize {
    // SAFETY: caller contract.
    unsafe { sys::execve(path, argv, envp) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn spawn_path(path: &core::ffi::CStr) -> (i32, i32) {
        let argv = [path.as_ptr().cast::<u8>(), core::ptr::null()];
        let req = SpawnReq {
            path: path.as_ptr().cast(),
            argv: argv.as_ptr(),
            envp: core::ptr::null(),
            flags: 0,
            pgrp: 0,
            def: 0,
            mask: 0,
            fdops: core::ptr::null(),
            exec: exec_plain,
        };
        let mut pid = 0i32;
        // SAFETY: valid local request.
        let ec = unsafe { posix_spawn(&mut pid, &req) };
        (ec, pid)
    }

    #[test]
    fn spawn_true_and_reap() {
        let (ec, pid) = spawn_path(c"/bin/true");
        if ec == 22 || ec == 38 {
            return; // qemu-user without CLONE_VM|CLONE_VFORK support
        }
        assert_eq!(ec, 0);
        assert!(pid > 0);
        let mut status = -1i32;
        let r = sys::wait4(pid as isize, &mut status, 0);
        assert_eq!(r, pid as isize);
        assert_eq!(status, 0); // exited 0
    }

    #[test]
    fn spawn_enoent() {
        let (ec, _) = spawn_path(c"/nonexistent/steelc-spawn-test");
        if ec == 22 || ec == 38 {
            return; // qemu-user limitation
        }
        assert_eq!(ec, ENOENT);
    }

    #[test]
    fn fdop_chain_roundtrip() {
        let mut head: *mut FdOp = core::ptr::null_mut();
        // SAFETY: fresh nodes, local chain.
        unsafe {
            fdop_push(&mut head, fdop_new(FDOP_CLOSE, 3, -1, 0, 0, b""));
            fdop_push(
                &mut head,
                fdop_new(FDOP_OPEN, 1, -1, 0o1101, 0o600, b"/tmp/x"),
            );
            // Head is newest.
            assert_eq!((*head).cmd, FDOP_OPEN);
            let tail = (*head).next;
            assert_eq!((*tail).cmd, FDOP_CLOSE);
            assert_eq!((*tail).prev, head);
            let p = fdop_path(head);
            let s = core::slice::from_raw_parts(p, 7);
            assert_eq!(s, b"/tmp/x\0");
            fdop_free_chain(head);
        }
    }
}
