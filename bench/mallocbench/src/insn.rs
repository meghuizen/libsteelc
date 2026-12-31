//! Self-process instruction counter via perf_event_open(2), the
//! deterministic measure behind the regression gate. Unavailable under
//! qemu-user or locked-down kernels — callers fall back to wall time.

use std::fs::File;
use std::io::Read;
use std::os::fd::FromRawFd;

#[cfg(target_arch = "x86_64")]
const NR_PERF_EVENT_OPEN: usize = 298;
#[cfg(any(target_arch = "aarch64", target_arch = "riscv64"))]
const NR_PERF_EVENT_OPEN: usize = 241;

/// An open PERF_COUNT_HW_INSTRUCTIONS counter for this process.
pub struct Counter(File);

impl Counter {
    /// Open the counter; `None` when the kernel refuses (qemu, lockdown).
    pub fn open() -> Option<Self> {
        // perf_event_attr, zeroed, PERF_ATTR_SIZE_VER7 (128 bytes):
        // u32 type@0 = PERF_TYPE_HARDWARE (0)
        // u32 size@4 = 128
        // u64 config@8 = PERF_COUNT_HW_INSTRUCTIONS (1)
        // u64 flags@40 = exclude_kernel (bit 5) | exclude_hv (bit 6)
        let mut attr = [0u8; 128];
        attr[4..8].copy_from_slice(&128u32.to_ne_bytes());
        attr[8..16].copy_from_slice(&1u64.to_ne_bytes());
        attr[40..48].copy_from_slice(&(1u64 << 5 | 1u64 << 6).to_ne_bytes());
        // perf_event_open(attr, pid=0, cpu=-1, group=-1, FD_CLOEXEC=8)
        // SAFETY: attr outlives the call; the kernel copies it.
        let fd = unsafe {
            steelc_sys::arch::syscall6(
                NR_PERF_EVENT_OPEN,
                attr.as_ptr() as usize,
                0,
                usize::MAX, // cpu -1
                usize::MAX, // group_fd -1
                8,
                0,
            )
        };
        if fd < 0 {
            return None;
        }
        // SAFETY: fd is a fresh, owned perf fd.
        Some(Self(unsafe { File::from_raw_fd(fd as i32) }))
    }

    /// Current instruction count.
    pub fn read(&self) -> u64 {
        let mut buf = [0u8; 8];
        let mut f = &self.0;
        f.read_exact(&mut buf).expect("perf read");
        u64::from_ne_bytes(buf)
    }
}
