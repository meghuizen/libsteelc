//! Hardware capabilities: AT_HWCAP/AT_HWCAP2 plus cpuid on x86 (where the
//! kernel's hwcap says little). Fills once at init; simdstr's dispatch
//! tables read this BEFORE the RELRO seal (docs/rt-design.md step 6).

use crate::auxv;

/// Capabilities relevant to steelc dispatch decisions.
#[derive(Clone, Copy, Debug, Default)]
pub struct Hwcaps {
    /// Raw AT_HWCAP.
    pub hwcap: usize,
    /// Raw AT_HWCAP2.
    pub hwcap2: usize,
    /// x86_64: AVX2 USABLE — cpuid leaf 7 ebx bit 5, AND the OS manages
    /// xmm+ymm state (cpuid leaf 1 OSXSAVE + xgetbv XCR0 bits 1..2).
    /// CPUID alone is not enough: a kernel/hypervisor that does not
    /// XSAVE the ymm registers would corrupt them across context
    /// switches even though the CPU "has" AVX2.
    pub avx2: bool,
    /// x86_64: BMI2 (cpuid leaf 7 ebx bit 8).
    pub bmi2: bool,
    /// x86_64: AVX-512BW usable (leaf 7 ebx bits 16+30, plus XCR0
    /// opmask/zmm state); aarch64: SVE (hwcap bit 22); riscv64: V
    /// extension (hwcap bit 21).
    pub wide_simd: bool,
}

/// Probe hwcaps. Cheap enough to call freely; the auxv behind it is
/// parsed once.
pub fn get() -> Hwcaps {
    let aux = auxv::get();
    let mut caps = Hwcaps {
        hwcap: aux.hwcap,
        hwcap2: aux.hwcap2,
        ..Hwcaps::default()
    };
    #[cfg(target_arch = "x86_64")]
    {
        let leaf1 = core::arch::x86_64::__cpuid_count(1, 0);
        let osxsave = leaf1.ecx >> 27 & 1 == 1;
        let avx = leaf1.ecx >> 28 & 1 == 1;
        // XCR0: bit1 = xmm, bit2 = ymm, bits 5..7 = opmask/zmm (AVX-512).
        let xcr0 = if osxsave {
            // SAFETY: OSXSAVE confirmed, so xgetbv(0) is executable.
            unsafe { core::arch::x86_64::_xgetbv(0) }
        } else {
            0
        };
        let ymm_os = xcr0 & 0x6 == 0x6;
        let zmm_os = xcr0 & 0xe6 == 0xe6;
        let leaf7 = core::arch::x86_64::__cpuid_count(7, 0);
        caps.avx2 = avx && ymm_os && leaf7.ebx >> 5 & 1 == 1;
        caps.bmi2 = leaf7.ebx >> 8 & 1 == 1;
        caps.wide_simd = zmm_os && leaf7.ebx >> 16 & 1 == 1 && leaf7.ebx >> 30 & 1 == 1;
    }
    #[cfg(target_arch = "aarch64")]
    {
        caps.wide_simd = aux.hwcap >> 22 & 1 == 1; // HWCAP_SVE
    }
    #[cfg(target_arch = "riscv64")]
    {
        caps.wide_simd = aux.hwcap >> 21 & 1 == 1; // COMPAT_HWCAP_ISA_V
    }
    caps
}
