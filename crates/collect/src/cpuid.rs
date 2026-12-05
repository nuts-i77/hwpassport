//! CPUID execution (x86 / x86_64 only).

use crate::SourceError;
use hwpassport_core::cpuid::CpuidRaw;
#[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
use hwpassport_core::model::SourceStatus;

#[cfg(any(target_arch = "x86_64", target_arch = "x86"))]
#[allow(unused_unsafe)] // `__cpuid` is safe on recent Rust, unsafe on older releases
pub fn read() -> Result<CpuidRaw, SourceError> {
    #[cfg(target_arch = "x86")]
    use core::arch::x86::__cpuid;
    #[cfg(target_arch = "x86_64")]
    use core::arch::x86_64::__cpuid;

    // SAFETY: CPUID is available on every x86_64 CPU and on all x86 CPUs
    // that Rust's std targets support.
    let l0 = unsafe { __cpuid(0) };
    let mut vendor = [0u8; 12];
    vendor[0..4].copy_from_slice(&l0.ebx.to_le_bytes());
    vendor[4..8].copy_from_slice(&l0.edx.to_le_bytes());
    vendor[8..12].copy_from_slice(&l0.ecx.to_le_bytes());

    let leaf1 = if l0.eax >= 1 {
        let r = unsafe { __cpuid(1) };
        Some([r.eax, r.ebx, r.ecx, r.edx])
    } else {
        None
    };

    let ext_max = unsafe { __cpuid(0x8000_0000) }.eax;
    let brand = if ext_max >= 0x8000_0004 {
        let mut b = [0u8; 48];
        for (i, leaf) in (0x8000_0002u32..=0x8000_0004).enumerate() {
            let r = unsafe { __cpuid(leaf) };
            for (j, reg) in [r.eax, r.ebx, r.ecx, r.edx].iter().enumerate() {
                let o = i * 16 + j * 4;
                b[o..o + 4].copy_from_slice(&reg.to_le_bytes());
            }
        }
        Some(b)
    } else {
        None
    };

    Ok(CpuidRaw { vendor, max_leaf: l0.eax, leaf1, brand })
}

#[cfg(not(any(target_arch = "x86_64", target_arch = "x86")))]
pub fn read() -> Result<CpuidRaw, SourceError> {
    Err(SourceError::new(SourceStatus::Unsupported, "CPUID is x86-only".into()))
}
