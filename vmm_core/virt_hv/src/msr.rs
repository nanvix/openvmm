// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! A child's MSRs outside its partition's MSR policy, which exit to the VMM. hv answers the MSRs in
//! the policy itself: those whose state it switches (hv-abi's `HANDLEABLE_MSRS` but the fast paths'
//! MSRs), which a new child's policy holds, and the MSRs of the fast paths that the backend takes
//! (`fast_path`). So these are the others:
//! - the APIC's, which the VMM's APIC answers;
//! - the MTRRs, `IA32_MTRRCAP`, and `SYSCFG`, where hv doesn't report fast path 5, the MTRRs: hv
//!   keeps the MTRRs in the VP's registers, which these accesses read and write, and answers the
//!   three alike where it has the fast path; and the variable ranges past the eighth, either way;
//! - the HV#1 interface's other synthetic MSRs, if the partition has the interface;
//! - those of the features that the CPUID policy offers but hv doesn't answer, and those that
//!   Linux reads on any Intel CPU, which the VMM answers as OpenHCL does for its guests:
//!   `IA32_MISC_ENABLE`, a locked `IA32_FEATURE_CONTROL`, machine checks without banks, microcode
//!   revision 0, and zero for the platform's MSRs, whose writes it ignores;
//! - on AMD's and Hygon's processors, the AMD MSRs that guests read there whatever CPUID offers,
//!   which the VMM answers as OpenVMM's WHP backend does: zero, but for HWCR's TscFreqSel, and
//!   writes that go nowhere, since the registers are the host's, whose configuration hv sets
//!   itself. Linux reads HWCR unchecked on the families after 10h whose TSC is invariant, so a #GP
//!   there logs an error with a stack trace, and Windows stops on a #GP from EX_CFG. LS_CFG isn't
//!   among them: on families 15h to 17h without AMD's SSBD in CPUID, Linux takes a readable LS_CFG
//!   for its control of speculative store bypass, whose writes would go nowhere;
//! - and #GP for the others, as for an MSR that the CPU doesn't implement.

#[cfg(test)]
mod tests;

use crate::hv1;
use crate::vp::VpAccess;
use hvdef::HV_X64_MSR_APIC_FREQUENCY;
use libhv::hv_abi::hypercall::Status;
use libhv::hv_abi::register::RegisterName;
use virt::io::CpuIo;
use virt::x86::MsrError;
use x86defs::MiscEnable;
use x86defs::X86X_AMD_MSR_EX_CFG;
use x86defs::X86X_AMD_MSR_HW_CFG;
use x86defs::X86X_AMD_MSR_IGNNE;
use x86defs::X86X_AMD_MSR_NB_CFG;
use x86defs::X86X_AMD_MSR_OSVW_ID_LENGTH;
use x86defs::X86X_AMD_MSR_OSVW_ID_STATUS;
use x86defs::X86X_AMD_MSR_PERF_CTR3;
use x86defs::X86X_AMD_MSR_PERF_EVT_SEL0;
use x86defs::X86X_AMD_MSR_SYSCFG;
use x86defs::X86X_IA32_MSR_DRAM_ENERGY_STATUS;
use x86defs::X86X_IA32_MSR_FEATURE_CONTROL;
use x86defs::X86X_IA32_MSR_MISC_ENABLE;
use x86defs::X86X_IA32_MSR_PKG_ENERGY_STATUS;
use x86defs::X86X_IA32_MSR_PLATFORM_ID;
use x86defs::X86X_IA32_MSR_PP0_ENERGY_STATUS;
use x86defs::X86X_IA32_MSR_RAPL_POWER_UNIT;
use x86defs::X86X_IA32_MSR_SMI_COUNT;
use x86defs::X86X_MSR_APIC_BASE;
use x86defs::X86X_MSR_BIOS_UPDT_TRIG;
use x86defs::X86X_MSR_MC_UPDATE_PATCH_LEVEL;
use x86defs::X86X_MSR_MCG_CAP;
use x86defs::X86X_MSR_MCG_STATUS;
use x86defs::X86X_MSR_MISC_FEATURE_ENABLES;
use x86defs::X86X_MSR_MTRR_CAP;
use x86defs::X86X_MSR_MTRR_DEF_TYPE;
use x86defs::X86X_MSR_MTRR_FIX4K_C0000;
use x86defs::X86X_MSR_MTRR_FIX4K_F8000;
use x86defs::X86X_MSR_MTRR_FIX16K_80000;
use x86defs::X86X_MSR_MTRR_FIX16K_A0000;
use x86defs::X86X_MSR_MTRR_FIX64K_00000;
use x86defs::X86X_MSR_MTRR_PHYSBASE0;
use x86defs::X86X_MSR_PLATFORM_INFO;
use x86defs::X86X_MSR_PPIN_CTL;
use x86defs::X86X_MSR_UMWAIT_CONTROL;
use x86defs::X86xMcgStatusRegister;
use x86defs::apic::X2APIC_MSR_BASE;
use x86defs::apic::X2APIC_MSR_END;
use x86defs::vmx::Ia32FeatureControl;

/// The variable-range MTRRs that hv keeps.
const VARIABLE_MTRRS: u32 = 8;
/// The HV#1 interface's synthetic MSRs.
const HV1_MSRS_FIRST: u32 = 0x4000_0000;
const HV1_MSRS_LAST: u32 = 0x4fff_ffff;
/// The last variable-range MTRR's `IA32_MTRR_PHYSMASKn`.
const MTRR_PHYSMASK_LAST: u32 = X86X_MSR_MTRR_PHYSBASE0 + 2 * VARIABLE_MTRRS - 1;
/// `IA32_MTRRCAP`: the variable ranges (VCNT), the fixed ranges (FIX), and write combining (WC).
const MTRR_CAP: u64 = VARIABLE_MTRRS as u64 | 1 << 8 | 1 << 10;

/// `IA32_MISC_ENABLE`: fast strings, without which Linux drops ERMS, and neither BTS nor PEBS,
/// since the CPUID policy hides the debug store.
const MISC_ENABLE: MiscEnable = MiscEnable::new()
    .with_fast_string(true)
    .with_bts_unavailable(true)
    .with_pebs_unavailable(true);

/// HWCR's TscFreqSel: the TSC counts at the P0 frequency, as a child's TSC counts at the root's
/// invariant rate.
const HWCR_TSC_FREQ_SEL: u64 = 1 << 24;

/// IC_CFG, which x86defs doesn't name: the first of AMD's implementation-specific unit
/// configurations that the VMM answers. LS_CFG, at C001_1020h just before it, stays unknown.
const AMD_MSR_IC_CFG: u32 = 0xc001_1021;

/// MSRs that Linux probes on Intel CPUs, by model, without the CPUID policy offering their
/// features: they read as zero and ignore writes.
const PROBED_BY_LINUX: [u32; 9] = [
    X86X_MSR_MISC_FEATURE_ENABLES,
    X86X_MSR_PLATFORM_INFO,
    X86X_MSR_PPIN_CTL,
    X86X_IA32_MSR_SMI_COUNT,
    X86X_MSR_UMWAIT_CONTROL,
    X86X_IA32_MSR_RAPL_POWER_UNIT,
    X86X_IA32_MSR_PKG_ENERGY_STATUS,
    X86X_IA32_MSR_DRAM_ENERGY_STATUS,
    X86X_IA32_MSR_PP0_ENERGY_STATUS,
];

/// Why an MSR access fails.
#[derive(Debug)]
pub(crate) enum MsrFault {
    /// The access raises #GP.
    Gp(MsrError),
    /// hv failed the access to the VP's register for the MSR, which halts the VP.
    Hv(libhv::Error),
}

impl From<MsrError> for MsrFault {
    fn from(error: MsrError) -> Self {
        Self::Gp(error)
    }
}

/// hv's register for MTRR `msr`, if hv keeps it: `IA32_MTRR_DEF_TYPE`, the variable ranges, and
/// the 11 fixed ranges.
fn mtrr_register(msr: u32) -> Option<RegisterName> {
    let fixed = |n| RegisterName(RegisterName::MTRR_FIX64K_00000.0 + n);
    let register = match msr {
        X86X_MSR_MTRR_DEF_TYPE => RegisterName::MTRR_DEF_TYPE,
        X86X_MSR_MTRR_PHYSBASE0..=MTRR_PHYSMASK_LAST => {
            let n = (msr - X86X_MSR_MTRR_PHYSBASE0) / 2;
            let first = match msr % 2 {
                0 => RegisterName::MTRR_PHYS_BASE0,
                _ => RegisterName::MTRR_PHYS_MASK0,
            };
            RegisterName(first.0 + n)
        }
        X86X_MSR_MTRR_FIX64K_00000 => fixed(0),
        X86X_MSR_MTRR_FIX16K_80000 | X86X_MSR_MTRR_FIX16K_A0000 => {
            fixed(1 + msr - X86X_MSR_MTRR_FIX16K_80000)
        }
        X86X_MSR_MTRR_FIX4K_C0000..=X86X_MSR_MTRR_FIX4K_F8000 => {
            fixed(3 + msr - X86X_MSR_MTRR_FIX4K_C0000)
        }
        _ => return None,
    };
    Some(register)
}

impl VpAccess<'_> {
    /// Reads MSR `msr` for the VP.
    pub(crate) fn read_msr(&mut self, dev: &impl CpuIo, msr: u32) -> Result<u64, MsrFault> {
        if let Some(register) = mtrr_register(msr) {
            let mut value = [0];
            (self.vp)
                .get_registers(&[register], &mut value)
                .map_err(MsrFault::Hv)?;
            return Ok(value[0] as u64);
        }
        let amd = self.partition.caps.vendor.is_amd_compatible();
        let value = match msr {
            X86X_MSR_APIC_BASE | X2APIC_MSR_BASE..=X2APIC_MSR_END => {
                self.apic_msr_read(dev, msr)?
            }
            X86X_MSR_MTRR_CAP => MTRR_CAP,
            // With the HV#1 interface, the APIC answers its timer's frequency.
            HV_X64_MSR_APIC_FREQUENCY if self.apic.hv.is_some() => self.apic_msr_read(dev, msr)?,
            HV1_MSRS_FIRST..=HV1_MSRS_LAST => {
                let hv = self.apic.hv.as_ref().ok_or(MsrError::Unknown)?;
                match msr {
                    // The CPUID policy offers the invariant TSC, whatever the guest asks.
                    hv1::MSR_TSC_INVARIANT_CONTROL => 1,
                    _ => hv.msr_read(msr)?,
                }
            }
            X86X_IA32_MSR_MISC_ENABLE => MISC_ENABLE.into(),
            X86X_IA32_MSR_FEATURE_CONTROL => Ia32FeatureControl::new().with_locked(true).into(),
            // The microcode revision, in EDX, is zero.
            X86X_MSR_MC_UPDATE_PATCH_LEVEL => 0,
            X86X_IA32_MSR_PLATFORM_ID | X86X_MSR_MCG_CAP | X86X_MSR_MCG_STATUS => 0,
            _ if PROBED_BY_LINUX.contains(&msr) => 0,
            // HWCR, which x86defs calls HW_CFG.
            X86X_AMD_MSR_HW_CFG if amd => HWCR_TSC_FREQ_SEL,
            X86X_AMD_MSR_PERF_EVT_SEL0..=X86X_AMD_MSR_PERF_CTR3
            | X86X_AMD_MSR_SYSCFG
            | X86X_AMD_MSR_IGNNE
            | X86X_AMD_MSR_NB_CFG
            | X86X_AMD_MSR_OSVW_ID_LENGTH..=X86X_AMD_MSR_OSVW_ID_STATUS
            | AMD_MSR_IC_CFG..=X86X_AMD_MSR_EX_CFG
                if amd =>
            {
                0
            }
            _ => return Err(MsrError::Unknown.into()),
        };
        Ok(value)
    }

    /// Writes `value` to MSR `msr` for the VP.
    pub(crate) fn write_msr(
        &mut self,
        dev: &impl CpuIo,
        msr: u32,
        value: u64,
    ) -> Result<(), MsrFault> {
        if let Some(register) = mtrr_register(msr) {
            // hv refuses a reserved bit or an invalid memory type, for which the CPU raises #GP.
            return match (self.vp).set_registers(&[register], &[value.into()]) {
                Err(error) if error.status() == Some(Status::INVALID_REGISTER_VALUE) => {
                    Err(MsrError::InvalidAccess.into())
                }
                result => result.map_err(MsrFault::Hv),
            };
        }
        let amd = self.partition.caps.vendor.is_amd_compatible();
        match msr {
            X86X_MSR_APIC_BASE | X2APIC_MSR_BASE..=X2APIC_MSR_END => {
                self.apic_msr_write(dev, msr, value)?
            }
            HV_X64_MSR_APIC_FREQUENCY if self.apic.hv.is_some() => {
                self.apic_msr_write(dev, msr, value)?
            }
            HV1_MSRS_FIRST..=HV1_MSRS_LAST => {
                let gm = &self.partition.gm;
                let hv = self.apic.hv.as_mut().ok_or(MsrError::Unknown)?;
                match msr {
                    hv1::MSR_TSC_INVARIANT_CONTROL if value & !1 == 0 => {}
                    hv1::MSR_TSC_INVARIANT_CONTROL => return Err(MsrError::InvalidAccess.into()),
                    _ => hv.msr_write(msr, value, &mut hv1::Overlays(gm))?,
                }
            }
            // Linux clears the microcode revision before it reads it.
            X86X_MSR_MC_UPDATE_PATCH_LEVEL if value == 0 => {}
            X86X_MSR_MCG_STATUS if X86xMcgStatusRegister::from(value).reserved0() == 0 => {}
            X86X_IA32_MSR_MISC_ENABLE | X86X_MSR_BIOS_UPDT_TRIG => {}
            _ if PROBED_BY_LINUX.contains(&msr) => {}
            // The host's registers: a child's write goes nowhere.
            X86X_AMD_MSR_PERF_EVT_SEL0..=X86X_AMD_MSR_PERF_CTR3
            | X86X_AMD_MSR_HW_CFG
            | X86X_AMD_MSR_IGNNE
            | X86X_AMD_MSR_NB_CFG
            | AMD_MSR_IC_CFG..=X86X_AMD_MSR_EX_CFG
                if amd => {}
            X86X_MSR_MTRR_CAP
            | X86X_IA32_MSR_FEATURE_CONTROL
            | X86X_MSR_MC_UPDATE_PATCH_LEVEL
            | X86X_IA32_MSR_PLATFORM_ID
            | X86X_MSR_MCG_CAP
            | X86X_MSR_MCG_STATUS => return Err(MsrError::InvalidAccess.into()),
            _ => return Err(MsrError::Unknown.into()),
        }
        Ok(())
    }
}
