// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! A child's MSRs outside its partition's MSR policy, which exit to the VMM: the APIC's, which
//! the VMM's APIC answers, and #GP for the others.

use crate::vp::HvProcessor;
use virt::io::CpuIo;
use virt::x86::MsrError;
use x86defs::X86X_MSR_APIC_BASE;
use x86defs::apic::X2APIC_MSR_BASE;
use x86defs::apic::X2APIC_MSR_END;

impl HvProcessor<'_> {
    /// Reads MSR `msr` for the VP.
    pub(crate) fn read_msr(&mut self, dev: &impl CpuIo, msr: u32) -> Result<u64, MsrError> {
        match msr {
            X86X_MSR_APIC_BASE | X2APIC_MSR_BASE..=X2APIC_MSR_END => self.apic_msr_read(dev, msr),
            _ => Err(MsrError::Unknown),
        }
    }

    /// Writes `value` to MSR `msr` for the VP.
    pub(crate) fn write_msr(
        &mut self,
        dev: &impl CpuIo,
        msr: u32,
        value: u64,
    ) -> Result<(), MsrError> {
        match msr {
            X86X_MSR_APIC_BASE | X2APIC_MSR_BASE..=X2APIC_MSR_END => {
                self.apic_msr_write(dev, msr, value)
            }
            _ => Err(MsrError::Unknown),
        }
    }
}
