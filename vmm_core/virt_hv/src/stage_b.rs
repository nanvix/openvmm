// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! Stage B's VP state, which hv keeps: the APIC, in hv's APIC state type and `ApicBase`, and the
//! activity, in the TLFS internal activity register, the APIC state's pending NMI, and hv's own
//! register for the INIT and the SIPI that wait for the VP (hv's `docs/abi.md`, "Stage B: hv's
//! APIC for children"). The APIC state is the TLFS
//! `HV_X64_INTERRUPT_CONTROLLER_STATE`, which `virt`'s APIC registers convert as the MSHV backend
//! uses them, but for the errors that no ESR write has latched yet: OpenVMM's saved state has no
//! room for them, and the conversion fills them from the ESR, which would latch again errors that
//! the guest has already read, so a restore sets them to zero.

#[cfg(test)]
mod tests;

use crate::Error;
use crate::vp::VpAccess;
use hvdef::HV_PAGE_SIZE;
use hvdef::HvX64InterruptControllerState;
use libhv::hv_abi::register::LatchedInitSipi;
use libhv::hv_abi::register::RegisterName;
use libhv::hv_abi::vp::InterruptControllerState;
use virt::x86::vp;
use virt::x86::vp::ApicRegisters;
use x86defs::apic::ApicBase;

/// The internal activity register's bits: waiting for a SIPI, and halted.
const STARTUP_SUSPEND: u128 = 1 << 0;
const HALT_SUSPEND: u128 = 1 << 1;

/// `ApicBase`'s bits that hold the APIC page's address: 12 to 51.
const XAPIC_PAGE: u64 = 0x000f_ffff_ffff_f000;

/// Copies an APIC state between hv-abi's layout and hvdef's, which are both the TLFS's.
macro_rules! convert {
    ($state:expr => $to:ident) => {{
        let state = $state;
        $to {
            apic_id: state.apic_id,
            apic_version: state.apic_version,
            apic_ldr: state.apic_ldr,
            apic_dfr: state.apic_dfr,
            apic_spurious: state.apic_spurious,
            apic_isr: state.apic_isr,
            apic_tmr: state.apic_tmr,
            apic_irr: state.apic_irr,
            apic_esr: state.apic_esr,
            apic_icr_high: state.apic_icr_high,
            apic_icr_low: state.apic_icr_low,
            apic_lvt_timer: state.apic_lvt_timer,
            apic_lvt_thermal: state.apic_lvt_thermal,
            apic_lvt_perfmon: state.apic_lvt_perfmon,
            apic_lvt_lint0: state.apic_lvt_lint0,
            apic_lvt_lint1: state.apic_lvt_lint1,
            apic_lvt_error: state.apic_lvt_error,
            apic_lvt_cmci: state.apic_lvt_cmci,
            apic_error_status: state.apic_error_status,
            apic_initial_count: state.apic_initial_count,
            apic_counter_value: state.apic_counter_value,
            apic_divide_configuration: state.apic_divide_configuration,
            apic_remote_read: state.apic_remote_read,
        }
    }};
}

impl VpAccess<'_> {
    /// hv's APIC registers for the VP, with the pending NMI in IRR bit 2.
    fn hv_apic_registers(&self) -> Result<ApicRegisters, Error> {
        let state = self.vp.apic_state()?;
        Ok(convert!(state => HvX64InterruptControllerState).into())
    }

    /// Sets hv's APIC registers for the VP, with the pending NMI in IRR bit 2. That drops the INIT
    /// and the SIPI that wait for the VP in hv, so they go back afterwards.
    fn set_hv_apic_registers(&self, registers: ApicRegisters) -> Result<(), Error> {
        let latched = self.hv_latched()?;
        let mut state = HvX64InterruptControllerState::from(registers);
        state.apic_error_status = 0;
        self.vp
            .set_apic_state(&convert!(state => InterruptControllerState))?;
        self.set_hv_latched(latched)
    }

    /// Stage B: the VP's APIC, without the pending NMI, which its activity holds.
    pub(crate) fn hv_apic(&mut self) -> Result<vp::Apic, Error> {
        let mut base = [0];
        self.vp
            .get_registers(&[RegisterName::APIC_BASE], &mut base)?;
        let mut registers = self.hv_apic_registers()?;
        registers.set_hv_apic_nmi_pending(false);
        Ok(vp::Apic::new((base[0] as u64).into(), registers, [0; 8]))
    }

    /// Stage B: the page of hv's APIC for the VP, while that APIC is enabled in xAPIC mode, as
    /// `ApicBase` says.
    pub(crate) fn hv_xapic_page(&self) -> Option<u64> {
        let mut base = [0];
        self.vp
            .get_registers(&[RegisterName::APIC_BASE], &mut base)
            .expect("hv reads a stage B VP's APIC base");
        let base = base[0] as u64;
        let flags = ApicBase::from(base);
        (flags.enable() && !flags.x2apic()).then_some(base & XAPIC_PAGE)
    }

    /// Stage B: the value of the register at `offset` in hv's xAPIC page for the VP, as hv's MOV
    /// would read it, from hv's APIC state, which holds each register as the page reads it. The
    /// state has no TPR: it's CR8, the run page's, so the TPR reads with its sub-class 0, as
    /// OpenVMM's own APIC reads it, and the PPR follows from it and the ISR, as hv derives it.
    /// The reserved offsets read 0, and so does the write-only EOI. The timer's current count reads
    /// as what it has left when hv gives the state.
    pub(crate) fn hv_xapic_register(&mut self, offset: u64) -> u32 {
        let mut registers = self
            .hv_apic_registers()
            .expect("hv reads a stage B VP's APIC state");
        registers.set_hv_apic_nmi_pending(false);
        registers.tpr = (self.vp.run_page().registers.cr8 as u32) << 4;
        let isrv = (0..8)
            .rev()
            .find(|&k| registers.isr[k] != 0)
            .map_or(0, |k| k as u32 * 32 + 31 - registers.isr[k].leading_zeros());
        registers.ppr = if registers.tpr & 0xf0 >= isrv & 0xf0 {
            registers.tpr
        } else {
            isrv & 0xf0
        };
        let index = (offset & (HV_PAGE_SIZE - 1)) / 16;
        registers
            .as_array()
            .get(index as usize)
            .copied()
            .unwrap_or(0)
    }

    /// Stage B: sets the VP's APIC, keeping its pending NMI. hv takes `ApicBase` first, whose mode
    /// the APIC state must fit, and resets the TPR when the mode changes to or from disabled, so
    /// CR8, which is the TPR's class, goes back afterwards.
    pub(crate) fn set_hv_apic(&mut self, value: &vp::Apic) -> Result<(), Error> {
        let mut cr8 = [0];
        self.vp.get_registers(&[RegisterName::CR8], &mut cr8)?;
        let nmi_pending = self.hv_apic_registers()?.hv_apic_nmi_pending();
        let base = u128::from(value.apic_base);
        self.vp.set_registers(&[RegisterName::APIC_BASE], &[base])?;
        let mut registers = *value.registers();
        registers.set_hv_apic_nmi_pending(nmi_pending);
        self.set_hv_apic_registers(registers)?;
        Ok(self.vp.set_registers(&[RegisterName::CR8], &cr8)?)
    }

    /// Stage B: the VP's activity state, whether it has an NMI pending, and what waits for its next
    /// dispatch.
    pub(crate) fn hv_activity(
        &mut self,
    ) -> Result<(vp::MpState, bool, vp::LatchedInitSipi), Error> {
        let mut activity = [0];
        let names = [RegisterName::INTERNAL_ACTIVITY_STATE];
        self.vp.get_registers(&names, &mut activity)?;
        let mp_state = if activity[0] & STARTUP_SUSPEND != 0 {
            vp::MpState::WaitForSipi
        } else if activity[0] & HALT_SUSPEND != 0 {
            vp::MpState::Halted
        } else {
            vp::MpState::Running
        };
        let nmi_pending = self.hv_apic_registers()?.hv_apic_nmi_pending();
        Ok((mp_state, nmi_pending, self.hv_latched()?))
    }

    /// Stage B: the INIT and the SIPI that wait in hv for the VP's next dispatch, or none on an
    /// older hv, which doesn't say.
    fn hv_latched(&self) -> Result<vp::LatchedInitSipi, Error> {
        let mut value = [0];
        if self.partition.latched_init_sipi {
            let names = [RegisterName::LATCHED_INIT_SIPI];
            self.vp.get_registers(&names, &mut value)?;
        }
        let vector = (value[0] >> LatchedInitSipi::VECTOR_SHIFT) as u8;
        Ok(vp::LatchedInitSipi {
            init: value[0] & LatchedInitSipi::INIT != 0,
            sipi: (value[0] & LatchedInitSipi::SIPI != 0).then_some(vector),
        })
    }

    /// Stage B: has `latched` wait in hv for the VP's next dispatch, in place of what waits there.
    /// Setting the VP's activity drops it in hv, so that comes first.
    pub(crate) fn set_hv_latched(&self, latched: vp::LatchedInitSipi) -> Result<(), Error> {
        self.check_latched(latched)?;
        if !self.partition.latched_init_sipi {
            return Ok(());
        }
        let mut value = 0;
        if latched.init {
            value |= LatchedInitSipi::INIT;
        }
        if let Some(vector) = latched.sipi {
            value |= LatchedInitSipi::SIPI | u128::from(vector) << LatchedInitSipi::VECTOR_SHIFT;
        }
        let names = [RegisterName::LATCHED_INIT_SIPI];
        Ok(self.vp.set_registers(&names, &[value])?)
    }

    /// Fails if `latched` has an INIT or a SIPI, and hv is an older one, which can't take them.
    pub(crate) fn check_latched(&self, latched: vp::LatchedInitSipi) -> Result<(), Error> {
        if latched != Default::default() && !self.partition.latched_init_sipi {
            return Err(Error::NoLatchedInitSipi);
        }
        Ok(())
    }

    /// Stage B: makes an NMI pending for the VP, or not, in its APIC state.
    pub(crate) fn set_hv_nmi_pending(&mut self, pending: bool) -> Result<(), Error> {
        let mut registers = self.hv_apic_registers()?;
        if registers.hv_apic_nmi_pending() != pending {
            registers.set_hv_apic_nmi_pending(pending);
            self.set_hv_apic_registers(registers)?;
        }
        Ok(())
    }
}

/// Stage B: the internal activity register's value for `mp_state`.
pub(crate) fn activity_value(mp_state: vp::MpState) -> Result<u128, Error> {
    Ok(match mp_state {
        vp::MpState::Running => 0,
        vp::MpState::WaitForSipi => STARTUP_SUSPEND,
        vp::MpState::Halted => HALT_SUSPEND,
        vp::MpState::Idle => return Err(Error::NotSupported),
    })
}
