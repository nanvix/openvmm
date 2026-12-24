// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! A VP's state. hv keeps its registers, by their TLFS names, which `virt`'s state elements
//! convert, and its XSAVE state, in the compacted format (hv's `docs/abi.md`, "VP state"). In
//! stage A, the VMM keeps the APIC and the halted and wait-for-SIPI states; in stage B, hv does
//! (`stage_b.rs`).

#[cfg(test)]
mod tests;

use crate::Error;
use crate::vp::VpAccess;
use hvdef::HvRegisterValue;
use hvdef::HvX64RegisterName;
use libhv::hv_abi::register::RegisterName;
use libhv::hv_abi::vp::StateType;
use virt::state::HvRegisterState;
use virt::x86::vp;

/// State element `T`, from hv's registers.
pub(crate) fn get_register_state<T, const N: usize>(vp: &libhv::Vp) -> Result<T, Error>
where
    T: HvRegisterState<HvX64RegisterName, N>,
{
    let mut state = T::default();
    let names = state.names().map(|name| RegisterName(name.0));
    let mut values = [0; N];
    vp.get_registers(&names, &mut values)?;
    state.set_values(values.into_iter().map(HvRegisterValue::from));
    Ok(state)
}

/// Writes state element `state` to hv's registers.
pub(crate) fn set_register_state<T, const N: usize>(vp: &libhv::Vp, state: &T) -> Result<(), Error>
where
    T: HvRegisterState<HvX64RegisterName, N>,
{
    let names = state.names().map(|name| RegisterName(name.0));
    let mut values = [HvRegisterValue::from(0u128); N];
    state.get_values(values.iter_mut());
    let values = values.map(|value| value.as_u128());
    Ok(vp.set_registers(&names, &values)?)
}

/// Accessors for state that hv keeps in registers.
macro_rules! register_state {
    ($($get:ident, $set:ident, $ty:ty;)*) => {
        $(
            fn $get(&mut self) -> Result<$ty, Error> {
                get_register_state(&self.vp)
            }

            fn $set(&mut self, value: &$ty) -> Result<(), Error> {
                set_register_state(&self.vp, value)
            }
        )*
    };
}

/// Accessors for state that the backend doesn't reach.
macro_rules! unsupported_state {
    ($($get:ident, $set:ident, $ty:ty;)*) => {
        $(
            fn $get(&mut self) -> Result<$ty, Error> {
                Err(Error::NotSupported)
            }

            fn $set(&mut self, _value: &$ty) -> Result<(), Error> {
                Err(Error::NotSupported)
            }
        )*
    };
}

impl vp::AccessVpState for VpAccess<'_> {
    type Error = Error;

    fn caps(&self) -> &virt::PartitionCapabilities {
        &self.partition.caps
    }

    fn commit(&mut self) -> Result<(), Error> {
        Ok(())
    }

    // A state restores only in the stage that saved it: the guest keeps using the APIC timer's
    // modes that it found when it booted. Stage A's APIC lacks TSC-deadline mode, and hv's lacks
    // the others where hv has no `APIC_FREQUENCY`. Where it has it, hv's could run a stage A state's
    // timer, but no test restores one there, so it's refused all the same. The TSC deadline tells
    // which stage that was, since the CPUID policy reports TSC-deadline mode to every stage B child
    // and to no stage A one (`cpuid::policy`).
    //
    // An INIT or a SIPI that waited for the VP needs an hv that takes it: without it, a CPU that
    // the guest was just starting could be missing after the restore.
    fn check_restore(&self, state: &vp::VpSavedState) -> Result<(), Error> {
        match (state.tsc_deadline().is_some(), self.partition.stage_b) {
            (true, false) => return Err(Error::SavedInStageB),
            (false, true) => return Err(Error::SavedInStageA),
            (true, true) | (false, false) => {}
        }
        match state.activity() {
            Some(activity) => self.check_latched(activity.latched),
            None => Ok(()),
        }
    }

    // The CET registers read as zero and take only zero: hv hides CET from children.
    register_state! {
        registers, set_registers, vp::Registers;
        xcr, set_xcr, vp::Xcr0;
        xss, set_xss, vp::Xss;
        mtrrs, set_mtrrs, vp::Mtrrs;
        pat, set_pat, vp::Pat;
        virtual_msrs, set_virtual_msrs, vp::VirtualMsrs;
        debug_regs, set_debug_regs, vp::DebugRegisters;
        cet, set_cet, vp::Cet;
        cet_ss, set_cet_ss, vp::CetSs;
        tsc_aux, set_tsc_aux, vp::TscAux;
    }

    fn tsc(&mut self) -> Result<vp::Tsc, Error> {
        get_register_state(&self.vp)
    }

    // A `Tsc` write sets the partition's TSC offset, which its VPs share, and which the HV#1
    // interface's reference time follows.
    fn set_tsc(&mut self, value: &vp::Tsc) -> Result<(), Error> {
        set_register_state(&self.vp, value)?;
        Ok(self.partition.reload_tsc_offset()?)
    }

    // The TSC deadline is hv's APIC's, in stage B; the VMM's APIC has no TSC-deadline mode (the
    // CPUID policy hides it in stage A).
    fn tsc_deadline(&mut self) -> Result<vp::TscDeadline, Error> {
        if !self.partition.stage_b {
            return Err(Error::NotSupported);
        }
        get_register_state(&self.vp)
    }

    fn set_tsc_deadline(&mut self, value: &vp::TscDeadline) -> Result<(), Error> {
        if !self.partition.stage_b {
            return Err(Error::NotSupported);
        }
        set_register_state(&self.vp, value)
    }

    // The HV#1 interface comes later; hv offers no nested virtualization.
    unsupported_state! {
        synic_msrs, set_synic_msrs, vp::SyntheticMsrs;
        synic_message_page, set_synic_message_page, vp::SynicMessagePage;
        synic_event_flags_page, set_synic_event_flags_page, vp::SynicEventFlagsPage;
        synic_message_queues, set_synic_message_queues, vp::SynicMessageQueues;
        synic_timers, set_synic_timers, vp::SynicTimers;
        nested_state, set_nested_state, vp::NestedState;
    }

    // The VMM's APIC holds the VP's activity and its APIC state in stage A, and hv's in stage B
    // (`stage_b.rs`).
    fn activity(&mut self) -> Result<vp::Activity, Error> {
        self.save_activity()
    }

    fn set_activity(&mut self, value: &vp::Activity) -> Result<(), Error> {
        self.restore_activity(value)
    }

    fn apic(&mut self) -> Result<vp::Apic, Error> {
        if self.partition.stage_b {
            return self.hv_apic();
        }
        self.save_apic()
    }

    fn set_apic(&mut self, value: &vp::Apic) -> Result<(), Error> {
        if self.partition.stage_b {
            return self.set_hv_apic(value);
        }
        self.restore_apic(value)
    }

    fn xsave(&mut self) -> Result<vp::Xsave, Error> {
        let mut data = vec![0; self.vp.state_size(StateType::XSAVE)?];
        let size = self.vp.get_state(StateType::XSAVE, &mut data)?;
        data.truncate(size);
        Ok(vp::Xsave::from_compact(&data, &self.partition.caps))
    }

    fn set_xsave(&mut self, value: &vp::Xsave) -> Result<(), Error> {
        Ok(self.vp.set_state(StateType::XSAVE, value.compact())?)
    }
}
