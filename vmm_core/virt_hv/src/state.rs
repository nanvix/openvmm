// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! VP state, which hv keeps.

use crate::Error;
use crate::vp::HvProcessor;
use virt::x86::vp;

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

impl vp::AccessVpState for &mut HvProcessor<'_> {
    type Error = Error;

    fn caps(&self) -> &virt::PartitionCapabilities {
        &self.partition.caps
    }

    fn commit(&mut self) -> Result<(), Error> {
        Ok(())
    }

    unsupported_state! {
        registers, set_registers, vp::Registers;
        activity, set_activity, vp::Activity;
        xsave, set_xsave, vp::Xsave;
        apic, set_apic, vp::Apic;
        xcr, set_xcr, vp::Xcr0;
        xss, set_xss, vp::Xss;
        mtrrs, set_mtrrs, vp::Mtrrs;
        pat, set_pat, vp::Pat;
        virtual_msrs, set_virtual_msrs, vp::VirtualMsrs;
        debug_regs, set_debug_regs, vp::DebugRegisters;
        tsc, set_tsc, vp::Tsc;
        cet, set_cet, vp::Cet;
        cet_ss, set_cet_ss, vp::CetSs;
        tsc_aux, set_tsc_aux, vp::TscAux;
        tsc_deadline, set_tsc_deadline, vp::TscDeadline;
        synic_msrs, set_synic_msrs, vp::SyntheticMsrs;
        synic_message_page, set_synic_message_page, vp::SynicMessagePage;
        synic_event_flags_page, set_synic_event_flags_page, vp::SynicEventFlagsPage;
        synic_message_queues, set_synic_message_queues, vp::SynicMessageQueues;
        synic_timers, set_synic_timers, vp::SynicTimers;
        nested_state, set_nested_state, vp::NestedState;
    }
}
