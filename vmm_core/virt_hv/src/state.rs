// Copyright (c) 2026 Pedro Henrique Penna.
// Licensed under the MIT License.

//! VP and partition state access.

use crate::Error;
use crate::HvPartition;
use crate::vp::HvProcessor;
use hvdef::HvRegisterValue;
use hvdef::HvX64RegisterName;
use hvdef::Vtl;
use virt::state::HvRegisterState;
use virt::vm;
use virt::vp;
use virt::vp::MpState;

impl HvProcessor<'_> {
    fn get_register_state<T, const N: usize>(&self) -> Result<T, Error>
    where
        T: HvRegisterState<HvX64RegisterName, N>,
    {
        let mut state = T::default();
        let names = state.names().map(|name| name.0);
        let mut values = [0; N];
        self.vp.get_registers(&names, &mut values)?;
        state.set_values(values.into_iter().map(HvRegisterValue::from));
        Ok(state)
    }

    fn set_register_state<T, const N: usize>(&self, state: &T) -> Result<(), Error>
    where
        T: HvRegisterState<HvX64RegisterName, N>,
    {
        let names = state.names().map(|name| name.0);
        let mut values = [HvRegisterValue::from(0u128); N];
        state.get_values(values.iter_mut());
        self.vp
            .set_registers(&names, &values.map(|value| value.as_u128()))?;
        Ok(())
    }
}

/// Implements accessors for state that hv holds in VP registers.
macro_rules! register_state {
    ($($get:ident, $set:ident, $ty:ty;)*) => {
        $(
            fn $get(&mut self) -> Result<$ty, Error> {
                self.get_register_state()
            }

            fn $set(&mut self, value: &$ty) -> Result<(), Error> {
                self.set_register_state(value)
            }
        )*
    };
}

/// Implements accessors for state that the backend does not support.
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

    register_state! {
        registers, set_registers, vp::Registers;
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
    }

    // The partition does not expose the HV#1 interface or nested
    // virtualization, so this state is never present.
    unsupported_state! {
        synic_msrs, set_synic_msrs, vp::SyntheticMsrs;
        synic_message_page, set_synic_message_page, vp::SynicMessagePage;
        synic_event_flags_page, set_synic_event_flags_page, vp::SynicEventFlagsPage;
        synic_message_queues, set_synic_message_queues, vp::SynicMessageQueues;
        synic_timers, set_synic_timers, vp::SynicTimers;
        nested_state, set_nested_state, vp::NestedState;
    }

    fn activity(&mut self) -> Result<vp::Activity, Error> {
        // The user-mode APIC, not hv, tracks halt, wait-for-SIPI, and NMIs.
        let mut activity: vp::Activity = self.get_register_state()?;
        activity.mp_state = if self.startup_suspend {
            MpState::WaitForSipi
        } else if self.halted {
            MpState::Halted
        } else {
            MpState::Running
        };
        activity.nmi_pending = self.nmi_pending;
        Ok(activity)
    }

    fn set_activity(&mut self, value: &vp::Activity) -> Result<(), Error> {
        self.set_register_state(&vp::Activity {
            mp_state: MpState::Running,
            nmi_pending: false,
            ..*value
        })?;
        self.startup_suspend = value.mp_state == MpState::WaitForSipi;
        self.halted = matches!(value.mp_state, MpState::Halted | MpState::Idle);
        self.nmi_pending = value.nmi_pending;
        Ok(())
    }

    fn xsave(&mut self) -> Result<vp::Xsave, Error> {
        let mut data = vec![0; self.partition.caps.xsave.compact_len as usize];
        self.vp.get_state(libhv::VpStateKind::Xsave, &mut data)?;
        Ok(vp::Xsave::from_compact(&data, &self.partition.caps))
    }

    fn set_xsave(&mut self, value: &vp::Xsave) -> Result<(), Error> {
        Ok(self
            .vp
            .set_state(libhv::VpStateKind::Xsave, value.compact())?)
    }

    fn apic(&mut self) -> Result<vp::Apic, Error> {
        Ok(self.apic.save())
    }

    fn set_apic(&mut self, value: &vp::Apic) -> Result<(), Error> {
        self.apic.restore(value).map_err(Error::InvalidApicBase)
    }
}

impl virt::PartitionAccessState for HvPartition {
    type StateAccess<'a> = &'a HvPartition;

    fn access_state(&self, vtl: Vtl) -> &HvPartition {
        assert_eq!(vtl, Vtl::Vtl0);
        self
    }
}

impl vm::AccessVmState for &HvPartition {
    type Error = Error;

    fn caps(&self) -> &virt::PartitionCapabilities {
        &self.inner.caps
    }

    fn commit(&mut self) -> Result<(), Error> {
        Ok(())
    }

    // This state belongs to the HV#1 interface, which is not exposed.
    unsupported_state! {
        hypercall, set_hypercall, vm::HypercallMsrs;
        reftime, set_reftime, vm::ReferenceTime;
        reference_tsc_page, set_reference_tsc_page, vm::ReferenceTscPage;
    }
}
