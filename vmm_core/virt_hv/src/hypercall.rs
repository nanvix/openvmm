// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! The HV#1 interface's hypercalls, which the guest makes with the hypercall page's VMCALL, or its
//! VMMCALL on AMD's and Hygon's processors, and which hv forwards to the VMM as hypercall exits,
//! with the VP's registers in the register page. The VMM answers `HvPostMessage` and
//! `HvSignalEvent` through the SynIC's ports, which VMBus needs, and fails the other calls with
//! `HV_STATUS_INVALID_HYPERCALL_CODE`.

#[cfg(test)]
mod tests;

use crate::vp::VpAccess;
use hv1_hypercall::X64HypercallRegister;
use hvdef::Vtl;
use hvdef::hypercall::MsrHypercallContents;
use libhv::hv_abi::message::ExecutionState;
use libhv::hv_abi::message::InterceptHeader;
use libhv::hv_abi::policy::HANDLEABLE_MSRS;
use libhv::hv_abi::policy::HYPERVISOR_MSRS;
use libhv::hv_abi::policy::MSR_GUEST_OS_ID;
use libhv::hv_abi::policy::MSR_HYPERCALL;
use libhv::hv_abi::policy::MsrRange;
use libhv::hv_abi::run_page::RegisterPage;

/// The L bit, 64-bit code, in a segment's attributes.
const SEGMENT_LONG: u16 = 1 << 13;

/// `SetMsrPolicy` replaces the default policy. Keep its non-synthetic MSRs, and opt into
/// precisely the page's two MSRs, not the calls or MSRs of any other fast path.
pub(crate) fn set_page_policy(partition: &libhv::Partition) -> libhv::Result<()> {
    let synthetic = HYPERVISOR_MSRS.first..=HYPERVISOR_MSRS.last;
    let mut ranges: Vec<_> = HANDLEABLE_MSRS
        .into_iter()
        .filter(|msr| !synthetic.contains(msr))
        .map(|msr| MsrRange {
            first: msr,
            last: msr,
        })
        .collect();
    ranges.push(MsrRange {
        first: MSR_GUEST_OS_ID,
        last: MSR_HYPERCALL,
    });
    partition.set_msr_policy(&ranges)
}

/// A hypercall exit, which the hypercall dispatcher handles on the VP's register page.
pub(crate) struct HypercallExit<'a, 'b> {
    processor: &'a mut VpAccess<'b>,
}

impl HypercallExit<'_, '_> {
    const DISPATCHER: hv1_hypercall::Dispatcher<Self> = hv1_hypercall::dispatcher!(
        Self,
        [hv1_hypercall::HvPostMessage, hv1_hypercall::HvSignalEvent]
    );
}

impl VpAccess<'_> {
    /// Whether the VMM can dispatch this forwarded call. When hv owns the page, it has already
    /// checked its enable bit; the emulator never saw the guest's MSR write.
    pub(crate) fn forwarded_page_enabled(&self) -> bool {
        if self.partition.hypercall_page_vp.is_some() {
            return true;
        }
        self.apic.hv.as_ref().is_some_and(|hv| {
            hv.msr_read(hvdef::HV_X64_MSR_HYPERCALL)
                .is_ok_and(|value| MsrHypercallContents::from(value).enable())
        })
    }

    /// Makes the hypercall that exited with `header`, through the HV#1 interface: the call's
    /// result goes to the VP's registers, and RIP moves past the VMCALL. The caller checked that
    /// the guest enabled its hypercall page, and that the call comes from protected mode at CPL 0.
    pub(crate) fn hypercall(&mut self, header: &InterceptHeader) {
        let state = header.execution_state.0;
        let is_64bit =
            state & ExecutionState::EFER_LMA != 0 && header.cs.attributes & SEGMENT_LONG != 0;
        let gm = &self.partition.gm;
        let exit = HypercallExit { processor: self };
        HypercallExit::DISPATCHER
            .dispatch(gm, hv1_hypercall::X64RegisterIo::new(exit, is_64bit, true));
    }
}

impl hv1_hypercall::PostMessage for HypercallExit<'_, '_> {
    fn post_message(&mut self, connection_id: u32, message: &[u8]) -> hvdef::HvResult<()> {
        let ports = &self.processor.partition.synic_ports;
        ports.handle_post_message(Vtl::Vtl0, connection_id, false, message)
    }
}

impl hv1_hypercall::SignalEvent for HypercallExit<'_, '_> {
    fn signal_event(&mut self, connection_id: u32, flag: u16) -> hvdef::HvResult<()> {
        let ports = &self.processor.partition.synic_ports;
        ports.handle_signal_event(Vtl::Vtl0, connection_id, flag)
    }
}

/// The calling convention's registers, in the register page, whose dirty bits hv takes at the
/// next dispatch.
impl hv1_hypercall::X64RegisterState for HypercallExit<'_, '_> {
    fn rip(&mut self) -> u64 {
        self.processor.vp.run_page().registers.rip
    }

    fn set_rip(&mut self, rip: u64) {
        let registers = &mut self.processor.vp.run_page().registers;
        registers.rip = rip;
        registers.dirty |= RegisterPage::DIRTY_INSTRUCTION_POINTER;
    }

    fn gp(&mut self, n: X64HypercallRegister) -> u64 {
        self.processor.vp.run_page().registers.gp[n as usize]
    }

    fn set_gp(&mut self, n: X64HypercallRegister, value: u64) {
        self.processor.set_gp(n as usize, value);
    }

    fn xmm(&mut self, n: usize) -> u128 {
        self.processor.vp.run_page().registers.xmm[n]
    }

    fn set_xmm(&mut self, n: usize, value: u128) {
        let registers = &mut self.processor.vp.run_page().registers;
        registers.xmm[n] = value;
        registers.dirty |= RegisterPage::DIRTY_XMM;
    }
}
