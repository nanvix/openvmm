// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! The HV#1 interface's hypercalls, which the guest makes with the hypercall page's VMCALL, or its
//! VMMCALL on AMD's and Hygon's processors, and which hv forwards to the VMM as hypercall exits,
//! with the VP's registers in the register page. The VMM answers `HvPostMessage` and
//! `HvSignalEvent` through the SynIC's ports, which VMBus needs, and fails the other calls with
//! `HV_STATUS_INVALID_HYPERCALL_CODE`.

#[cfg(test)]
mod tests;

use crate::vp::HvProcessor;
use hv1_hypercall::X64HypercallRegister;
use hvdef::Vtl;
use libhv::hv_abi::message::ExecutionState;
use libhv::hv_abi::message::InterceptHeader;
use libhv::hv_abi::run_page::RegisterPage;

/// The L bit, 64-bit code, in a segment's attributes.
const SEGMENT_LONG: u16 = 1 << 13;

/// A hypercall exit, which the hypercall dispatcher handles on the VP's register page.
pub(crate) struct HypercallExit<'a, 'b> {
    processor: &'a mut HvProcessor<'b>,
}

impl HypercallExit<'_, '_> {
    const DISPATCHER: hv1_hypercall::Dispatcher<Self> = hv1_hypercall::dispatcher!(
        Self,
        [hv1_hypercall::HvPostMessage, hv1_hypercall::HvSignalEvent]
    );
}

impl HvProcessor<'_> {
    /// Makes the hypercall that exited with `header`, through the HV#1 interface: the call's
    /// result goes to the VP's registers, and RIP moves past the VMCALL. The caller checked that
    /// the partition has the interface, and that the call comes from kernel mode.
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
