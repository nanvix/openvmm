// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! Exits: hv's exit messages (hv's `docs/abi.md`, "Exit messages"), which the VMM's devices handle,
//! and which the run page completes.

use crate::Error;
use crate::emulate::Intercept;
use crate::msr::MsrFault;
use crate::vp::VpAccess;
use hvdef::Vtl;
use libhv::Exit;
use libhv::hv_abi::message::AccessType;
use libhv::hv_abi::message::ExecutionState;
use libhv::hv_abi::message::HypercallIntercept;
use libhv::hv_abi::message::InterceptHeader;
use libhv::hv_abi::message::InterruptionDeliverable;
use libhv::hv_abi::message::IoPortIntercept;
use libhv::hv_abi::message::MsrIntercept;
use libhv::hv_abi::register::PendingException;
use libhv::hv_abi::register::RegisterName;
use libhv::hv_abi::run_page::RegisterPage;
use virt::VpHaltReason;
use virt::io::CpuIo;
use x86defs::RFlags;

/// The access size, in bytes, in `IoPortIntercept::access_info`.
const IO_SIZE: u8 = 0b111;
/// A string instruction (`INS`, `OUTS`), in `IoPortIntercept::access_info`.
const IO_STRING: u8 = 1 << 3;
/// A REP prefix, in `IoPortIntercept::access_info`.
const IO_REP: u8 = 1 << 4;
/// RAX, in the register page's general-purpose registers.
const RAX: usize = 0;
/// RDX, in the register page's general-purpose registers.
const RDX: usize = 2;
/// The general-protection exception's vector.
const GP: u8 = 13;
/// The invalid-opcode exception's vector.
const UD: u8 = 6;

impl VpAccess<'_> {
    /// Handles the exit that ended the last dispatch.
    pub(crate) async fn handle_exit(&mut self, dev: &impl CpuIo) -> Result<(), VpHaltReason> {
        // A copy, so that the handlers may change the run page.
        let message = self.vp.run_page().control.message;
        match Exit::decode(&message) {
            Exit::IoPort(exit) if exit.access_info & (IO_STRING | IO_REP) == 0 => {
                self.handle_io_port(dev, exit).await
            }
            Exit::IoPort(exit) => self.emulate(dev, Intercept::Io(exit)).await,
            Exit::Memory(kind, exit) => self.emulate(dev, Intercept::Memory(kind, exit)).await,
            Exit::Msr(exit) => self.handle_msr(dev, exit).await,
            Exit::Hypercall(exit) => self.handle_hypercall(dev, exit).await,
            Exit::Halt(exit) => self.handle_halt(dev, exit).await,
            Exit::InterruptionDeliverable(exit) => {
                self.handle_interruption_deliverable(dev, exit).await
            }
            // Stage B: hv completed the guest's EOI of a level-triggered vector, which the IOAPIC
            // takes, as with the MSHV backend.
            Exit::ApicEoi(exit) => {
                dev.handle_eoi(exit.vector);
                Ok(())
            }
            Exit::UnrecoverableException(_) => Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 }),
            Exit::InvalidVpRegisterValue(exit) => {
                Err(dev.fatal_error(Error::InvalidVpRegisterValue(exit.vp.0).into()))
            }
            Exit::Other(message) => {
                Err(dev.fatal_error(Error::UnknownExit(message.header.kind.0).into()))
            }
        }
    }

    /// Completes the instruction that exited, as executing it would: RIP moves past it, which
    /// also ends an STI or MOV SS interrupt shadow.
    pub(crate) fn complete_instruction(&mut self, header: &InterceptHeader) {
        let length = header.instruction_length_and_cr8 & 0xf;
        let registers = &mut self.vp.run_page().registers;
        registers.rip = header.rip.wrapping_add(length.into());
        registers.dirty |= RegisterPage::DIRTY_INSTRUCTION_POINTER;
    }

    /// Sets general-purpose register `index`, in the register page's order, which is x86emu's
    /// `Gp`: RAX, RCX, RDX, RBX, RSP, RBP, RSI, RDI, and R8 to R15.
    pub(crate) fn set_gp(&mut self, index: usize, value: u64) {
        let registers = &mut self.vp.run_page().registers;
        registers.gp[index] = value;
        registers.dirty |= RegisterPage::DIRTY_GENERAL_PURPOSE;
    }

    /// A plain `IN` or `OUT`, which hv's message describes in full.
    async fn handle_io_port(
        &mut self,
        dev: &impl CpuIo,
        exit: &IoPortIntercept,
    ) -> Result<(), VpHaltReason> {
        let write = exit.header.access_type == AccessType::WRITE;
        let mut rax = exit.rax;
        let size = exit.access_info & IO_SIZE;
        virt_support_x86emu::emulate::emulate_io(
            self.vp_index(),
            write,
            exit.port,
            &mut rax,
            size,
            dev,
        )
        .await;
        if !write {
            self.set_gp(RAX, rax);
        }
        self.complete_instruction(&exit.header);
        Ok(())
    }

    /// `RDMSR` or `WRMSR` of an MSR outside the partition's policy, which the VMM answers, or
    /// fails with #GP.
    async fn handle_msr(
        &mut self,
        dev: &impl CpuIo,
        exit: &MsrIntercept,
    ) -> Result<(), VpHaltReason> {
        let result = if exit.header.access_type == AccessType::WRITE {
            let value = (exit.rax & 0xffff_ffff) | (exit.rdx << 32);
            self.write_msr(dev, exit.msr, value)
        } else {
            self.read_msr(dev, exit.msr).map(|value| {
                self.set_gp(RAX, value & 0xffff_ffff);
                self.set_gp(RDX, value >> 32);
            })
        };
        match result {
            Ok(()) => self.complete_instruction(&exit.header),
            Err(MsrFault::Gp(error)) => {
                tracing::debug!(msr = exit.msr, ?error, "the MSR access fails with #GP");
                self.inject_exception(GP, Some(0))
                    .map_err(|e| dev.fatal_error(e.into()))?;
            }
            Err(MsrFault::Hv(error)) => return Err(dev.fatal_error(Error::Hv(error).into())),
        }
        Ok(())
    }

    /// Has hv deliver exception `vector`, with `error_code` if it has one, at the VP's next entry,
    /// in place of the instruction that exited, whose RIP stays.
    pub(crate) fn inject_exception(
        &mut self,
        vector: u8,
        error_code: Option<u32>,
    ) -> Result<(), Error> {
        let mut event =
            PendingException::PENDING | u128::from(vector) << PendingException::VECTOR_SHIFT;
        if let Some(code) = error_code {
            event |= PendingException::DELIVER_ERROR_CODE
                | u128::from(code) << PendingException::ERROR_CODE_SHIFT;
        }
        (self.vp).set_registers(&[RegisterName::PENDING_EVENT0], &[event])?;
        Ok(())
    }

    /// A hypercall: through the HV#1 interface, if the partition has it, the VP is in protected
    /// mode at CPL 0, and the guest has enabled its hypercall page; else VMCALL raises #UD, as the
    /// TLFS specifies, and as hv does for a partition that has it handle the hypercall page.
    async fn handle_hypercall(
        &mut self,
        dev: &impl CpuIo,
        exit: &HypercallIntercept,
    ) -> Result<(), VpHaltReason> {
        let state = exit.header.execution_state.0;
        let kernel = state & ExecutionState::CR0_PE != 0 && state & ExecutionState::CPL == 0;
        if kernel && self.forwarded_page_enabled() {
            self.hypercall(&exit.header);
        } else {
            (self.inject_exception(UD, None)).map_err(|e| dev.fatal_error(e.into()))?;
        }
        Ok(())
    }

    /// `HLT`, which hv completed.
    async fn handle_halt(
        &mut self,
        dev: &impl CpuIo,
        exit: &InterceptHeader,
    ) -> Result<(), VpHaltReason> {
        let cr8 = exit.instruction_length_and_cr8 >> 4;
        self.halt(RFlags::from(exit.rflags), cr8.into())
            .map_err(|e| dev.fatal_error(e.into()))
    }

    /// The VP can take the kind of event whose window the run page requested.
    async fn handle_interruption_deliverable(
        &mut self,
        _dev: &impl CpuIo,
        _exit: &InterruptionDeliverable,
    ) -> Result<(), VpHaltReason> {
        // The next scan injects the event that waited for the window. The window also lets the
        // PIC's interrupt in: in stage B, the VP's APIC, which is hv's, accepts it, and in stage A,
        // no exception waits in hv.
        self.apic.open_window();
        Ok(())
    }
}
