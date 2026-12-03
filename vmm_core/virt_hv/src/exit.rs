// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! Exits: hv's exit messages (hv's `docs/abi.md`, "Exit messages"), which the VMM's devices handle.

use crate::Error;
use crate::vp::HvProcessor;
use hvdef::Vtl;
use libhv::Exit;
use libhv::hv_abi::message::HypercallIntercept;
use libhv::hv_abi::message::InterceptHeader;
use libhv::hv_abi::message::InterruptionDeliverable;
use libhv::hv_abi::message::IoPortIntercept;
use libhv::hv_abi::message::MemoryIntercept;
use libhv::hv_abi::message::MessageType;
use libhv::hv_abi::message::MsrIntercept;
use virt::VpHaltReason;
use virt::io::CpuIo;

impl HvProcessor<'_> {
    /// Handles the exit that ended the last dispatch.
    pub(crate) async fn handle_exit(&mut self, dev: &impl CpuIo) -> Result<(), VpHaltReason> {
        // A copy, so that the handlers may change the run page.
        let message = self.vp.run_page().control.message;
        match Exit::decode(&message) {
            Exit::IoPort(exit) => self.handle_io_port(dev, exit).await,
            Exit::Memory(kind, exit) => self.handle_memory(dev, kind, exit).await,
            Exit::Msr(exit) => self.handle_msr(dev, exit).await,
            Exit::Hypercall(exit) => self.handle_hypercall(dev, exit).await,
            Exit::Halt(exit) => self.handle_halt(dev, exit).await,
            Exit::InterruptionDeliverable(exit) => {
                self.handle_interruption_deliverable(dev, exit).await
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

    // The handlers below fail cleanly until the VMM's devices, emulator, APIC, MSRs, and
    // hypercalls fill them in.

    /// Port I/O.
    async fn handle_io_port(
        &mut self,
        dev: &impl CpuIo,
        _exit: &IoPortIntercept,
    ) -> Result<(), VpHaltReason> {
        Err(unhandled(dev, "port I/O"))
    }

    /// An access to an unmapped guest page, such as MMIO, or one that the page's rights deny, as
    /// `kind` says.
    async fn handle_memory(
        &mut self,
        dev: &impl CpuIo,
        _kind: MessageType,
        _exit: &MemoryIntercept,
    ) -> Result<(), VpHaltReason> {
        Err(unhandled(dev, "memory"))
    }

    /// `RDMSR` or `WRMSR` of an MSR outside the partition's policy.
    async fn handle_msr(
        &mut self,
        dev: &impl CpuIo,
        _exit: &MsrIntercept,
    ) -> Result<(), VpHaltReason> {
        Err(unhandled(dev, "MSR"))
    }

    /// A Hyper-V hypercall.
    async fn handle_hypercall(
        &mut self,
        dev: &impl CpuIo,
        _exit: &HypercallIntercept,
    ) -> Result<(), VpHaltReason> {
        Err(unhandled(dev, "hypercall"))
    }

    /// `HLT`, which hv completed.
    async fn handle_halt(
        &mut self,
        _dev: &impl CpuIo,
        _exit: &InterceptHeader,
    ) -> Result<(), VpHaltReason> {
        self.apic.halt();
        Ok(())
    }

    /// The VP can take the kind of event whose window the run page requested.
    async fn handle_interruption_deliverable(
        &mut self,
        _dev: &impl CpuIo,
        _exit: &InterruptionDeliverable,
    ) -> Result<(), VpHaltReason> {
        // The next scan injects the event that waited for the window.
        Ok(())
    }
}

/// Halts the VP at an exit that the backend doesn't handle yet.
fn unhandled(dev: &impl CpuIo, exit: &'static str) -> VpHaltReason {
    dev.fatal_error(Error::UnhandledExit(exit).into())
}
