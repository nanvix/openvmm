// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! The VMM's APIC, in hv's stage A (hv's `docs/openvmm-integration.md` §5): OpenVMM's user-mode
//! APIC holds each VP's interrupts, and before each dispatch, the VP's thread scans it and puts an
//! event to deliver in the run page, if the register page says that the VP can take it, and asks
//! hv for an interrupt or NMI window for each event that it leaves pending. hv checks the event
//! against the VP's live state when it enters the VP, and keeps it pending until the VP can take
//! it, so a stale register page only delays an event.

#[cfg(test)]
mod tests;

use crate::HvPartition;
use crate::HvPartitionInner;
use crate::vp::HvProcessor;
use hvdef::Vtl;
use libhv::hv_abi::register::InterruptState;
use libhv::hv_abi::register::PendingInterruption;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::io::CpuIo;
use virt::irqcon::IoApicRouting;
use virt::irqcon::MsiRequest;
use virt_support_apic::LocalApic;
use virt_support_apic::LocalApicSet;
use vm_topology::processor::x86::X86VpInfo;
use vmcore::vmtime::VmTimeAccess;
use x86defs::RFlags;

/// The lowest vector that hv injects as an external interrupt: lower ones are exceptions'.
const MIN_EXTERNAL_VECTOR: u8 = 16;

/// A VP's APIC, and the VP's activity that goes with it.
pub(crate) struct ApicState {
    apic: LocalApic,
    /// The time, for the APIC's timer.
    vmtime: VmTimeAccess,
    /// HLT halted the VP, which waits for an event.
    halted: bool,
    /// The VP waits for a SIPI, as an AP does from reset.
    startup_suspend: bool,
    nmi_pending: bool,
    extint_pending: bool,
}

impl ApicState {
    pub(crate) fn new(apics: &LocalApicSet, vp: &X86VpInfo, vmtime: VmTimeAccess) -> Self {
        Self {
            apic: apics.add_apic(vp, false),
            vmtime,
            halted: false,
            startup_suspend: !vp.base.is_bsp(),
            nmi_pending: false,
            extint_pending: false,
        }
    }

    /// Halts the VP, as HLT does, until it has an event.
    pub(crate) fn halt(&mut self) {
        self.halted = true;
    }
}

impl HvPartitionInner {
    /// Delivers an MSI to the APICs that it names, and wakes their VPs.
    pub(crate) fn request_msi(&self, request: MsiRequest) {
        (self.apics).request_interrupt(request.address, request.data, |vp| self.wake(vp));
    }

    /// Has VP `vp` scan its APIC before its next dispatch.
    fn wake(&self, vp: VpIndex) {
        if let Some(vp) = self.vps.get(vp.index() as usize) {
            vp.wake();
        }
    }
}

impl virt::X86Partition for HvPartition {
    fn ioapic_routing(&self) -> Arc<dyn IoApicRouting> {
        self.inner.clone()
    }

    // hv partitions have only VTL0: `new_partition` refuses VTL2.
    fn pulse_lint(&self, vp_index: VpIndex, vtl: Vtl, lint: u8) {
        if vtl != Vtl::Vtl0 {
            let vp = vp_index.index();
            tracing::warn!(?vtl, vp, lint, "only VTL0 takes LINT pulses");
            return;
        }
        let inner = &self.inner;
        inner.apics.lint(vp_index, lint.into(), |vp| inner.wake(vp));
    }
}

/// The IOAPIC's routes: each IRQ's MSI.
impl IoApicRouting for HvPartitionInner {
    fn set_irq_route(&self, irq: u8, request: Option<MsiRequest>) {
        self.irq_routes.set_irq_route(irq, request);
    }

    fn assert_irq(&self, irq: u8) {
        self.irq_routes
            .assert_irq(irq, |request| self.request_msi(request));
    }
}

impl HvProcessor<'_> {
    /// Prepares the VP's next dispatch with an event from its APIC, and says whether to dispatch:
    /// `Ready(Ok(()))` dispatches the VP; `Pending` waits for a wake, as a halted VP or one that
    /// waits for a SIPI does, or for the APIC's timer, through `cx`. `scan_requested` says whether
    /// [`HvVpInner::wake`](crate::vp::HvVpInner::wake) asked for a scan since the last one.
    pub(crate) fn scan(
        &mut self,
        dev: &impl CpuIo,
        cx: &mut Context<'_>,
        scan_requested: bool,
    ) -> Poll<Result<(), VpHaltReason>> {
        let mut scan_irr = scan_requested;
        let mut rescanned = false;
        loop {
            let state = &mut *self.apic;
            let work = state.apic.scan(&mut state.vmtime, scan_irr);
            scan_irr = false;
            state.nmi_pending |= work.nmi;
            state.extint_pending |= work.extint;
            if work.init || work.sipi.is_some() {
                let vp = self.vp.index().0;
                tracelimit::warn_ratelimited!(vp, "INIT and SIPI aren't supported yet");
            }

            let page = self.vp.run_page();
            let registers = &page.registers;
            let can_interrupt = !registers.pending_interruption.is_pending()
                && registers.interrupt_state.0 & InterruptState::INTERRUPT_SHADOW == 0;
            let can_take_nmi =
                can_interrupt && registers.interrupt_state.0 & InterruptState::NMI_MASKED == 0;
            let interrupts_on = RFlags::from(registers.rflags).interrupt_enable();
            let cr8 = registers.cr8;
            let control = &mut page.control;
            control.interrupt_window = 0;
            control.nmi_window = 0;
            control.interrupt_priority = 0;
            // A VP that waits for a SIPI takes no events: they wait in the APIC. Otherwise the run
            // page takes one event, unless it still holds one that a cancelled dispatch didn't
            // deliver, and every event left pending asks hv for its window, so that hv exits once
            // the VP can take it.
            if !state.startup_suspend {
                let mut free = !control.injection.is_pending();
                if state.nmi_pending {
                    if free && can_take_nmi {
                        control.injection = PendingInterruption::new(PendingInterruption::NMI, 2);
                        state.nmi_pending = false;
                        state.halted = false;
                        free = false;
                    } else {
                        control.nmi_window = 1;
                    }
                }
                if state.extint_pending {
                    // The TPR doesn't mask ExtINT, whose vector the PIC gives once the VP can take
                    // it. A PIC with nothing left to deliver gives none, and raises LINT0 again
                    // for its next interrupt, as `virt_whp` expects too.
                    if free && can_interrupt && interrupts_on {
                        state.extint_pending = false;
                        match dev.acknowledge_pic_interrupt() {
                            // hv injects external interrupts from vector 16 on, so the interrupt
                            // of a PIC whose guest put its vectors below, as a real-mode BIOS
                            // does, is lost.
                            Some(vector) if vector < MIN_EXTERNAL_VECTOR => {
                                tracelimit::warn_ratelimited!(
                                    vector,
                                    "dropped the PIC's interrupt, whose vector hv can't inject"
                                );
                            }
                            Some(vector) => {
                                let kind = PendingInterruption::EXTERNAL_INTERRUPT;
                                control.injection = PendingInterruption::new(kind, vector);
                                state.halted = false;
                                free = false;
                            }
                            None => {}
                        }
                    } else {
                        control.interrupt_window = 1;
                    }
                }
                if let Some(vector) = work.interrupt {
                    let class = vector >> 4;
                    if free && can_interrupt && interrupts_on && cr8 < u64::from(class) {
                        // A fixed interrupt is an external interrupt, in VMX's event types.
                        let kind = PendingInterruption::EXTERNAL_INTERRUPT;
                        control.injection = PendingInterruption::new(kind, vector);
                        state.apic.acknowledge_interrupt(vector);
                        state.halted = false;
                    } else if control.interrupt_window == 0 {
                        // An ExtINT's window, which skips the CR8 check, opens first.
                        control.interrupt_window = 1;
                        control.interrupt_priority = class;
                    }
                }
            }

            let waits = state.startup_suspend || (state.halted && !control.injection.is_pending());
            // Polling the timer also arms its wake, which kicks a running VP. A timer that expired
            // since the APIC's scan takes one more scan, which counts every tick that it missed as
            // one. A timer shorter than a scan has expired again by then: the VP runs anyway, or,
            // if it waits, its task yields once, as `virt_whp`'s does, so that the run loop can
            // stop or yield before the next scan.
            match state.vmtime.poll_timeout(cx) {
                Poll::Pending if waits => return Poll::Pending,
                Poll::Pending => return Poll::Ready(Ok(())),
                Poll::Ready(_) if !rescanned => rescanned = true,
                Poll::Ready(_) if waits => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Ready(_) => return Poll::Ready(Ok(())),
            }
        }
    }
}
