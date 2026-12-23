// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! The VMM's APIC, in hv's stage A (hv's `docs/openvmm-integration.md` §5): OpenVMM's user-mode
//! APIC holds each VP's interrupts, and before each dispatch, the VP's thread scans it and puts an
//! event to deliver in the run page, if the register page says that the VP can take it, and asks
//! hv for an interrupt or NMI window for each event that it leaves pending. hv checks the event
//! against the VP's live state when it enters the VP, and keeps it pending until the VP can take
//! it, so a stale register page only delays an event.
//!
//! A fixed interrupt that only RFLAGS.IF or the interrupt shadow holds back goes in the run page
//! too, rather than wait for its window's exit, while nothing is in service and CR8 is below its
//! class (nanvix/hv#2374): hv holds it and injects it once the VP can take it, without an exit.
//! The APIC acknowledges it as it's posted, so it's in service before the guest takes it. With
//! nothing else in service, no EOI that the guest sends meanwhile can end another interrupt, and
//! the priority that it raises holds back only interrupts of its class or below, which would go
//! after it anyway. A posted interrupt keeps an `STI; HLT` from halting the VP, whose next entry
//! then delivers it. So does a debug exception that hv delivers there, such as the single step over
//! the `HLT`.
//!
//! The guest may raise CR8 to the posted interrupt's class or above before it takes it. hv then
//! holds it back until the guest lowers CR8 again (nanvix/hv#2701; an older hv injects it anyway).
//! So an exit says that the interrupt is delivered only if CR8 is below its class too, and a HLT
//! halts the VP if CR8 isn't, as it halts the CPU.
//!
//! Three departures from a real APIC remain, for the stretch that hv holds the posted interrupt:
//! - An interrupt that arrives meanwhile, even of a higher class, waits for its window while IF,
//!   the shadow or CR8 holds both back, so hv delivers the posted one first.
//! - The guest sees the posted interrupt in service before it takes it: an EOI that the guest sends
//!   then, as Linux's `setup_local_APIC` does for stale ISR bits, ends it early, so the scan takes
//!   it as delivered, while hv may still hold it.
//! - hv knows CR8, but not what's in service. If the guest takes a higher interrupt while CR8 holds
//!   the posted one back, and that one's handler lowers CR8 below the posted one's class before its
//!   EOI, hv delivers the posted one inside that handler, rather than after its EOI.
//!
//! hv says which events it holds, unless it's an older one (nanvix/hv#2700): a HLT asks whether the
//! VP can take one, INIT and a restore drop them, and a save gives them back to the APIC, as
//! pending there again.
//!
//! The TPR doesn't mask the PIC's interrupt, but hv takes the run page's interrupt for a fixed one,
//! which it may hold back for CR8. So a PIC vector that CR8 would hold back goes to hv as the VP's
//! pending interruption instead, which the VP's next entry delivers whatever CR8 is (hv's
//! `docs/abi.md`, "The run page").

#[cfg(test)]
mod tests;

use crate::Error;
use crate::HvPartition;
use crate::HvPartitionInner;
use crate::stage_b;
use crate::vp::VpAccess;
use hv1_emulator::hv::ProcessorVtlHv;
use hvdef::Vtl;
use libhv::Interrupt;
use libhv::VirtualInterrupt;
use libhv::hv_abi::event::InterruptType;
use libhv::hv_abi::register::HeldEvents;
use libhv::hv_abi::register::InterruptState;
use libhv::hv_abi::register::PendingDebugException;
use libhv::hv_abi::register::PendingException;
use libhv::hv_abi::register::PendingInterruption;
use libhv::hv_abi::register::RegisterName;
use libhv::hv_abi::register::SegmentRegister;
use libhv::hv_abi::run_page::RegisterPage;
use parking_lot::Condvar;
use parking_lot::Mutex;
use std::cmp::Ordering;
use std::sync::Arc;
use std::sync::atomic;
use std::task::Context;
use std::task::Poll;
use std::time::Duration;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::io::CpuIo;
use virt::irqcon::IoApicRouting;
use virt::irqcon::MsiRequest;
use virt::state::StateElement;
use virt::x86::MsrError;
use virt::x86::vp;
use virt_support_apic::ApicClient;
use virt_support_apic::ApicWork;
use virt_support_apic::LocalApic;
use virt_support_apic::LocalApicSet;
use vm_topology::processor::x86::X86VpInfo;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeAccess;
use x86defs::RFlags;
use x86defs::apic::ApicRegister;
use x86defs::apic::DeliveryMode;
use x86defs::apic::Lvt;

/// CS's index in the register page's segments.
const CS: usize = 1;
/// The events that hv delivers at the VP's next entry: one whose delivery an exit interrupted, an
/// exception that an exit's handler raised, and the debug exceptions that an interrupt shadow or a
/// halt held back, such as a single step over `MOV SS`.
const HV_EVENTS: [RegisterName; 3] = [
    RegisterName::PENDING_INTERRUPTION,
    RegisterName::PENDING_EVENT0,
    RegisterName::PENDING_DEBUG_EXCEPTION,
];
/// The NMI, as vector 2, and the interrupts that hv took from the run page and holds until the VP
/// can take them, by vector, where hv has these registers ([`HvPartitionInner::held_events`]; hv's
/// `docs/abi.md`, "Registers").
const HELD_EVENTS: [RegisterName; 2] = [RegisterName::HELD_EVENTS0, RegisterName::HELD_EVENTS1];
/// DR7's enable bits, local and global, for the four breakpoints.
const DR7_ENABLES: u64 = 0xff;
/// The lowest vector that hv injects as an external interrupt: lower ones are exceptions'.
const MIN_EXTERNAL_VECTOR: u8 = 16;
/// The PICs' command ports, which take their EOIs.
const PRIMARY_PIC_COMMAND: u16 = 0x20;
const SECONDARY_PIC_COMMAND: u16 = 0xa0;
/// The PICs' ports: each one's command and data port.
const PIC_PORTS: [u16; 4] = [0x20, 0x21, 0xa0, 0xa1];
/// OCW2's specific EOI, for the line in its low 3 bits.
const SPECIFIC_EOI: u8 = 0x60;
/// OCW3s that select the ISR, and the IRR, which a PIC selects after its initialization, for
/// reads of its command port.
const READ_ISR: u8 = 0x0b;
const READ_IRR: u8 = 0x0a;
/// A PIC's line, in the low bits of its vectors.
const PIC_LINE_MASK: u8 = 0b111;
/// The primary PIC's line from the secondary.
const PIC_CASCADE_LINE: u8 = 2;
/// How long a running VP whose timer expired again during its scan, as one shorter than a scan
/// does, runs before it scans again: long enough for the VP to run, and short enough to keep the
/// timer's ticks close to their time.
const RESCAN_AFTER: Duration = Duration::from_millis(1);

/// A VP's APIC, the VP's activity that goes with it, and the VP's HV#1 interface, if the
/// partition has one.
pub(crate) struct ApicState {
    apic: LocalApic,
    vp_info: X86VpInfo,
    /// The time, for the APIC's timer.
    vmtime: VmTimeAccess,
    /// HLT halted the VP, which waits for an event.
    halted: bool,
    /// A fixed interrupt that the scan posted while RFLAGS.IF or the interrupt shadow held it
    /// back, which hv holds until the VP can take it.
    posted: Option<Posted>,
    /// hv may hold an event: the scan gave it one since the last HLT at which it held none.
    hv_may_hold: bool,
    /// The vectors that the scan gave hv for the PIC since then, as [`HELD_EVENTS`] has them.
    pic_vectors: [u128; 2],
    /// The VP waits for a SIPI, as an AP does from reset.
    startup_suspend: bool,
    nmi_pending: bool,
    extint_pending: bool,
    /// hv reported the interrupt window open. In stage B, that says that hv's APIC accepts the PIC's
    /// interrupt. In stage A, the scan checks for itself what holds one back.
    window_open: bool,
    /// The PIC interrupt that the scan dropped, which the run loop then ends in the PIC.
    dropped_pic: Option<DroppedPicInterrupt>,
    /// Why hv didn't take the CR8 that a TPR write set, which fails the VP's next scan: the
    /// APIC's accesses can't fail, and the VP mustn't run with a CR8 that its TPR doesn't match.
    cr8_error: Option<libhv::Error>,
    /// The VP's HV#1 interface.
    pub(crate) hv: Option<ProcessorVtlHv>,
}

/// A fixed interrupt that the scan posted for hv to hold.
#[derive(Clone, Copy)]
struct Posted {
    vector: u8,
    /// The APIC has it in service, as it has an interrupt without auto-EOI.
    in_service: bool,
}

/// Whether CR8, the task-priority class, lets a fixed interrupt with `vector` in: it's below the
/// vector's class, its high 4 bits.
fn above_cr8(vector: u8, cr8: u64) -> bool {
    cr8 < u64::from(vector >> 4)
}

/// Adds the event with `vector` to `events`, which are as [`HELD_EVENTS`] has them.
fn add_event(events: &mut [u128; 2], vector: u16) {
    events[usize::from(vector) / 128] |= 1 << (vector % 128);
}

/// The vectors of the interrupts in `events`, which are as [`HELD_EVENTS`] has them.
fn interrupts(events: [u128; 2]) -> impl Iterator<Item = u8> {
    (MIN_EXTERNAL_VECTOR..=u8::MAX)
        .filter(move |&vector| events[usize::from(vector) / 128] >> (vector % 128) & 1 != 0)
}

/// The register and the bit for `vector` in each of the APIC's banks, such as the IRR.
fn apic_bit(vector: u8) -> (usize, u32) {
    (usize::from(vector) / 32, 1 << (vector % 32))
}

/// Whether hv holds an exception that it delivers at the next entry of `vp`, before any interrupt:
/// one that an exit's handler raised, or a debug exception that an exit held back, by the VP's DR7,
/// `dr7` ([`debug_pending`]).
fn holds_exception(vp: &libhv::Vp, dr7: u64) -> Result<bool, libhv::Error> {
    let [_, exception, debug] = HV_EVENTS;
    let mut events = [0; 2];
    vp.get_registers(&[exception, debug], &mut events)?;
    let [exception, debug] = events;
    Ok(exception & PendingException::PENDING != 0 || debug_pending(debug as u64, dr7))
}

/// Whether hv delivers one of the pending debug exceptions `pending`, by the rule of its own
/// `debug_pending`: a single step, or a breakpoint that DR7 `dr7` enables, locally or globally.
/// Another breakpoint stays pending, and wakes nothing.
fn debug_pending(pending: u64, dr7: u64) -> bool {
    let delivered = |n: u64| pending >> n & 1 != 0 && dr7 >> (2 * n) & 0b11 != 0;
    pending & PendingDebugException::SINGLE_STEP != 0 || (0..4).any(delivered)
}

/// A PIC interrupt that a scan acknowledged and dropped, with the partition's PICs, which stay
/// held from the acknowledge until the run loop has ended the interrupt, so that no other VP's
/// access to the PICs comes in between ([`PicPorts`]).
struct DroppedPicInterrupt {
    vector: u8,
    _pics: PicsHeld,
}

/// The partition's PICs, which a VP holds while it accesses them, and while a PIC interrupt that
/// its scan dropped waits for the run loop to end it. A hold is a value that the VP's state can
/// keep, unlike a lock guard, which must stay on its thread.
#[derive(Default)]
pub(crate) struct Pics {
    /// The VP that holds the PICs, if one does.
    holder: Mutex<Option<VpIndex>>,
    released: Condvar,
}

/// A VP's hold of the partition's PICs, which ends when it's dropped.
pub(crate) struct PicsHeld(Arc<Pics>);

impl Pics {
    /// Holds the PICs for VP `vp`, once no other VP holds them. A VP that holds them already would
    /// wait for itself forever, which wedges it, so it panics instead: a VMM bug, such as an access
    /// to the PICs through [`PicPorts`] while the VP's dropped interrupt holds them.
    pub(crate) fn hold(self: &Arc<Self>, vp: VpIndex) -> PicsHeld {
        let mut holder = self.holder.lock();
        while let Some(holder_vp) = *holder {
            assert_ne!(holder_vp, vp, "a VP held the PICs twice");
            self.released.wait(&mut holder);
        }
        *holder = Some(vp);
        PicsHeld(self.clone())
    }
}

impl Drop for PicsHeld {
    fn drop(&mut self) {
        *self.0.holder.lock() = None;
        self.0.released.notify_one();
    }
}

impl ApicState {
    /// The APIC of VP `vp`, at reset: in x2APIC mode if the partition's capabilities enable it
    /// at reset. `hv` is the VP's HV#1 interface, if the partition has one. In stage B, hv's APIC
    /// takes the VP's interrupts, INIT, and SIPI, so this one stays idle, and never holds an AP
    /// back.
    pub(crate) fn new(
        apics: &LocalApicSet,
        vp: &X86VpInfo,
        vmtime: VmTimeAccess,
        caps: &virt::PartitionCapabilities,
        hv: Option<ProcessorVtlHv>,
        stage_b: bool,
    ) -> Result<Self, Error> {
        let mut apic = apics.add_apic(vp, false);
        if caps.x2apic_enabled {
            let base = vp::Apic::at_reset(caps, vp).apic_base;
            apic.set_apic_base(base).map_err(Error::InvalidApicBase)?;
        }
        Ok(Self {
            apic,
            vp_info: *vp,
            vmtime,
            halted: false,
            posted: None,
            hv_may_hold: false,
            pic_vectors: [0; 2],
            startup_suspend: !stage_b && !vp.base.is_bsp(),
            nmi_pending: false,
            extint_pending: false,
            window_open: false,
            dropped_pic: None,
            cr8_error: None,
            hv,
        })
    }

    /// The APIC's registers as of now.
    fn save(&mut self) -> vp::Apic {
        self.apic.save(self.vmtime.now())
    }

    /// Notes that hv's interrupt window opened, which lets the PIC's interrupt in.
    pub(crate) fn open_window(&mut self) {
        self.window_open = true;
    }
}

impl HvPartitionInner {
    /// Delivers an MSI to the APICs that it names, and wakes their VPs. In stage B, hv's APICs
    /// take it, as the MSHV backend asserts it, and `hvdrv` wakes their halted VPs.
    pub(crate) fn request_msi(&self, request: MsiRequest) {
        if self.stage_b {
            let (address, data) = request.as_x86();
            let control = request.hv_x86_interrupt_control();
            let interrupt = VirtualInterrupt {
                kind: InterruptType(control.interrupt_type().0),
                level_triggered: control.x86_level_triggered(),
                logical_destination: control.x86_logical_destination_mode(),
                destination: address.virt_destination().into(),
                vector: data.vector().into(),
            };
            if let Err(error) = self.partition.assert_virtual_interrupt(interrupt) {
                tracelimit::warn_ratelimited!(
                    address = request.address,
                    data = request.data,
                    error = &error as &dyn std::error::Error,
                    "hv refused an MSI"
                );
            }
            return;
        }
        (self.apics).request_interrupt(request.address, request.data, |vp| self.wake(vp));
    }

    /// Requests a SINT's interrupt, `vector`, of VP `vp`'s APIC, and wakes the VP. In stage B, hv's
    /// APIC takes it, without auto-EOI, which hv's APIC lacks and the HV#1 interface's leaves
    /// deprecate: a guest that asks for it anyway gets the interrupt without it, and a warning.
    pub(crate) fn synic_interrupt(&self, vp: VpIndex, vector: u32, auto_eoi: bool) {
        if self.stage_b {
            if auto_eoi {
                tracelimit::warn_ratelimited!(
                    vp = vp.index(),
                    vector,
                    "a SINT asks for auto-EOI, which hv's APIC lacks"
                );
            }
            let interrupt = Interrupt::Fixed(vector as u8);
            if let Err(error) = self.partition.assert_interrupt(vp.index(), interrupt) {
                tracelimit::warn_ratelimited!(
                    vp = vp.index(),
                    vector,
                    error = &error as &dyn std::error::Error,
                    "hv refused a SINT's interrupt"
                );
            }
            return;
        }
        let vector = vector as u8;
        (self.apics).synic_interrupt(vp, vector, auto_eoi, |vp| self.wake(vp));
    }

    /// Has VP `vp` scan its APIC before its next dispatch.
    pub(crate) fn wake(&self, vp: VpIndex) {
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
        if inner.stage_b {
            inner.pulse_lint(vp_index, lint);
            return;
        }
        inner.apics.lint(vp_index, lint.into(), |vp| inner.wake(vp));
    }
}

impl HvPartitionInner {
    /// Stage B: pulses LINT `lint` of VP `vp`'s APIC in hv, which delivers it as the pin's LVT
    /// entry says. A LINT0 pulse is the PIC's interrupt too, which hv leaves to the VMM where the
    /// entry is ExtINT: the VP's thread asks hv for the interrupt window, which opens once the VP
    /// can take it, and only while its APIC accepts the PIC's interrupts.
    fn pulse_lint(&self, vp: VpIndex, lint: u8) {
        let kind = match lint {
            0 => InterruptType::LOCAL_INT0,
            1 => InterruptType::LOCAL_INT1,
            _ => {
                tracelimit::warn_ratelimited!(vp = vp.index(), lint, "no such LINT");
                return;
            }
        };
        let Some(&apic_id) = self.apic_ids.get(vp.index() as usize) else {
            tracelimit::warn_ratelimited!(vp = vp.index(), lint, "a LINT pulse for no VP");
            return;
        };
        let interrupt = VirtualInterrupt {
            kind,
            level_triggered: false,
            logical_destination: false,
            destination: apic_id.into(),
            vector: 0,
        };
        if let Err(error) = self.partition.assert_virtual_interrupt(interrupt) {
            tracelimit::warn_ratelimited!(
                vp = vp.index(),
                lint,
                error = &error as &dyn std::error::Error,
                "hv refused a LINT pulse"
            );
        }
        if let (0, Some(inner)) = (lint, self.vps.get(vp.index() as usize)) {
            inner.pic.store(true, atomic::Ordering::Release);
            inner.wake();
        }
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

impl VpAccess<'_> {
    /// Prepares the VP's next dispatch with an event from its APIC, and says whether to dispatch:
    /// `Ready(Ok(()))` dispatches the VP, once the run loop has ended the PIC interrupt that the
    /// scan dropped, if any ([`Self::end_dropped_pic_interrupt`]); `Pending` waits for a wake, as
    /// a halted VP or one that waits for a SIPI does, or for the APIC's timer, through `cx`; and
    /// `Ready(Err(_))` halts the VP, whose INIT failed, or whose CR8 hv didn't take.
    /// `scan_requested` says whether [`HvVpInner::wake`](crate::vp::HvVpInner::wake) asked for a
    /// scan since the last one.
    pub(crate) fn scan(
        &mut self,
        dev: &impl CpuIo,
        cx: &mut Context<'_>,
        scan_requested: bool,
    ) -> Poll<Result<(), VpHaltReason>> {
        if let Some(error) = self.apic.cr8_error.take() {
            return Poll::Ready(Err(dev.fatal_error(Error::SetCr8(error).into())));
        }
        // A dropped PIC interrupt holds the PICs until the run loop has ended it.
        if self.apic.dropped_pic.is_some() {
            return Poll::Ready(Ok(()));
        }
        // `LocalApic::scan`'s `scan_irr`: the first round takes the interrupts that devices and
        // other VPs requested, which the wake reported; later ones wake the VP for another scan.
        let vp_index = self.vp_index();
        let mut scan_irr = scan_requested;
        let mut rescanned = false;
        loop {
            // A SINT's interrupt goes to the APIC, which this scan then takes.
            scan_irr |= self.scan_hv1();
            let state = &mut *self.apic;
            let work = state.apic.scan(&mut state.vmtime, scan_irr);
            scan_irr = false;
            // In stage B, the PIC raises its interrupt through hv's LINT0 instead.
            state.extint_pending |= self.inner.pic.swap(false, atomic::Ordering::Acquire);
            if let Err(error) = self.take_requests(&work) {
                return Poll::Ready(Err(dev.fatal_error(error.into())));
            }
            // An INIT has just dropped the interrupt that the APIC's scan found before it.
            let interrupt = work.interrupt.filter(|_| !work.init);

            let state = &mut *self.apic;
            // With CR8 raised, the PIC's interrupt may have to be the VP's pending interruption, which
            // hv takes only once no exception waits.
            let registers = &self.vp.run_page().registers;
            let (raised, dr7) = (registers.cr8 != 0, registers.dr7);
            let mut exception_waits = false;
            if state.extint_pending && raised && !self.partition.stage_b {
                match holds_exception(&self.vp, dr7) {
                    Ok(holds) => exception_waits = holds,
                    Err(error) => {
                        return Poll::Ready(Err(dev.fatal_error(Error::Hv(error).into())));
                    }
                }
            }
            let mut pic_interruption = None;
            let page = self.vp.run_page();
            let registers = &page.registers;
            let interrupted = registers.pending_interruption.is_pending();
            let can_interrupt =
                !interrupted && registers.interrupt_state.0 & InterruptState::INTERRUPT_SHADOW == 0;
            let can_take_nmi =
                can_interrupt && registers.interrupt_state.0 & InterruptState::NMI_MASKED == 0;
            let interrupts_on = RFlags::from(registers.rflags).interrupt_enable();
            let cr8 = registers.cr8;
            // hv injected a posted interrupt once the VP could take it, or does at the VP's next
            // entry, which takes the VP's events first; one in service is also delivered once the
            // guest's EOI has ended it.
            if state.posted.is_some_and(|p| {
                (can_interrupt && interrupts_on && above_cr8(p.vector, cr8))
                    || (p.in_service && state.apic.in_service().is_none())
            }) {
                state.posted = None;
            }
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
                    // In stage B, only hv knows whether the VP's APIC accepts the PIC's interrupt,
                    // so the window's exit tells when the interrupt can go in.
                    let can_take = if self.partition.stage_b {
                        state.window_open
                    } else {
                        can_interrupt && interrupts_on && !exception_waits
                    };
                    if free && can_take {
                        state.extint_pending = false;
                        let pics = self.partition.pics.hold(vp_index);
                        match dev.acknowledge_pic_interrupt() {
                            // hv injects external interrupts from vector 16 on, so the interrupt
                            // of a PIC whose guest put its vectors below, as a real-mode BIOS
                            // does, is lost. The acknowledge put it in service, though, so the run
                            // loop ends it in the PIC, as the guest's EOI would, and the PICs stay
                            // held until then.
                            Some(vector) if vector < MIN_EXTERNAL_VECTOR => {
                                tracelimit::warn_ratelimited!(
                                    vector,
                                    "dropped the PIC's interrupt, whose vector hv can't inject"
                                );
                                state.dropped_pic = Some(DroppedPicInterrupt {
                                    vector,
                                    _pics: pics,
                                });
                            }
                            Some(vector) => {
                                add_event(&mut state.pic_vectors, vector.into());
                                let kind = PendingInterruption::EXTERNAL_INTERRUPT;
                                let interruption = PendingInterruption::new(kind, vector);
                                if self.partition.stage_b || above_cr8(vector, cr8) {
                                    control.injection = interruption;
                                } else {
                                    pic_interruption = Some(interruption);
                                }
                                state.halted = false;
                                free = false;
                            }
                            None => {}
                        }
                    } else {
                        control.interrupt_window = 1;
                        // The exception that the interrupt waits for wakes the VP too.
                        state.halted &= !exception_waits;
                    }
                }
                if let Some(vector) = interrupt {
                    let class = vector >> 4;
                    let can_take = can_interrupt && interrupts_on;
                    // An interrupt that only RFLAGS.IF or the interrupt shadow holds back is
                    // posted, for hv to inject once the VP can take it, while nothing is in
                    // service and no interrupt is posted yet (the module's doc). A halted VP keeps
                    // waiting, as `CLI; HLT` does; in stage B, the run page's interrupt is the
                    // PIC's.
                    let can_post = !self.partition.stage_b
                        && !state.halted
                        && !interrupted
                        && state.posted.is_none()
                        && state.apic.in_service().is_none();
                    if free && (can_take || can_post) && above_cr8(vector, cr8) {
                        // A fixed interrupt is an external interrupt, in VMX's event types.
                        let kind = PendingInterruption::EXTERNAL_INTERRUPT;
                        control.injection = PendingInterruption::new(kind, vector);
                        state.apic.acknowledge_interrupt(vector);
                        state.halted = false;
                        if !can_take {
                            let in_service = state.apic.in_service() == Some(vector);
                            state.posted = Some(Posted { vector, in_service });
                        }
                    } else if control.interrupt_window == 0 {
                        // An ExtINT's window, which skips the CR8 check, opens first.
                        control.interrupt_window = 1;
                        control.interrupt_priority = class;
                    }
                }
            }

            // hv may hold the event that it gets now, such as when another goes ahead of it.
            state.hv_may_hold |= control.injection.is_pending() || pic_interruption.is_some();
            state.window_open = false;
            // The run loop ends a dropped PIC interrupt before the VP runs or waits.
            if state.dropped_pic.is_some() {
                return Poll::Ready(Ok(()));
            }
            let waits = state.startup_suspend || (state.halted && !control.injection.is_pending());
            if let Some(interruption) = pic_interruption {
                let name = [RegisterName::PENDING_INTERRUPTION];
                if let Err(error) = self.vp.set_registers(&name, &[interruption.0.into()]) {
                    return Poll::Ready(Err(dev.fatal_error(Error::Hv(error).into())));
                }
            }
            // Polling the timer also arms its wake, which kicks a running VP. A timer that expired
            // since the APIC's scan takes one more scan, which counts every tick that it missed as
            // one. A timer shorter than a scan has expired again by then. If the VP waits, its
            // task yields once, as `virt_whp`'s does, so that the run loop can stop or yield
            // before the next scan. Otherwise the VP runs anyway; the poll used up the timeout,
            // which would leave the timer's work for the VP's next exit or kick, so the wake is
            // armed `RESCAN_AFTER` from now instead.
            match state.vmtime.poll_timeout(cx) {
                Poll::Pending if waits => return Poll::Pending,
                Poll::Pending => return Poll::Ready(Ok(())),
                Poll::Ready(_) if !rescanned => rescanned = true,
                Poll::Ready(_) if waits => {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                Poll::Ready(_) => loop {
                    // The poll arms the wake, unless the thread stalled past the new timeout.
                    let soon = state.vmtime.now().wrapping_add(RESCAN_AFTER);
                    state.vmtime.set_timeout(soon);
                    if state.vmtime.poll_timeout(cx).is_pending() {
                        return Poll::Ready(Ok(()));
                    }
                },
            }
        }
    }

    /// Drops the events that the VP waits for, in the run page and in hv, as INIT and a restore do.
    /// An older hv keeps those that it holds until the VP can take them.
    fn drop_events(&mut self) -> Result<(), libhv::Error> {
        self.vp.set_registers(&HV_EVENTS, &[0; HV_EVENTS.len()])?;
        if self.partition.held_events {
            let none = [0; HELD_EVENTS.len()];
            self.vp.set_registers(&HELD_EVENTS, &none)?;
        }
        self.vp.run_page().control.injection = PendingInterruption::default();
        let state = &mut *self.apic;
        (state.posted, state.hv_may_hold, state.pic_vectors) = (None, false, [0; 2]);
        Ok(())
    }

    /// The events that hv holds, as [`HELD_EVENTS`] has them, or `None` for an older hv, which
    /// doesn't say.
    fn held_events(&self) -> Result<Option<[u128; 2]>, libhv::Error> {
        if !self.partition.held_events {
            return Ok(None);
        }
        let mut held = [0; HELD_EVENTS.len()];
        self.vp.get_registers(&HELD_EVENTS, &mut held)?;
        Ok(Some(held))
    }

    /// Halts the VP, as HLT does, until it has an event, unless hv delivers one at the VP's next
    /// entry, as the CPU would wake from the HLT at once: one that hv holds, as an `STI`'s shadow
    /// held it back, or a debug exception, such as the single step over the HLT, which hv
    /// completed. `rflags` and `cr8` are the VP's.
    pub(crate) fn halt(&mut self, rflags: RFlags, cr8: u64) -> Result<(), Error> {
        // Without these, hv has no debug exception to deliver.
        let dr7 = self.vp.run_page().registers.dr7;
        let debugs = rflags.trap() || dr7 & DR7_ENABLES != 0;
        let wakes = self.held_event_wakes(rflags.interrupt_enable(), cr8)?
            || debugs && holds_exception(&self.vp, dr7)?;
        self.apic.halted |= !wakes;
        Ok(())
    }

    /// Whether hv holds an event that wakes the VP from a HLT: an NMI, unless NMIs are blocked, or
    /// with `interrupts_on`, an interrupt whose class is above CR8 `cr8`. An older hv may hold the
    /// interrupt that the scan posted.
    fn held_event_wakes(&mut self, interrupts_on: bool, cr8: u64) -> Result<bool, Error> {
        if self.partition.held_events && !self.apic.hv_may_hold {
            return Ok(false);
        }
        let Some(held) = self.held_events()? else {
            let posted = self.apic.posted.is_some_and(|p| above_cr8(p.vector, cr8));
            return Ok(interrupts_on && posted);
        };
        if held == [0; 2] {
            (self.apic.hv_may_hold, self.apic.pic_vectors) = (false, [0; 2]);
        }
        let blocking = self.vp.run_page().registers.interrupt_state.0;
        let nmi = held[0] & HeldEvents::NMI != 0 && blocking & InterruptState::NMI_MASKED == 0;
        Ok(nmi || interrupts_on && interrupts(held).any(|vector| above_cr8(vector, cr8)))
    }

    /// Ends the PIC interrupt that the scan dropped, if any, as the guest's EOI would have, so
    /// that it doesn't hold back the PIC's interrupts of the same or a lower priority, and says
    /// whether there was one.
    ///
    /// The acknowledge put the vector's line in service on the PIC that gave it, and if that was
    /// the secondary, the primary's cascade line too. The vector doesn't say which PIC that was,
    /// but the primary's ISR does, under the PICs' fixed priorities: the secondary gives a vector
    /// only while the primary has nothing in service at or above the cascade line, and the
    /// primary gives a line above the cascade line only while that one isn't in service. So a
    /// line below the cascade line is the primary's if the primary has it in service, a line
    /// above it is if the primary doesn't have the cascade line in service, and the cascade line
    /// itself is the secondary's. The EOIs then end only that interrupt, and leave the ones that
    /// the guest's handlers still run in service. Reading the ISR selects it for the guest's
    /// reads of the primary's command port, so the IRR is selected again afterwards.
    ///
    /// The dropped interrupt holds the PICs, from its acknowledge until it's ended here, so this
    /// takes the run loop's [`PicPorts`] and writes the PICs' ports through `ports.dev`, the
    /// devices themselves. Through `ports`, each write would hold the PICs again for this VP,
    /// which [`Pics::hold`] refuses with a panic.
    pub(crate) async fn end_dropped_pic_interrupt<D: CpuIo>(
        &mut self,
        ports: &PicPorts<'_, D>,
    ) -> bool {
        let Some(dropped) = self.apic.dropped_pic.take() else {
            return false;
        };
        let dev = ports.dev;
        let vp = self.vp_index();
        let line = dropped.vector & PIC_LINE_MASK;
        let mut isr = [0];
        dev.write_io(vp, PRIMARY_PIC_COMMAND, &[READ_ISR]).await;
        dev.read_io(vp, PRIMARY_PIC_COMMAND, &mut isr).await;
        dev.write_io(vp, PRIMARY_PIC_COMMAND, &[READ_IRR]).await;
        let primary = match line.cmp(&PIC_CASCADE_LINE) {
            Ordering::Less => isr[0] & (1 << line) != 0,
            Ordering::Equal => false,
            Ordering::Greater => isr[0] & (1 << PIC_CASCADE_LINE) == 0,
        };
        if primary {
            dev.write_io(vp, PRIMARY_PIC_COMMAND, &[SPECIFIC_EOI | line])
                .await;
        } else {
            dev.write_io(vp, SECONDARY_PIC_COMMAND, &[SPECIFIC_EOI | line])
                .await;
            dev.write_io(vp, PRIMARY_PIC_COMMAND, &[SPECIFIC_EOI | PIC_CASCADE_LINE])
                .await;
        }
        // The PICs are released with the dropped interrupt.
        drop(dropped);
        true
    }

    /// Takes what others asked of the VP's APIC since its last scan, so that a save of the VP's
    /// state has it. Interrupts are in the APIC's saved state anyway. In stage B, hv's APIC holds
    /// all of it, and this one has none.
    pub(crate) fn flush_apic(&mut self) -> Result<(), Error> {
        let work = self.apic.apic.flush();
        self.take_requests(&work)
    }

    /// Takes the NMI, the PIC's interrupt, the INIT, and the SIPI of the APIC's work `work`: the
    /// first two wait for the VP to take them, and the others apply at once.
    fn take_requests(&mut self, work: &ApicWork) -> Result<(), Error> {
        let state = &mut *self.apic;
        state.nmi_pending |= work.nmi;
        state.extint_pending |= work.extint;
        if work.init {
            // INIT drops a pending NMI or ExtINT, as a reset does, and the events that wait in the
            // run page and in hv.
            (state.nmi_pending, state.extint_pending) = (false, false);
            self.drop_events()?;
            // `x86_init` resets the VP's registers and APIC, and makes an AP wait for a SIPI
            // through its activity, whether it ran before or not; the BSP runs from the reset
            // vector.
            let vp_info = self.apic.vp_info;
            vp::x86_init(self, &vp_info)?;
            self.apic.halted = false;
        }
        if let Some(vector) = work.sipi {
            self.sipi(vector);
        }
        Ok(())
    }

    /// Starts a VP that waits for a SIPI in real mode, at the start-up page that `vector` names.
    /// CS and RIP go to the register page: hv rewrote it when INIT's state went to its registers,
    /// so the segments that a dirty CS makes hv take with it are INIT's.
    fn sipi(&mut self, vector: u8) {
        if !self.apic.startup_suspend {
            return;
        }
        let registers = &mut self.vp.run_page().registers;
        registers.segments[CS] = SegmentRegister {
            base: u64::from(vector) << 12,
            limit: 0xffff,
            selector: u16::from(vector) << 8,
            attributes: 0x9b,
        };
        registers.rip = 0;
        registers.dirty |= RegisterPage::DIRTY_SEGMENTS | RegisterPage::DIRTY_INSTRUCTION_POINTER;
        self.apic.startup_suspend = false;
        self.apic.halted = false;
    }

    /// Runs the VP's HV#1 interface, if the partition has one: posts the messages that wait for
    /// their SINT's message slot, and fires the synthetic timers that are due, with the VP's timer
    /// armed for the next. Returns whether a SINT's interrupt went to the APIC.
    fn scan_hv1(&mut self) -> bool {
        let vp = self.vp_index();
        let partition = self.partition;
        let state = &mut *self.apic;
        let (Some(hv), Some(queues)) = (&mut state.hv, partition.hv1_queues(vp)) else {
            return false;
        };
        let mut requested = false;
        let mut interrupt = |vector: u32, auto_eoi: bool| {
            requested = true;
            partition.synic_interrupt(vp, vector, auto_eoi);
        };
        let mut deliverable = queues.pending_sints();
        loop {
            if deliverable != 0 {
                let waiting = queues.post_pending_messages(deliverable, |sint, message| {
                    hv.synic.post_message(sint, message, &mut interrupt)
                });
                // The interface reports a waiting SINT once its slot is free.
                hv.synic.request_sint_readiness(waiting);
            }
            let now = hv.ref_time_now();
            let (ready, next) = hv.synic.scan(now, &mut interrupt);
            if let Some(next) = next {
                // The reference time counts 100 ns units.
                let wait = Duration::from_nanos(next.saturating_sub(now).saturating_mul(100));
                let timeout = state.vmtime.now().wrapping_add(wait);
                state.vmtime.set_timeout_if_before(timeout);
            }
            if ready == 0 {
                return requested;
            }
            deliverable = ready;
        }
    }

    /// The APIC page's base, while the APIC is enabled in xAPIC mode: in stage A, the instruction
    /// emulator sends the VP's accesses to it to the APIC.
    pub(crate) fn apic_base(&self) -> Option<u64> {
        self.apic.apic.base_address()
    }

    /// Reads the APIC page at `address`.
    pub(crate) fn apic_read(&mut self, dev: &impl CpuIo, address: u64, data: &mut [u8]) {
        let (apic, mut client) = self.apic_client(dev);
        apic.access(&mut client).mmio_read(address, data);
    }

    /// Writes the APIC page at `address`.
    pub(crate) fn apic_write(&mut self, dev: &impl CpuIo, address: u64, data: &[u8]) {
        let (apic, mut client) = self.apic_client(dev);
        apic.access(&mut client).mmio_write(address, data);
    }

    /// Reads one of the APIC's MSRs: `IA32_APIC_BASE`, or an x2APIC register.
    pub(crate) fn apic_msr_read(&mut self, dev: &impl CpuIo, msr: u32) -> Result<u64, MsrError> {
        let (apic, mut client) = self.apic_client(dev);
        apic.access(&mut client).msr_read(msr)
    }

    /// Writes one of the APIC's MSRs. The x2APIC's TPR reserves its bits from 8 on, and a write
    /// that sets any raises #GP, as on hardware, rather than reach CR8, which hv takes only below
    /// 16.
    pub(crate) fn apic_msr_write(
        &mut self,
        dev: &impl CpuIo,
        msr: u32,
        value: u64,
    ) -> Result<(), MsrError> {
        if msr == ApicRegister::TPR.x2apic_msr() && value > 0xff {
            return Err(MsrError::InvalidAccess);
        }
        let (apic, mut client) = self.apic_client(dev);
        apic.access(&mut client).msr_write(msr, value)
    }

    /// The VP's APIC, and its view of the VP and the partition, for a register access.
    fn apic_client<'b, T>(&'b mut self, dev: &'b T) -> (&'b mut LocalApic, HvApicClient<'b, T>) {
        let ApicState {
            apic,
            vmtime,
            cr8_error,
            ..
        } = &mut *self.apic;
        let client = HvApicClient {
            partition: self.partition,
            vp: &mut self.vp,
            vmtime,
            cr8_error,
            dev,
        };
        (apic, client)
    }

    /// The events that the scan gave hv and that the VP didn't take yet, as [`HELD_EVENTS`] has
    /// them: those that hv holds, and the one in the run page, which hv takes as the next dispatch
    /// starts. `None` for an older hv, which doesn't say what it holds. Fails if one is the PIC's:
    /// the saved state, for which this is, has no place for it.
    fn undelivered(&mut self) -> Result<Option<[u128; 2]>, Error> {
        let Some(mut events) = self.held_events()? else {
            return Ok(None);
        };
        let injection = self.vp.run_page().control.injection;
        if injection.is_pending() {
            add_event(&mut events, injection.vector());
        }
        // The APIC knows its own interrupt as in service, or as one with auto-EOI. If it doesn't,
        // the vector tells the PIC's from one that the guest's EOI ended early.
        let apic = self.apic.save();
        let known = |vector: u8| {
            let (bank, mask) = apic_bit(vector);
            (apic.registers().isr[bank] | apic.auto_eoi[bank]) & mask != 0
        };
        let [low, high] = self.apic.pic_vectors;
        if interrupts([events[0] & low, events[1] & high]).any(|vector| !known(vector)) {
            return Err(Error::NotSupported);
        }
        Ok(Some(events))
    }

    /// The VP's activity: the VMM keeps its run state and pending NMI with its APIC, and hv its
    /// interrupt state. An NMI that hv holds is pending again. Saving an event that hv delivers at
    /// the VP's next entry ([`HV_EVENTS`]) needs hv's VP state, which comes with save and restore,
    /// so the activity of a VP that has one can't be saved yet, nor on an older hv, that of a VP
    /// whose event waits in the run page or was posted for hv to hold.
    pub(crate) fn save_activity(&mut self) -> Result<vp::Activity, Error> {
        let mut events = [0; HV_EVENTS.len()];
        self.vp.get_registers(&HV_EVENTS, &mut events)?;
        let [interruption, exception, debug] = events;
        let undelivered = self.undelivered()?;
        let page = self.vp.run_page();
        let waits = page.control.injection.is_pending() || self.apic.posted.is_some();
        if undelivered.is_none() && waits
            || PendingInterruption(interruption as u64).is_pending()
            || exception & PendingException::PENDING != 0
            || debug != 0
        {
            return Err(Error::NotSupported);
        }
        let interrupt_state = page.registers.interrupt_state.0;
        let [low, _] = undelivered.unwrap_or_default();
        let (mp_state, nmi_pending, latched) = if self.partition.stage_b {
            self.hv_activity()?
        } else {
            let state = &*self.apic;
            let mp_state = if state.startup_suspend {
                vp::MpState::WaitForSipi
            } else if state.halted {
                vp::MpState::Halted
            } else {
                vp::MpState::Running
            };
            let nmi_pending = state.nmi_pending || low & HeldEvents::NMI != 0;
            // The save had the VP take an INIT or a SIPI first (`flush_async_requests`).
            (mp_state, nmi_pending, Default::default())
        };
        let nmi = low & HeldEvents::NMI != 0;
        let vectors: Vec<u8> = interrupts(undelivered.unwrap_or_default()).collect();
        if nmi || !vectors.is_empty() || latched != Default::default() {
            tracing::debug!(
                vp = self.vp_index().index(),
                nmi,
                ?vectors,
                ?latched,
                "the VP's saved state has events that waited in hv"
            );
        }
        Ok(vp::Activity {
            mp_state,
            nmi_pending,
            nmi_masked: interrupt_state & InterruptState::NMI_MASKED != 0,
            interrupt_shadow: interrupt_state & InterruptState::INTERRUPT_SHADOW != 0,
            pending_event: None,
            pending_interruption: None,
            latched,
        })
    }

    /// Sets the VP's activity, which can't hold the events that hv delivers at the VP's next entry,
    /// as [`Self::save_activity`] says: the events that the VP waited for, in the run page or in
    /// hv, are dropped, as the activity and the APIC's registers replace them.
    pub(crate) fn restore_activity(&mut self, value: &vp::Activity) -> Result<(), Error> {
        if value.pending_event.is_some() || value.pending_interruption.is_some() {
            return Err(Error::NotSupported);
        }
        self.check_latched(value.latched)?;
        let (startup_suspend, halted) = match value.mp_state {
            vp::MpState::Running => (false, false),
            vp::MpState::WaitForSipi => (true, false),
            vp::MpState::Halted => (false, true),
            vp::MpState::Idle => return Err(Error::NotSupported),
        };
        let mut interrupt_state = 0;
        if value.nmi_masked {
            interrupt_state |= InterruptState::NMI_MASKED;
        }
        if value.interrupt_shadow {
            interrupt_state |= InterruptState::INTERRUPT_SHADOW;
        }
        let names = [
            RegisterName::INTERRUPT_STATE,
            RegisterName::INTERNAL_ACTIVITY_STATE,
        ];
        let activity = if self.partition.stage_b {
            stage_b::activity_value(value.mp_state)?
        } else {
            0
        };
        self.drop_events()?;
        let values = [u128::from(interrupt_state), activity];
        // In stage B, hv keeps the activity, which the VMM's APIC keeps in stage A.
        let count = if self.partition.stage_b { 2 } else { 1 };
        self.vp.set_registers(&names[..count], &values[..count])?;
        if self.partition.stage_b {
            self.set_hv_nmi_pending(value.nmi_pending)?;
            return self.set_hv_latched(value.latched);
        }
        let state = &mut *self.apic;
        (state.startup_suspend, state.halted) = (startup_suspend, halted);
        state.nmi_pending = value.nmi_pending;
        Ok(())
    }

    /// The APIC's registers, where an interrupt that the VP didn't take yet is requested again, and
    /// not in service: the scan acknowledged it as it gave it to hv. An older hv doesn't say which
    /// it holds, so [`Self::save_activity`] fails if it may hold one.
    pub(crate) fn save_apic(&mut self) -> Result<vp::Apic, Error> {
        let undelivered = self.undelivered()?.unwrap_or_default();
        let apic = self.apic.save();
        let mut registers = *apic.registers();
        for vector in interrupts(undelivered) {
            let (bank, mask) = apic_bit(vector);
            registers.isr[bank] &= !mask;
            registers.irr[bank] |= mask;
        }
        Ok(vp::Apic::new(
            apic.apic_base.into(),
            registers,
            apic.auto_eoi,
        ))
    }

    /// Sets the APIC's registers. The PIC is restored before the VPs, so if it pulses the BSP's
    /// LINT0 for an interrupt that waits there, that entry is still masked, and the pulse is lost.
    /// So if the restored entry takes the PIC's interrupts, the next scan asks the PIC for one,
    /// which gives none if none waits.
    pub(crate) fn restore_apic(&mut self, value: &vp::Apic) -> Result<(), Error> {
        let state = &mut *self.apic;
        let restored = state.apic.restore(value, state.vmtime.now());
        restored.map_err(Error::InvalidApicBase)?;
        let lint0 = Lvt::from(value.registers().lvt_lint0);
        state.extint_pending |= state.vp_info.base.is_bsp()
            && !lint0.masked()
            && lint0.delivery_mode() == DeliveryMode::EXTINT.0;
        Ok(())
    }
}

/// The APIC's view of its VP and the partition, for its register accesses.
struct HvApicClient<'a, T> {
    partition: &'a HvPartitionInner,
    vp: &'a mut libhv::Vp,
    vmtime: &'a VmTimeAccess,
    cr8_error: &'a mut Option<libhv::Error>,
    dev: &'a T,
}

impl<T: CpuIo> ApicClient for HvApicClient<'_, T> {
    fn cr8(&mut self) -> u32 {
        self.vp.run_page().registers.cr8 as u32
    }

    // CR8 has no dirty bit in the register page, so it goes through hv's registers; hv then
    // rewrites the page, where `cr8` and the scan read it. The APIC passes on the TPR's reserved
    // bits from 8 on, which an xAPIC page write may set and hardware ignores, but hv takes only a
    // CR8 below 16: CR8 gets the priority class alone. The first failure is the one that the scan
    // reports.
    fn set_cr8(&mut self, value: u32) {
        let class = value & 0xf;
        if let Err(error) = (self.vp).set_registers(&[RegisterName::CR8], &[class.into()]) {
            self.cr8_error.get_or_insert(error);
        }
    }

    // hv keeps no APIC base in stage A: the APIC answers the MSR.
    fn set_apic_base(&mut self, _value: u64) {}

    fn wake(&mut self, vp_index: VpIndex) {
        self.partition.wake(vp_index);
    }

    fn eoi(&mut self, vector: u8) {
        self.dev.handle_eoi(vector.into());
    }

    fn now(&mut self) -> VmTime {
        self.vmtime.now()
    }

    fn pull_offload(&mut self) -> ([u32; 8], [u32; 8]) {
        unreachable!("hv's stage A offloads no APIC")
    }
}

/// The devices, for a VP's run loop, with the VPs' accesses to the PICs' ports serialized through
/// the partition's PICs. A dropped PIC interrupt holds them from its acknowledge until the run
/// loop has ended it, so no other VP's access to the PICs comes in between (nanvix/hv#1101).
pub(crate) struct PicPorts<'a, D> {
    pub(crate) dev: &'a D,
    pub(crate) pics: &'a Arc<Pics>,
}

impl<D> PicPorts<'_, D> {
    /// Holds the PICs for VP `vp` if an access of `len` bytes at `port` reaches one of their
    /// ports.
    fn hold(&self, vp: VpIndex, port: u16, len: usize) -> Option<PicsHeld> {
        let reaches = PIC_PORTS
            .iter()
            .any(|&pic| pic >= port && usize::from(pic - port) < len);
        reaches.then(|| self.pics.hold(vp))
    }
}

// The PICs stay held across their port's access, which the PICs complete without waiting.
impl<D: CpuIo> CpuIo for PicPorts<'_, D> {
    fn is_mmio(&self, address: u64) -> bool {
        self.dev.is_mmio(address)
    }

    // The scan holds the PICs itself, for as long as a dropped interrupt needs them.
    fn acknowledge_pic_interrupt(&self) -> Option<u8> {
        self.dev.acknowledge_pic_interrupt()
    }

    fn handle_eoi(&self, irq: u32) {
        self.dev.handle_eoi(irq);
    }

    async fn read_mmio(&self, vp: VpIndex, address: u64, data: &mut [u8]) {
        self.dev.read_mmio(vp, address, data).await;
    }

    async fn write_mmio(&self, vp: VpIndex, address: u64, data: &[u8]) {
        self.dev.write_mmio(vp, address, data).await;
    }

    async fn read_io(&self, vp: VpIndex, port: u16, data: &mut [u8]) {
        let _pics = self.hold(vp, port, data.len());
        self.dev.read_io(vp, port, data).await;
    }

    async fn write_io(&self, vp: VpIndex, port: u16, data: &[u8]) {
        let _pics = self.hold(vp, port, data.len());
        self.dev.write_io(vp, port, data).await;
    }

    fn fatal_error(&self, error: Box<dyn std::error::Error + Send + Sync>) -> VpHaltReason {
        self.dev.fatal_error(error)
    }
}
