// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! The HV#1 interface, which the VMM emulates with `hv1_emulator` for a partition that has it
//! (OpenVMM's `--hv`): its CPUID leaves, its synthetic MSRs, its reference time, and its
//! synthetic interrupt controller (SynIC), with its message and event flag pages and its timers.
//!
//! The interface offers what the VMM emulates so far: the hypercall page, with `HvPostMessage`
//! and `HvSignalEvent`, the VP index, the reference counter, the TSC's and the APIC timer's
//! frequencies, the SynIC and its timers in direct mode, and the invariant-TSC control. With the
//! frequencies, Linux takes the TSC's and the APIC timer's without calibrating them against the
//! PIT or the PM timer, whose reads exit; with the invariant-TSC control, it keeps the TSC as its
//! clock source, rather than the reference counter, which reads through an exit too. The
//! reference TSC page comes later.
//!
//! The VMM posts a message to a VP's queue, and the VP's thread moves it to the message page when
//! the slot is free, before a dispatch; it signals an event from any thread. Either way, the SINT's
//! interrupt goes to the VP's APIC.

#[cfg(test)]
mod tests;

use crate::HvPartitionInner;
use guestmem::GuestMemory;
use hv1_emulator::hv::GlobalHv;
use hv1_emulator::hv::GlobalHvParams;
use hv1_emulator::message_queues::MessageQueues;
use hvdef::HvEnlightenmentInformation;
use hvdef::HvFeatures;
use hvdef::HvMessage;
use hvdef::HvMessageType;
use hvdef::HvPartitionPrivilege;
use hvdef::Vtl;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::Weak;
use virt::CpuidLeaf;
use virt::VpIndex;
use vmcore::interrupt::Interrupt;
use vmcore::reference_time::GetReferenceTime;
use vmcore::reference_time::ReferenceTimeResult;
use vmcore::reference_time::ReferenceTimeSource;
use vmcore::synic::GuestEventPort;
use vmcore::vmtime::VmTimeAccess;
use vmcore::vmtime::VmTimeSource;
use x86defs::cpuid::Vendor;

/// The most VPs that the interface reports, as OpenVMM's other backends report it.
const MAX_CPUS: u32 = 2048;

/// The most messages that a VP's queue holds for a SINT, so that a guest that never frees the
/// SINT's slot can't grow the VMM's memory without bound. The VMM's longest burst is VMBus's
/// offers, one for each channel, of which there are at most 2047, and the message that ends them.
pub(crate) const MAX_QUEUED_MESSAGES: usize = 4096;

/// `HV_X64_MSR_TSC_INVARIANT_CONTROL`, whose bit 0 exposes the invariant TSC. The CPUID policy
/// offers it already, so the MSR only takes the guest's request.
pub(crate) const MSR_TSC_INVARIANT_CONTROL: u32 = 0x4000_0118;

/// What the interface offers. hv's leaf 4000_0005h gives the TSC's frequency, and the VMM's APIC
/// answers its timer's (`HV_X64_MSR_APIC_FREQUENCY`).
const FEATURES: HvFeatures = HvFeatures::new()
    .with_privileges(
        HvPartitionPrivilege::new()
            .with_access_partition_reference_counter(true)
            .with_access_hypercall_msrs(true)
            .with_access_vp_index(true)
            .with_access_synic_msrs(true)
            .with_access_synthetic_timer_msrs(true)
            .with_access_frequency_msrs(true)
            .with_access_tsc_invariant_controls(true)
            .with_post_messages(true)
            .with_signal_events(true),
    )
    .with_frequency_regs_available(true)
    .with_direct_synthetic_timers(true);

/// The interface's CPUID leaves: its vendor and signature, and what it offers.
pub(crate) fn cpuid_leaves() -> Vec<CpuidLeaf> {
    // The VMM's APIC takes SINTs without auto-EOI, which the interface deprecates.
    let enlightenments = HvEnlightenmentInformation::new()
        .with_use_relaxed_timing(true)
        .with_deprecate_auto_eoi(true);
    let mut leaves: Vec<_> =
        hv1_emulator::cpuid::make_hv_cpuid_leaves(FEATURES, enlightenments, MAX_CPUS)
            .into_iter()
            .map(|(function, result)| {
                let result = [result.eax, result.ebx, result.ecx, result.edx];
                CpuidLeaf::new(function.0, result)
            })
            .collect();
    hv1_emulator::cpuid::process_hv_cpuid_leaves(&mut leaves, false, [0; 4]);
    leaves
}

/// The interface's partition-wide state.
pub(crate) struct PartitionHv1 {
    pub(crate) global: GlobalHv<1>,
    /// Each VP's messages that wait for their SINT's message slot.
    queues: Vec<MessageQueues>,
}

impl PartitionHv1 {
    /// The interface for `vp_count` VPs of `vendor`'s, whose TSC counts at `tsc_frequency`. Its
    /// reference time is the VM's time, from `vmtime`.
    pub(crate) fn new(
        vp_count: u32,
        vendor: Vendor,
        tsc_frequency: u64,
        vmtime: &VmTimeSource,
    ) -> Self {
        let ref_time = VmTimeReferenceTime {
            vmtime: vmtime.access("reftime"),
        };
        let global = GlobalHv::new(GlobalHvParams {
            max_vp_count: vp_count,
            vendor,
            tsc_frequency,
            ref_time: ReferenceTimeSource::new(ref_time),
            is_ref_time_backed_by_tsc: false,
        });
        let queues = (0..vp_count).map(|_| MessageQueues::new()).collect();
        Self { global, queues }
    }
}

impl HvPartitionInner {
    /// VP `vp`'s queue of messages, if the partition has the HV#1 interface.
    pub(crate) fn hv1_queues(&self, vp: VpIndex) -> Option<&MessageQueues> {
        self.hv.as_ref()?.queues.get(vp.index() as usize)
    }
}

impl virt::synic::Synic for HvPartitionInner {
    fn port_map(&self) -> &virt::synic::SynicPortMap {
        &self.synic_ports
    }

    fn post_message(&self, vtl: Vtl, vp: VpIndex, sint: u8, typ: u32, payload: &[u8]) {
        assert_eq!(vtl, Vtl::Vtl0);
        // The guest picks the VP and the SINT, through VMBus, so the VMM drops a message to one
        // that isn't there, or to a full queue, and rate-limits the warnings.
        let Some(queues) = self.hv1_queues(vp) else {
            tracelimit::warn_ratelimited!(vp = vp.index(), sint, "no SynIC to post a message to");
            return;
        };
        if sint as usize >= hvdef::NUM_SINTS {
            tracelimit::warn_ratelimited!(vp = vp.index(), sint, "no SINT to post a message to");
            return;
        }
        let message = HvMessage::new(HvMessageType(typ), 0, payload);
        // The VP moves a SINT's first message to its slot.
        match queues.try_enqueue_message(sint, &message, MAX_QUEUED_MESSAGES) {
            Some(true) => self.wake(vp),
            Some(false) => {}
            None => {
                tracelimit::warn_ratelimited!(
                    vp = vp.index(),
                    sint,
                    "dropped a message to a full SINT queue"
                );
            }
        }
    }

    fn new_guest_event_port(
        self: Arc<Self>,
        vtl: Vtl,
        vp: u32,
        sint: u8,
        flag: u16,
    ) -> Box<dyn GuestEventPort> {
        assert_eq!(vtl, Vtl::Vtl0);
        let target = EventTarget {
            vp: VpIndex::new(vp),
            sint,
            flag,
        };
        Box::new(EventPort {
            partition: Arc::downgrade(&self),
            target: Arc::new(Mutex::new(target)),
        })
    }

    fn prefer_os_events(&self) -> bool {
        false
    }
}

/// Where an event port signals: a flag of a VP's SINT.
#[derive(Clone, Copy)]
struct EventTarget {
    vp: VpIndex,
    sint: u8,
    flag: u16,
}

/// A port that signals an event to the guest, by setting its flag in the event flags page and
/// requesting its SINT's interrupt.
#[derive(Clone)]
struct EventPort {
    partition: Weak<HvPartitionInner>,
    target: Arc<Mutex<EventTarget>>,
}

impl GuestEventPort for EventPort {
    fn interrupt(&self) -> Interrupt {
        let port = self.clone();
        Interrupt::from_fn(move || {
            let EventTarget { vp, sint, flag } = *port.target.lock();
            let Some(partition) = port.partition.upgrade() else {
                return;
            };
            let Some(hv) = &partition.hv else {
                return;
            };
            let mut interrupt =
                |vector: u32, auto_eoi: bool| partition.synic_interrupt(vp, vector, auto_eoi);
            // A proxied SINT, which only VTL2 sets up, can't happen.
            let _ = hv.global.synic[Vtl::Vtl0].signal_event(vp, sint, flag, &mut interrupt);
        })
    }

    fn set_target_vp(&mut self, vp: u32) -> Result<(), vmcore::synic::HypervisorError> {
        self.target.lock().vp = VpIndex::new(vp);
        Ok(())
    }
}

/// The reference time: the VM's time, in 100 ns units.
struct VmTimeReferenceTime {
    vmtime: VmTimeAccess,
}

impl GetReferenceTime for VmTimeReferenceTime {
    fn now(&self) -> ReferenceTimeResult {
        ReferenceTimeResult {
            ref_time: self.vmtime.now().as_100ns(),
            system_time: None,
        }
    }
}

/// The guest's RAM, where the interface puts its overlay pages, such as the hypercall page. A
/// partition on hv has one VTL, so the pages keep their access rights.
pub(crate) struct Overlays<'a>(pub(crate) &'a GuestMemory);

impl hv1_emulator::VtlProtectAccess for Overlays<'_> {
    fn check_modify_and_lock_overlay_page(
        &mut self,
        gpn: u64,
        _check_perms: hvdef::HvMapGpaFlags,
        _new_perms: Option<hvdef::HvMapGpaFlags>,
    ) -> Result<guestmem::UserLockedPages, hvdef::HvError> {
        // The interface writes the page through the locked pages.
        (self.0)
            .lock_user_gpns(guestmem::AccessType::Write, &[gpn])
            .map_err(|_| hvdef::HvError::OperationDenied)
    }

    fn unlock_overlay_page(&mut self, _gpn: u64) -> Result<(), hvdef::HvError> {
        Ok(())
    }
}
