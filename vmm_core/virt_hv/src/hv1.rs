// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! The HV#1 interface for a partition that has it (OpenVMM's `--hv`): its CPUID leaves,
//! synthetic MSRs, reference time, and synthetic interrupt controller (SynIC). The VMM uses
//! `hv1_emulator`, except for the synthetic MSRs of the fast paths that hv offers, which hv answers
//! for the partition (`fast_path`): the hypercall page's two, with the page (fast path 0), the VP
//! index and the TSC's frequency (fast path 3), and the reference counter and the reference TSC
//! page's MSR, with the page (fast path 4). hv also serves the remote flush's hypercalls (fast path
//! 1), which the VMM doesn't.
//!
//! The interface offers what the VMM emulates so far: the hypercall page, with `HvPostMessage`
//! and `HvSignalEvent`, the VP index, the reference counter and the reference TSC page, the TSC's
//! and the APIC timer's frequencies, the SynIC and its timers in direct mode, and the
//! invariant-TSC control, and it recommends the remote flush's hypercalls where hv serves them.
//! With the frequencies, Linux takes the TSC's and the APIC timer's without calibrating them
//! against the PIT or the PM timer, whose reads exit; with the invariant-TSC control, it keeps the
//! TSC as its clock source.
//!
//! The reference time is the guest's TSC, the root's plus the partition's TSC offset (hv's
//! `docs/abi.md`), in 100 ns units, as the reference TSC page has the guest compute it: so the
//! guest reads it from the page without an exit, and the reference counter and the synthetic
//! timers agree with the page. hv computes the counter alike for fast path 4, from the same TSC,
//! offset and frequency, so the counter reads the same whichever answers it.
//!
//! By default, a periodic synthetic timer expires at the period that the guest programs. A VMM
//! sets a floor, a shortest period, only for a host whose exits are slow
//! (`Hv::set_periodic_timer_floor`).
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
use hv1_emulator::hv::ProcessorVtlHv;
use hv1_emulator::message_queues::MessageQueues;
use hvdef::HvEnlightenmentInformation;
use hvdef::HvFeatures;
use hvdef::HvMessage;
use hvdef::HvMessageType;
use hvdef::HvPartitionPrivilege;
use hvdef::Vtl;
use libhv::hv_abi::partition::Property;
use parking_lot::Mutex;
use std::sync::Arc;
use std::sync::Weak;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use virt::CpuidLeaf;
use virt::VpIndex;
use vmcore::interrupt::Interrupt;
use vmcore::reference_time::GetReferenceTime;
use vmcore::reference_time::ReferenceTimeResult;
use vmcore::reference_time::ReferenceTimeSource;
use vmcore::synic::GuestEventPort;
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
            .with_access_partition_reference_tsc(true)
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

/// The interface's CPUID leaves: its vendor and signature, and what it offers. They recommend the
/// remote flush's hypercalls, in both forms, `Ex` with its sparse VP sets for more than 64 VPs,
/// only if `flush`, where hv serves them (`fast_path`): the VMM doesn't, so guests otherwise flush
/// their TLBs with IPIs.
pub(crate) fn cpuid_leaves(flush: bool) -> Vec<CpuidLeaf> {
    // The VMM's APIC takes SINTs without auto-EOI, which the interface deprecates.
    let enlightenments = HvEnlightenmentInformation::new()
        .with_use_relaxed_timing(true)
        .with_deprecate_auto_eoi(true)
        .with_use_hypercall_for_remote_flush_and_local_flush_entire(flush)
        .with_use_ex_processor_masks(flush);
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
    /// The partition's TSC offset, which the reference time adds to the root's TSC. A write of a
    /// VP's TSC sets it, so the backend reads it from hv again then.
    pub(crate) tsc_offset: Arc<AtomicU64>,
    /// The shortest period of a periodic synthetic timer, in the reference time's 100 ns units.
    periodic_timer_floor: u64,
}

impl PartitionHv1 {
    /// The interface for `vp_count` VPs of `vendor`'s, whose TSC counts at `tsc_frequency`, with
    /// the guest's TSC at the root's, from `rdtsc`, plus `tsc_offset`, and whose periodic
    /// synthetic timers expire at most once per `periodic_timer_floor`.
    pub(crate) fn new(
        vp_count: u32,
        vendor: Vendor,
        tsc_frequency: u64,
        tsc_offset: u64,
        rdtsc: fn() -> u64,
        periodic_timer_floor: Duration,
    ) -> Self {
        let tsc_offset = Arc::new(AtomicU64::new(tsc_offset));
        let ref_time = TscReferenceTime {
            tsc_offset: tsc_offset.clone(),
            scale: tsc_scale(tsc_frequency),
            rdtsc,
        };
        let global = GlobalHv::new(GlobalHvParams {
            max_vp_count: vp_count,
            vendor,
            tsc_frequency,
            ref_time: ReferenceTimeSource::new(ref_time),
            is_ref_time_backed_by_tsc: true,
        });
        let queues = (0..vp_count).map(|_| MessageQueues::new()).collect();
        // The floor rounds up to the reference time's units, so it's never shorter than asked.
        // Due times wrap around 2^64, so a floor of 2^63 units (29,000 years) or more would make
        // a periodic timer look due at once.
        let periodic_timer_floor = periodic_timer_floor
            .as_nanos()
            .div_ceil(100)
            .min(i64::MAX as u128);
        Self {
            global,
            queues,
            tsc_offset,
            periodic_timer_floor: periodic_timer_floor as u64,
        }
    }

    /// The interface's state for VP `vp`, whose periodic synthetic timers keep the floor.
    pub(crate) fn add_vp(&self, vp: VpIndex) -> ProcessorVtlHv {
        let mut hv = self.global.add_vp(vp, Vtl::Vtl0);
        hv.synic
            .set_min_periodic_timer_period(self.periodic_timer_floor);
        hv
    }
}

impl HvPartitionInner {
    /// VP `vp`'s queue of messages, if the partition has the HV#1 interface.
    pub(crate) fn hv1_queues(&self, vp: VpIndex) -> Option<&MessageQueues> {
        self.hv.as_ref()?.queues.get(vp.index() as usize)
    }

    /// Reads the partition's TSC offset from hv again, for the HV#1 interface's reference time,
    /// as after a write of a VP's TSC, which sets it.
    pub(crate) fn reload_tsc_offset(&self) -> Result<(), libhv::Error> {
        if let Some(hv) = &self.hv {
            let tsc_offset = self.partition.property(Property::TSC_OFFSET)?;
            hv.tsc_offset.store(tsc_offset, Ordering::Relaxed);
        }
        Ok(())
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

/// The reference time: the guest's TSC, which is the root's plus the partition's TSC offset (hv
/// offsets no root TSC), scaled to 100 ns units as the reference TSC page has the guest scale it.
struct TscReferenceTime {
    tsc_offset: Arc<AtomicU64>,
    /// The reference TSC page's scale: 100 ns units per TSC tick, as a 64.64 fixed-point number.
    scale: u64,
    /// Reads the root's TSC: `safe_intrinsics::rdtsc`, or a test's.
    rdtsc: fn() -> u64,
}

impl GetReferenceTime for TscReferenceTime {
    fn now(&self) -> ReferenceTimeResult {
        let tsc = (self.rdtsc)().wrapping_add(self.tsc_offset.load(Ordering::Relaxed));
        ReferenceTimeResult {
            ref_time: ((u128::from(tsc) * u128::from(self.scale)) >> 64) as u64,
            system_time: None,
        }
    }
}

/// The reference TSC page's scale for a TSC that counts at `tsc_frequency`, as `hv1_emulator`
/// writes it to the page.
fn tsc_scale(tsc_frequency: u64) -> u64 {
    ((10_000_000_u128 << 64) / u128::from(tsc_frequency)) as u64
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
