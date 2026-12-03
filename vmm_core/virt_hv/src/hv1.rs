// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! The HV#1 interface, which the VMM emulates with `hv1_emulator` for a partition that has it
//! (OpenVMM's `--hv`): its CPUID leaves, its synthetic MSRs, and its reference time.
//!
//! The interface offers what the VMM emulates so far: the hypercall page, the VP index, the
//! reference counter, the TSC's and the APIC timer's frequencies, and the invariant-TSC control.
//! With the frequencies, Linux takes the TSC's and the APIC timer's without calibrating them
//! against the PIT or the PM timer, whose reads exit; with the invariant-TSC control, it keeps the
//! TSC as its clock source, rather than the reference counter, which reads through an exit too.
//! The synthetic interrupt controller, its timers, the reference TSC page, and the hypercalls come
//! later.

#[cfg(test)]
mod tests;

use guestmem::GuestMemory;
use hv1_emulator::hv::GlobalHv;
use hv1_emulator::hv::GlobalHvParams;
use hvdef::HvEnlightenmentInformation;
use hvdef::HvFeatures;
use hvdef::HvPartitionPrivilege;
use virt::CpuidLeaf;
use vmcore::reference_time::GetReferenceTime;
use vmcore::reference_time::ReferenceTimeResult;
use vmcore::reference_time::ReferenceTimeSource;
use vmcore::vmtime::VmTimeAccess;
use vmcore::vmtime::VmTimeSource;
use x86defs::cpuid::Vendor;

/// The most VPs that the interface reports, as OpenVMM's other backends report it.
const MAX_CPUS: u32 = 2048;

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
            .with_access_frequency_msrs(true)
            .with_access_tsc_invariant_controls(true),
    )
    .with_frequency_regs_available(true);

/// The interface's CPUID leaves: its vendor and signature, and what it offers.
pub(crate) fn cpuid_leaves() -> Vec<CpuidLeaf> {
    let enlightenments = HvEnlightenmentInformation::new().with_use_relaxed_timing(true);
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

/// The interface's partition-wide state, for `vp_count` VPs of `vendor`'s, whose TSC counts at
/// `tsc_frequency`. Its reference time is the VM's time, from `vmtime`.
pub(crate) fn new_global(
    vp_count: u32,
    vendor: Vendor,
    tsc_frequency: u64,
    vmtime: &VmTimeSource,
) -> GlobalHv<1> {
    let ref_time = VmTimeReferenceTime {
        vmtime: vmtime.access("reftime"),
    };
    GlobalHv::new(GlobalHvParams {
        max_vp_count: vp_count,
        vendor,
        tsc_frequency,
        ref_time: ReferenceTimeSource::new(ref_time),
        is_ref_time_backed_by_tsc: false,
    })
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
