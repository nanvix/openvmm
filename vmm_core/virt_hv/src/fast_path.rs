// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! The Hyper-V enlightenment fast paths (hv's `docs/abi.md`, "Enlightenment fast paths") that the
//! backend opts an HV#1 child into, each where hv's discovery reports it: hv then answers the fast
//! path's synthetic MSRs itself, without an exit, in place of the HV#1 interface's emulator. They
//! are the hypercall page, the VP index, and reference time. None of them has hypercalls, so the
//! hypercall policy stays empty, and every hypercall that the TLFS allows still exits to the VMM.

#[cfg(test)]
mod tests;

use libhv::hv_abi::discovery::FastPaths;
use libhv::hv_abi::policy::FAST_PATHS;
use libhv::hv_abi::policy::HANDLEABLE_MSRS;
use libhv::hv_abi::policy::HYPERVISOR_MSRS;
use libhv::hv_abi::policy::MsrRange;

/// The fast paths that the backend takes where hv has them: each one's MSRs, the emulator's
/// otherwise, become hv's. hv has reference time only where the TSC runs faster than 10 MHz, and
/// the emulator keeps it elsewhere.
const BACKEND: FastPaths =
    FastPaths(FastPaths::HYPERCALL_PAGE.0 | FastPaths::VP_INDEX.0 | FastPaths::REFERENCE_TIME.0);

/// The fast paths of the backend's whose state hv keeps, in partition-wide registers that the VMM
/// reads and writes through the BSP while it's idle: the hypercall page's two MSRs, and the
/// reference TSC page's. The VP index keeps none.
pub(crate) const STATEFUL: FastPaths =
    FastPaths(FastPaths::HYPERCALL_PAGE.0 | FastPaths::REFERENCE_TIME.0);

/// The fast paths that a child with the HV#1 interface gets: those that hv reports, `reported`,
/// that the backend takes.
pub(crate) fn chosen(reported: FastPaths) -> FastPaths {
    FastPaths(reported.0 & BACKEND.0)
}

/// Replaces the partition's MSR policy during setup, as `SetMsrPolicy` does, with the default
/// one, which holds every MSR that hv can handle outside the hypervisor range, plus the synthetic
/// MSRs of `paths`, each fast path's whole, from hv-abi's list of fast paths.
pub(crate) fn set_msr_policy(partition: &libhv::Partition, paths: FastPaths) -> libhv::Result<()> {
    let synthetic = HYPERVISOR_MSRS.first..=HYPERVISOR_MSRS.last;
    let default = HANDLEABLE_MSRS
        .into_iter()
        .filter(|msr| !synthetic.contains(msr));
    let opted = FAST_PATHS
        .iter()
        .filter(|path| paths.0 & path.bit.0 != 0)
        .flat_map(|path| path.msrs.iter().copied());
    let ranges: Vec<_> = default
        .chain(opted)
        .map(|msr| MsrRange {
            first: msr,
            last: msr,
        })
        .collect();
    partition.set_msr_policy(&ranges)
}
