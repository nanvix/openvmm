// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! The Hyper-V enlightenment fast paths (hv's `docs/abi.md`, "Enlightenment fast paths") that the
//! backend opts an HV#1 child into, each where hv's discovery reports it: hv then answers the fast
//! path's synthetic MSRs and TLFS hypercalls itself, without an exit, in place of the HV#1
//! interface's emulator. They are the hypercall page, the remote TLB flush, the VP index, and
//! reference time. The flush's four hypercalls make up the hypercall policy, and every other
//! hypercall that the TLFS allows still exits to the VMM.

#[cfg(test)]
mod tests;

use libhv::hv_abi::discovery::FastPaths;
use libhv::hv_abi::policy::FAST_PATHS;
use libhv::hv_abi::policy::HANDLEABLE_MSRS;
use libhv::hv_abi::policy::HYPERVISOR_MSRS;
use libhv::hv_abi::policy::MsrRange;

/// The fast paths that the backend takes where hv has them: each one's MSRs, the emulator's
/// otherwise, become hv's, and so do its hypercalls, which the VMM doesn't serve. hv has reference
/// time only where the TSC runs faster than 10 MHz, and the emulator keeps it elsewhere.
const BACKEND: FastPaths = FastPaths(
    FastPaths::HYPERCALL_PAGE.0
        | FastPaths::REMOTE_FLUSH.0
        | FastPaths::VP_INDEX.0
        | FastPaths::REFERENCE_TIME.0,
);

/// The fast paths of the backend's whose state hv keeps, in partition-wide registers that the VMM
/// reads and writes through the BSP while it's idle: the hypercall page's two MSRs, and the
/// reference TSC page's. The VP index keeps none.
pub(crate) const STATEFUL: FastPaths =
    FastPaths(FastPaths::HYPERCALL_PAGE.0 | FastPaths::REFERENCE_TIME.0);

/// The fast paths that a child with the HV#1 interface gets: those that hv reports, `reported`,
/// that the backend takes, each with the fast paths that it needs, such as the remote flush with
/// the hypercall page. hv reports none without its needs, but a policy that held one would fail.
pub(crate) fn chosen(reported: FastPaths) -> FastPaths {
    let taken = reported.0 & BACKEND.0;
    let met = FAST_PATHS
        .iter()
        .filter(|path| taken & path.bit.0 != 0 && taken & path.needs.0 == path.needs.0)
        .fold(0, |paths, path| paths | path.bit.0);
    FastPaths(met)
}

/// Whether the HV#1 interface recommends the remote flush's hypercalls to the guest: only where
/// hv serves them, in `paths`, since the VMM doesn't.
pub(crate) fn recommends_flush(paths: FastPaths) -> bool {
    paths.0 & FastPaths::REMOTE_FLUSH.0 != 0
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

/// Replaces the partition's hypercall policy during setup, as `SetHypercallPolicy` does, with the
/// TLFS hypercalls of `paths`, each fast path's whole, from hv-abi's list of fast paths, if they
/// have any: an hv without fast paths doesn't know the call.
pub(crate) fn set_hypercall_policy(
    partition: &libhv::Partition,
    paths: FastPaths,
) -> libhv::Result<()> {
    let codes: Vec<_> = FAST_PATHS
        .iter()
        .filter(|path| paths.0 & path.bit.0 != 0)
        .flat_map(|path| path.hypercalls.iter().copied())
        .collect();
    if codes.is_empty() {
        return Ok(());
    }
    partition.set_hypercall_policy(&codes)
}
