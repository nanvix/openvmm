// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! The Hyper-V enlightenment fast paths (hv's `docs/abi.md`, "Enlightenment fast paths") that the
//! backend opts a child into, each where hv's discovery reports it: hv then answers the fast path's
//! MSRs and TLFS hypercalls itself, without an exit, in place of the backend. They are the
//! hypercall page, the remote TLB flush, the VP index, and reference time, whose synthetic MSRs and
//! hypercalls the HV#1 interface's emulator answers otherwise, for a child with that interface; and
//! the MTRRs, `IA32_MTRRCAP`, and `SYSCFG` (fast path 5), which `msr` answers otherwise, for every
//! child. The flush's four hypercalls make up the hypercall policy, and every other hypercall that
//! the TLFS allows still exits to the VMM.

#[cfg(test)]
mod tests;

use libhv::hv_abi::discovery::FastPaths;
use libhv::hv_abi::policy::FAST_PATHS;
use libhv::hv_abi::policy::HANDLEABLE_MSRS;
use libhv::hv_abi::policy::MsrRange;

/// The fast paths that the backend takes where hv has them: each one's MSRs, the emulator's or
/// `msr`'s otherwise, become hv's, and so do its hypercalls, which the VMM doesn't serve. hv has
/// reference time only where the TSC runs faster than 10 MHz, and the emulator keeps it elsewhere.
/// The MTRRs' values are the VP's registers in hv either way, which hv then answers with the values
/// that `msr` gives.
const BACKEND: FastPaths = FastPaths(
    FastPaths::HYPERCALL_PAGE.0
        | FastPaths::REMOTE_FLUSH.0
        | FastPaths::VP_INDEX.0
        | FastPaths::REFERENCE_TIME.0
        | FastPaths::MTRRS.0,
);

/// The backend's fast paths that a child without the HV#1 interface gets too: the MTRRs, which
/// aren't the interface's.
const EVERY_CHILD: FastPaths = FastPaths::MTRRS;

/// The fast paths of the backend's whose state hv keeps, in partition-wide registers that the VMM
/// reads and writes through the BSP while it's idle: the hypercall page's two MSRs, and the
/// reference TSC page's. The VP index keeps none, and the MTRRs are the VPs' own registers, which
/// the VMM saves and restores with the rest of each VP's.
pub(crate) const STATEFUL: FastPaths =
    FastPaths(FastPaths::HYPERCALL_PAGE.0 | FastPaths::REFERENCE_TIME.0);

/// The fast paths that a child gets, with the HV#1 interface if `hv1`: those that hv reports,
/// `reported`, that the backend takes for it, each with the fast paths that it needs, such as the
/// remote flush with the hypercall page. hv reports none without its needs, but a policy that held
/// one would fail.
pub(crate) fn chosen(reported: FastPaths, hv1: bool) -> FastPaths {
    let backend = if hv1 { BACKEND.0 } else { EVERY_CHILD.0 };
    let taken = reported.0 & backend;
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
/// one, plus the MSRs of `paths`, each fast path's whole, from hv-abi's list of fast paths. The
/// default holds every MSR that hv can handle but the fast paths' MSRs, which is a new child's
/// policy in hv, whatever fast paths that hv has: an hv without a fast path refuses a policy that
/// holds its MSRs.
pub(crate) fn set_msr_policy(partition: &libhv::Partition, paths: FastPaths) -> libhv::Result<()> {
    let fast = |msr: &u32| FAST_PATHS.iter().any(|path| path.msrs.contains(msr));
    let default = HANDLEABLE_MSRS.into_iter().filter(|msr| !fast(msr));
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
