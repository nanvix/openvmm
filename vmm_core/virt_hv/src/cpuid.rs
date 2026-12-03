// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! A child's CPUID, which hv answers from each VP's table (hv's `docs/abi.md`, "Policy"): what hv
//! can virtualize for a child, with the VMM's leaves and the topology leaves over it, and each
//! VP's APIC ID.

use crate::Error;
use libhv::hv_abi::policy::CpuidEntry;
use libhv::hv_abi::policy::CpuidQuery;
use libhv::hv_abi::policy::CpuidResult;
use libhv::hv_abi::policy::XSAVE_COMPONENTS;
use virt::CpuidLeaf;
use virt::CpuidLeafSet;
use vm_topology::processor::ProcessorTopology;
use vm_topology::processor::x86::X86VpInfo;
use x86defs::cpuid::CpuidFunction;

/// The leaves, one past the base of each range, that this asks hv about at most: no CPU has as
/// many, so the bounds only guard against an absurd answer.
const MAX_LEAVES: u32 = 0x100;
/// The subleaves of leaf 04h, the deterministic cache parameters, that this asks hv about: one per
/// cache, which no CPU has as many of.
const CACHE_SUBLEAVES: u32 = 8;
/// The subleaves of leaf 07h that this asks hv about at most.
const FEATURE_SUBLEAVES: u32 = 8;

/// Asks hv what it can virtualize for a child: each leaf up to the highest standard and extended
/// leaves that it reports, by subleaf where the subleaves differ. The topology leaves, 0Bh and
/// 1Fh, are the VMM's.
pub(crate) fn supported(hv: &libhv::Hv) -> Result<CpuidLeafSet, Error> {
    let query = |keys: &[(u32, Option<u32>)]| -> Result<Vec<[u32; 4]>, Error> {
        let queries = keys.iter().map(|&(leaf, subleaf)| CpuidQuery {
            leaf,
            subleaf: subleaf.unwrap_or(0),
        });
        let results = hv.supported_cpuid(&queries.collect::<Vec<_>>())?;
        Ok(results
            .iter()
            .map(|r| [r.eax, r.ebx, r.ecx, r.edx])
            .collect())
    };
    let [max, max_extended, features, xsave] = query(&[
        (CpuidFunction::VendorAndMaxFunction.0, None),
        (CpuidFunction::ExtendedMaxFunction.0, None),
        (CpuidFunction::ExtendedFeatures.0, Some(0)),
        (CpuidFunction::ExtendedStateEnumeration.0, Some(0)),
    ])?[..] else {
        unreachable!("hv answers each query")
    };
    let keys = keys(max[0], max_extended[0], features[0], xsave[0]);
    let results = query(&keys)?;
    let leaves = keys.iter().zip(results).map(|(&(leaf, subleaf), result)| {
        let leaf = CpuidLeaf::new(leaf, result);
        subleaf.map_or(leaf, |subleaf| leaf.indexed(subleaf))
    });
    Ok(CpuidLeafSet::new(leaves.collect()))
}

/// The leaves to ask hv about, given the highest standard and extended leaves, leaf 07h's highest
/// subleaf, and the XSAVE components in leaf 0Dh: with the subleaf where the subleaves differ.
fn keys(max: u32, max_extended: u32, features: u32, xsave: u32) -> Vec<(u32, Option<u32>)> {
    // Subleaves 0 and 1, and one per component that a child may enable.
    let components = xsave & XSAVE_COMPONENTS as u32 | 0b11;
    let mut keys = Vec::new();
    for leaf in 0..=max.min(MAX_LEAVES - 1) {
        let subleaves: Vec<u32> = match CpuidFunction(leaf) {
            CpuidFunction::CacheParameters => (0..CACHE_SUBLEAVES).collect(),
            CpuidFunction::ExtendedFeatures => (0..=features.min(FEATURE_SUBLEAVES - 1)).collect(),
            CpuidFunction::ExtendedStateEnumeration => {
                (0..32).filter(|i| components & 1 << i != 0).collect()
            }
            CpuidFunction::ExtendedTopologyEnumeration
            | CpuidFunction::V2ExtendedTopologyEnumeration => continue,
            _ => {
                keys.push((leaf, None));
                continue;
            }
        };
        keys.extend(subleaves.into_iter().map(|subleaf| (leaf, Some(subleaf))));
    }
    let extended = CpuidFunction::ExtendedMaxFunction.0;
    if max_extended >= extended {
        let last = max_extended.min(extended + MAX_LEAVES - 1);
        keys.extend((extended..=last).map(|leaf| (leaf, None)));
    }
    keys
}

/// The partition's CPUID: what hv supports, then the VMM's leaves and the topology's over it.
pub(crate) fn policy(
    supported: &CpuidLeafSet,
    vmm: &[CpuidLeaf],
    topology: &ProcessorTopology,
) -> Result<CpuidLeafSet, Error> {
    let mut leaves = supported.leaves().to_vec();
    leaves.extend_from_slice(vmm);
    virt::x86::topology::topology_cpuid(
        topology,
        &|eax, ecx| supported.result(eax, ecx, &[0; 4]),
        &mut leaves,
    )
    .map_err(Error::TopologyCpuid)?;
    Ok(CpuidLeafSet::new(leaves))
}

/// VP `vp`'s CPUID table: the partition's `policy`, with the VP's APIC ID in leaves 01h, 0Bh, and
/// 1Fh.
pub(crate) fn vp_entries(policy: &CpuidLeafSet, vp: &X86VpInfo) -> Vec<CpuidEntry> {
    let entry = |leaf: &CpuidLeaf| {
        let [eax, mut ebx, ecx, mut edx] = leaf.result;
        match CpuidFunction(leaf.function) {
            CpuidFunction::VersionAndFeatures => ebx = ebx & 0x00ff_ffff | vp.apic_id << 24,
            CpuidFunction::ExtendedTopologyEnumeration
            | CpuidFunction::V2ExtendedTopologyEnumeration => edx = vp.apic_id,
            _ => {}
        }
        CpuidEntry {
            leaf: leaf.function,
            subleaf: leaf.index.unwrap_or(0),
            flags: if leaf.index.is_some() {
                CpuidEntry::SUBLEAF_SIGNIFICANT
            } else {
                0
            },
            result: CpuidResult { eax, ebx, ecx, edx },
            reserved: 0,
        }
    };
    policy.leaves().iter().map(entry).collect()
}
