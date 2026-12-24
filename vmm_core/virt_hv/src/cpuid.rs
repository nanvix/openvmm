// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! A child's CPUID, which hv answers from each VP's table (hv's `docs/abi.md`, "Policy"). hv
//! reports only what it can virtualize for a child: the features that it supports, leaf 0Dh's
//! XSAVE layout, and leaf 8000_0008h's address widths. `virt_hv` takes the rest from the root's
//! CPUID, the vendor, the highest leaves, the signature, and the caches among it, so a child's
//! CPUID starts from the root's, for the leaves that a child gets, with only what hv supports. The
//! leaves of the partition's configuration and the topology leaves go over it, though they can't
//! change the vendor, which always stays the root's, and each VP's table has the VP's APIC ID. hv
//! refuses a table that sets a feature that it doesn't support for children, so the
//! configuration's leaves can take features away, not add them. On AMD's processors, a child also
//! gets leaf 8000_0021h's facts about the processor (`amd`), which hv leaves to the VMM. Where the
//! VMM chooses the rate of a child's APIC timer, in stage A and on an hv with `APIC_FREQUENCY`,
//! leaf 15h gives that timer as the core crystal clock (`crystal`), or nothing where the root's
//! gives the TSC's ratio to the crystal without the crystal's rate.

mod amd;
mod crystal;
#[cfg(test)]
mod tests;

pub(crate) use amd::VulnerabilityFn;
pub(crate) use amd::vulnerability;

use crate::Error;
use libhv::hv_abi::policy::CpuidEntry;
use libhv::hv_abi::policy::CpuidQuery;
use libhv::hv_abi::policy::CpuidResult;
use libhv::hv_abi::policy::XSAVE_COMPONENTS;
use libhv::hv_abi::policy::feature_bits;
use std::ops::RangeInclusive;
use virt::CpuidLeaf;
use virt::CpuidLeafSet;
use vm_topology::processor::ProcessorTopology;
use vm_topology::processor::x86::ApicMode;
use vm_topology::processor::x86::X86VpInfo;
use x86defs::cpuid::CacheParametersEax;
use x86defs::cpuid::CpuidFunction;
use x86defs::cpuid::VersionAndFeaturesEcx;

/// The highest standard leaf that a child gets: 1Fh, the V2 extended topology leaf, which the
/// topology fills if the root has it.
const MAX_LEAF: u32 = 0x1f;
/// The highest extended leaf that a child gets: 8000_0008h, the address widths. On AMD's
/// processors, a child also gets leaf 8000_0021h (`amd::leaf`). Of the leaves in between, only the
/// topology's 8000_001Eh has an entry, with or without that leaf.
const MAX_EXTENDED_LEAF: u32 = 0x8000_0008;
/// Leaf 16h, the processor's frequencies, which `CpuidFunction` doesn't name.
const FREQUENCIES: u32 = 0x16;
/// The subleaves of leaf 04h, the deterministic cache parameters, that a child gets at most: one
/// per cache, which no CPU has as many of.
const CACHE_SUBLEAVES: u32 = 8;
/// The subleaves of leaf 07h that a child gets at most.
const FEATURE_SUBLEAVES: u32 = 8;
/// The hypervisor leaves, which belong to the VMM for its children.
const HYPERVISOR_LEAVES: RangeInclusive<u32> = 0x4000_0000..=0x4fff_ffff;
/// CPUID.(0DH,1):EAX's XFD bit: children get no extended feature disable.
const XFD: u32 = 1 << 4;

/// A function that answers CPUID at a leaf and subleaf.
pub(crate) type CpuidFn = fn(u32, u32) -> [u32; 4];

/// The root's CPUID: the CPU's, as hv shows it to the root.
pub(crate) fn native(leaf: u32, subleaf: u32) -> [u32; 4] {
    let result = safe_intrinsics::cpuid(leaf, subleaf);
    [result.eax, result.ebx, result.ecx, result.edx]
}

/// What a child may get.
pub(crate) struct Supported {
    /// The root's CPUID at the leaves that a child gets, with only what hv supports for
    /// children, and leaf 0Dh's XSAVE layout as hv reports it.
    pub(crate) base: CpuidLeafSet,
    /// What hv reports at the same leaves: the features and address widths that it supports for
    /// children, which bound the VMM's leaves too. AMD's leaf 8000_0021h, which hv leaves to the
    /// VMM, is bounded by the facts that a child gets there.
    hv: CpuidLeafSet,
}

impl Supported {
    /// Asks hv what it supports for children at the leaves that a child gets, given `native`, the
    /// root's CPUID, and `vulnerability`, what the root's Linux says of one.
    pub(crate) fn query(
        hv: &libhv::Hv,
        native: CpuidFn,
        vulnerability: VulnerabilityFn,
    ) -> Result<Self, Error> {
        let root = |leaf, subleaf| root_cpuid(native, leaf, subleaf);
        let keys = keys(&root);
        let queries = keys.iter().map(|&(leaf, subleaf)| CpuidQuery {
            leaf,
            subleaf: subleaf.unwrap_or(0),
        });
        let results = hv.supported_cpuid(&queries.collect::<Vec<_>>())?;
        let results = results.iter().map(|r| [r.eax, r.ebx, r.ecx, r.edx]);
        let cpuid_leaf = |(leaf, subleaf): (u32, Option<u32>), result| {
            let leaf = CpuidLeaf::new(leaf, result);
            subleaf.map_or(leaf, |subleaf| leaf.indexed(subleaf))
        };
        let reported = keys.iter().zip(results).map(|(&key, r)| cpuid_leaf(key, r));
        let reported = CpuidLeafSet::new(reported.collect());

        // A child gets the subleaves of the XSAVE components that hv reports.
        let xsave = CpuidFunction::ExtendedStateEnumeration.0;
        let components = u64::from(reported.result(xsave, 0, &[0; 4])[0]) & XSAVE_COMPONENTS;
        let base = keys.into_iter().filter_map(|key @ (function, subleaf)| {
            let subleaf = subleaf.unwrap_or(0);
            if function == xsave && subleaf >= 2 && components & 1 << subleaf == 0 {
                return None;
            }
            let supported = reported.result(function, subleaf, &[0; 4]);
            let mut result = if function == xsave {
                supported
            } else {
                root(function, subleaf)
            };
            restrict(function, subleaf, &mut result, supported);
            Some(cpuid_leaf(key, result))
        });
        let mut base: Vec<_> = base.collect();
        let mut bounds = reported.into_leaves();
        if let Some(facts) = amd::leaf(native, vulnerability) {
            // The leaves between 8000_0008h and this one get no entry, so a child reads them as it
            // would without it: as zeros, but for what the topology fills in at leaf 8000_001Eh.
            let highest = [amd::LEAF, 0, 0, 0];
            let highest = CpuidLeaf::new(CpuidFunction::ExtendedMaxFunction.0, highest);
            let facts = CpuidLeaf::new(amd::LEAF, facts);
            base.extend([highest.masked([!0, 0, 0, 0]), facts]);
            bounds.push(facts);
        }
        Ok(Self {
            base: CpuidLeafSet::new(base),
            hv: CpuidLeafSet::new(bounds),
        })
    }
}

/// The root's CPUID, `native`, at `leaf` and `subleaf`, within what a child gets: its highest
/// leaves, leaf 07h's highest subleaf, and no hypervisor bit, which the VMM sets for its children
/// with its own leaves. hv hides the bit from the root too.
fn root_cpuid(native: CpuidFn, leaf: u32, subleaf: u32) -> [u32; 4] {
    let mut result = native(leaf, subleaf);
    match CpuidFunction(leaf) {
        CpuidFunction::VendorAndMaxFunction => result[0] = result[0].min(MAX_LEAF),
        CpuidFunction::VersionAndFeatures => {
            let hypervisor = VersionAndFeaturesEcx::new().with_hypervisor_present(true);
            result[2] &= !u32::from(hypervisor);
        }
        CpuidFunction::ExtendedFeatures if subleaf == 0 => {
            result[0] = result[0].min(FEATURE_SUBLEAVES - 1);
        }
        CpuidFunction::ExtendedMaxFunction => result[0] = result[0].min(MAX_EXTENDED_LEAF),
        _ => {}
    }
    result
}

/// The leaves that a child gets, given the root's CPUID, `root`, with the subleaf where the
/// subleaves differ: the vendor, the signature and features, the caches, the extended features,
/// the XSAVE layout of the components that a child may enable, the TSC and processor
/// frequencies, and the extended leaves. Not the topology leaves, which are the VMM's, or those
/// of the features that hv doesn't virtualize, such as performance monitoring.
fn keys(root: &dyn Fn(u32, u32) -> [u32; 4]) -> Vec<(u32, Option<u32>)> {
    let mut keys = Vec::new();
    for leaf in 0..=root(CpuidFunction::VendorAndMaxFunction.0, 0)[0] {
        let subleaves: Vec<u32> = match CpuidFunction(leaf) {
            CpuidFunction::VendorAndMaxFunction
            | CpuidFunction::VersionAndFeatures
            | CpuidFunction::CacheAndTlbInformation
            | CpuidFunction::CoreCrystalClockInformation
            | CpuidFunction(FREQUENCIES) => {
                keys.push((leaf, None));
                continue;
            }
            CpuidFunction::CacheParameters => (0..CACHE_SUBLEAVES)
                .take_while(|&i| CacheParametersEax::from(root(leaf, i)[0]).cache_type() != 0)
                .collect(),
            CpuidFunction::ExtendedFeatures => (0..=root(leaf, 0)[0]).collect(),
            CpuidFunction::ExtendedStateEnumeration => (0..64)
                .filter(|&i| i < 2 || XSAVE_COMPONENTS & 1 << i != 0)
                .collect(),
            _ => continue,
        };
        keys.extend(subleaves.into_iter().map(|subleaf| (leaf, Some(subleaf))));
    }
    let extended = CpuidFunction::ExtendedMaxFunction.0;
    keys.extend((extended..=root(extended, 0)[0]).map(|leaf| (leaf, None)));
    keys
}

/// The partition's CPUID: what a child may get, then the VMM's leaves and the topology's over
/// it, and without x2APIC if the topology has none. It keeps the root's vendor and only what hv
/// supports for children. The TSC-deadline mode is the APIC's: the VMM's APIC (stage A) lacks it,
/// so the policy hides it, and hv's (`stage_b`) has it on every host, so the policy reports it,
/// though hv's supported CPUID never does (hv's `docs/abi.md`, "Stage B").
pub(crate) fn policy(
    supported: &Supported,
    vmm: &[CpuidLeaf],
    topology: &ProcessorTopology,
    stage_b: bool,
) -> Result<CpuidLeafSet, Error> {
    let mut overlay: Vec<_> = vmm.iter().copied().map(keep_vendor).collect();
    virt::x86::topology::topology_cpuid(
        topology,
        &|eax, ecx| supported.base.result(eax, ecx, &[0; 4]),
        &mut overlay,
    )
    .map_err(Error::TopologyCpuid)?;
    let mut hidden_features = VersionAndFeaturesEcx::new().with_tsc_deadline_tmr(true);
    if matches!(topology.apic_mode(), ApicMode::XApic) {
        hidden_features.set_x2_apic(true);
    }
    let hidden = CpuidLeaf::new(CpuidFunction::VersionAndFeatures.0, [0; 4]);
    overlay.push(hidden.masked([0, 0, hidden_features.into(), 0]));
    let mut leaves = supported.base.leaves().to_vec();
    for leaf in overlay {
        leaves.extend(in_base_form(&supported.base, leaf));
    }
    let mut leaves = CpuidLeafSet::new(leaves).into_leaves();
    for leaf in &mut leaves {
        let subleaf = leaf.index.unwrap_or(0);
        let supported = supported.hv.result(leaf.function, subleaf, &[0; 4]);
        restrict(leaf.function, subleaf, &mut leaf.result, supported);
        if stage_b && leaf.function == CpuidFunction::VersionAndFeatures.0 {
            let deadline = VersionAndFeaturesEcx::new().with_tsc_deadline_tmr(true);
            leaf.result[2] |= u32::from(deadline);
        }
    }
    Ok(CpuidLeafSet::new(leaves))
}

/// `policy`, with a leaf 15h whose core crystal clock is the child's APIC timer, which counts
/// at `apic_hz`, for a TSC that counts at `tsc_hz` (`crystal::leaf`). Guests take the crystal's
/// rate from leaf 15h's ECX, from leaf 16h, or from the processor's model, and Linux then takes it
/// as the APIC timer's (`native_calibrate_tsc`), so the root's crystal would make the timer's
/// interrupts come early or late. Only a leaf that gives the TSC's ratio to the crystal changes:
/// guests ignore one that doesn't. Where it gives the ratio but not the crystal's rate, the child
/// gets zeros, which guests ignore too: `tsc_hz` then comes from leaf 16h's base frequency, which
/// isn't the TSC's rate on those processors, and Linux would trust it rather than refine it, while
/// guests that take the crystal from the processor's model would get the root's.
pub(crate) fn with_apic_crystal(policy: CpuidLeafSet, apic_hz: u64, tsc_hz: u64) -> CpuidLeafSet {
    let mut leaves = policy.into_leaves();
    for leaf in &mut leaves {
        if leaf.function != CpuidFunction::CoreCrystalClockInformation.0 {
            continue;
        }
        let mut result = [0; 4];
        leaf.apply(&mut result);
        if result[0] != 0 && result[1] != 0 {
            leaf.result = if result[2] != 0 {
                crystal::leaf(apic_hz, tsc_hz)
            } else {
                [0; 4]
            };
            leaf.mask = [!0; 4];
        }
    }
    CpuidLeafSet::new(leaves)
}

/// `leaf` without a change to the vendor, leaf 00h's EBX, EDX, and ECX, which a child gets from
/// the root: its hypercall page holds the hypercall instruction of the vendor that it sees, and
/// only the root's vendor's reaches the VMM, VMMCALL on AMD's and Hygon's processors and VMCALL
/// elsewhere, since the other raises #UD. Its EAX, the highest leaf, goes over the root's as its
/// mask says, as for any leaf.
fn keep_vendor(leaf: CpuidLeaf) -> CpuidLeaf {
    if leaf.function != CpuidFunction::VendorAndMaxFunction.0 {
        return leaf;
    }
    let [eax, ..] = leaf.mask;
    leaf.masked([eax, 0, 0, 0])
}

/// `leaf`, which goes over the base, in the form that the base has its leaf in: hv answers a
/// subleaf's entry before the leaf's entry for every subleaf, so the two forms mustn't mix. That's
/// one entry for every subleaf if the base has one, as for leaf 01h, else one per subleaf that the
/// base has, as for leaf 07h. A leaf that the base doesn't have keeps its form.
fn in_base_form(base: &CpuidLeafSet, leaf: CpuidLeaf) -> Vec<CpuidLeaf> {
    let subleaves: Vec<_> = (base.leaves().iter())
        .filter(|base| base.function == leaf.function)
        .map(|base| base.index)
        .collect();
    if subleaves.contains(&None) {
        vec![CpuidLeaf {
            index: None,
            ..leaf
        }]
    } else if leaf.index.is_none() && !subleaves.is_empty() {
        let each = |index| CpuidLeaf { index, ..leaf };
        subleaves.into_iter().map(each).collect()
    } else {
        vec![leaf]
    }
}

/// What hv answers at `leaf` and `subleaf` from a VP's table of `policy`'s leaves, but for the
/// APIC IDs: the entry for the subleaf, else the leaf's entry for every subleaf, else zeros.
pub(crate) fn answer(policy: &CpuidLeafSet, leaf: u32, subleaf: u32) -> [u32; 4] {
    let entry = |index| (policy.leaves().iter()).find(|l| l.function == leaf && l.index == index);
    let mut result = [0; 4];
    if let Some(entry) = entry(Some(subleaf)).or_else(|| entry(None)) {
        entry.apply(&mut result);
    }
    result
}

/// Clears from `result`, of leaf `leaf` and subleaf `subleaf`, what hv doesn't support for
/// children, given what it reports as `supported`: the features that hv-abi's `feature_bits` and
/// `XSAVE_COMPONENTS` name, and leaf 8000_0008h's address widths beyond hv's. For AMD's leaf
/// 8000_0021h, `supported` is the facts that a child gets, and everything else goes.
fn restrict(leaf: u32, subleaf: u32, result: &mut [u32; 4], supported: [u32; 4]) {
    if HYPERVISOR_LEAVES.contains(&leaf) {
        return;
    }
    let features = feature_bits(leaf, subleaf);
    for ((value, features), supported) in result.iter_mut().zip(features).zip(supported) {
        *value &= !features | supported;
    }
    match CpuidFunction(leaf) {
        CpuidFunction::ExtendedStateEnumeration => match subleaf {
            0 => {
                result[0] &= XSAVE_COMPONENTS as u32 & supported[0];
                result[3] = 0;
            }
            1 => *result = [result[0] & supported[0] & !XFD, result[1], 0, 0],
            2..64 if XSAVE_COMPONENTS & 1 << subleaf != 0 => *result = supported,
            _ => *result = [0; 4],
        },
        CpuidFunction::ExtendedAddressSpaceSizes => {
            // The physical and linear address widths, in bits 7:0 and 15:8, may only narrow.
            let width = |value: u32, shift: u32| value >> shift & 0xff;
            let narrowed =
                [0, 8].map(|shift| width(result[0], shift).min(width(supported[0], shift)));
            result[0] = result[0] & !0xffff | narrowed[0] | narrowed[1] << 8;
        }
        CpuidFunction::ExtendedFeatures2 => {
            for (value, supported) in result.iter_mut().zip(supported) {
                *value &= supported;
            }
        }
        _ => {}
    }
}

/// VP `vp`'s CPUID table: the partition's `policy`, with the VP's APIC ID in leaves 01h, 0Bh, and
/// 1Fh.
pub(crate) fn vp_entries(policy: &CpuidLeafSet, vp: &X86VpInfo) -> Vec<CpuidEntry> {
    let entry = |leaf: &CpuidLeaf| {
        let mut result = [0; 4];
        leaf.apply(&mut result);
        let [eax, mut ebx, ecx, mut edx] = result;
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
