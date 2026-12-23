// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! Leaf 8000_0021h of a child on AMD's processors: AMD's second set of extended features, among
//! them which speculative attacks a processor is open to, and what its microcode does against them.
//! A child's kernel chooses its own protections by it, such as the one against its programs reading
//! its data through Transient Scheduler Attacks (TSA). hv's isolation of the child doesn't rest on
//! what the child knows.
//!
//! hv leaves the leaf to the VMM and checks nothing in it (hv's `docs/abi.md`, "Policy"), so this
//! module decides what a child sees of it: the facts about the processor that hold in a child as
//! they do for the root. The rest stays hidden, so that nothing reaches a child unreviewed:
//! - what a child would turn on through a register bit that it can't set: Automatic IBRS and both
//!   versions of Upper Address Ignore (EFER), SBPB (PRED_CMD), and the features behind HWCR and
//!   BP_CFG;
//! - the thread's patch level, for an MSR that a child doesn't have;
//! - ERAPS, for which hv would have to set the VMCB's ALLOW_LARGER_RAP, and EBX's size of the
//!   return address predictor, which goes with it;
//! - BtbCtxIsolation, which tells contexts apart as host and guest: a child is all guest, with any
//!   guests of its own;
//! - PREFETCHI and AVX512_BMM, instructions that have nothing to do with speculative attacks;
//! - what says nothing that a child acts on, and the reserved bits.
//!
//! AMD also asks a hypervisor to set some facts that hold on processors whose CPUID doesn't report
//! them. This module sets VERW_CLEAR so (`leaf`), but leaves out TSA's three bits before family
//! 19h, and IBPB_BRTYPE on Zen 1 to Zen 4 (AMD's guidance on SRSO, revision 2.0). No protection
//! depends on those, only what a child's kernel says of itself.
//!
//! The bits are the APM's (AMD's publication 24594, revision 3.39). TSA_FILL_NO is that of AMD's
//! guidance on TSA (revision 3.0), Upper Address Ignore's second version that of 69207 (revision
//! 1.00), and the thread's patch level that of the PPR for family 1Ah, model C0h, Zen 6 (58655,
//! revision 0.47).

#[cfg(test)]
mod tests;

use super::CpuidFn;
use x86defs::cpuid::CpuidFunction;
use x86defs::cpuid::Vendor;

/// The leaf, which is also the highest extended leaf of a child that gets it. The later ones, such
/// as the topology in leaf 8000_0026h, would describe the root's processor, not the child's.
pub(super) const LEAF: u32 = CpuidFunction::ExtendedFeatures2.0;

/// EAX's FsGsBaseWriteNotSerializing: WRMSR to the FS, GS, and kernel GS bases doesn't serialize.
const BASE_WRITE_NOT_SERIALIZING: u32 = 1 << 1;
/// EAX's LFenceAlwaysSerializing: LFENCE serializes dispatch, whatever DE_CFG says.
const LFENCE_ALWAYS_SERIALIZING: u32 = 1 << 2;
/// EAX's VERW_CLEAR: VERW with a memory operand clears what TSA reads.
const VERW_CLEAR: u32 = 1 << 5;
/// EAX's NullSelectClearsBase: loading a null selector clears the segment's base and limit.
const NULL_SELECT_CLEARS_BASE: u32 = 1 << 6;
/// EAX's L2TlbSizeX32: leaf 8000_0006h, which a child gets from the root, counts the L2 TLB's
/// entries in multiples of 32.
const L2_TLB_SIZE_X32: u32 = 1 << 14;
/// EAX's IBPB_BRTYPE: IBPB, which hv runs on the processor for a child, also drops the predicted
/// types of branches.
const IBPB_BRTYPE: u32 = 1 << 28;
/// EAX's SRSO_NO: Speculative Return Stack Overflow (SRSO) doesn't affect the processor.
const SRSO_NO: u32 = 1 << 29;
/// EAX's SRSO_USER_KERNEL_NO: SRSO doesn't affect the processor from user mode to the kernel.
const SRSO_USER_KERNEL_NO: u32 = 1 << 30;

/// The facts of EAX that a child gets.
const EAX_FACTS: u32 = BASE_WRITE_NOT_SERIALIZING
    | LFENCE_ALWAYS_SERIALIZING
    | VERW_CLEAR
    | NULL_SELECT_CLEARS_BASE
    | L2_TLB_SIZE_X32
    | IBPB_BRTYPE
    | SRSO_NO
    | SRSO_USER_KERNEL_NO;
/// The facts of ECX that a child gets: TSA_SQ_NO, TSA_L1_NO, and TSA_FILL_NO, the variants of TSA
/// that don't affect the processor. They come from CPUID alone. "Not affected" in the root's Linux
/// doesn't show them: one that doesn't know TSA-FILL yet says so on Zen 5, which that affects.
const ECX_FACTS: u32 = 1 << 1 | 1 << 2 | 1 << 7;

/// A function that says what the root's Linux says of TSA, if it says anything.
pub(crate) type TsaFn = fn() -> Option<String>;

/// What the root's Linux says of TSA. A kernel from before TSA was known has no such file. On
/// family 19h, Linux looks at the microcode only where CPUID's hypervisor bit is clear, as hv keeps
/// it for the root. Under a hypervisor that shows the bit, it goes by the leaf alone.
pub(crate) fn tsa() -> Option<String> {
    std::fs::read_to_string("/sys/devices/system/cpu/vulnerabilities/tsa").ok()
}

/// Whether the root's Linux says, in `tsa`, that VERW clears what TSA reads. Each of its
/// mitigations starts so, whichever boundaries it covers, and Linux names one only once it has
/// found that VERW clears. Any other state, "Not affected" among them, says nothing of VERW.
fn verw_clears(tsa: &str) -> bool {
    tsa.starts_with("Mitigation: Clear CPU buffers")
}

/// Leaf 8000_0021h for a child, given the root's CPUID, `native`, and what its Linux says of TSA,
/// `tsa`, or nothing for a root that has nothing to say there: one on another vendor's processor,
/// Hygon's among them, or on AMD's without the leaf, such as Zen 2.
///
/// VERW_CLEAR also comes from the root's Linux, which knows the microcode revisions with AMD's fix,
/// since family 19h (Zen 3 and Zen 4) never reports the bit: AMD's guidance has the hypervisor set
/// it for its guests. A child that isn't told leaves its protection off, as it does without the
/// leaf. One that's told where VERW clears nothing only runs a VERW that doesn't help.
pub(super) fn leaf(native: CpuidFn, tsa: TsaFn) -> Option<[u32; 4]> {
    let [_, ebx, ecx, edx] = native(CpuidFunction::VendorAndMaxFunction.0, 0);
    if Vendor::from_ebx_ecx_edx(ebx, ecx, edx) != Vendor::AMD {
        return None;
    }
    let reported = native(CpuidFunction::ExtendedMaxFunction.0, 0)[0] >= LEAF;
    let [mut eax, _, ecx, _] = if reported { native(LEAF, 0) } else { [0; 4] };
    if eax & VERW_CLEAR == 0 && tsa().is_some_and(|tsa| verw_clears(&tsa)) {
        eax |= VERW_CLEAR;
    }
    let facts = [eax & EAX_FACTS, 0, ecx & ECX_FACTS, 0];
    (reported || facts != [0; 4]).then_some(facts)
}
