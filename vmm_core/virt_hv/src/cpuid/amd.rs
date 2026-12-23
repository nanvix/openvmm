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
//! Some of these facts also hold on processors whose CPUID doesn't report them. AMD asks a
//! hypervisor to set them for its guests, which can then go by CPUID alone, and this module does
//! (`leaf`):
//! - VERW_CLEAR on Zen 3 and Zen 4 with AMD's fix for TSA, and TSA's three bits before family 19h
//!   (AMD's guidance on TSA, revision 3.0);
//! - IBPB_BRTYPE on Zen 1 and Zen 2, and on Zen 3 and Zen 4 with AMD's fix for Speculative Return
//!   Stack Overflow (SRSO; AMD's guidance on it, revision 2.0). AMD asks for SBPB there too, which
//!   stays hidden, since hv refuses a child that command.
//!
//! A child's VPs move between processors, but `virt_hv` reads the facts on one of them. hv's
//! `docs/architecture/svm-backend.md` says why they hold on the others too, as a new fact here has
//! to.
//!
//! The bits are the APM's (AMD's publication 24594, revision 3.39). TSA_FILL_NO is that of AMD's
//! guidance on TSA (revision 3.0), Upper Address Ignore's second version that of 69207 (revision
//! 1.00), and the thread's patch level that of the PPR for family 1Ah, model C0h, Zen 6 (58655,
//! revision 0.47).

#[cfg(test)]
mod tests;

use super::CpuidFn;
use x86defs::cpuid::CpuidFunction;
use x86defs::cpuid::ExtendedAddressSpaceSizesEbx;
use x86defs::cpuid::Vendor;
use x86defs::cpuid::VersionAndFeaturesEax;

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
/// EAX's SRSO_NO: SRSO doesn't affect the processor.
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
/// that don't affect the processor. They come from CPUID, or from the family where AMD says so.
/// "Not affected" in the root's Linux doesn't show them: one that doesn't know TSA-FILL yet says so
/// on Zen 5, which that affects.
const ECX_FACTS: u32 = 1 << 1 | 1 << 2 | 1 << 7;

/// A function that says what the root's Linux says of a vulnerability, by the name of its file in
/// sysfs, if it says anything.
pub(crate) type VulnerabilityFn = fn(&str) -> Option<String>;

/// What the root's Linux says of the vulnerability `name`. A kernel from before it was known has no
/// such file. On family 19h, Linux looks for AMD's fixes only where CPUID's hypervisor bit is
/// clear, as hv keeps it for the root. Under a hypervisor that shows the bit, it goes by the leaf
/// alone.
pub(crate) fn vulnerability(name: &str) -> Option<String> {
    std::fs::read_to_string(format!("/sys/devices/system/cpu/vulnerabilities/{name}")).ok()
}

/// Whether the root's Linux says, in `tsa`, that VERW clears what TSA reads. Each of its
/// mitigations starts so, whichever boundaries it covers, and Linux names one only once it has
/// found that VERW clears. Any other state, "Not affected" among them, says nothing of VERW.
fn verw_clears(tsa: &str) -> bool {
    tsa.starts_with("Mitigation: Clear CPU buffers")
}

/// Whether the root's Linux says, in `srso`, that IBPB also drops the predicted types of branches.
/// With AMD's fix, it takes the safe returns by default, or IBPB at each entry to the kernel if its
/// command line asks for that, and says so in one of these lines. Without the fix, it takes the
/// safe returns too, but adds "no microcode", in words that differ between versions, so only the
/// exact lines count. The rarer mitigations that need the fix don't.
fn ibpb_drops_types(srso: &str) -> bool {
    matches!(srso.trim_end(), "Mitigation: Safe RET" | "Mitigation: IBPB")
}

/// Leaf 8000_0021h for a child, given `native`, the root's CPUID, and `vulnerability`, what its
/// Linux says of one, or nothing for a root that has nothing to say there: one on another vendor's
/// processor, Hygon's among them, or one that hides the leaf on family 19h or later, and doesn't
/// have AMD's fixes.
///
/// On family 19h (Zen 3 and Zen 4), CPUID never reports VERW_CLEAR or IBPB_BRTYPE, so they come
/// from the root's Linux, which knows whether the microcode has the fixes. A child that isn't told
/// of VERW_CLEAR leaves its protection off, as it does without the leaf. One that's told where VERW
/// clears nothing only runs a VERW that doesn't help. A Linux child that isn't told of IBPB_BRTYPE
/// takes its safe returns against SRSO all the same, but says that it lacks the microcode. It has
/// no protection from SRSO if its command line asks for IBPB instead.
///
/// Before family 19h, IBPB_BRTYPE and TSA's three bits come from AMD's lists of models and
/// families. Those processors don't have the leaf, so where the root has it, it's an outer
/// hypervisor's, which may show an older processor than the real one, and which knows what holds
/// there. A child then gets the facts that it reports. Where such a hypervisor hides the leaf, the
/// lists' answer is for the processor that it shows.
pub(super) fn leaf(native: CpuidFn, vulnerability: VulnerabilityFn) -> Option<[u32; 4]> {
    let [_, ebx, ecx, edx] = native(CpuidFunction::VendorAndMaxFunction.0, 0);
    if Vendor::from_ebx_ecx_edx(ebx, ecx, edx) != Vendor::AMD {
        return None;
    }
    let signature = VersionAndFeaturesEax::from(native(CpuidFunction::VersionAndFeatures.0, 0)[0]);
    let family = signature.processor_family() + u32::from(signature.extended_family());
    let model = signature.extended_model() << 4 | signature.processor_model();
    let says = |name, what: fn(&str) -> bool| vulnerability(name).is_some_and(|text| what(&text));

    let reported = native(CpuidFunction::ExtendedMaxFunction.0, 0)[0] >= LEAF;
    let [mut eax, _, mut ecx, _] = if reported { native(LEAF, 0) } else { [0; 4] };
    if family < 0x19 && !reported {
        ecx = ECX_FACTS;
        // Zen 1's and Zen 2's models on AMD's list, which hv goes by too, for its own IBPB.
        let listed = matches!((family, model), (0x17, 0x00..=0x7f | 0xa0..=0xaf));
        let [_, sizes, ..] = native(CpuidFunction::ExtendedAddressSpaceSizes.0, 0);
        if listed && ExtendedAddressSpaceSizesEbx::from(sizes).ibpb() {
            eax = IBPB_BRTYPE;
        }
    }
    if eax & VERW_CLEAR == 0 && says("tsa", verw_clears) {
        eax |= VERW_CLEAR;
    }
    if family == 0x19 && says("spec_rstack_overflow", ibpb_drops_types) {
        eax |= IBPB_BRTYPE;
    }
    let facts = [eax & EAX_FACTS, 0, ecx & ECX_FACTS, 0];
    (reported || facts != [0; 4]).then_some(facts)
}
