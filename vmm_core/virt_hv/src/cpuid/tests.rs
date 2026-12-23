// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use super::Supported;
use super::answer;
use super::in_base_form;
use super::keys;
use super::policy;
use super::restrict;
use super::root_cpuid;
use virt::CpuidLeaf;
use virt::CpuidLeafSet;
use vm_topology::processor::TopologyBuilder;

// Test: Put three leaves in the base's form: one for leaf 01h's subleaf 0, one for leaf 07h's
//       every subleaf, and one for a subleaf of a leaf that the base doesn't have.
// Expected: the first becomes leaf 01h's entry for every subleaf, the second one entry per
//       subleaf of leaf 07h in the base, and the third stays as it is.
#[test]
fn puts_leaves_in_the_bases_form() {
    let base = CpuidLeafSet::new(vec![
        CpuidLeaf::new(1, [0; 4]),
        CpuidLeaf::new(7, [1, 0, 0, 0]).indexed(0),
        CpuidLeaf::new(7, [0; 4]).indexed(1),
    ]);
    let keys = |leaf| {
        let leaves = in_base_form(&base, leaf).into_iter();
        leaves.map(|l| (l.function, l.index)).collect::<Vec<_>>()
    };

    assert_eq!(keys(CpuidLeaf::new(1, [0; 4]).indexed(0)), [(1, None)]);
    assert_eq!(
        keys(CpuidLeaf::new(7, [0; 4])),
        [(7, Some(0)), (7, Some(1))]
    );
    let vmm = CpuidLeaf::new(0x4000_0001, [0; 4]).indexed(2);
    assert_eq!(keys(vmm), [(0x4000_0001, Some(2))]);
}

// Test: Answer CPUID from a policy with an entry for a leaf's every subleaf and one for its
//       subleaf 1.
// Expected: as hv does, subleaf 1 gets its own entry, the other subleaves the leaf's, and other
//       leaves zeros.
#[test]
fn answers_as_hv_does() {
    let policy = CpuidLeafSet::new(vec![
        CpuidLeaf::new(0x4000_0001, [1; 4]),
        CpuidLeaf::new(0x4000_0001, [2; 4]).indexed(1),
    ]);

    assert_eq!(answer(&policy, 0x4000_0001, 1), [2; 4]);
    assert_eq!(answer(&policy, 0x4000_0001, 0), [1; 4]);
    assert_eq!(answer(&policy, 0x4000_0002, 0), [0; 4]);
}

// Test: Make the CPUID policy from a root and an hv that both report x2APIC and the
//       TSC-deadline timer, for a topology with x2APIC.
// Expected: the policy keeps x2APIC, but hides the TSC-deadline timer, which the VMM's APIC
//       lacks.
#[test]
fn hides_the_tsc_deadline_timer() {
    let [x2apic, tsc_deadline] = [1 << 21, 1 << 24];
    let [genu, inei, ntel] = [*b"Genu", *b"ineI", *b"ntel"].map(u32::from_le_bytes);
    let features = CpuidLeaf::new(1, [0, 0, x2apic | tsc_deadline, 0]);
    let supported = Supported {
        base: CpuidLeafSet::new(vec![CpuidLeaf::new(0, [1, genu, ntel, inei]), features]),
        hv: CpuidLeafSet::new(vec![features]),
    };
    let topology = TopologyBuilder::new_x86().build(1).unwrap();

    let policy = policy(&supported, &[], &topology, false).unwrap();
    assert_eq!(policy.result(1, 0, &[0; 4])[2], x2apic);
}

// Test: Make the CPUID policy of a stage B partition from an AMD root and an hv that report x2APIC
//       but not the TSC-deadline timer, as hv's supported CPUID never does: without VMM leaves, and
//       with one that clears the timer's bit.
// Expected: both times, the policy reports the TSC-deadline timer, which hv's APIC has on every
//       host. A saved state tells its stage by it (`VpAccess::check_restore`).
#[test]
fn reports_the_tsc_deadline_timer_in_stage_b() {
    let [x2apic, tsc_deadline] = [1 << 21, 1 << 24];
    let [auth, enti, camd] = [*b"Auth", *b"enti", *b"cAMD"].map(u32::from_le_bytes);
    let features = CpuidLeaf::new(1, [0, 0, x2apic, 0]);
    let supported = Supported {
        base: CpuidLeafSet::new(vec![CpuidLeaf::new(0, [1, auth, camd, enti]), features]),
        hv: CpuidLeafSet::new(vec![features]),
    };
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let cleared = CpuidLeaf::new(1, [0; 4]).masked([0, 0, tsc_deadline, 0]);

    let vmm_leaves: [&[CpuidLeaf]; 2] = [&[], &[cleared]];
    for vmm in vmm_leaves {
        let policy = policy(&supported, vmm, &topology, true).unwrap();
        assert_eq!(policy.result(1, 0, &[0; 4])[2], x2apic | tsc_deadline);
    }
}

// Test: Make the CPUID policy from an AMD root whose highest leaf is 10h, with a VMM leaf 00h that
//       names Intel as the vendor and 0Dh as the highest leaf.
// Expected: the policy keeps the root's vendor, AMD's, whose hypercall instruction is the one that
//       reaches the VMM, but takes the VMM's highest leaf.
#[test]
fn keeps_the_roots_vendor() {
    let [auth, enti, camd] = [*b"Auth", *b"enti", *b"cAMD"].map(u32::from_le_bytes);
    let [genu, inei, ntel] = [*b"Genu", *b"ineI", *b"ntel"].map(u32::from_le_bytes);
    let supported = Supported {
        base: CpuidLeafSet::new(vec![CpuidLeaf::new(0, [0x10, auth, camd, enti])]),
        hv: CpuidLeafSet::new(Vec::new()),
    };
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let vmm = [CpuidLeaf::new(0, [0xd, genu, ntel, inei])];

    let policy = policy(&supported, &vmm, &topology, false).unwrap();
    assert_eq!(policy.result(0, 0, &[0; 4]), [0xd, auth, camd, enti]);
}

// Test: List the leaves that a child gets from a root whose highest leaves are 1Fh and
//       8000_0008h, with two caches, and leaf 07h's subleaves 0 and 1.
// Expected: leaves 00h, 01h, 02h, 15h, and 16h once, leaf 04h once per cache, leaf 07h once per
//       subleaf, and leaf 0Dh for subleaves 0 and 1 and each component that children may enable,
//       then each extended leaf; but not the other leaves, such as those of the power controls,
//       performance monitoring, or the topology, which is the VMM's.
#[test]
fn lists_the_leaves_that_a_child_gets() {
    let keys = keys(&|leaf, subleaf| match (leaf, subleaf) {
        (0, _) => [0x1f, 0, 0, 0],
        (4, 0..2) => [0x121, 0, 0, 0],
        (7, 0) => [1, 0, 0, 0],
        (0x8000_0000, _) => [0x8000_0008, 0, 0, 0],
        _ => [0; 4],
    });
    let subleaves = |leaf| {
        let keys = keys.iter().filter(move |&&(l, _)| l == leaf);
        keys.map(|&(_, subleaf)| subleaf).collect::<Vec<_>>()
    };

    let mut leaves = keys.iter().map(|&(leaf, _)| leaf).collect::<Vec<_>>();
    leaves.dedup();
    let extended = 0x8000_0000..=0x8000_0008;
    assert!(
        leaves
            .into_iter()
            .eq([0, 1, 2, 4, 7, 0xd, 0x15, 0x16].into_iter().chain(extended))
    );
    assert_eq!(subleaves(1), [None]);
    assert_eq!(subleaves(4), [Some(0), Some(1)]);
    assert_eq!(subleaves(7), [Some(0), Some(1)]);
    assert_eq!(subleaves(0xd), [0, 1, 2, 5, 6, 7, 9].map(Some));
    assert_eq!(subleaves(0x8000_0008), [None]);
}

// Test: Read the CPUID of a root that reports the highest values everywhere, and list the leaves
//       that a child gets from it.
// Expected: the highest leaves read as 1Fh and 8000_0008h, and leaf 07h's highest subleaf as 7.
//       Leaf 01h has no hypervisor bit. A child gets 8 caches and 8 subleaves of leaf 07h.
#[test]
fn bounds_what_a_child_gets() {
    let root = |leaf, subleaf| root_cpuid(|_, _| [u32::MAX; 4], leaf, subleaf);

    assert_eq!(root(0, 0)[0], 0x1f);
    assert_eq!(root(1, 0)[2], !(1 << 31));
    assert_eq!(root(7, 0)[0], 7);
    assert_eq!(root(0x8000_0000, 0)[0], 0x8000_0008);
    let keys = keys(&root);
    let count = |leaf| keys.iter().filter(|&&(l, _)| l == leaf).count();
    assert_eq!((count(4), count(7)), (8, 8));
    assert_eq!(keys.last(), Some(&(0x8000_0008, None)));
}

// Test: Restrict entries for leaf 01h, a hypervisor leaf, and leaf 8000_0008h.
// Expected: leaf 01h loses the feature bits that hv doesn't support, but keeps the bits that
//       aren't features (the signature, EBX, OSXSAVE, and the hypervisor bit). The hypervisor leaf
//       is the VMM's. Leaf 8000_0008h's address widths narrow to hv's, and stay narrower.
#[test]
fn keeps_only_the_features_that_hv_supports() {
    let mut features = [0x906a3, 0x0100_0800, 1 << 31 | 1 << 27 | 1 << 5 | 1, 1 << 4];
    restrict(1, 0, &mut features, [0, 0, 1, 0]);
    assert_eq!(features, [0x906a3, 0x0100_0800, 1 << 31 | 1 << 27 | 1, 0]);

    let mut hypervisor = [u32::MAX; 4];
    restrict(0x4000_0001, 0, &mut hypervisor, [0; 4]);
    assert_eq!(hypervisor, [u32::MAX; 4]);

    let mut wider = [0x3030, 0, 0, 0];
    restrict(0x8000_0008, 0, &mut wider, [0x2f27, 0, 0, 0]);
    assert_eq!(wider, [0x2f27, 0, 0, 0]);
    let mut narrower = [0x2a24, 0, 0, 0];
    restrict(0x8000_0008, 0, &mut narrower, [0x3027, 0, 0, 0]);
    assert_eq!(narrower, [0x2a24, 0, 0, 0]);
}

// Test: Restrict leaf 0Dh's subleaves 0 and 1, AVX's component subleaf, and AMX's.
// Expected: subleaf 0 enables only the components that children may get, and no others (EDX);
//       subleaf 1 loses XFD and the supervisor components; AVX's subleaf is the CPU's, as hv
//       reports it; AMX's is zero.
#[test]
fn keeps_only_the_xsave_components_that_children_may_enable() {
    let mut main = [0x6_0007, 0x340, 0x2b00, 1];
    restrict(0xd, 0, &mut main, [0x6_0007, 0x340, 0x2b00, 0]);
    assert_eq!(main, [0b111, 0x340, 0x2b00, 0]);

    let mut instructions = [0b1_1111, 0x340, 0x1800, 1];
    restrict(0xd, 1, &mut instructions, [0b1_1111, 0, 0, 0]);
    assert_eq!(instructions, [0b1111, 0x340, 0, 0]);

    let mut avx = [0; 4];
    restrict(0xd, 2, &mut avx, [0x100, 0x240, 0, 0]);
    assert_eq!(avx, [0x100, 0x240, 0, 0]);

    let mut amx = [0x40, 0xac0, 0, 0];
    restrict(0xd, 17, &mut amx, [0x40, 0xac0, 0, 0]);
    assert_eq!(amx, [0; 4]);
}
