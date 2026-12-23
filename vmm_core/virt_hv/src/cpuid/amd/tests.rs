// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use super::LEAF;
use super::TsaFn;
use super::verw_clears;
use crate::Hv;
use crate::cpuid::CpuidFn;
use crate::tests::amd_host;
use crate::tests::build_from;
use crate::tests::fake_hv;
use crate::tests::test_hv;
use libhv::hv_abi::policy::CpuidEntry;
use libhv::hv_abi::policy::CpuidResult;
use pal_async::DefaultDriver;
use pal_async::async_test;
use virt::CpuidLeaf;
use vm_topology::processor::TopologyBuilder;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeKeeper;
use x86defs::cpuid::Vendor;

/// Leaf 8000_0021h of a Zen 5 root: what AMD's processor reference (PPR) for family 1Ah, model
/// 02h, lists, less the bits that hv hides from the root.
const ZEN_5: [u32; 4] = [0x591d_dfcf, 0x0008_015c, 0, 0];

/// A root on AMD's processors: [`amd_host`]'s, but with `highest` as its highest extended leaf, and
/// with `features` at leaf 8000_0021h. Its other leaves past 8000_0008h are all ones, which no
/// child may see.
fn root(leaf: u32, subleaf: u32, highest: u32, features: [u32; 4]) -> [u32; 4] {
    let [eax, ebx, ecx, edx] = amd_host(leaf, subleaf);
    match leaf {
        0x8000_0000 => [highest, ebx, ecx, edx],
        LEAF => features,
        0x8000_0009.. => [!0; 4],
        _ => [eax, ebx, ecx, edx],
    }
}

/// [`root`]'s, with all ones at leaf 8000_0021h too, but with another `vendor`.
fn other_root(leaf: u32, subleaf: u32, highest: u32, vendor: Vendor) -> [u32; 4] {
    let (ebx, ecx, edx) = vendor.to_ebx_ecx_edx();
    match leaf {
        0 => [0xd, ebx, ecx, edx],
        0x8000_0000 => [highest, 0, 0, 0],
        _ => root(leaf, subleaf, highest, [!0; 4]),
    }
}

/// The CPUID table that hv gets for the second VP of a child with two VPs on one core, given its
/// root's CPUID, what its root's Linux says of TSA, and the VMM's `leaves`. The child's
/// capabilities, which follow its CPUID, have no SEV-SNP, though the root's leaf 8000_001Fh may.
async fn table(
    driver: &DefaultDriver,
    cpuid: CpuidFn,
    tsa: TsaFn,
    leaves: &[CpuidLeaf],
) -> Vec<CpuidEntry> {
    let fake = fake_hv();
    let keeper = VmTimeKeeper::new(driver, VmTime::from_100ns(0));
    let vmtime = keeper.builder().build(driver).await.unwrap();
    let topology = TopologyBuilder::new_x86()
        .vps_per_socket(2)
        .smt_enabled(true)
        .build(2)
        .unwrap();
    let hv = Hv {
        cpuid,
        tsa,
        ..test_hv(&fake)
    };
    let (partition, _vps) = build_from(hv, &vmtime, &topology, leaves, None).unwrap();
    assert_eq!(virt::Partition::caps(&partition).snp_c_bit, None);
    let [id] = fake.partitions()[..] else {
        panic!("one partition expected");
    };
    fake.cpuid(id, 1)
}

/// `table`, that of a child without leaf 8000_0021h, as it is for one that gets `leaf` there: with
/// the leaf as the highest extended one, and nothing else changed.
fn with_leaf(mut table: Vec<CpuidEntry>, [eax, ebx, ecx, edx]: [u32; 4]) -> Vec<CpuidEntry> {
    let highest = table.iter_mut().find(|entry| entry.leaf == 0x8000_0000);
    highest.unwrap().result.eax = LEAF;
    // The fake lists the entries by leaf, and no later leaf has one.
    table.push(CpuidEntry {
        leaf: LEAF,
        subleaf: 0,
        flags: 0,
        result: CpuidResult { eax, ebx, ecx, edx },
        reserved: 0,
    });
    table
}

// Test: Build a child of a root on each of AMD's families, with the leaf 8000_0021h that AMD's
//       processor references list for family 19h, models 01h and 11h, and family 1Ah, models 02h
//       and C0h, less the bits that hv hides from the root; on Zen 3 to Zen 5, before and after
//       AMD's fix for TSA. Then build children of roots on Zen 2 under KVM, which gives the leaf as
//       the highest one, on a processor that neither TSA nor SRSO affects, on one whose extended
//       leaves end at 8000_0008h, and on one that hides the leaf, though its Linux found the fix.
// Expected: the child gets the leaf where its root has it, or its root's Linux found the fix: the
//       facts that its root reports, and VERW_CLEAR where the root's CPUID or Linux says so.
//       Everything else in its CPUID stays as without the leaf. Past 8000_0008h, that's only the
//       topology's leaf 8000_001Eh, with two threads per core. On Zen 6, the child doesn't learn
//       that TSA-FILL doesn't affect the processor: the reference, from before that attack was
//       public, reserves the bit.
#[async_test]
async fn gives_a_child_the_facts_about_its_roots_processor(driver: DefaultDriver) {
    const ZEN_3: [u32; 4] = [0x4d, 0, 0, 0];
    const ZEN_4: [u32; 4] = [0x0004_0fcf, 0x15c, 0, 0];
    const ZEN_5_FIXED: [u32; 4] = [ZEN_5[0] | 1 << 5, ZEN_5[1], 0, 0];
    // With the thread's patch level in ECX (bit 3).
    const ZEN_6: [u32; 4] = [0x599d_cf5f, 0x0008_0000, 0x10e, 0];
    // What KVM reports on Zen 2, whose processor has no such leaf.
    const ZEN_2_UNDER_KVM: [u32; 4] = [0x1000_0244, 0, 0x86, 0];
    const UNAFFECTED: [u32; 4] = [1 << 29 | 0x4d, 0, 0x86, 0];
    const FIXED: TsaFn = || Some("Mitigation: Clear CPU buffers\n".into());
    const NOT_FIXED: TsaFn = || Some("Vulnerable: No microcode\n".into());
    const NOT_AFFECTED: TsaFn = || Some("Not affected\n".into());

    type Case = (&'static str, CpuidFn, TsaFn, Option<[u32; 4]>);
    let cases: [Case; 12] = [
        (
            "Zen 2, whose highest leaf is 8000_0020h",
            |leaf, subleaf| root(leaf, subleaf, 0x8000_0020, [!0; 4]),
            NOT_AFFECTED,
            None,
        ),
        (
            "Zen 2 under KVM, whose highest leaf is 8000_0021h",
            |leaf, subleaf| root(leaf, subleaf, LEAF, ZEN_2_UNDER_KVM),
            NOT_AFFECTED,
            Some([0x1000_0044, 0, 0x86, 0]),
        ),
        (
            "Zen 3",
            |leaf, subleaf| root(leaf, subleaf, 0x8000_0023, ZEN_3),
            NOT_FIXED,
            Some([0x44, 0, 0, 0]),
        ),
        (
            "Zen 3 with the fix",
            |leaf, subleaf| root(leaf, subleaf, 0x8000_0023, ZEN_3),
            FIXED,
            Some([0x64, 0, 0, 0]),
        ),
        (
            "Zen 4, with a Linux from before TSA",
            |leaf, subleaf| root(leaf, subleaf, 0x8000_0028, ZEN_4),
            || None,
            Some([0x46, 0, 0, 0]),
        ),
        (
            "Zen 4 with the fix",
            |leaf, subleaf| root(leaf, subleaf, 0x8000_0028, ZEN_4),
            FIXED,
            Some([0x66, 0, 0, 0]),
        ),
        (
            "Zen 5",
            |leaf, subleaf| root(leaf, subleaf, 0x8000_0028, ZEN_5),
            NOT_FIXED,
            Some([0x5000_4046, 0, 0, 0]),
        ),
        (
            "Zen 5 with the fix, which its CPUID reports",
            |leaf, subleaf| root(leaf, subleaf, 0x8000_0028, ZEN_5_FIXED),
            || None,
            Some([0x5000_4066, 0, 0, 0]),
        ),
        (
            "Zen 6",
            |leaf, subleaf| root(leaf, subleaf, 0x8000_0029, ZEN_6),
            NOT_AFFECTED,
            Some([0x5000_4046, 0, 0x6, 0]),
        ),
        (
            "a processor that neither attack affects",
            |leaf, subleaf| root(leaf, subleaf, 0x8000_0028, UNAFFECTED),
            NOT_AFFECTED,
            Some([0x2000_0044, 0, 0x86, 0]),
        ),
        (
            "leaves that end at 8000_0008h",
            |leaf, subleaf| root(leaf, subleaf, 0x8000_0008, [!0; 4]),
            NOT_FIXED,
            None,
        ),
        (
            "no leaf 8000_0021h, but the fix",
            |leaf, subleaf| root(leaf, subleaf, 0x8000_001f, [!0; 4]),
            FIXED,
            Some([0x20, 0, 0, 0]),
        ),
    ];

    let without = table(&driver, amd_host, || None, &[]).await;
    let past = without.iter().filter(|entry| entry.leaf > 0x8000_0008);
    let past = past.map(|entry| (entry.leaf, entry.result.ebx));
    assert_eq!(past.collect::<Vec<_>>(), [(0x8000_001e, 0x100)]);
    for (name, cpuid, tsa, leaf) in cases {
        let expected = match leaf {
            Some(leaf) => with_leaf(without.clone(), leaf),
            None => without.clone(),
        };
        assert_eq!(table(&driver, cpuid, tsa, &[]).await, expected, "{name}");
    }
}

// Test: Build a child of an AMD root that reports every bit of leaf 8000_0021h.
// Expected: the child sees the facts alone: FsGsBaseWriteNotSerializing, LFenceAlwaysSerializing,
//       VERW_CLEAR, NullSelectClearsBase, L2TlbSizeX32, IBPB_BRTYPE, SRSO_NO, and
//       SRSO_USER_KERNEL_NO in EAX, and TSA_SQ_NO, TSA_L1_NO, and TSA_FILL_NO in ECX. So it sees
//       neither what hv refuses it, which is Automatic IBRS (EAX bit 8), Upper Address Ignore (bit
//       7) and its second version (bit 26), and SBPB (bit 27), nor the thread's patch level (ECX
//       bit 3), whose MSR it doesn't have, nor ERAPS (EAX bit 24), nor a reserved bit.
#[async_test]
async fn hides_what_isnt_a_fact_in_a_child(driver: DefaultDriver) {
    let cpuid: CpuidFn = |leaf, subleaf| root(leaf, subleaf, 0x8000_0028, [!0; 4]);
    let table = table(&driver, cpuid, || None, &[]).await;
    let eax = [1, 2, 5, 6, 14, 28, 29, 30].map(|bit| 1 << bit);
    let ecx = [1, 2, 7].map(|bit| 1 << bit);
    let facts = CpuidResult {
        eax: eax.iter().sum(),
        ebx: 0,
        ecx: ecx.iter().sum(),
        edx: 0,
    };
    let last = table.last().unwrap();
    assert_eq!((last.leaf, last.result), (LEAF, facts));
}

// Test: Build a child of a Zen 5 root with a VMM leaf that sets every bit of leaf 8000_0021h but
//       SRSO_USER_KERNEL_NO, which it clears. Then build one of a Zen 2 root, which doesn't have
//       the leaf, with a VMM leaf that sets every bit there.
// Expected: the first child loses SRSO_USER_KERNEL_NO, and gets nothing that its root doesn't
//       report. The second one's leaf is zeros, past its highest one, which stays 8000_0008h. So the
//       VMM's leaves can take facts away, not add them.
#[async_test]
async fn lets_the_vmm_hide_facts_but_not_add_them(driver: DefaultDriver) {
    let zen_5: CpuidFn = |leaf, subleaf| root(leaf, subleaf, 0x8000_0028, ZEN_5);
    let vmm = CpuidLeaf::new(LEAF, [!(1 << 30), !0, !0, !0]);
    let child = table(&driver, zen_5, || None, &[vmm]).await;
    let last = child.last().unwrap();
    let left = CpuidResult {
        eax: 0x1000_4046,
        ..Default::default()
    };
    assert_eq!((last.leaf, last.result), (LEAF, left));

    let zen_2: CpuidFn = |leaf, subleaf| root(leaf, subleaf, 0x8000_0020, [!0; 4]);
    let vmm = CpuidLeaf::new(LEAF, [!0; 4]);
    let child = table(&driver, zen_2, || None, &[vmm]).await;
    let last = child.last().unwrap();
    assert_eq!((last.leaf, last.result), (LEAF, CpuidResult::default()));
    let highest = child.iter().find(|entry| entry.leaf == 0x8000_0000);
    assert_eq!(highest.unwrap().result.eax, 0x8000_0008);
}

// Test: On Intel's processors and on Hygon's, build children of two roots, whose highest extended
//       leaves are 8000_0008h and 8000_0028h, and whose later leaves are all ones.
// Expected: both get the same CPUID, without leaf 8000_0021h, and the backend doesn't ask what the
//       root's Linux says of TSA.
#[async_test]
async fn leaves_other_vendors_children_alone(driver: DefaultDriver) {
    let tsa: TsaFn = || panic!("asked another vendor's root about TSA");
    let roots: [[CpuidFn; 2]; 2] = [
        [
            |leaf, subleaf| other_root(leaf, subleaf, 0x8000_0008, Vendor::INTEL),
            |leaf, subleaf| other_root(leaf, subleaf, 0x8000_0028, Vendor::INTEL),
        ],
        [
            |leaf, subleaf| other_root(leaf, subleaf, 0x8000_0008, Vendor::HYGON),
            |leaf, subleaf| other_root(leaf, subleaf, 0x8000_0028, Vendor::HYGON),
        ],
    ];
    for [ends, goes_on] in roots {
        let without = table(&driver, ends, tsa, &[]).await;
        assert!(without.iter().all(|entry| entry.leaf != LEAF));
        assert_eq!(table(&driver, goes_on, tsa, &[]).await, without);
    }
}

// Test: Take each state that Linux 6.18 gives for TSA, one with a detail that a later Linux could
//       add, the ones that Linux gives for other attacks, where VERW clears nothing or something
//       else mitigates, and an empty one.
// Expected: VERW clears only where Linux mitigates TSA by it.
#[test]
fn takes_verw_clear_from_linuxs_mitigations() {
    let clears = [
        "Mitigation: Clear CPU buffers\n",
        "Mitigation: Clear CPU buffers: user/kernel boundary\n",
        "Mitigation: Clear CPU buffers: VM\n",
        "Mitigation: Clear CPU buffers; SMT disabled\n",
    ];
    let says_nothing = [
        "Not affected\n",
        "Vulnerable\n",
        "Vulnerable: No microcode\n",
        "Vulnerable: Clear CPU buffers attempted, no microcode\n",
        "Mitigation: SMT disabled\n",
        "",
    ];
    assert_eq!(clears.map(verw_clears), [true; 4]);
    assert_eq!(says_nothing.map(verw_clears), [false; 6]);
}
