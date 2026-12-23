// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use super::LEAF;
use super::VulnerabilityFn;
use super::ibpb_drops_types;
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

/// All ones, for what no child may see.
const ALL: u32 = !0;
/// Leaf 8000_0008h's IBPB, in EBX.
const IBPB: u32 = 1 << 12;

/// A root on AMD's processors: [`amd_host`]'s, but with IBPB, `SIGNATURE` in leaf 01h, `HIGHEST` as
/// its highest extended leaf, and `EAX` and `ECX` at leaf 8000_0021h. The rest of that leaf and the
/// other ones past 8000_0008h are all ones.
fn root<const SIGNATURE: u32, const HIGHEST: u32, const EAX: u32, const ECX: u32>(
    leaf: u32,
    subleaf: u32,
) -> [u32; 4] {
    let [eax, ebx, ecx, edx] = amd_host(leaf, subleaf);
    match leaf {
        1 => [SIGNATURE, ebx, ecx, edx],
        0x8000_0000 => [HIGHEST, ebx, ecx, edx],
        0x8000_0008 => [eax, IBPB, ecx, edx],
        LEAF => [EAX, ALL, ECX, ALL],
        0x8000_0009.. => [ALL; 4],
        _ => [eax, ebx, ecx, edx],
    }
}

/// A root on family 17h's `MODEL`, a Zen 1 or a Zen 2, which doesn't have leaf 8000_0021h.
fn family_17h<const MODEL: u32>(leaf: u32, subleaf: u32) -> [u32; 4] {
    let [eax, ebx, ecx, edx] = root::<0x0080_0f00, 0x8000_0020, ALL, ALL>(leaf, subleaf);
    let model = match leaf {
        1 => (MODEL >> 4) << 16 | (MODEL & 0xf) << 4,
        _ => 0,
    };
    [eax | model, ebx, ecx, edx]
}

/// A Zen 5 root, family 1Ah, model 02h, with the leaf 8000_0021h that AMD's processor reference
/// (PPR) lists, less the bits that hv hides from the root.
const ZEN_5: CpuidFn = root::<0x00b0_0f21, 0x8000_0028, 0x591d_dfcf, 0>;
/// A Zen 3 root that reports every bit of leaf 8000_0021h.
const EVERY_BIT: CpuidFn = root::<0x00a0_0f11, 0x8000_0028, ALL, ALL>;
/// A Zen 3 root without leaf 8000_0021h, as under an outer hypervisor that hides it.
const HIDDEN: CpuidFn = root::<0x00a0_0f11, 0x8000_001f, ALL, ALL>;

/// [`EVERY_BIT`]'s root, but with another `vendor`, and `highest` as its highest extended leaf.
fn other_root(leaf: u32, subleaf: u32, highest: u32, vendor: Vendor) -> [u32; 4] {
    let (ebx, ecx, edx) = vendor.to_ebx_ecx_edx();
    match leaf {
        0 => [0xd, ebx, ecx, edx],
        0x8000_0000 => [highest, 0, 0, 0],
        _ => EVERY_BIT(leaf, subleaf),
    }
}

/// What a root's Linux says of the vulnerability `name`, given what it says of TSA and of SRSO.
fn says(name: &str, tsa: &str, srso: &str) -> Option<String> {
    match name {
        "tsa" => Some(format!("{tsa}\n")),
        "spec_rstack_overflow" => Some(format!("{srso}\n")),
        _ => panic!("asked about {name}"),
    }
}

/// The CPUID table that hv gets for the second VP of a child with two VPs on one core, given its
/// root's CPUID, what its root's Linux says of a `vulnerability`, and the VMM's `leaves`. The
/// child's capabilities, which follow its CPUID, have no SEV-SNP, though the root's leaf 8000_001Fh
/// may.
async fn table(
    driver: &DefaultDriver,
    cpuid: CpuidFn,
    vulnerability: VulnerabilityFn,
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
        vulnerability,
        ..test_hv(&fake)
    };
    let (partition, _vps) = build_from(hv, &vmtime, &topology, leaves, None).unwrap();
    assert_eq!(virt::Partition::caps(&partition).snp_c_bit, None);
    let [id] = fake.partitions()[..] else {
        panic!("one partition expected");
    };
    fake.cpuid(id, 1)
}

/// `table`, that of a child without leaf 8000_0021h, as it is for one that gets `eax` and `ecx`
/// there: with the leaf as the highest extended one, and nothing else changed.
fn with_leaf(mut table: Vec<CpuidEntry>, [eax, ecx]: [u32; 2]) -> Vec<CpuidEntry> {
    let highest = table.iter_mut().find(|entry| entry.leaf == 0x8000_0000);
    highest.unwrap().result.eax = LEAF;
    let result = CpuidResult {
        eax,
        ecx,
        ..Default::default()
    };
    // The fake lists the entries by leaf, and no later leaf has one.
    table.push(CpuidEntry {
        leaf: LEAF,
        subleaf: 0,
        flags: 0,
        result,
        reserved: 0,
    });
    table
}

// Test: Build a child of a root on each of AMD's families. Zen 3 to Zen 6 have the leaf 8000_0021h
//       that AMD's processor references list for family 19h, models 01h and 11h, and family 1Ah,
//       models 02h and C0h, less the bits that hv hides from the root, before and after AMD's fixes
//       for TSA and SRSO. The older ones don't have the leaf: take family 16h, and family 17h's
//       models at the edges of AMD's list of those whose IBPB drops the predicted types of
//       branches, with a Zen 1 (01h) and a Zen 2 (31h) on it, and a Zen 2 off it (90h). Also take
//       a Zen 2 without IBPB, and one under an older KVM, which gives the leaf without a word on
//       either attack. Then take a processor that neither attack affects, and roots that hide the
//       leaf, on Zen 3 and Zen 5.
// Expected: the child gets the facts that its root's CPUID reports. It also gets VERW_CLEAR and
//       IBPB_BRTYPE on Zen 3 and Zen 4 where its root's Linux found the fixes, and what AMD's lists
//       say on the older ones without the leaf. Everything else in its CPUID stays as without the
//       leaf. Past 8000_0008h, that's only the topology's leaf 8000_001Eh, with two threads per
//       core. On Zen 6, the child doesn't learn whether TSA-FILL affects the processor: the
//       reference, from before that attack was public, reserves the bit.
#[async_test]
async fn gives_a_child_the_facts_about_its_roots_processor(driver: DefaultDriver) {
    const FAMILY_16H: CpuidFn = root::<0x0073_0f01, 0x8000_001e, ALL, ALL>;
    const ZEN_2_UNDER_KVM: CpuidFn = root::<0x0083_0f10, LEAF, 0x244, 0>;
    const ZEN_2_WITHOUT_IBPB: CpuidFn = |leaf, subleaf| match leaf {
        0x8000_0008 => amd_host(leaf, subleaf),
        _ => family_17h::<0x31>(leaf, subleaf),
    };
    const ZEN_3: CpuidFn = root::<0x00a0_0f11, 0x8000_0023, 0x4d, 0>;
    const ZEN_4: CpuidFn = root::<0x00a1_0f11, 0x8000_0028, 0x0004_0fcf, 0>;
    const ZEN_5_FIXED: CpuidFn = root::<0x00b0_0f21, 0x8000_0028, 0x591d_dfef, 0>;
    const ZEN_5_HIDDEN: CpuidFn = root::<0x00b0_0f21, 0x8000_001f, ALL, ALL>;
    // With the thread's patch level in ECX (bit 3).
    const ZEN_6: CpuidFn = root::<0x00bc_0f00, 0x8000_0029, 0x599d_cf5f, 0x10e>;
    const UNAFFECTED: CpuidFn = root::<0x00bc_0f00, 0x8000_0029, 0x2000_004d, 0x86>;

    const SAFE_RET: &str = "Mitigation: Safe RET";
    const NO_TSA_FIX: &str = "Vulnerable: No microcode";
    const FIXED: VulnerabilityFn = |name| says(name, "Mitigation: Clear CPU buffers", SAFE_RET);
    const SRSO_FIXED: VulnerabilityFn = |name| says(name, NO_TSA_FIX, SAFE_RET);
    const NOT_FIXED: VulnerabilityFn =
        |name| says(name, NO_TSA_FIX, "Vulnerable: Safe RET, no microcode");
    const NO_TSA: VulnerabilityFn = |name| says(name, "Not affected", SAFE_RET);
    // Linux 6.6 has no file for TSA, and says this of SRSO without the fix.
    const LINUX_6_6: VulnerabilityFn = |name| {
        (name == "spec_rstack_overflow").then(|| "Mitigation: safe RET, no microcode\n".into())
    };

    // What a child gets on family 17h's models, on AMD's list and off it.
    const LISTED: Option<[u32; 2]> = Some([0x1000_0000, 0x86]);
    const UNLISTED: Option<[u32; 2]> = Some([0, 0x86]);

    type Case = (CpuidFn, VulnerabilityFn, Option<[u32; 2]>);
    let cases: [Case; 24] = [
        (FAMILY_16H, |_| None, UNLISTED),
        (family_17h::<0x01>, NO_TSA, LISTED),
        (family_17h::<0x31>, NO_TSA, LISTED),
        (family_17h::<0x7f>, NO_TSA, LISTED),
        (family_17h::<0x80>, NO_TSA, UNLISTED),
        (family_17h::<0x90>, NO_TSA, UNLISTED),
        (family_17h::<0x9f>, NO_TSA, UNLISTED),
        (family_17h::<0xa0>, NO_TSA, LISTED),
        (family_17h::<0xaf>, NO_TSA, LISTED),
        (family_17h::<0xb0>, NO_TSA, UNLISTED),
        (ZEN_2_WITHOUT_IBPB, NO_TSA, UNLISTED),
        (ZEN_2_UNDER_KVM, NO_TSA, Some([0x44, 0])),
        (ZEN_3, NOT_FIXED, Some([0x44, 0])),
        (ZEN_3, SRSO_FIXED, Some([0x1000_0044, 0])),
        (ZEN_3, FIXED, Some([0x1000_0064, 0])),
        (ZEN_4, LINUX_6_6, Some([0x46, 0])),
        (ZEN_4, FIXED, Some([0x1000_0066, 0])),
        (ZEN_5, NOT_FIXED, Some([0x5000_4046, 0])),
        (ZEN_5_FIXED, |_| None, Some([0x5000_4066, 0])),
        (ZEN_6, NO_TSA, Some([0x5000_4046, 0x6])),
        (UNAFFECTED, NO_TSA, Some([0x2000_0044, 0x86])),
        (HIDDEN, NOT_FIXED, None),
        (HIDDEN, FIXED, Some([0x1000_0020, 0])),
        (ZEN_5_HIDDEN, NO_TSA, None),
    ];

    let without = table(&driver, amd_host, |_| None, &[]).await;
    let past = without.iter().filter(|entry| entry.leaf > 0x8000_0008);
    let past = past.map(|entry| (entry.leaf, entry.result.ebx));
    assert_eq!(past.collect::<Vec<_>>(), [(0x8000_001e, 0x100)]);
    for (cpuid, linux, leaf) in cases {
        let [signature, ..] = cpuid(1, 0);
        let mut expected = without.clone();
        let first = expected.iter_mut().find(|entry| entry.leaf == 1);
        first.unwrap().result.eax = signature;
        if let Some(leaf) = leaf {
            expected = with_leaf(expected, leaf);
        }
        let table = table(&driver, cpuid, linux, &[]).await;
        assert_eq!(table, expected, "signature {signature:#x}, {leaf:x?}");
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
    let table = table(&driver, EVERY_BIT, |_| None, &[]).await;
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
//       SRSO_USER_KERNEL_NO, which it clears. Then build one of a Zen 3 root that hides the leaf,
//       and whose Linux says nothing, with a VMM leaf that sets every bit there.
// Expected: the first child loses SRSO_USER_KERNEL_NO, and gets nothing that its root doesn't
//       report. The second one's leaf is zeros, past its highest one, which stays 8000_0008h. So
//       the VMM's leaves can take facts away, not add them.
#[async_test]
async fn lets_the_vmm_hide_facts_but_not_add_them(driver: DefaultDriver) {
    let vmm = CpuidLeaf::new(LEAF, [!(1 << 30), ALL, ALL, ALL]);
    let child = table(&driver, ZEN_5, |_| None, &[vmm]).await;
    let last = child.last().unwrap();
    let left = CpuidResult {
        eax: 0x1000_4046,
        ..Default::default()
    };
    assert_eq!((last.leaf, last.result), (LEAF, left));

    let vmm = CpuidLeaf::new(LEAF, [ALL; 4]);
    let child = table(&driver, HIDDEN, |_| None, &[vmm]).await;
    let last = child.last().unwrap();
    assert_eq!((last.leaf, last.result), (LEAF, CpuidResult::default()));
    let highest = child.iter().find(|entry| entry.leaf == 0x8000_0000);
    assert_eq!(highest.unwrap().result.eax, 0x8000_0008);
}

// Test: On Intel's processors and on Hygon's, build children of two roots, whose highest extended
//       leaves are 8000_0008h and 8000_0028h, and whose later leaves are all ones.
// Expected: both get the same CPUID, without leaf 8000_0021h, and the backend doesn't ask what the
//       root's Linux says of a vulnerability.
#[async_test]
async fn leaves_other_vendors_children_alone(driver: DefaultDriver) {
    let linux: VulnerabilityFn = |name| panic!("asked another vendor's root about {name}");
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
        let without = table(&driver, ends, linux, &[]).await;
        assert!(without.iter().all(|entry| entry.leaf != LEAF));
        assert_eq!(table(&driver, goes_on, linux, &[]).await, without);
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

// Test: Take each state that Linux 6.18 gives for SRSO, those that Linux 6.6 gives for the safe
//       returns, with and without AMD's fix, three with a detail that a later Linux could add, and
//       an empty one.
// Expected: the root has the fix only where Linux 6.18 mitigates SRSO by the safe returns or by
//       IBPB at each entry to the kernel, and says nothing more.
#[test]
fn takes_ibpb_brtype_from_linuxs_mitigations() {
    let fixed = ["Mitigation: Safe RET\n", "Mitigation: IBPB\n"];
    let says_nothing = [
        "Not affected\n",
        "Vulnerable\n",
        "Vulnerable: No microcode\n",
        "Vulnerable: Safe RET, no microcode\n",
        "Vulnerable: Microcode, no safe RET\n",
        "Mitigation: SMT disabled\n",
        "Mitigation: IBPB on VMEXIT only\n",
        "Mitigation: IBPB on context switch\n",
        "Mitigation: Reduced Speculation\n",
        "Mitigation: safe RET\n",
        "Mitigation: safe RET, no microcode\n",
        "Mitigation: Safe RET, no microcode\n",
        "Mitigation: Safe RET; no microcode\n",
        "Mitigation: IBPB, no microcode\n",
        "",
    ];
    assert_eq!(fixed.map(ibpb_drops_types), [true; 2]);
    assert_eq!(says_nothing.map(ibpb_drops_types), [false; 15]);
}
