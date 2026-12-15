// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use crate::HvPartition;
use crate::HvProcessorBinder;
use crate::tests::Pic;
use crate::tests::ROOT_TSC;
use crate::tests::build_with;
use crate::tests::fake_hv;
use hvdef::Vtl;
use libhv::hv_abi::discovery::FastPaths;
use libhv::hv_abi::policy::HANDLEABLE_MSRS;
use libhv::hv_abi::policy::HYPERVISOR_MSRS;
use libhv_fake::FakeHv;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::collections::BTreeSet;
use virt::HvConfig;
use virt::PartitionAccessState;
use virt::VpIndex;
use virt::x86::vm::AccessVmState;
use virt::x86::vm::HypercallMsrs;
use virt::x86::vm::ReferenceTscPage;
use vm_topology::processor::ProcessorTopology;
use vm_topology::processor::TopologyBuilder;

/// The fast paths' synthetic MSRs, as the TLFS numbers them: the hypercall page's,
/// `HV_X64_MSR_GUEST_OS_ID` and `HV_X64_MSR_HYPERCALL`; the VP index's, `HV_X64_MSR_VP_INDEX` and
/// `HV_X64_MSR_TSC_FREQUENCY`; and reference time's, `HV_X64_MSR_TIME_REF_COUNT` and
/// `HV_X64_MSR_REFERENCE_TSC`.
const GUEST_OS_ID: u32 = 0x4000_0000;
const HYPERCALL: u32 = 0x4000_0001;
const VP_INDEX: u32 = 0x4000_0002;
const TSC_FREQUENCY: u32 = 0x4000_0022;
const TIME_REF_COUNT: u32 = 0x4000_0020;
const REFERENCE_TSC: u32 = 0x4000_0021;

/// A partition with `topology`, with the HV#1 interface if `hv1`, on a fake hv that reports the
/// fast paths `paths`, with the fake and the partition's ID there.
async fn partition_on(
    driver: &DefaultDriver,
    topology: &ProcessorTopology,
    hv1: bool,
    paths: FastPaths,
) -> (FakeHv, u64, HvPartition, Vec<HvProcessorBinder>) {
    let fake = fake_hv();
    fake.set_fast_paths(paths);
    let hv_config = hv1.then_some(HvConfig {
        allow_device_assignment: false,
        vtl2: None,
    });
    let (partition, binders) = build_with(driver, &fake, topology, &[], hv_config)
        .await
        .unwrap();
    let [id] = fake.partitions()[..] else {
        panic!("one partition expected");
    };
    (fake, id, partition, binders)
}

// Test: Build one-VP partitions, with the HV#1 interface and without, on fake hvs that report
//       no fast path; each of the backend's three alone; the hypercall page and the VP index, as hv
//       reports them where the TSC runs at 10 MHz or slower; and those three with the remote
//       flush, which the backend doesn't take yet.
// Expected: With the interface, the MSR policy holds every MSR that hv can handle outside the
//       hypervisor range, and exactly the synthetic MSRs of the reported fast paths that the
//       backend takes: GUEST_OS_ID and HYPERCALL for the hypercall page, VP_INDEX and
//       TSC_FREQUENCY for the VP index, and TIME_REF_COUNT and REFERENCE_TSC for reference time.
//       Without the interface, it holds none of them. The hypercall policy stays empty. The
//       hypercall MSRs' state is hv's only with the hypercall page, and the reference TSC page's
//       isn't saved yet, even where hv keeps it.
#[async_test]
async fn opts_hv1_children_into_the_fast_paths_that_hv_reports(driver: DefaultDriver) {
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (page, index, time) = (
        FastPaths::HYPERCALL_PAGE,
        FastPaths::VP_INDEX,
        FastPaths::REFERENCE_TIME,
    );
    let all = FastPaths(page.0 | FastPaths::REMOTE_FLUSH.0 | index.0 | time.0);
    let cases: [(bool, FastPaths, &[u32]); 7] = [
        (true, FastPaths::default(), &[]),
        (true, page, &[GUEST_OS_ID, HYPERCALL]),
        (true, index, &[VP_INDEX, TSC_FREQUENCY]),
        (true, time, &[TIME_REF_COUNT, REFERENCE_TSC]),
        (
            true,
            FastPaths(page.0 | index.0),
            &[GUEST_OS_ID, HYPERCALL, VP_INDEX, TSC_FREQUENCY],
        ),
        (
            true,
            all,
            &[
                GUEST_OS_ID,
                HYPERCALL,
                VP_INDEX,
                TSC_FREQUENCY,
                TIME_REF_COUNT,
                REFERENCE_TSC,
            ],
        ),
        (false, all, &[]),
    ];
    let hypervisor = HYPERVISOR_MSRS.first..=HYPERVISOR_MSRS.last;
    for (hv1, paths, synthetic) in cases {
        let (fake, id, partition, _binders) = partition_on(&driver, &topology, hv1, paths).await;
        let held: BTreeSet<u32> = (fake.msr_policy(id).iter())
            .flat_map(|range| range.first..=range.last)
            .collect();
        let default = HANDLEABLE_MSRS
            .into_iter()
            .filter(|msr| !hypervisor.contains(msr));
        let expected: BTreeSet<u32> = default.chain(synthetic.iter().copied()).collect();
        assert_eq!(held, expected, "HV#1 {hv1}, {paths:?}");
        assert!(fake.hypercall_policy(id).is_empty());

        let mut state = partition.access_state(Vtl::Vtl0);
        if !synthetic.contains(&HYPERCALL) {
            assert!(matches!(state.hypercall(), Err(crate::Error::NotSupported)));
            assert!(matches!(
                state.set_hypercall(&HypercallMsrs::default()),
                Err(crate::Error::NotSupported)
            ));
        }
        assert!(matches!(
            state.reference_tsc_page(),
            Err(crate::Error::NotSupported)
        ));
        assert!(matches!(
            state.set_reference_tsc_page(&ReferenceTscPage::default()),
            Err(crate::Error::NotSupported)
        ));
    }
}

// Test: Build a two-VP partition with the HV#1 interface, on a fake hv that reports the VP index,
//       with a topology that gives VPs 0 and 1 the APIC IDs 4 and 5.
// Expected: The policy holds VP_INDEX. The backend creates hv's VPs 0 and 1 for OpenVMM's VPs 0
//       and 1, not at their APIC IDs, so the index that hv answers for a VP's VP_INDEX, the VP's
//       own in hv, is OpenVMM's VP index, which the emulator answered with before, and which the
//       VMM's SynIC takes.
#[async_test]
async fn creates_hvs_vps_at_openvmms_vp_indexes(driver: DefaultDriver) {
    let topology = TopologyBuilder::new_x86()
        .apic_id_offset(4)
        .build(2)
        .unwrap();
    let (fake, id, _partition, mut binders) =
        partition_on(&driver, &topology, true, FastPaths::VP_INDEX).await;
    let ranges = fake.msr_policy(id);
    let holds = |msr| ranges.iter().any(|r| (r.first..=r.last).contains(&msr));
    assert!(holds(VP_INDEX));
    assert_eq!(fake.vps(id), [0, 1]);
    for (n, binder) in (0..).zip(&mut binders) {
        let vp = VpIndex::new(n);
        assert_eq!(topology.vp_arch(vp).apic_id, 4 + n);
        let processor = binder.access();
        assert_eq!(processor.vp_index(), vp);
        let hv1 = processor.apic.hv.as_ref().unwrap();
        assert!(matches!(hv1.msr_read(VP_INDEX), Ok(index) if index == u64::from(n)));
    }
}

// Test: Build a one-VP partition with the HV#1 interface on a fake hv that reports the hypercall
//       page and the VP index but not reference time, as hv does where the TSC runs at 10 MHz or
//       slower. Have the VP enable the reference TSC page at page 30h through its MSR, and read it
//       back and the reference counter, as exits bring those accesses to the VMM.
// Expected: The policy holds VP_INDEX but neither TIME_REF_COUNT nor REFERENCE_TSC, so their
//       accesses exit, and the emulator answers them: the MSR reads back, the page has a valid
//       sequence, and the counter is the guest's TSC, the root's with no offset, in 100 ns units.
#[async_test]
async fn keeps_reference_time_in_hv1_without_fast_path_4(driver: DefaultDriver) {
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let paths = FastPaths(FastPaths::HYPERCALL_PAGE.0 | FastPaths::VP_INDEX.0);
    let (fake, id, partition, mut binders) = partition_on(&driver, &topology, true, paths).await;
    let ranges = fake.msr_policy(id);
    let holds = |msr| ranges.iter().any(|r| (r.first..=r.last).contains(&msr));
    assert!(holds(VP_INDEX));
    assert!(!holds(TIME_REF_COUNT) && !holds(REFERENCE_TSC));

    let mut processor = binders[0].access();
    let dev = Pic::default();
    processor.write_msr(&dev, REFERENCE_TSC, 0x30_001).unwrap();
    assert!(matches!(
        processor.read_msr(&dev, REFERENCE_TSC),
        Ok(0x30_001)
    ));
    let mut sequence = [0; 4];
    partition.inner.gm.read_at(0x30_000, &mut sequence).unwrap();
    assert_ne!(u32::from_le_bytes(sequence), 0);
    // The fake's TSC runs at 1 GHz: 100 ticks to a unit.
    let counter = processor.read_msr(&dev, TIME_REF_COUNT);
    assert!(matches!(counter, Ok(time) if time == ROOT_TSC / 100));
}
