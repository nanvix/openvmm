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
use libhv::hv_abi::policy::FAST_PATHS;
use libhv::hv_abi::policy::HANDLEABLE_MSRS;
use libhv::hv_abi::policy::MTRR_MSRS;
use libhv::hv_abi::policy::TlfsCallCode;
use libhv::hv_abi::register::RegisterName;
use libhv_fake::FakeHv;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::collections::BTreeSet;
use virt::BindProcessor;
use virt::CpuidLeaf;
use virt::HvConfig;
use virt::PartitionAccessState;
use virt::Processor;
use virt::VpIndex;
use virt::state::StateElement;
use virt::x86::vm::AccessVmState;
use virt::x86::vm::HypercallMsrs;
use virt::x86::vm::ReferenceTime;
use virt::x86::vm::ReferenceTscPage;
use virt::x86::vp;
use virt::x86::vp::AccessVpState;
use vm_topology::processor::ProcessorTopology;
use vm_topology::processor::TopologyBuilder;

/// The hypervisor-present bit, CPUID.01H:ECX bit 31.
const HYPERVISOR: u32 = 1 << 31;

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

/// The remote flush's TLFS hypercalls, which hv serves with fast path 1.
const FLUSH_CALLS: [TlfsCallCode; 4] = [
    TlfsCallCode::FLUSH_VIRTUAL_ADDRESS_SPACE,
    TlfsCallCode::FLUSH_VIRTUAL_ADDRESS_LIST,
    TlfsCallCode::FLUSH_VIRTUAL_ADDRESS_SPACE_EX,
    TlfsCallCode::FLUSH_VIRTUAL_ADDRESS_LIST_EX,
];

/// The recommendations in leaf 4000_0004h's EAX of the remote flush's hypercalls, and of the
/// processor sets of their Ex forms.
const RECOMMENDS_FLUSH: u32 = 1 << 2;
const RECOMMENDS_EX_PROCESSOR_MASKS: u32 = 1 << 11;

/// A partition with `topology`, with the HV#1 interface if `hv1`, whose VMM leaves then set the
/// hypervisor bit, as OpenVMM's do for it, on a fake hv that reports the fast paths `paths`, with
/// the fake and the partition's ID there.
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
    let hypervisor = [0, 0, HYPERVISOR, 0];
    let leaves = [CpuidLeaf::new(1, hypervisor).masked(hypervisor)];
    let leaves = if hv1 { &leaves[..] } else { &[] };
    let (partition, binders) = build_with(driver, &fake, topology, leaves, hv_config)
        .await
        .unwrap();
    let [id] = fake.partitions()[..] else {
        panic!("one partition expected");
    };
    (fake, id, partition, binders)
}

// Test: Build one-VP partitions, with the HV#1 interface, on fake hvs that report no fast path;
//       each of the backend's four that need none alone; the remote flush alone, without the
//       hypercall page that it needs, and with it; the hypercall page and the VP index, as hv
//       reports them where the TSC runs at 10 MHz or slower, and those two with the flush and the
//       MTRRs, as hv reports them there now; and every bit, those of any later fast path among
//       them, which the backend doesn't take. Without the interface: no fast path, the MTRRs
//       alone, the four others, and every bit.
// Expected: The MSR policy holds every MSR that hv can handle but the fast paths' MSRs, and
//       exactly the MSRs of the reported fast paths that the backend takes for the child. Those
//       are fast path 5's 30, the MTRRs, IA32_MTRRCAP, and SYSCFG, with the interface or without,
//       so the policy holds them exactly where hv reports bit 5; and, with the interface only,
//       GUEST_OS_ID and HYPERCALL for the hypercall page, VP_INDEX and TSC_FREQUENCY for the VP
//       index, and TIME_REF_COUNT and REFERENCE_TSC for reference time. The hypercall policy
//       holds the remote flush's four calls where the child has the interface and the flush and
//       the hypercall page are both reported, and is empty otherwise, and the VP's leaf
//       4000_0004h recommends the flush's hypercalls and their Ex forms' processor sets exactly
//       then. The partition's state holds hv's registers for the hypercall page's MSRs only with
//       the hypercall page, and for the reference TSC page's MSR only with reference time.
#[async_test]
async fn opts_children_into_the_fast_paths_that_hv_reports(driver: DefaultDriver) {
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (page, flush, index, time, mtrrs) = (
        FastPaths::HYPERCALL_PAGE,
        FastPaths::REMOTE_FLUSH,
        FastPaths::VP_INDEX,
        FastPaths::REFERENCE_TIME,
        FastPaths::MTRRS,
    );
    let every = FastPaths(u32::MAX);
    let synthetic = [
        GUEST_OS_ID,
        HYPERCALL,
        VP_INDEX,
        TSC_FREQUENCY,
        TIME_REF_COUNT,
        REFERENCE_TSC,
    ];
    let slow: Vec<u32> = [GUEST_OS_ID, HYPERCALL, VP_INDEX, TSC_FREQUENCY]
        .into_iter()
        .chain(MTRR_MSRS)
        .collect();
    let all: Vec<u32> = synthetic.into_iter().chain(MTRR_MSRS).collect();
    let cases: [(bool, FastPaths, &[u32], bool); 14] = [
        (true, FastPaths::default(), &[], false),
        (true, page, &[GUEST_OS_ID, HYPERCALL], false),
        (true, index, &[VP_INDEX, TSC_FREQUENCY], false),
        (true, time, &[TIME_REF_COUNT, REFERENCE_TSC], false),
        (true, mtrrs, &MTRR_MSRS, false),
        (true, flush, &[], false),
        (
            true,
            FastPaths(page.0 | flush.0),
            &[GUEST_OS_ID, HYPERCALL],
            true,
        ),
        (
            true,
            FastPaths(page.0 | index.0),
            &[GUEST_OS_ID, HYPERCALL, VP_INDEX, TSC_FREQUENCY],
            false,
        ),
        (
            true,
            FastPaths(page.0 | flush.0 | index.0 | mtrrs.0),
            &slow,
            true,
        ),
        (true, every, &all, true),
        (false, FastPaths::default(), &[], false),
        (false, mtrrs, &MTRR_MSRS, false),
        (
            false,
            FastPaths(page.0 | flush.0 | index.0 | time.0),
            &[],
            false,
        ),
        (false, every, &MTRR_MSRS, false),
    ];
    let fast = |msr: &u32| FAST_PATHS.iter().any(|path| path.msrs.contains(msr));
    for (hv1, paths, opted, flushes) in cases {
        let (fake, id, partition, _binders) = partition_on(&driver, &topology, hv1, paths).await;
        let held: BTreeSet<u32> = (fake.msr_policy(id).iter())
            .flat_map(|range| range.first..=range.last)
            .collect();
        let default = HANDLEABLE_MSRS.into_iter().filter(|msr| !fast(msr));
        let expected: BTreeSet<u32> = default.chain(opted.iter().copied()).collect();
        assert_eq!(held, expected, "HV#1 {hv1}, {paths:?}");
        let calls: &[TlfsCallCode] = if flushes { &FLUSH_CALLS } else { &[] };
        assert_eq!(fake.hypercall_policy(id), calls, "HV#1 {hv1}, {paths:?}");
        let entries = fake.cpuid(id, 0);
        let hints = entries.iter().find(|entry| entry.leaf == 0x4000_0004);
        assert_eq!(hints.is_some(), hv1);
        if let Some(hints) = hints {
            let recommended = RECOMMENDS_FLUSH | RECOMMENDS_EX_PROCESSOR_MASKS;
            let expected = if flushes { recommended } else { 0 };
            assert_eq!(hints.result.eax & recommended, expected, "{paths:?}");
        }
        let mut state = partition.access_state(Vtl::Vtl0);
        if opted.contains(&HYPERCALL) {
            assert_eq!(state.hypercall().unwrap(), HypercallMsrs::default());
        } else {
            assert!(matches!(state.hypercall(), Err(crate::Error::NotSupported)));
            assert!(matches!(
                state.set_hypercall(&HypercallMsrs::default()),
                Err(crate::Error::NotSupported)
            ));
        }
        if opted.contains(&REFERENCE_TSC) {
            assert_eq!(
                state.reference_tsc_page().unwrap(),
                ReferenceTscPage::default()
            );
        } else {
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
}

// Test: Build a one-VP partition without the HV#1 interface on a fake hv that reports fast path 5,
//       and set its VP's registers for IA32_MTRR_DEF_TYPE and the second variable range's mask, as
//       the guest's WRMSRs leave them in hv. Read the VP's MTRRs, as a save does; reset them; and
//       set them again from the save, as a restore does.
// Expected: The MSR policy holds fast path 5's 30 MSRs, so the guest's accesses to them reach hv's
//       registers rather than `msr`. The VMM's view of the MTRRs is those registers: the save
//       returns the two values, the reset clears them in hv, and the restore sets them there again.
#[async_test]
async fn keeps_the_mtrrs_of_a_child_without_hv1_in_hvs_registers(driver: DefaultDriver) {
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (fake, id, _partition, mut binders) =
        partition_on(&driver, &topology, false, FastPaths::MTRRS).await;
    let ranges = fake.msr_policy(id);
    let holds = |msr| ranges.iter().any(|r| (r.first..=r.last).contains(&msr));
    assert!(MTRR_MSRS.into_iter().all(holds));

    let names = [
        RegisterName::MTRR_DEF_TYPE,
        RegisterName(RegisterName::MTRR_PHYS_MASK0.0 + 1),
    ];
    let values: [u64; 2] = [0xc06, 0xf_c000_0800];
    let held = |fake: &FakeHv| names.map(|name| fake.register(id, 0, name.0));
    let mut bound = binders[0].bind().unwrap();
    let mut access = bound.access_state(Vtl::Vtl0);
    (access.vp)
        .set_registers(&names, &values.map(u128::from))
        .unwrap();
    let saved = access.mtrrs().unwrap();
    assert_eq!(saved.msr_mtrr_def_type, values[0]);
    assert_eq!(saved.variable[3], values[1]);

    let reset = vp::Mtrrs::at_reset(access.caps(), &topology.vp_arch(VpIndex::BSP));
    access.set_mtrrs(&reset).unwrap();
    assert_eq!(held(&fake), [0, 0]);
    access.set_mtrrs(&saved).unwrap();
    assert_eq!(held(&fake), values.map(u128::from));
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

// Test: Build a one-VP partition with the HV#1 interface on a fake hv that reports the hypercall
//       page and reference time, and set its BSP's registers for the three MSRs that hv keeps, as
//       the guest's writes leave them: the guest OS ID, a locked and disabled hypercall MSR, and a
//       reference TSC MSR that names page 30h, disabled. Read the reference TSC MSR's state while
//       the bound BSP's own state is accessed, and again once it isn't; then save the partition's
//       state, and restore it into a second such partition.
// Expected: The first read fails with BspBusy, rather than wait for the BSP, and the second reads
//       the MSR from hv. The save holds every element of the partition's state, and the restore
//       sets the three MSRs in hv, through the second partition's BSP.
#[async_test]
async fn saves_and_restores_hvs_msrs_through_the_bsp(driver: DefaultDriver) {
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let paths = FastPaths(FastPaths::HYPERCALL_PAGE.0 | FastPaths::REFERENCE_TIME.0);
    let (_, _, source, mut binders) = partition_on(&driver, &topology, true, paths).await;
    let names = [
        RegisterName::GUEST_OS_ID,
        RegisterName::HYPERCALL,
        RegisterName::REFERENCE_TSC,
    ];
    let values: [u64; 3] = [0x8100_0000_0000_0042, 0x1_0002, 0x30_000];
    let mut bound = binders[0].bind().unwrap();
    let mut state = source.access_state(Vtl::Vtl0);
    {
        let active = bound.access_state(Vtl::Vtl0);
        (active.vp)
            .set_registers(&names, &values.map(u128::from))
            .unwrap();
        assert!(matches!(
            state.reference_tsc_page(),
            Err(crate::Error::BspBusy)
        ));
    }
    let page = ReferenceTscPage {
        tsc_reference_page: values[2],
    };
    assert_eq!(state.reference_tsc_page().unwrap(), page);
    let saved = state.save_all().unwrap();

    let (fake, id, target, _binders) = partition_on(&driver, &topology, true, paths).await;
    target.access_state(Vtl::Vtl0).restore_all(&saved).unwrap();
    for (name, value) in names.into_iter().zip(values) {
        assert_eq!(fake.register(id, 0, name.0), u128::from(value));
    }
}

// Test: Build a one-VP partition with the HV#1 interface on a fake hv that reports reference time.
//       Read the partition's reference time; set the VP's TSC to twice the root's, as a restore
//       does, and read it again; then set reference time to 0, and read it again.
// Expected: Reference time is the guest's TSC in 100 ns units: the root's at first, with no
//       offset, then twice that, once the TSC's write moved the partition's offset. Setting it
//       changes nothing, since the TSC carries it.
#[async_test]
async fn takes_reference_time_from_the_guests_tsc(driver: DefaultDriver) {
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (_, _, partition, mut binders) =
        partition_on(&driver, &topology, true, FastPaths::REFERENCE_TIME).await;
    let mut state = partition.access_state(Vtl::Vtl0);
    assert_eq!(state.reftime().unwrap().value, ROOT_TSC / 100);
    let tsc = vp::Tsc {
        value: ROOT_TSC * 2,
    };
    binders[0].access().set_tsc(&tsc).unwrap();
    assert_eq!(state.reftime().unwrap().value, ROOT_TSC * 2 / 100);
    state.set_reftime(&ReferenceTime { value: 0 }).unwrap();
    assert_eq!(state.reftime().unwrap().value, ROOT_TSC * 2 / 100);
}
