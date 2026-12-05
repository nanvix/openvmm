// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use crate::Hv;
use crate::HvPartition;
use crate::HvProcessorBinder;
use crate::hv1::PartitionHv1;
use crate::msr::MsrFault;
use crate::tests::Pic;
use crate::tests::ROOT_TSC;
use crate::tests::amd_host;
use crate::tests::build_from;
use crate::tests::build_with;
use crate::tests::fake_hv;
use crate::tests::test_hv;
use crate::vp::HvProcessor;
use hvdef::HvFeatures;
use hvdef::HvSynicStimerConfig;
use hvdef::Vtl;
use libhv::hv_abi::register::PendingInterruption;
use libhv_fake::FakeHv;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use std::time::Duration;
use virt::BindProcessor;
use virt::HvConfig;
use virt::Processor;
use virt::VpIndex;
use virt::synic::Synic;
use virt::x86::MsrError;
use virt::x86::vp;
use virt::x86::vp::AccessVpState;
use vm_topology::processor::TopologyBuilder;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeKeeper;
use x86defs::cpuid::Vendor;

const GUEST_OS_ID: u32 = 0x4000_0000;
const HYPERCALL: u32 = 0x4000_0001;
const VP_INDEX: u32 = 0x4000_0002;
const TIME_REF_COUNT: u32 = 0x4000_0020;
const REFERENCE_TSC: u32 = 0x4000_0021;
const TSC_FREQUENCY: u32 = 0x4000_0022;
const APIC_FREQUENCY: u32 = 0x4000_0023;
const SCONTROL: u32 = 0x4000_0080;
const SIEFP: u32 = 0x4000_0082;
const SIMP: u32 = 0x4000_0083;
const SINT0: u32 = 0x4000_0090;
const STIMER0_CONFIG: u32 = 0x4000_00b0;
const STIMER0_COUNT: u32 = 0x4000_00b1;
const TSC_INVARIANT_CONTROL: u32 = 0x4000_0118;

/// A one-VP partition, with the HV#1 interface if `hv1`, with its fake hv and its ID there.
async fn one_vp(
    driver: &DefaultDriver,
    hv1: bool,
) -> (FakeHv, u64, HvPartition, HvProcessorBinder) {
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let hv_config = hv1.then_some(HvConfig {
        allow_device_assignment: false,
        vtl2: None,
    });
    let (partition, mut binders) = build_with(driver, &fake, &topology, &[], hv_config)
        .await
        .unwrap();
    let [id] = fake.partitions()[..] else {
        panic!("one partition expected");
    };
    (fake, id, partition, binders.remove(0))
}

/// VP 0's CPUID result for `leaf`, which has one entry for every subleaf, if it has one.
fn leaf(fake: &FakeHv, id: u64, leaf: u32) -> Option<[u32; 4]> {
    let entries = fake.cpuid(id, 0);
    let entry = entries.iter().find(|entry| entry.leaf == leaf)?;
    let result = entry.result;
    Some([result.eax, result.ebx, result.ecx, result.edx])
}

// Test: Build a partition with the HV#1 interface, and one without.
// Expected: The first's VP has the interface's leaves: Microsoft's vendor leaf, the Hv#1
//       signature, and among the privileges, the hypercall MSRs, the VP index, the reference
//       counter and the reference TSC page, the frequency MSRs, which the features say are there,
//       the SynIC and its timers, and the invariant-TSC control. The second's VP has none of the
//       interface's leaves.
#[async_test]
async fn offers_the_interface_with_hv1(driver: DefaultDriver) {
    let (fake, id, _partition, _binder) = one_vp(&driver, true).await;
    let vendor = leaf(&fake, id, 0x4000_0000).unwrap();
    let microsoft_hv = [*b"Micr", *b"osof", *b"t Hv"].map(u32::from_le_bytes);
    assert_eq!(vendor[1..], microsoft_hv);
    assert_eq!(
        leaf(&fake, id, 0x4000_0001).unwrap()[0],
        u32::from_le_bytes(*b"Hv#1")
    );
    let [eax, ebx, ecx, edx] = leaf(&fake, id, 0x4000_0003).unwrap().map(u128::from);
    let features = HvFeatures::from(eax | ebx << 32 | ecx << 64 | edx << 96);
    let privileges = features.privileges();
    assert!(privileges.access_hypercall_msrs());
    assert!(privileges.access_vp_index());
    assert!(privileges.access_partition_reference_counter());
    assert!(privileges.access_frequency_msrs());
    assert!(features.frequency_regs_available());
    assert!(privileges.access_synic_msrs());
    assert!(privileges.access_synthetic_timer_msrs());
    assert!(privileges.access_tsc_invariant_controls());
    assert!(privileges.access_partition_reference_tsc());

    let (fake, id, _partition, _binder) = one_vp(&driver, false).await;
    assert_eq!(leaf(&fake, id, 0x4000_0000), None);
}

/// Enables VP 0's APIC and interrupts, and its SynIC with the message page at page 20h and the
/// event flags page at page 21h, and SINT `sint` with `vector`, as the guest does.
fn enable_synic(processor: &mut HvProcessor<'_>, sint: u32, vector: u64) {
    let dev = Pic::default();
    processor.apic_write(&dev, 0xfee0_00f0, &0x1ff_u32.to_le_bytes());
    processor.vp.run_page().registers.rflags = 0x202;
    for (msr, value) in [
        (SCONTROL, 1),
        (SIMP, 0x20_001),
        (SIEFP, 0x21_001),
        (SINT0 + sint, vector),
    ] {
        processor.write_msr(&dev, msr, value).unwrap();
    }
}

/// Scans VP 0, as the run loop does before a dispatch, and returns the interruption that the scan
/// leaves for hv to inject.
fn scan(processor: &mut HvProcessor<'_>) -> PendingInterruption {
    let mut cx = Context::from_waker(Waker::noop());
    let ready = processor.scan(&Pic::default(), &mut cx, true);
    assert!(matches!(ready, Poll::Ready(Ok(()))));
    processor.vp.run_page().control.injection
}

/// An external interrupt for hv to inject.
fn interrupt(vector: u8) -> PendingInterruption {
    PendingInterruption::new(PendingInterruption::EXTERNAL_INTERRUPT, vector)
}

// Test: Enable VP 0's SynIC, with SINT 2 on vector 40h, post a message of type 1234h to SINT 2,
//       and scan the VP.
// Expected: The scan moves the message to SINT 2's slot in the message page, and injects 40h.
#[async_test]
async fn posts_messages_to_the_message_page(driver: DefaultDriver) {
    let (_fake, _id, partition, mut binder) = one_vp(&driver, true).await;
    let mut processor = binder.bind().unwrap();
    enable_synic(&mut processor, 2, 0x40);

    Synic::post_message(
        partition.inner.as_ref(),
        Vtl::Vtl0,
        VpIndex::BSP,
        2,
        0x1234,
        &[1, 2, 3],
    );
    assert_eq!(scan(&mut processor), interrupt(0x40));
    let mut slot = [0; 20];
    let gm = &partition.inner.gm;
    gm.read_at(0x20_000 + 2 * 256, &mut slot).unwrap();
    assert_eq!(slot[..4], 0x1234_u32.to_le_bytes());
    assert_eq!(slot[16..19], [1, 2, 3]);
}

// Test: Post a message to SINT 16, past the last SINT, as a guest can ask VMBus to.
// Expected: The VMM drops it, without panicking, and queues nothing.
#[async_test]
async fn drops_messages_to_sints_past_the_last(driver: DefaultDriver) {
    let (_fake, _id, partition, _binder) = one_vp(&driver, true).await;
    let inner = partition.inner.as_ref();
    Synic::post_message(inner, Vtl::Vtl0, VpIndex::BSP, 16, 0x1234, &[]);
    let queues = inner.hv1_queues(VpIndex::BSP).unwrap();
    assert_eq!(queues.pending_sints(), 0);
}

// Test: Post one message more than a queue holds to SINT 2 of VP 0, which doesn't take them, each
//       carrying its number.
// Expected: SINT 2's queue holds the first `MAX_QUEUED_MESSAGES`, and the VMM drops the last.
#[async_test]
async fn drops_messages_to_a_full_queue(driver: DefaultDriver) {
    let (_fake, _id, partition, _binder) = one_vp(&driver, true).await;
    let inner = partition.inner.as_ref();
    let max = super::MAX_QUEUED_MESSAGES;
    for i in 0..=max {
        Synic::post_message(inner, Vtl::Vtl0, VpIndex::BSP, 2, 0x1234, &i.to_le_bytes());
    }
    let saved = inner.hv1_queues(VpIndex::BSP).unwrap().save();
    let queue = &saved.queues[2];
    assert_eq!(queue.len(), max);
    // A message's payload follows its 16-byte header.
    assert_eq!(queue[max - 1][16..24], (max - 1).to_le_bytes());
}

// Test: Enable VP 0's SynIC, with SINT 3 on vector 41h, signal flag 5 of SINT 3 through an event
//       port, and scan the VP.
// Expected: The flag is set in the event flags page, and the scan injects 41h.
#[async_test]
async fn signals_events_to_the_event_flags_page(driver: DefaultDriver) {
    let (_fake, _id, partition, mut binder) = one_vp(&driver, true).await;
    let mut processor = binder.bind().unwrap();
    enable_synic(&mut processor, 3, 0x41);

    let inner = partition.inner.clone();
    let port = inner.new_guest_event_port(Vtl::Vtl0, 0, 3, 5);
    port.interrupt().deliver();
    let mut flags = [0];
    let gm = &partition.inner.gm;
    gm.read_at(0x21_000 + 3 * 256, &mut flags).unwrap();
    assert_eq!(flags, [1 << 5]);
    assert_eq!(scan(&mut processor), interrupt(0x41));
}

// Test: With the HV#1 interface, set the guest OS ID and enable the hypercall page through their
//       MSRs, read them back, read the VP index, the reference counter, and the TSC's and the APIC
//       timer's frequencies, and set the invariant-TSC control; then, without the interface, read
//       the guest OS ID and the APIC timer's frequency.
// Expected: The MSRs read back what the guest wrote, the VP index is 0, and the hypercall page
//       starts with VMCALL and RET. The TSC's frequency is hv's (the fake's 1 GHz), and the APIC
//       timer's is the VMM's APIC's, 200 MHz; neither takes a write. The invariant-TSC control
//       takes bit 0 only. Without the interface, the MSRs raise #GP.
#[async_test]
async fn answers_the_interfaces_msrs(driver: DefaultDriver) {
    let (_fake, _id, partition, mut binder) = one_vp(&driver, true).await;
    let mut processor = binder.bind().unwrap();
    let dev = Pic::default();

    let guest_os_id = 0x8100_0000_0000_0001;
    processor.write_msr(&dev, GUEST_OS_ID, guest_os_id).unwrap();
    assert!(matches!(processor.read_msr(&dev, GUEST_OS_ID), Ok(v) if v == guest_os_id));
    // Enabled, at page 10h.
    let hypercall = 0x10_001;
    processor.write_msr(&dev, HYPERCALL, hypercall).unwrap();
    assert!(matches!(processor.read_msr(&dev, HYPERCALL), Ok(v) if v == hypercall));
    let mut code = [0; 4];
    partition.inner.gm.read_at(0x10_000, &mut code).unwrap();
    assert_eq!(code, [0x0f, 0x01, 0xc1, 0xc3]);
    assert!(matches!(processor.read_msr(&dev, VP_INDEX), Ok(0)));
    assert!(processor.read_msr(&dev, TIME_REF_COUNT).is_ok());
    let frequencies = [
        (TSC_FREQUENCY, 1_000_000_000),
        (APIC_FREQUENCY, 200_000_000),
    ];
    for (msr, frequency) in frequencies {
        assert!(matches!(processor.read_msr(&dev, msr), Ok(v) if v == frequency));
        assert!(matches!(
            processor.write_msr(&dev, msr, 1),
            Err(MsrFault::Gp(_))
        ));
    }
    processor.write_msr(&dev, TSC_INVARIANT_CONTROL, 1).unwrap();
    assert!(matches!(
        processor.write_msr(&dev, TSC_INVARIANT_CONTROL, 2),
        Err(MsrFault::Gp(MsrError::InvalidAccess))
    ));

    let (_fake, _id, _partition, mut binder) = one_vp(&driver, false).await;
    let mut processor = binder.bind().unwrap();
    for msr in [GUEST_OS_ID, APIC_FREQUENCY] {
        assert!(matches!(
            processor.read_msr(&dev, msr),
            Err(MsrFault::Gp(MsrError::Unknown))
        ));
    }
}

// Test: On an AMD root, build a partition with the HV#1 interface, then set the guest OS ID and
//       enable the hypercall page at page 10h through their MSRs.
// Expected: The VP's CPUID has the root's vendor, AMD's, and the hypercall page starts with
//       VMMCALL and RET: VMCALL raises #UD on AMD's processors, where hv runs its guests with SVM.
#[async_test]
async fn writes_vmmcall_in_an_amd_childs_hypercall_page(driver: DefaultDriver) {
    let fake = fake_hv();
    let hv = Hv {
        cpuid: amd_host,
        ..test_hv(&fake)
    };
    let keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
    let vmtime = keeper.builder().build(&driver).await.unwrap();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let hv_config = HvConfig {
        allow_device_assignment: false,
        vtl2: None,
    };
    let (partition, mut binders) =
        build_from(hv, &vmtime, &topology, &[], Some(hv_config)).unwrap();
    let [id] = fake.partitions()[..] else {
        panic!("one partition expected");
    };
    let [_, ebx, ecx, edx] = leaf(&fake, id, 0).unwrap();
    let amd = [*b"Auth", *b"enti", *b"cAMD"].map(u32::from_le_bytes);
    assert_eq!([ebx, edx, ecx], amd);

    let mut processor = binders[0].bind().unwrap();
    let dev = Pic::default();
    processor
        .write_msr(&dev, GUEST_OS_ID, 0x8100_0000_0000_0001)
        .unwrap();
    processor.write_msr(&dev, HYPERCALL, 0x10_001).unwrap();
    let mut code = [0; 4];
    partition.inner.gm.read_at(0x10_000, &mut code).unwrap();
    assert_eq!(code, [0x0f, 0x01, 0xd9, 0xc3]);
}

// Test: With the HV#1 interface, enable the reference TSC page at page 30h through its MSR, and
//       read the reference counter; then write VP 0's TSC, as a restore does, and read the counter
//       again.
// Expected: The page holds a valid sequence, the scale for hv's TSC (the fake's 1 GHz), as a
//       64.64 fixed-point number of 100 ns units per tick, and no offset. The reference counter is
//       the guest's TSC, the root's (which stands still in the tests) plus the partition's TSC
//       offset, scaled as the page has the guest scale it, so it follows the TSC write, which sets
//       the offset.
#[async_test]
async fn publishes_the_reference_tsc_page(driver: DefaultDriver) {
    let (_fake, _id, partition, mut binder) = one_vp(&driver, true).await;
    let mut processor = binder.bind().unwrap();
    let dev = Pic::default();

    processor.write_msr(&dev, REFERENCE_TSC, 0x30_001).unwrap();
    let mut page = [0; 24];
    partition.inner.gm.read_at(0x30_000, &mut page).unwrap();
    let sequence = u32::from_le_bytes(page[..4].try_into().unwrap());
    assert!(sequence != 0 && sequence != u32::MAX);
    let scale = u64::from_le_bytes(page[8..16].try_into().unwrap());
    assert_eq!(scale, u64::MAX / 100);
    assert_eq!(page[16..], [0; 8]);
    let reference = |tsc: u64| ((u128::from(tsc) * u128::from(scale)) >> 64) as u64;
    let counter = processor.read_msr(&dev, TIME_REF_COUNT);
    assert!(matches!(counter, Ok(time) if time == reference(ROOT_TSC)));

    let tsc = ROOT_TSC << 1;
    let mut access = processor.access_state(Vtl::Vtl0);
    access.set_tsc(&vp::Tsc { value: tsc }).unwrap();
    let counter = processor.read_msr(&dev, TIME_REF_COUNT);
    assert!(matches!(counter, Ok(time) if time == reference(tsc)));
}

/// Scans VP 0, as [`scan`] does, `ms` milliseconds after the root's TSC: it sets the VP's TSC to
/// that, at the fake's 1 GHz, which moves the reference time by as much. hv then rewrites the
/// register page, so interrupts are turned on in it again, as a guest with them on exits.
fn scan_at(processor: &mut HvProcessor<'_>, ms: u64) -> PendingInterruption {
    let tsc = vp::Tsc {
        value: ROOT_TSC + ms * 1_000_000,
    };
    processor.access_state(Vtl::Vtl0).set_tsc(&tsc).unwrap();
    processor.vp.run_page().registers.rflags = 0x202;
    scan(processor)
}

// Test: With the HV#1 interface, enable VP 0's APIC, and arm synthetic timer 0 as UEFI's SynIC
//       timer driver does: in direct mode, on vector 50h, periodic every 10 ms. Scan the VP then
//       and every 10 ms after, with interrupts on, moving the reference time through the guest's
//       TSC, with the backend's default, a 50 ms floor, a 20 ms floor, and none.
// Expected: The timer first fires once the floor has passed: after its own 10 ms by default and
//       without a floor, and after 50 ms or 20 ms with those floors. Its count still reads 10 ms.
#[async_test]
async fn fires_periodic_timers_no_faster_than_the_floor(driver: DefaultDriver) {
    let floors = [
        (None, 10),
        (Some(Duration::from_millis(50)), 50),
        (Some(Duration::from_millis(20)), 20),
        (Some(Duration::ZERO), 10),
    ];
    for (floor, first_ms) in floors {
        let fake = fake_hv();
        let mut hv = test_hv(&fake);
        if let Some(floor) = floor {
            hv.set_periodic_timer_floor(floor);
        }
        let keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let vmtime = keeper.builder().build(&driver).await.unwrap();
        let topology = TopologyBuilder::new_x86().build(1).unwrap();
        let hv_config = HvConfig {
            allow_device_assignment: false,
            vtl2: None,
        };
        let (_partition, mut binders) =
            build_from(hv, &vmtime, &topology, &[], Some(hv_config)).unwrap();
        let mut processor = binders[0].bind().unwrap();
        let dev = Pic::default();
        processor.apic_write(&dev, 0xfee0_00f0, &0x1ff_u32.to_le_bytes());
        let config = HvSynicStimerConfig::new()
            .with_enabled(true)
            .with_periodic(true)
            .with_direct_mode(true)
            .with_apic_vector(0x50);
        processor
            .write_msr(&dev, STIMER0_CONFIG, config.into())
            .unwrap();
        // In 100 ns units.
        processor.write_msr(&dev, STIMER0_COUNT, 100_000).unwrap();

        for ms in (0..first_ms).step_by(10) {
            let injection = scan_at(&mut processor, ms);
            assert_eq!(injection, PendingInterruption::default(), "at {ms} ms");
        }
        assert_eq!(scan_at(&mut processor, first_ms), interrupt(0x50));
        let count = processor.read_msr(&dev, STIMER0_COUNT);
        assert!(matches!(count, Ok(100_000)));
    }
}

// Test: Make the interface with floors that aren't whole 100 ns units, and with the longest
//       `Duration`.
// Expected: A floor rounds up to the next unit, so it's never shorter than asked, and the longest
//       stops just short of 2^63 units, past which a timer's due time would wrap.
#[test]
fn rounds_the_floor_up_to_reference_time_units() {
    let floor = |floor| {
        let hv = PartitionHv1::new(1, Vendor::INTEL, 1_000_000_000, 0, || 0, floor);
        hv.periodic_timer_floor
    };
    assert_eq!(floor(Duration::from_nanos(1)), 1);
    assert_eq!(floor(Duration::from_nanos(150)), 2);
    assert_eq!(floor(Duration::from_millis(50)), 500_000);
    assert_eq!(floor(Duration::MAX), i64::MAX as u64);
}
