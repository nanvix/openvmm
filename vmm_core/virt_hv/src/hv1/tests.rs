// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use crate::HvPartition;
use crate::HvProcessorBinder;
use crate::msr::MsrFault;
use crate::tests::Pic;
use crate::tests::build_with;
use crate::tests::fake_hv;
use hvdef::HvFeatures;
use libhv_fake::FakeHv;
use pal_async::DefaultDriver;
use pal_async::async_test;
use virt::BindProcessor;
use virt::HvConfig;
use virt::x86::MsrError;
use vm_topology::processor::TopologyBuilder;

const GUEST_OS_ID: u32 = 0x4000_0000;
const HYPERCALL: u32 = 0x4000_0001;
const VP_INDEX: u32 = 0x4000_0002;
const TIME_REF_COUNT: u32 = 0x4000_0020;
const TSC_FREQUENCY: u32 = 0x4000_0022;
const APIC_FREQUENCY: u32 = 0x4000_0023;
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
//       counter, the frequency MSRs, which the features say are there, and the invariant-TSC
//       control, but not the synthetic interrupt controller. The second's VP has none of the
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
    assert!(privileges.access_tsc_invariant_controls());
    assert!(!privileges.access_synic_msrs());

    let (fake, id, _partition, _binder) = one_vp(&driver, false).await;
    assert_eq!(leaf(&fake, id, 0x4000_0000), None);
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
