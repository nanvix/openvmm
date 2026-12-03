// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use crate::Error;
use crate::Hv;
use crate::HvPartition;
use crate::HvProcessorBinder;
use guestmem::GuestMemory;
use libhv::hv_abi::policy::CpuidEntry;
use libhv_fake::FakeHv;
use pal_async::DefaultDriver;
use pal_async::async_test;
use virt::CpuidLeaf;
use virt::Hypervisor;
use virt::PartitionConfig;
use virt::ProtoPartition;
use virt::ProtoPartitionConfig;
use virt::ProtoPartitionIsolation;
use vm_topology::memory::MemoryLayout;
use vm_topology::processor::ProcessorTopology;
use vm_topology::processor::TopologyBuilder;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeKeeper;

/// A fake hv for an Intel CPU with x2APIC, XSAVE with AVX, and 39-bit physical addresses.
fn fake_hv() -> FakeHv {
    let fake = FakeHv::new();
    let [genu, inei, ntel] = [*b"Genu", *b"ineI", *b"ntel"].map(u32::from_le_bytes);
    let features = 1 << 21 | 1 << 26 | 1 << 28;
    fake.set_supported_cpuid(0, 0, [0xd, genu, ntel, inei]);
    fake.set_supported_cpuid(1, 0, [0x906a3, 0, features, 0]);
    fake.set_supported_cpuid(0xd, 0, [0b111, 0x340, 0x340, 0]);
    fake.set_supported_cpuid(0xd, 2, [0x100, 0x240, 0, 0]);
    fake.set_supported_cpuid(0x8000_0000, 0, [0x8000_0008, 0, 0, 0]);
    fake.set_supported_cpuid(0x8000_0008, 0, [0x3027, 0, 0, 0]);
    fake
}

/// Builds a partition with `topology` and the VMM's CPUID `leaves` on `fake`.
async fn build(
    driver: &DefaultDriver,
    fake: &FakeHv,
    topology: &ProcessorTopology,
    leaves: &[CpuidLeaf],
) -> Result<(HvPartition, Vec<HvProcessorBinder>), Error> {
    let keeper = VmTimeKeeper::new(driver, VmTime::from_100ns(0));
    let vmtime = keeper.builder().build(driver).await.unwrap();
    let mut hv = Hv::from_libhv(libhv::Hv::with_device(fake.clone()));
    let proto = hv.new_partition(ProtoPartitionConfig {
        processor_topology: topology,
        hv_config: None,
        vmtime: &vmtime,
        isolation: ProtoPartitionIsolation::None,
        nested_virt: false,
    })?;
    assert_eq!(proto.max_physical_address_size(), 39);
    proto.build(PartitionConfig {
        mem_layout: &MemoryLayout::new(1 << 20, &[], &[], &[], None).unwrap(),
        guest_memory: &GuestMemory::allocate(1 << 20),
        cpuid: leaves,
        vtl0_alias_map: None,
        fault_resolver: None,
    })
}

/// The entry of `entries` for `leaf` and `subleaf`.
fn entry(entries: &[CpuidEntry], leaf: u32, subleaf: u32) -> CpuidEntry {
    *entries
        .iter()
        .find(|entry| entry.leaf == leaf && entry.subleaf == subleaf)
        .unwrap_or_else(|| panic!("no entry for {leaf:#x}/{subleaf:#x}"))
}

// Test: Build a two-VP partition whose VMM leaves set the hypervisor bit and add a hypervisor
//       leaf, then drop it.
// Expected: hv gets a finalized partition with both VPs. Each VP's CPUID table, which the fake
//       checks against what hv supports, holds what hv supports with the VMM's leaves and the
//       topology over it, and the VP's APIC ID in leaves 01h and 0Bh. The entries of leaves 07h,
//       0Bh, and 0Dh name their subleaf, and leaf 0Dh has one for AVX, the component that hv
//       reports. Dropping the partition and its VPs deletes it.
#[async_test]
async fn builds_a_partition_with_each_vps_cpuid(driver: DefaultDriver) {
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(2).unwrap();
    let hypervisor = 1 << 31;
    let leaves = [
        CpuidLeaf::new(1, [0, 0, hypervisor, 0]).masked([0, 0, hypervisor, 0]),
        CpuidLeaf::new(0x4000_0080, [1, 2, 3, 4]),
    ];
    let (partition, vps) = build(&driver, &fake, &topology, &leaves).await.unwrap();

    let [id] = fake.partitions()[..] else {
        panic!("one partition expected");
    };
    assert!(fake.is_finalized(id));
    assert_eq!(fake.vps(id), [0, 1]);
    for vp in [0, 1] {
        let entries = fake.cpuid(id, vp);
        let features = entry(&entries, 1, 0).result;
        assert_eq!(features.ebx >> 24, vp);
        assert_eq!(features.ecx, hypervisor | 1 << 21 | 1 << 26 | 1 << 28);
        assert_eq!(entry(&entries, 0xb, 0).result.edx, vp);
        assert_eq!(entry(&entries, 0xd, 2).result.eax, 0x100);
        let significant = CpuidEntry::SUBLEAF_SIGNIFICANT;
        assert!(
            [(7, 0), (0xb, 0), (0xd, 2)].iter().all(|&(leaf, subleaf)| {
                entry(&entries, leaf, subleaf).flags & significant != 0
            })
        );
        assert_eq!(entry(&entries, 0x4000_0080, 0).result.ebx, 2);
    }
    let caps = virt::Partition::caps(&partition);
    assert!(caps.x2apic && caps.vendor.is_intel_compatible());
    drop((partition, vps));
    assert!(fake.partitions().is_empty());
}

// Test: Ask for more VPs than hv allows a partition.
// Expected: the partition fails before hv creates it.
#[async_test]
async fn refuses_more_vps_than_hv_allows(driver: DefaultDriver) {
    let fake = fake_hv();
    fake.set_info(libhv::uapi::Info {
        max_vps: 1,
        gpa_width: 48,
        ..Default::default()
    });
    let topology = TopologyBuilder::new_x86().build(2).unwrap();
    let result = build(&driver, &fake, &topology, &[]).await;

    assert!(matches!(result, Err(Error::TooManyVps(2, 1))));
    assert!(fake.partitions().is_empty());
}
