// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use crate::tests::build;
use crate::tests::fake_hv;
use guestmem::GuestMemory;
use hvdef::Vtl;
use libhv::hv_abi::memory::Access;
use pal_async::DefaultDriver;
use pal_async::async_test;
use virt::PartitionMemoryMapper;
use vm_topology::processor::TopologyBuilder;

// Test: Map two pages of the VMM's memory into a partition, the first read-only and the second
//       writable and executable, then unmap the first.
// Expected: hv maps each page at its guest-physical address, with the guest's rights, and after
//       the unmap holds only the second.
#[async_test]
async fn maps_and_unmaps_guest_memory(driver: DefaultDriver) {
    // The memory outlives the partition, and so its mappings.
    let memory = GuestMemory::allocate(2 << 12);
    let (base, _) = memory.full_mapping().unwrap();
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (partition, _vps) = build(&driver, &fake, &topology, &[]).await.unwrap();
    let mapper = partition.memory_mapper(Vtl::Vtl0);

    // SAFETY: The memory stays allocated, and unused by the test, while the pages are mapped.
    unsafe {
        mapper
            .map_range(base, 0x1000, 0x10_0000, false, false)
            .unwrap();
        let second = base.wrapping_add(0x1000);
        mapper
            .map_range(second, 0x1000, 0x20_0000, true, true)
            .unwrap();
    }
    let id = fake.partitions()[0];
    let rights = |gpa| {
        let mappings = fake.mappings(id);
        mappings.iter().find(|m| m.gpa == gpa).map(|m| m.access)
    };
    let all = Access::READ.0 | Access::WRITE.0 | Access::EXECUTE.0;
    assert_eq!(rights(0x10_0000), Some(Access::READ.0 as u32));
    assert_eq!(rights(0x20_0000), Some(all as u32));
    mapper.unmap_range(0x10_0000, 0x1000).unwrap();

    let [mapping] = fake.mappings(id)[..] else {
        panic!("one mapping expected");
    };
    let second = base as u64 + 0x1000;
    assert_eq!(
        (mapping.gpa, mapping.size, mapping.user_address),
        (0x20_0000, 0x1000, second)
    );
}
