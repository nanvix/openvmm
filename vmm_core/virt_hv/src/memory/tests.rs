// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use crate::tests::build;
use crate::tests::fake_hv;
use guestmem::GuestMemory;
use hvdef::Vtl;
use libhv::hv_abi::memory::Access;
use pal_async::DefaultDriver;
use pal_async::async_test;
use sparse_mmap::SparseMapping;
use virt::PartitionMemoryMapper;
use vm_topology::processor::TopologyBuilder;

// Test: Map two writable pages of the VMM's memory into a partition, the first executable and the
//       second not, then unmap the first.
// Expected: hv maps each page itself at its guest-physical address, with the guest's rights, and
//       after the unmap holds only the second.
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
            .map_range(base, 0x1000, 0x10_0000, true, true)
            .unwrap();
        let second = base.wrapping_add(0x1000);
        mapper
            .map_range(second, 0x1000, 0x20_0000, true, false)
            .unwrap();
    }
    let id = fake.partitions()[0];
    let rights = |gpa| {
        let mappings = fake.mappings(id);
        mappings
            .iter()
            .find(|m| m.gpa == gpa)
            .map(|m| u64::from(m.access))
    };
    let read_write = Access::READ.0 | Access::WRITE.0;
    assert_eq!(rights(0x10_0000), Some(read_write | Access::EXECUTE.0));
    assert_eq!(rights(0x20_0000), Some(read_write));
    mapper.unmap_range(0x10_0000, 0x1000).unwrap();

    let [mapping] = fake.mappings(id)[..] else {
        panic!("one mapping expected");
    };
    let second = base as u64 + 0x1000;
    assert_eq!(
        (mapping.gpa, mapping.size, mapping.user_address),
        (0x20_0000, 0x1000, second)
    );
    // The partition's record of its mappings, which the instruction emulator reads, agrees.
    let mappings = &partition.inner.mappings;
    assert_eq!(mappings.writable(0x10_0000), None);
    assert_eq!(mappings.writable(0x20_0fff), Some(true));
}

// Test: Map a page that the VMM maps read only, from a memfd, as OpenVMM maps ROM, for the guest
//       to read and execute, then unmap it.
// Expected: hv maps a copy of the page, which hvdrv can pin for writing, with the page's content
//       and the guest's rights, read and execute; the unmap drops the copy.
#[async_test]
async fn maps_read_only_memory_from_a_copy(driver: DefaultDriver) {
    let file = sparse_mmap::alloc_shared_memory(0x1000, "rom").unwrap();
    let writer = SparseMapping::new(0x1000).unwrap();
    writer.map_file(0, 0x1000, &file, 0, true).unwrap();
    writer.write_at(0, b"rom!").unwrap();
    let rom = SparseMapping::new(0x1000).unwrap();
    rom.map_file(0, 0x1000, &file, 0, false).unwrap();
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (partition, _vps) = build(&driver, &fake, &topology, &[]).await.unwrap();
    let mapper = partition.memory_mapper(Vtl::Vtl0);

    // SAFETY: The ROM mapping stays mapped, and unused by the test, while the page is mapped.
    unsafe {
        let rom = rom.as_ptr().cast();
        mapper
            .map_range(rom, 0x1000, 0xf_0000, false, true)
            .unwrap();
    }
    let id = fake.partitions()[0];
    let [mapping] = fake.mappings(id)[..] else {
        panic!("one mapping expected");
    };
    assert_ne!(mapping.user_address, rom.as_ptr() as u64);
    let read_execute = Access::READ.0 | Access::EXECUTE.0;
    assert_eq!(u64::from(mapping.access), read_execute);
    // SAFETY: The copy stays mapped, and unchanged, until the unmap below.
    let copy = unsafe { std::slice::from_raw_parts(mapping.user_address as *const u8, 4) };
    assert_eq!(copy, b"rom!");
    assert_eq!(partition.inner.mappings.writable(0xf_0000), Some(false));
    mapper.unmap_range(0xf_0000, 0x1000).unwrap();

    assert!(fake.mappings(id).is_empty());
    assert!(partition.inner.mappings.0.read().is_empty());
}
