// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use crate::tests::build;
use crate::tests::fake_hv;
use guestmem::GuestMemory;
use hvdef::Vtl;
use libhv::hv_abi::hypercall::Status;
use libhv::hv_abi::memory::Access;
use pal_async::DefaultDriver;
use pal_async::async_test;
use pal_async::timer::PolledTimer;
use sparse_mmap::SparseMapping;
use std::io;
use std::sync::mpsc;
use std::sync::mpsc::TryRecvError;
use std::time::Duration;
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
    let mappings = partition.inner.mappings.view();
    assert_eq!(mappings.writable(0x10_0000), None);
    assert_eq!(mappings.writable(0x20_0fff), Some(true));
}

// Test: Map a page, take a view of the partition's mappings, as the instruction emulator does for
//       a guest-memory access, and unmap the page from another thread; drop the view a while
//       later.
// Expected: the unmap waits for the view, which still sees the page mapped, and so does hv: the
//       unmap changes hv's mappings and the record together, after the view. Then neither holds
//       the page.
#[async_test]
async fn unmaps_only_after_the_views_of_the_mappings(driver: DefaultDriver) {
    let memory = GuestMemory::allocate(0x1000);
    let (base, _) = memory.full_mapping().unwrap();
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (partition, _vps) = build(&driver, &fake, &topology, &[]).await.unwrap();
    let mapper = partition.memory_mapper(Vtl::Vtl0);
    // SAFETY: The memory stays allocated, and unused by the test, while the page is mapped.
    unsafe {
        mapper
            .map_range(base, 0x1000, 0x10_0000, true, true)
            .unwrap();
    }
    let id = fake.partitions()[0];

    let view = partition.inner.mappings.view();
    let (started_tx, started) = mpsc::channel();
    let (unmapped_tx, unmapped) = mpsc::channel();
    let unmapper = std::thread::spawn(move || {
        started_tx.send(()).unwrap();
        let result = mapper.unmap_range(0x10_0000, 0x1000);
        unmapped_tx
            .send(result.map_err(|error| format!("{error:#}")))
            .unwrap();
    });
    started.recv().unwrap();
    PolledTimer::new(&driver)
        .sleep(Duration::from_millis(100))
        .await;
    assert_eq!(unmapped.try_recv(), Err(TryRecvError::Empty));
    assert_eq!(view.writable(0x10_0000), Some(true));
    assert_eq!(fake.mappings(id).len(), 1);
    drop(view);
    let result = unmapped.recv_timeout(Duration::from_secs(10));
    result
        .expect("the unmap still blocks without the view")
        .unwrap();
    unmapper.join().unwrap();
    assert!(fake.mappings(id).is_empty());
    assert_eq!(partition.inner.mappings.view().writable(0x10_0000), None);
}

// Test: Map a page that the VMM maps read only, from a memfd, for the guest to read and execute,
//       as OpenVMM maps RAM that the legacy chipset's PAM registers write-protect, then unmap it.
// Expected: hv maps the page itself, which hvdrv pins for reading alone, with the guest's rights,
//       read and execute, and the record says that the guest may not write it; the unmap drops
//       the mapping.
#[async_test]
async fn maps_read_only_memory_in_place(driver: DefaultDriver) {
    let page = ReadOnlyPage::new();
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (partition, _vps) = build(&driver, &fake, &topology, &[]).await.unwrap();
    let mapper = partition.memory_mapper(Vtl::Vtl0);

    // SAFETY: The page stays mapped, and unused by the test, while the partition maps it.
    unsafe { mapper.map_range(page.ptr(), 0x1000, 0xf_0000, false, true) }.unwrap();
    let id = fake.partitions()[0];
    let [mapping] = fake.mappings(id)[..] else {
        panic!("one mapping expected");
    };
    assert_eq!(mapping.user_address, page.ptr() as u64);
    assert_eq!(u64::from(mapping.access), READ_EXECUTE);
    let writable = partition.inner.mappings.view().writable(0xf_0000);
    assert_eq!(writable, Some(false));
    mapper.unmap_range(0xf_0000, 0x1000).unwrap();

    assert!(fake.mappings(id).is_empty());
    assert!(partition.inner.mappings.0.read().is_empty());
}

// Test: Map the same read-only page at two guest addresses, as memory that the guest sees twice,
//       then unmap both.
// Expected: hv maps the page itself at the first address. It maps a root frame into a child only
//       once, so the second address gets a copy, with the page's content and the same rights,
//       which the guest may not write either. The unmaps drop both mappings.
#[async_test]
async fn maps_a_copy_of_read_only_memory_that_another_mapping_holds(driver: DefaultDriver) {
    let page = ReadOnlyPage::new();
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (partition, _vps) = build(&driver, &fake, &topology, &[]).await.unwrap();
    let mapper = partition.memory_mapper(Vtl::Vtl0);

    // SAFETY: The page stays mapped, and unused by the test, while the partition maps it.
    unsafe {
        mapper
            .map_range(page.ptr(), 0x1000, 0xf_0000, false, true)
            .unwrap();
        mapper
            .map_range(page.ptr(), 0x1000, 0xffff_f000, false, true)
            .unwrap();
    }
    let id = fake.partitions()[0];
    let [first, second] = fake.mappings(id)[..] else {
        panic!("two mappings expected");
    };
    assert_eq!(
        (first.gpa, first.user_address),
        (0xf_0000, page.ptr() as u64)
    );
    assert_eq!(second.gpa, 0xffff_f000);
    assert_ne!(second.user_address, page.ptr() as u64);
    assert_eq!(u64::from(second.access), READ_EXECUTE);
    // SAFETY: The copy stays mapped, and unchanged, until the unmap below.
    let copy = unsafe { std::slice::from_raw_parts(second.user_address as *const u8, 4) };
    assert_eq!(copy, b"page");
    let mappings = partition.inner.mappings.view();
    assert_eq!(mappings.writable(0xf_0000), Some(false));
    assert_eq!(mappings.writable(0xffff_f000), Some(false));
    drop(mappings);
    mapper.unmap_range(0xf_0000, 0x1000).unwrap();
    mapper.unmap_range(0xffff_f000, 0x1000).unwrap();

    assert!(fake.mappings(id).is_empty());
    assert!(partition.inner.mappings.0.read().is_empty());
}

// Test: Make hvdrv fail the next request, as it fails a read-only mapping of memory that it won't
//       pin for reading alone (a file's mapping, or a sealed memfd), and map a read-only page; then
//       do the same with a writable page.
// Expected: hv maps a copy of the read-only page, with its content. The writable page's map fails,
//       and leaves nothing mapped.
#[async_test]
async fn maps_a_copy_of_read_only_memory_that_hvdrv_refuses(driver: DefaultDriver) {
    let page = ReadOnlyPage::new();
    let memory = GuestMemory::allocate(0x1000);
    let (base, _) = memory.full_mapping().unwrap();
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (partition, _vps) = build(&driver, &fake, &topology, &[]).await.unwrap();
    let mapper = partition.memory_mapper(Vtl::Vtl0);

    // hvdrv refuses such memory itself, with `EFAULT`, so no hypercall's status comes with the
    // error. The fake fails with an `io::ErrorKind`, and `EFAULT` has none, so another kind stands
    // in for it: the backend maps a copy whatever the failure.
    fake.fail_next(io::ErrorKind::PermissionDenied, Status::SUCCESS);
    // SAFETY: The page stays mapped, and unused by the test, while the partition maps it.
    unsafe { mapper.map_range(page.ptr(), 0x1000, 0xf_0000, false, true) }.unwrap();
    let id = fake.partitions()[0];
    let [mapping] = fake.mappings(id)[..] else {
        panic!("one mapping expected");
    };
    assert_ne!(mapping.user_address, page.ptr() as u64);
    // SAFETY: The copy stays mapped, and unchanged, while the test runs.
    let copy = unsafe { std::slice::from_raw_parts(mapping.user_address as *const u8, 4) };
    assert_eq!(copy, b"page");

    fake.fail_next(io::ErrorKind::PermissionDenied, Status::SUCCESS);
    // SAFETY: The memory stays allocated, and unused by the test, while the page is mapped.
    let result = unsafe { mapper.map_range(base, 0x1000, 0x10_0000, true, true) };
    assert!(result.is_err());
    assert_eq!(fake.mappings(id).len(), 1);
    assert_eq!(partition.inner.mappings.view().writable(0x10_0000), None);
}

/// The guest's rights to read and execute.
const READ_EXECUTE: u64 = Access::READ.0 | Access::EXECUTE.0;

/// A read-only page: a memfd that holds "page", which the VMM maps read only, though it could map it
/// writable, so that hvdrv pins it for reading alone.
struct ReadOnlyPage(SparseMapping);

impl ReadOnlyPage {
    fn new() -> Self {
        let file = sparse_mmap::alloc_shared_memory(0x1000, "page").unwrap();
        let writer = SparseMapping::new(0x1000).unwrap();
        writer.map_file(0, 0x1000, &file, 0, true).unwrap();
        writer.write_at(0, b"page").unwrap();
        let page = SparseMapping::new(0x1000).unwrap();
        page.map_file(0, 0x1000, &file, 0, false).unwrap();
        Self(page)
    }

    /// The VMM's read-only mapping of the page.
    fn ptr(&self) -> *mut u8 {
        self.0.as_ptr().cast()
    }
}
