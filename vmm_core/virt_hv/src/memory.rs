// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! A child's memory: ranges of the VMM's memory, which hvdrv pins and hv maps at guest-physical
//! addresses (hv's `docs/hvdrv.md`). hvdrv takes anonymous, memfd, or hugetlbfs memory, and maps
//! each 2 MiB of a range that's 2 MiB aligned in both address spaces, and backed by a huge page,
//! as a large page.

// UNSAFETY: Implementing `PartitionMemoryMap::map_range`, whose caller keeps the memory mapped.
#![expect(unsafe_code)]

#[cfg(test)]
mod tests;

use crate::HvPartition;
use crate::HvPartitionInner;
use hvdef::Vtl;
use std::sync::Arc;

impl virt::PartitionMemoryMapper for HvPartition {
    fn memory_mapper(&self, vtl: Vtl) -> Arc<dyn virt::PartitionMemoryMap> {
        assert_eq!(vtl, Vtl::Vtl0);
        self.inner.clone()
    }
}

impl virt::PartitionMemoryMap for HvPartitionInner {
    unsafe fn map_range(
        &self,
        data: *mut u8,
        size: usize,
        addr: u64,
        writable: bool,
        exec: bool,
    ) -> anyhow::Result<()> {
        let flags = libhv::MapFlags {
            writable,
            executable: exec,
        };
        // SAFETY: The caller keeps the memory mapped, and doesn't reuse it, until it unmaps the
        // range or drops the partition.
        unsafe { self.partition.map_gpa_range(data, size, addr, flags)? };
        Ok(())
    }

    fn unmap_range(&self, addr: u64, size: u64) -> anyhow::Result<()> {
        Ok(self.partition.unmap_gpa_range(addr, size)?)
    }
}
