// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! A child's memory: ranges of the VMM's memory, which hvdrv pins and hv maps at guest-physical
//! addresses (hv's `docs/hvdrv.md`). hvdrv takes anonymous, memfd, or hugetlbfs memory, and maps
//! each 2 MiB of a range that's 2 MiB aligned in both address spaces, and backed by a huge page,
//! as a large page.
//!
//! hvdrv pins the pages behind a range when it maps it, and doesn't follow later changes to the
//! VMM's mapping. So the VMM must unmap the range from the partition before it unmaps, remaps, or
//! replaces any part of its own mapping. OpenVMM's memory manager does so for RAM: it unmaps a
//! RAM region from the partitions before its own mappings, and doesn't change those mappings
//! while the region is mapped. Device regions, whose mappings change while they're mapped, are
//! refused.
//!
//! A range that the guest may not write is a snapshot: hv maps a copy, taken when the range is
//! mapped. That's coherent only while nothing writes the source, as for ROM, so the source must
//! stay unchanged while it's mapped. Each copy is logged, with its guest-physical address and
//! size.

// UNSAFETY: Implementing `PartitionMemoryMap::map_range`, whose caller keeps the memory mapped, and
// copying read-only ranges, which may fault.
#![expect(unsafe_code)]

#[cfg(test)]
mod tests;

use crate::HvPartition;
use crate::HvPartitionInner;
use hvdef::Vtl;
use parking_lot::Mutex;
use sparse_mmap::SparseMapping;
use std::sync::Arc;

/// Writable copies of the ranges that the guest only reads, which live while the ranges are
/// mapped. hvdrv pins memory for writing, which a read-only mapping in the VMM refuses, as
/// OpenVMM's mappings of ROM are; so hv maps a copy, read only for the guest.
#[derive(Default)]
pub(crate) struct ReadOnlyCopies(Mutex<Vec<ReadOnlyCopy>>);

/// A copy of a read-only range, mapped at `gpa`.
struct ReadOnlyCopy {
    gpa: u64,
    copy: SparseMapping,
}

impl ReadOnlyCopies {
    /// Whether a read-only range covers `gpa`.
    pub(crate) fn contains(&self, gpa: u64) -> bool {
        let copies = self.0.lock();
        copies.iter().any(|ReadOnlyCopy { gpa: start, copy }| {
            gpa.checked_sub(*start)
                .is_some_and(|offset| offset < copy.len() as u64)
        })
    }
}

impl virt::PartitionMemoryMapper for HvPartition {
    // Device regions change their mappings while they're mapped, which pinned memory doesn't
    // follow.
    fn supports_device_memory(&self) -> bool {
        false
    }

    fn memory_mapper(&self, vtl: Vtl) -> Arc<dyn virt::PartitionMemoryMap> {
        assert_eq!(vtl, Vtl::Vtl0);
        self.inner.clone()
    }
}

impl virt::PartitionMemoryMap for HvPartitionInner {
    /// Maps the range, or a copy of it if the guest may not write it.
    ///
    /// # Safety
    /// The trait's contract, which matches libhv's `map_gpa_range`: the VMM's memory stays
    /// reserved, is neither unmapped nor remapped (this partition doesn't support device memory),
    /// and no Rust reference covers it, until the range is unmapped or the partition goes. A
    /// read-only range's source must also stay unchanged while it's mapped, since hv maps a copy.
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
        if writable {
            // SAFETY: The caller keeps the memory reserved, mapped as it is, and unreferenced
            // until it unmaps the range or drops the partition.
            unsafe { self.partition.map_gpa_range(data, size, addr, flags)? };
            return Ok(());
        }
        let copy = SparseMapping::new(size)?;
        copy.alloc(0, size)?;
        trycopy::initialize_try_copy();
        // SAFETY: The caller reserves the source range, and the copy is a new mapping that
        // nothing references.
        unsafe { trycopy::try_copy(data.cast_const(), copy.as_ptr().cast::<u8>(), size)? };
        // SAFETY: The copy stays mapped, unchanged, and unreferenced until `unmap_range` unmaps
        // the range and drops it, or until the partition goes, before the copies.
        unsafe { (self.partition).map_gpa_range(copy.as_ptr().cast(), size, addr, flags)? };
        (self.read_only.0.lock()).push(ReadOnlyCopy { gpa: addr, copy });
        tracing::info!(gpa = addr, size, "mapped a read-only range from a copy");
        Ok(())
    }

    fn unmap_range(&self, addr: u64, size: u64) -> anyhow::Result<()> {
        self.partition.unmap_gpa_range(addr, size)?;
        // hvdrv unmaps only whole mappings, so a copy is either in the range, and unmapped, or
        // outside it. A copy that isn't wholly in it stays, rather than go while hv maps it.
        let end = addr.saturating_add(size);
        (self.read_only.0.lock()).retain(|ReadOnlyCopy { gpa, copy }| {
            *gpa < addr || gpa.saturating_add(copy.len() as u64) > end
        });
        Ok(())
    }
}
