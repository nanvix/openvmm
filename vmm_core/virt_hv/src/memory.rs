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
use parking_lot::RwLock;
use sparse_mmap::SparseMapping;
use std::sync::Arc;

/// The ranges that the partition maps, which the instruction emulator accesses in guest memory,
/// where the others are MMIO. Each range that the guest may not write keeps the copy that hv maps
/// for it while it's mapped: hvdrv pins memory for writing, which a read-only mapping in the VMM
/// refuses, as OpenVMM's mappings of ROM are; so hv maps a copy, read only for the guest.
#[derive(Default)]
pub(crate) struct Mappings(RwLock<Vec<Mapping>>);

/// A range of `size` bytes mapped at `gpa`.
struct Mapping {
    gpa: u64,
    size: u64,
    /// The copy that hv maps if the guest may not write the range.
    copy: Option<SparseMapping>,
}

impl Mappings {
    /// Whether the guest may write `gpa`, if the partition maps it.
    pub(crate) fn writable(&self, gpa: u64) -> Option<bool> {
        let mappings = self.0.read();
        let mut covering = mappings.iter().filter(|mapping| {
            gpa.checked_sub(mapping.gpa)
                .is_some_and(|offset| offset < mapping.size)
        });
        covering.next().map(|mapping| mapping.copy.is_none())
    }

    /// Records the range of `size` bytes mapped at `gpa`, from `copy` if the guest may not write it.
    fn add(&self, gpa: u64, size: usize, copy: Option<SparseMapping>) {
        let size = size as u64;
        let mut mappings = self.0.write();
        // hvdrv refuses a mapping that overlaps another (`EEXIST`), and an unmap that would split
        // one (`EINVAL`), so the recorded ranges stay disjoint, as hvdrv's are.
        debug_assert!(
            mappings.iter().all(|mapping| {
                gpa.saturating_add(size) <= mapping.gpa
                    || mapping.gpa.saturating_add(mapping.size) <= gpa
            }),
            "overlapping mappings"
        );
        mappings.push(Mapping { gpa, size, copy });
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
            self.mappings.add(addr, size, None);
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
        self.mappings.add(addr, size, Some(copy));
        tracing::info!(gpa = addr, size, "mapped a read-only range from a copy");
        Ok(())
    }

    fn unmap_range(&self, addr: u64, size: u64) -> anyhow::Result<()> {
        self.partition.unmap_gpa_range(addr, size)?;
        // hvdrv unmaps only whole mappings, and fails the call before it unmaps anything if one
        // sticks out of the range, so each mapping is either in the range, and unmapped, or
        // outside it.
        let end = addr.saturating_add(size);
        (self.mappings.0.write())
            .retain(|Mapping { gpa, size, .. }| *gpa < addr || gpa.saturating_add(*size) > end);
        Ok(())
    }
}
