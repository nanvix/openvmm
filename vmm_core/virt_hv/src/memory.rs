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
//! A range that the guest may not write is mapped in place when hvdrv can pin it for reading
//! alone: memory that the VMM could make writable itself, such as OpenVMM's RAM, which a memfd
//! backs (hv's `docs/hvdrv.md`). In OpenVMM, such a range is RAM that a region maps read-only, as
//! the legacy chipset's PAM registers do for the BIOS's shadow areas; OpenVMM's ROM is device
//! memory, which this backend refuses. Otherwise hv maps a copy, taken when the range is mapped:
//! for memory that hvdrv won't pin for reading alone (`EFAULT`), such as a file's mapping or a
//! sealed memfd, and for memory that a mapping already holds, since hv maps a root frame into a
//! child only once. A copy is a snapshot, coherent only while nothing writes the source, so the
//! source must stay unchanged while it's mapped. Each copy is logged, with its guest-physical
//! address and size, and why hv didn't map the range itself.

// UNSAFETY: Implementing `PartitionMemoryMap::map_range`, whose caller keeps the memory mapped, and
// copying read-only ranges, which may fault.
#![expect(unsafe_code)]

#[cfg(test)]
mod tests;

use crate::HvPartition;
use crate::HvPartitionInner;
use hvdef::Vtl;
use parking_lot::RwLock;
use parking_lot::RwLockReadGuard;
use parking_lot::RwLockWriteGuard;
use sparse_mmap::SparseMapping;
use std::sync::Arc;

/// The ranges that the partition maps, which the instruction emulator accesses in guest memory,
/// where the others are MMIO. A range that hv maps from a copy keeps the copy while it's mapped.
///
/// A map or unmap call holds the record's lock while it changes hv's mappings too, and the
/// emulator holds a [`MappingsView`] from its check of an address until its guest-memory access
/// there, so it sees each change at one point: before or after both.
#[derive(Default)]
pub(crate) struct Mappings(RwLock<Vec<Mapping>>);

/// The partition's mappings, which no map or unmap call changes while the view is held.
#[must_use = "the mappings can change as soon as the view is dropped"]
pub(crate) struct MappingsView<'a>(RwLockReadGuard<'a, Vec<Mapping>>);

/// A range of `size` bytes mapped at `gpa`.
struct Mapping {
    gpa: u64,
    size: u64,
    /// Whether the guest may write the range.
    writable: bool,
    /// The copy that hv maps if the guest may not write the range and hv doesn't map it in place,
    /// which the record holds until the range is unmapped.
    _copy: Option<SparseMapping>,
}

impl Mappings {
    /// The mappings, as they stay until the view is dropped: the partition's map and unmap calls
    /// wait for it. So its holder mustn't wait for anything that may map or unmap memory, such as
    /// a device.
    pub(crate) fn view(&self) -> MappingsView<'_> {
        MappingsView(self.0.read())
    }
}

impl MappingsView<'_> {
    /// Whether the guest may write `gpa`, if the partition maps it.
    pub(crate) fn writable(&self, gpa: u64) -> Option<bool> {
        let mut covering = self.0.iter().filter(|mapping| {
            gpa.checked_sub(mapping.gpa)
                .is_some_and(|offset| offset < mapping.size)
        });
        covering.next().map(|mapping| mapping.writable)
    }
}

/// Records the range of `size` bytes mapped at `gpa`, for the guest to write if `writable`, from
/// `copy` if hv maps one, in the record, through its write lock, which the caller has held since
/// before it changed hv's mappings.
fn add(
    mappings: &mut RwLockWriteGuard<'_, Vec<Mapping>>,
    gpa: u64,
    size: usize,
    writable: bool,
    copy: Option<SparseMapping>,
) {
    let size = size as u64;
    // hvdrv refuses a mapping that overlaps another (`EEXIST`), and an unmap that would split one
    // (`EINVAL`), so the recorded ranges stay disjoint, as hvdrv's are.
    debug_assert!(
        mappings.iter().all(|mapping| {
            gpa.saturating_add(size) <= mapping.gpa
                || mapping.gpa.saturating_add(mapping.size) <= gpa
        }),
        "overlapping mappings"
    );
    mappings.push(Mapping {
        gpa,
        size,
        writable,
        _copy: copy,
    });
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
    /// Maps the range in place, or a copy of it if the guest may not write it and hv doesn't map
    /// it in place.
    ///
    /// # Safety
    /// The trait's contract, which matches libhv's `map_gpa_range`: the VMM's memory stays
    /// reserved, is neither unmapped nor remapped (this partition doesn't support device memory),
    /// and no Rust reference covers it, until the range is unmapped or the partition goes. A
    /// read-only range's source must also stay unchanged while it's mapped, since hv may map a
    /// copy.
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
        let mut mappings = self.mappings.0.write();
        // SAFETY: The caller keeps the memory reserved, mapped as it is, and unreferenced until it
        // unmaps the range or drops the partition.
        let error = match unsafe { self.partition.map_gpa_range(data, size, addr, flags) } {
            Ok(()) => {
                add(&mut mappings, addr, size, writable, None);
                return Ok(());
            }
            Err(error) if writable => return Err(error.into()),
            Err(error) => error,
        };
        // A failed map leaves nothing mapped, so hv maps a copy instead, whatever the failure: one
        // that isn't about the memory, such as an overlap, fails the copy's map too, which reports
        // it.
        drop(mappings);
        tracing::info!(
            gpa = addr,
            size,
            error = &error as &dyn std::error::Error,
            "mapping a read-only range from a copy"
        );
        let copy = SparseMapping::new(size)?;
        copy.alloc(0, size)?;
        trycopy::initialize_try_copy();
        // SAFETY: The caller reserves the source range, and the copy is a new mapping that
        // nothing references.
        unsafe { trycopy::try_copy(data.cast_const(), copy.as_ptr().cast::<u8>(), size)? };
        let mut mappings = self.mappings.0.write();
        // SAFETY: The copy stays mapped, unchanged, and unreferenced until `unmap_range` unmaps
        // the range and drops it, or until the partition goes, before the copies.
        unsafe { (self.partition).map_gpa_range(copy.as_ptr().cast(), size, addr, flags)? };
        add(&mut mappings, addr, size, false, Some(copy));
        Ok(())
    }

    fn unmap_range(&self, addr: u64, size: u64) -> anyhow::Result<()> {
        let mut mappings = self.mappings.0.write();
        self.partition.unmap_gpa_range(addr, size)?;
        // hvdrv unmaps only whole mappings, and fails the call before it unmaps anything if one
        // sticks out of the range, so each mapping is either in the range, and unmapped, or
        // outside it.
        let end = addr.saturating_add(size);
        mappings.retain(|Mapping { gpa, size, .. }| *gpa < addr || gpa.saturating_add(*size) > end);
        Ok(())
    }
}
