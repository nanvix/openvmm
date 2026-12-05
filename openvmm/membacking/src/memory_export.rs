// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Capture-only export of a quiesced private mapping of an immutable RAM file.

// UNSAFETY: Descriptor-based Linux filesystem syscalls with bounded offsets
// and initialized outputs; no syscall retains pointers after returning.
#![expect(unsafe_code)]

use anyhow::Context;
use guestmem::GuestMemory;
use memory_range::MemoryRange;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::fs::MetadataExt;
use std::path::Path;

const PAGE_SIZE: u64 = 4096;
const COPY_SIZE: usize = 4 * 1024 * 1024;
const PAGEMAP_ENTRIES: usize = 8192;
const PRESENT: u64 = 1 << 63;
const SWAPPED: u64 = 1 << 62;
const FILE_PAGE: u64 = 1 << 61;
const GUARD: u64 = 1 << 58;

// As with snapshot artifact generations, link/mode/owner changes do not
// change the content generation: ctime must not invalidate a private base.
#[derive(Debug, PartialEq, Eq)]
struct FileGeneration {
    device: u64,
    inode: u64,
    length: u64,
    modified: (i64, i64),
}

impl FileGeneration {
    fn read(file: &File) -> anyhow::Result<Self> {
        let metadata = file.metadata().context("failed to inspect RAM base file")?;
        anyhow::ensure!(metadata.is_file(), "RAM base is not a regular file");
        Ok(Self {
            device: metadata.dev(),
            inode: metadata.ino(),
            length: metadata.len(),
            modified: (metadata.mtime(), metadata.mtime_nsec()),
        })
    }
}

/// A duplicate of the original opened memory.bin and its pre-load generation.
#[derive(Debug)]
pub struct MemoryExportSource {
    file: File,
    generation: FileGeneration,
}

impl MemoryExportSource {
    /// Retains the exact opened base and records its generation before loading.
    pub fn new(file: &File) -> anyhow::Result<Self> {
        Ok(Self {
            file: file
                .try_clone()
                .context("failed to duplicate RAM base file")?,
            generation: FileGeneration::read(file)?,
        })
    }

    fn check_generation(&self) -> anyhow::Result<()> {
        anyhow::ensure!(
            FileGeneration::read(&self.file)? == self.generation,
            "RAM base file changed after restore"
        );
        Ok(())
    }

    /// Exports a complete packed private mapping into an independent file.
    ///
    /// The caller must quiesce all guest-memory writers and mapping changes.
    /// Failure leaves an incomplete destination that must never be published.
    pub fn export(
        &self,
        guest: &GuestMemory,
        file: &File,
        ranges: &[(MemoryRange, u64)],
    ) -> anyhow::Result<MemoryExportStats> {
        let pagemap = File::open("/proc/self/pagemap").context("pagemap is unavailable")?;
        self.export_with_pagemap(guest, file, ranges, &pagemap)
    }

    fn export_with_pagemap(
        &self,
        guest: &GuestMemory,
        file: &File,
        ranges: &[(MemoryRange, u64)],
        pagemap: &File,
    ) -> anyhow::Result<MemoryExportStats> {
        self.check_generation()?;
        let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: A live descriptor and writable output structure; inspect the
        // initialized structure only after the syscall succeeds.
        if unsafe { libc::fstatfs(self.file.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error())
                .context("failed to inspect RAM base filesystem");
        }
        // SAFETY: fstatfs initialized the structure on success.
        let filesystem = unsafe { filesystem.assume_init() };
        // Unlike THP, HugeTLB migration entries need not carry the pagemap
        // present/swapped bits. Ordinary private files do not use that walker.
        anyhow::ensure!(
            filesystem.f_type != libc::HUGETLBFS_MAGIC,
            "worker-local export does not support HugeTLB backing"
        );
        anyhow::ensure!(
            sparse_mmap::SparseMapping::page_size() as u64 == PAGE_SIZE,
            "worker-local export requires 4-KiB host pages"
        );
        let destination = FileGeneration::read(file)?;
        anyhow::ensure!(
            destination.length == self.generation.length
                && (destination.device, destination.inode)
                    != (self.generation.device, self.generation.inode),
            "RAM export destination has the wrong length or aliases the base"
        );
        let (mapping, mapping_length) = guest
            .full_mapping()
            .context("RAM export requires the original full guest mapping")?;
        validate_ranges(ranges, mapping_length as u64, self.generation.length)?;
        let maps =
            std::fs::read_to_string("/proc/self/maps").context("RAM mappings are unavailable")?;
        if let Err(mapping_error) =
            validate_mapping(&maps, mapping.addr() as u64, ranges, &self.generation, None)
        {
            // Some filesystems expose a per-subvolume st_dev while maps uses
            // the mount's superblock device. Inodes can collide across those
            // subvolumes, so the retry must also match the descriptor's path.
            let device = mount_superblock_device(&self.file).map_err(|lookup| {
                MappingIdentityLookupError {
                    mapping: mapping_error,
                    lookup,
                }
            })?;
            let check_path = |low, high| validate_mapping_path(&self.file, low, high);
            validate_mapping(
                &maps,
                mapping.addr() as u64,
                ranges,
                &self.generation,
                Some(MountMappingIdentity {
                    device,
                    check_path: &check_path,
                }),
            )?;
        }

        let mut stats = MemoryExportStats::default();
        let method = match pal::unix::fs::reflink(&self.file, file) {
            Ok(()) => {
                stats.reflink = true;
                "ficlone"
            }
            Err(_) => {
                // A failed clone need not leave its destination untouched.
                file.set_len(0)?;
                file.set_len(self.generation.length)?;
                stats.base_bytes = copy_sparse_base(&self.file, file, self.generation.length)?;
                "seek-data-hole"
            }
        };
        overlay_private_pages(
            guest,
            file,
            ranges,
            (pagemap, mapping.addr() as u64),
            ZeroPolicy::Punch,
            &mut stats,
            &mut || Ok(()),
        )?;
        self.check_generation()?;
        anyhow::ensure!(
            file.metadata()?.len() == self.generation.length,
            "RAM export changed length"
        );
        file.sync_all()
            .context("failed to flush worker-local RAM export")?;
        tracing::info!(
            method,
            logical_bytes = self.generation.length,
            base_bytes = stats.base_bytes,
            dirty_pages = stats.dirty_pages,
            punched_pages = stats.punched_pages,
            "exported restored RAM in worker"
        );
        Ok(stats)
    }
}

/// Exact worker-local private RAM whose owner permits mutation of its file.
///
/// The caller must stop every memory writer before applying an overlay. A failed
/// application is terminal for a running VM, even if a later sync would succeed.
#[derive(Debug)]
pub struct InPlaceMemorySource {
    file: File,
    generation: FileGeneration,
    pagemap: File,
    owned: bool,
}

impl InPlaceMemorySource {
    /// Retains the writer and its pre-load generation, never a controller pagemap.
    pub fn new(file: File) -> anyhow::Result<Self> {
        let generation = FileGeneration::read(&file)?;
        anyhow::ensure!(
            file.metadata()?.nlink() == 1,
            "in-place RAM requires nlink == 1"
        );
        anyhow::ensure!(
            sparse_mmap::SparseMapping::page_size() as u64 == PAGE_SIZE,
            "in-place RAM requires 4-KiB host pages"
        );
        let mut filesystem = std::mem::MaybeUninit::<libc::statfs>::uninit();
        // SAFETY: the live fd and output structure remain valid during fstatfs.
        if unsafe { libc::fstatfs(file.as_raw_fd(), filesystem.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error()).context("failed to inspect in-place RAM");
        }
        // SAFETY: successful fstatfs initialized the structure.
        let filesystem = unsafe { filesystem.assume_init() };
        anyhow::ensure!(
            filesystem.f_type != libc::HUGETLBFS_MAGIC,
            "in-place RAM does not support HugeTLB"
        );
        let pagemap = File::open("/proc/self/pagemap").context("pagemap is unavailable")?;
        pagemap
            .read_exact_at(&mut [0; 8], 0)
            .context("pagemap is unreadable")?;
        Ok(Self {
            file,
            generation,
            pagemap,
            owned: false,
        })
    }

    /// Proves the complete original mapping and the absence of another view.
    pub fn validate_mapping(
        &self,
        guest: &GuestMemory,
        ranges: &[(MemoryRange, u64)],
    ) -> anyhow::Result<()> {
        let current = FileGeneration::read(&self.file)?;
        anyhow::ensure!(
            (current.device, current.inode, current.length)
                == (
                    self.generation.device,
                    self.generation.inode,
                    self.generation.length
                )
                && (self.owned || current == self.generation)
                && self.file.metadata()?.nlink() == 1,
            "in-place RAM generation, identity or link count changed"
        );
        let (mapping, length) = guest
            .full_mapping()
            .context("in-place RAM requires the original full guest mapping")?;
        validate_ranges(ranges, length as u64, self.generation.length)?;
        let maps = std::fs::read_to_string("/proc/self/maps")?;
        let device = mount_superblock_device(&self.file)?;
        let check_path = |low, high| validate_mapping_path(&self.file, low, high);
        validate_mapping(
            &maps,
            mapping.addr() as u64,
            ranges,
            &self.generation,
            Some(MountMappingIdentity {
                device,
                check_path: &check_path,
            }),
        )?;
        let same_path = |low, high| {
            let descriptor = std::fs::read_link(format!("/proc/self/fd/{}", self.file.as_raw_fd()))
                .context("failed to resolve RAM base descriptor path")?;
            let mapping = std::fs::read_link(format!("/proc/self/map_files/{low:x}-{high:x}"))
                .context("failed to resolve RAM mapping path")?;
            Ok(validate_mapping_paths(&descriptor, &mapping).is_ok())
        };
        reject_other_mappings(
            &maps,
            mapping.addr() as u64,
            ranges,
            &self.generation,
            device,
            &same_path,
        )?;
        Ok(())
    }

    /// Applies only pagemap-private pages to the original inode, then fsyncs it.
    ///
    /// `after_batch` is called after mutations and may implement a bounded fault
    /// pause. An error must never cause the source VM to resume.
    pub fn overlay(
        &mut self,
        guest: &GuestMemory,
        ranges: &[(MemoryRange, u64)],
        after_batch: &mut dyn FnMut() -> anyhow::Result<()>,
    ) -> anyhow::Result<MemoryExportStats> {
        self.validate_mapping(guest, ranges)?;
        let (mapping, _) = guest
            .full_mapping()
            .context("missing original RAM mapping")?;
        self.owned = true;
        let mut stats = MemoryExportStats::default();
        overlay_private_pages(
            guest,
            &self.file,
            ranges,
            (&self.pagemap, mapping.addr() as u64),
            ZeroPolicy::Holes,
            &mut stats,
            after_batch,
        )?;
        self.file
            .sync_all()
            .context("failed to sync in-place RAM overlay")?;
        self.validate_mapping(guest, ranges)?;
        Ok(stats)
    }
}

fn reject_other_mappings(
    maps: &str,
    base: u64,
    ranges: &[(MemoryRange, u64)],
    source: &FileGeneration,
    mount_device: (u32, u32),
    same_path: &dyn Fn(u64, u64) -> anyhow::Result<bool>,
) -> anyhow::Result<()> {
    for line in maps.lines() {
        let fields = line.split_whitespace().take(5).collect::<Vec<_>>();
        anyhow::ensure!(fields.len() == 5, "invalid mapping record");
        if fields[4].parse::<u64>()? != source.inode {
            continue;
        }
        let (major, minor) = fields[3]
            .split_once(':')
            .context("invalid mapping device")?;
        let device = (
            u32::from_str_radix(major, 16)?,
            u32::from_str_radix(minor, 16)?,
        );
        if device != mount_device
            && device != (libc::major(source.device), libc::minor(source.device))
        {
            continue;
        }
        let (low, high) = fields[0]
            .split_once('-')
            .context("invalid mapping addresses")?;
        let low = u64::from_str_radix(low, 16)?;
        let high = u64::from_str_radix(high, 16)?;
        if device != (libc::major(source.device), libc::minor(source.device))
            && !same_path(low, high)?
        {
            continue;
        }
        anyhow::ensure!(
            ranges
                .iter()
                .any(|(range, _)| low >= base + range.start() && high <= base + range.end()),
            "in-place RAM has a second mapping outside the original ranges"
        );
    }
    Ok(())
}

fn overlay_private_pages(
    guest: &GuestMemory,
    file: &File,
    ranges: &[(MemoryRange, u64)],
    (pagemap, mapping): (&File, u64),
    zero_policy: ZeroPolicy,
    stats: &mut MemoryExportStats,
    after_batch: &mut dyn FnMut() -> anyhow::Result<()>,
) -> anyhow::Result<()> {
    let mut entries = vec![0_u8; PAGEMAP_ENTRIES * 8];
    let mut overlay = vec![0_u8; COPY_SIZE];
    for &(range, file_offset) in ranges {
        let mut relative = 0;
        while relative < range.len() {
            let count = ((range.len() - relative) / PAGE_SIZE).min(PAGEMAP_ENTRIES as u64) as usize;
            let address = mapping
                .checked_add(range.start() + relative)
                .context("RAM mapping address overflow")?;
            let offset = (address / PAGE_SIZE)
                .checked_mul(8)
                .context("pagemap offset overflow")?;
            pagemap
                .read_exact_at(&mut entries[..count * 8], offset)
                .context("failed to read RAM pagemap")?;
            let mut run = None;
            for (index, entry) in entries[..count * 8].as_chunks::<8>().0.iter().enumerate() {
                let entry = u64::from_ne_bytes(*entry);
                anyhow::ensure!(entry & GUARD == 0, "RAM contains a guard page");
                if is_private_page(entry) {
                    run.get_or_insert(index);
                } else if let Some(first) = run.take() {
                    if write_overlay(
                        file,
                        guest,
                        (range.start() + relative, file_offset + relative),
                        first..index,
                        &mut overlay,
                        zero_policy,
                        stats,
                    )? {
                        after_batch()?;
                    }
                }
            }
            if let Some(first) = run {
                if write_overlay(
                    file,
                    guest,
                    (range.start() + relative, file_offset + relative),
                    first..count,
                    &mut overlay,
                    zero_policy,
                    stats,
                )? {
                    after_batch()?;
                }
            }
            relative += count as u64 * PAGE_SIZE;
        }
    }
    Ok(())
}

/// Work performed by a successful private memory export.
#[derive(Debug, Default)]
pub struct MemoryExportStats {
    /// Allocated base bytes copied, or zero when reflink succeeded. Clean base
    /// extents retain their allocation; only zero private pages are reclaimed.
    pub base_bytes: u64,
    /// Private 4-KiB pages overlaid on the independent base.
    pub dirty_pages: u64,
    /// Zero private pages processed by hole punching rather than data writes.
    pub punched_pages: u64,
    /// Zero pages left untouched by the selected sparse-writer policy.
    pub skipped_zero_pages: u64,
    /// Whether the filesystem cloned the independent base.
    pub reflink: bool,
    /// Number of supported hole-punch operations.
    pub punch_operations: u64,
    /// Time spent trying hole punches, including unsupported operations.
    pub punch_duration_ns: u64,
    /// Exact SEEK_DATA probes attempted for restored zero runs.
    pub hole_probe_operations: u64,
    /// Time spent probing restored zero runs, including failed probes.
    pub hole_probe_duration_ns: u64,
}

fn is_private_page(entry: u64) -> bool {
    (entry & PRESENT != 0 && entry & FILE_PAGE == 0) || entry & SWAPPED != 0
}

fn validate_ranges(
    ranges: &[(MemoryRange, u64)],
    mapping_length: u64,
    file_length: u64,
) -> anyhow::Result<()> {
    let mut end = 0;
    let mut previous_gpa = 0;
    for &(range, offset) in ranges {
        anyhow::ensure!(
            !range.is_empty()
                && range.start() >= previous_gpa
                && range.end() <= mapping_length
                && range.start().is_multiple_of(PAGE_SIZE)
                && range.len().is_multiple_of(PAGE_SIZE)
                && offset == end,
            "RAM export ranges do not describe the complete packed backing"
        );
        end = offset
            .checked_add(range.len())
            .context("RAM file offset overflow")?;
        previous_gpa = range.end();
    }
    anyhow::ensure!(
        end == file_length && end != 0,
        "RAM export ranges do not match the base file length"
    );
    Ok(())
}

struct MountMappingIdentity<'a> {
    device: (u32, u32),
    check_path: &'a dyn Fn(u64, u64) -> anyhow::Result<()>,
}

#[derive(Debug, thiserror::Error)]
#[error("{mapping:#}; mount identity lookup also failed: {lookup:#}")]
struct MappingIdentityLookupError {
    #[source]
    mapping: anyhow::Error,
    lookup: anyhow::Error,
}

fn validate_mapping(
    maps: &str,
    base: u64,
    ranges: &[(MemoryRange, u64)],
    source: &FileGeneration,
    mount_identity: Option<MountMappingIdentity<'_>>,
) -> anyhow::Result<()> {
    validate_mapping_permissions(maps, base, ranges, source, mount_identity, "rw-p")
}

fn validate_mapping_permissions(
    maps: &str,
    base: u64,
    ranges: &[(MemoryRange, u64)],
    source: &FileGeneration,
    mount_identity: Option<MountMappingIdentity<'_>>,
    permissions: &str,
) -> anyhow::Result<()> {
    for &(range, file_offset) in ranges {
        let start = base
            .checked_add(range.start())
            .context("RAM address overflow")?;
        let end = base
            .checked_add(range.end())
            .context("RAM address overflow")?;
        let mut cursor = start;
        for line in maps.lines() {
            let fields: Vec<_> = line.split_whitespace().take(5).collect();
            anyhow::ensure!(fields.len() == 5, "invalid RAM mapping record");
            let (low, high) = fields[0]
                .split_once('-')
                .context("invalid mapping addresses")?;
            let low = u64::from_str_radix(low, 16)?;
            let high = u64::from_str_radix(high, 16)?;
            if high <= cursor || low >= end {
                continue;
            }
            let (major, minor) = fields[3]
                .split_once(':')
                .context("invalid mapping device")?;
            let device = (
                u32::from_str_radix(major, 16)?,
                u32::from_str_radix(minor, 16)?,
            );
            let original_device = (libc::major(source.device), libc::minor(source.device));
            let mapped_offset = u64::from_str_radix(fields[2], 16)?
                .checked_add(cursor.checked_sub(low).context("RAM mapping has a hole")?)
                .context("mapping offset overflow")?;
            anyhow::ensure!(
                low <= cursor
                    && fields[1] == permissions
                    && (device == original_device
                        || Some(device) == mount_identity.as_ref().map(|identity| identity.device))
                    && fields[4].parse::<u64>()? == source.inode
                    && mapped_offset == file_offset + (cursor - start),
                "RAM mapping is not the original file generation at GPA {:#x}",
                range.start() + cursor - start
            );
            if device != original_device {
                let identity = mount_identity
                    .as_ref()
                    .context("missing RAM mount identity")?;
                (identity.check_path)(low, high)?;
            }
            cursor = high.min(end);
            if cursor == end {
                break;
            }
        }
        anyhow::ensure!(cursor == end, "RAM mapping has an uncovered range");
    }
    Ok(())
}

fn validate_mapping_path(file: &File, low: u64, high: u64) -> anyhow::Result<()> {
    let descriptor = std::fs::read_link(format!("/proc/self/fd/{}", file.as_raw_fd()))
        .context("failed to resolve RAM base descriptor path")?;
    let mapping = std::fs::read_link(format!("/proc/self/map_files/{low:x}-{high:x}"))
        .context("failed to resolve RAM mapping path")?;
    validate_mapping_paths(&descriptor, &mapping)
}

fn validate_mapping_paths(descriptor: &Path, mapping: &Path) -> anyhow::Result<()> {
    // Both proc symlinks return raw paths, including spaces/newlines and the
    // same " (deleted)" suffix for an unlinked file; do not unescape or strip.
    anyhow::ensure!(
        descriptor == mapping,
        "RAM mapping path {mapping:?} does not match the base descriptor {descriptor:?}"
    );
    Ok(())
}

fn mount_superblock_device(file: &File) -> anyhow::Result<(u32, u32)> {
    let mut metadata = std::mem::MaybeUninit::<libc::statx>::uninit();
    // SAFETY: AT_EMPTY_PATH selects the live descriptor; metadata is writable
    // and is inspected only after statx succeeds.
    let result = unsafe {
        libc::statx(
            file.as_raw_fd(),
            c"".as_ptr(),
            libc::AT_EMPTY_PATH,
            libc::STATX_MNT_ID,
            metadata.as_mut_ptr(),
        )
    };
    if result != 0 {
        return Err(io::Error::last_os_error()).context("failed to inspect RAM base mount");
    }
    // SAFETY: statx initialized metadata on success.
    let metadata = unsafe { metadata.assume_init() };
    anyhow::ensure!(
        metadata.stx_mask & libc::STATX_MNT_ID != 0,
        "RAM base mount identity is unavailable"
    );
    mount_device_from_info(
        &std::fs::read_to_string("/proc/self/mountinfo")
            .context("RAM mount information is unavailable")?,
        metadata.stx_mnt_id,
    )
}

fn mount_device_from_info(mounts: &str, mount_id: u64) -> anyhow::Result<(u32, u32)> {
    for line in mounts.lines() {
        let mut fields = line.split_whitespace();
        let id = fields
            .next()
            .context("missing mount identity")?
            .parse::<u64>()?;
        if id != mount_id {
            continue;
        }
        fields.next().context("missing parent mount identity")?;
        let (major, minor) = fields
            .next()
            .context("missing mount device")?
            .split_once(':')
            .context("invalid mount device")?;
        return Ok((major.parse()?, minor.parse()?));
    }
    anyhow::bail!("RAM base mount {mount_id} is not present in mountinfo")
}

fn copy_sparse_base(source: &File, destination: &File, length: u64) -> anyhow::Result<u64> {
    // SEEK_DATA changes the file position; this independent description must
    // not change the original descriptor shared with the restore guards.
    let extents = File::open(format!("/proc/self/fd/{}", source.as_raw_fd()))?;
    let mut position = 0;
    let mut copied = 0;
    let mut buffer = Vec::new();
    while position < length {
        let Some(data) = pal::unix::fs::seek_data(&extents, position)? else {
            break;
        };
        let hole =
            pal::unix::fs::seek_hole(&extents, data)?.context("RAM base data extent has no end")?;
        anyhow::ensure!(
            data >= position && data < hole && hole <= length,
            "RAM base has an invalid allocated extent"
        );
        let mut cursor = data;
        while cursor < hole {
            let count = (hole - cursor).min(COPY_SIZE as u64) as usize;
            let mut input = i64::try_from(cursor)?;
            let mut output = input;
            // SAFETY: Live descriptors and pointers to initialized offsets;
            // the kernel copies at most `count` bytes and retains no pointers.
            let result = unsafe {
                libc::copy_file_range(
                    source.as_raw_fd(),
                    &mut input,
                    destination.as_raw_fd(),
                    &mut output,
                    count,
                    0,
                )
            };
            let written = if result < 0 {
                let error = io::Error::last_os_error();
                if error.kind() == io::ErrorKind::Interrupted {
                    continue;
                }
                buffer.resize(COPY_SIZE, 0);
                source.read_exact_at(&mut buffer[..count], cursor)?;
                destination.write_all_at(&buffer[..count], cursor)?;
                count
            } else {
                anyhow::ensure!(result != 0, "RAM base became short during export");
                result as usize
            };
            start_writeback(destination, cursor, written)?;
            cursor += written as u64;
            copied += written as u64;
        }
        position = hole;
    }
    Ok(copied)
}

fn write_overlay(
    file: &File,
    guest: &GuestMemory,
    (gpa, offset): (u64, u64),
    pages: std::ops::Range<usize>,
    buffer: &mut [u8],
    zero_policy: ZeroPolicy,
    stats: &mut MemoryExportStats,
) -> anyhow::Result<bool> {
    let mut mutated = false;
    let relative = pages.start as u64 * PAGE_SIZE;
    let mut offset = offset + relative;
    let mut gpa = gpa + relative;
    let mut remaining = pages.len() * PAGE_SIZE as usize;
    while remaining != 0 {
        let count = remaining.min(buffer.len());
        guest
            .read_at(gpa, &mut buffer[..count])
            .context("failed to read private RAM pages")?;
        mutated |= write_sparse_buffer(file, offset, &buffer[..count], zero_policy, stats)?;
        remaining -= count;
        offset += count as u64;
        gpa += count as u64;
    }
    Ok(mutated)
}

#[derive(Clone, Copy)]
enum ZeroPolicy {
    Punch,
    Fresh,
    Holes,
}

fn probe_zero_hole(
    position: u64,
    length: usize,
    stats: &mut MemoryExportStats,
    probe: impl FnOnce() -> io::Result<Option<u64>>,
) -> bool {
    let started = std::time::Instant::now();
    let result = probe();
    stats.hole_probe_operations += 1;
    stats.hole_probe_duration_ns += started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
    match result {
        Ok(None) => true,
        Ok(Some(data)) => data >= position + length as u64,
        Err(_) => false,
    }
}

fn write_sparse_buffer(
    file: &File,
    offset: u64,
    buffer: &[u8],
    zero_policy: ZeroPolicy,
    stats: &mut MemoryExportStats,
) -> anyhow::Result<bool> {
    anyhow::ensure!(
        buffer.len().is_multiple_of(PAGE_SIZE as usize),
        "unaligned RAM buffer"
    );
    let mut mutated = false;
    let pages = buffer.as_chunks::<4096>().0;
    let mut first = 0;
    while first < pages.len() {
        let zero = is_zero_page(&pages[first]);
        let mut end = first + 1;
        while end < pages.len() && is_zero_page(&pages[end]) == zero {
            end += 1;
        }
        let start_byte = first * PAGE_SIZE as usize;
        let end_byte = end * PAGE_SIZE as usize;
        let position = offset + start_byte as u64;
        let bytes = &buffer[start_byte..end_byte];
        let skip = zero
            && match zero_policy {
                ZeroPolicy::Fresh => true,
                ZeroPolicy::Punch => false,
                ZeroPolicy::Holes => probe_zero_hole(position, bytes.len(), stats, || {
                    pal::unix::fs::seek_data(file, position)
                }),
            };
        if skip {
            stats.skipped_zero_pages += (end - first) as u64;
            first = end;
            continue;
        }
        let punched = if zero {
            let started = std::time::Instant::now();
            let result = punch_zero_run(file, position, bytes.len());
            stats.punch_duration_ns += started.elapsed().as_nanos().min(u64::MAX as u128) as u64;
            result?
        } else {
            false
        };
        if punched {
            stats.punch_operations += 1;
            stats.punched_pages += (end - first) as u64;
        } else {
            file.write_all_at(bytes, position)
                .context("failed to write private RAM pages")?;
            start_writeback(file, position, bytes.len())?;
        }
        mutated = true;
        first = end;
    }
    stats.dirty_pages += buffer.len() as u64 / PAGE_SIZE;
    Ok(mutated)
}

fn is_zero_page(bytes: &[u8; 4096]) -> bool {
    bytes
        .as_chunks::<8>()
        .0
        .iter()
        .fold(0_u64, |bits, word| bits | u64::from_ne_bytes(*word))
        == 0
}

fn punch_zero_run(file: &File, offset: u64, length: usize) -> io::Result<bool> {
    loop {
        // SAFETY: A live descriptor and checked file offsets; fallocate retains
        // no pointers. KEEP_SIZE preserves the complete RAM artifact length.
        let result = unsafe {
            libc::fallocate(
                file.as_raw_fd(),
                libc::FALLOC_FL_PUNCH_HOLE | libc::FALLOC_FL_KEEP_SIZE,
                offset as i64,
                length as i64,
            )
        };
        if result == 0 {
            return Ok(true);
        }
        let error = io::Error::last_os_error();
        if error.kind() == io::ErrorKind::Interrupted {
            continue;
        }
        if matches!(
            error.raw_os_error(),
            Some(libc::EOPNOTSUPP | libc::ENOSYS | libc::EINVAL)
        ) {
            return Ok(false);
        }
        return Err(error);
    }
}

fn start_writeback(file: &File, offset: u64, length: usize) -> io::Result<()> {
    // SAFETY: This only schedules writeback of the live file's stated range.
    let result = unsafe {
        libc::sync_file_range(
            file.as_raw_fd(),
            offset as i64,
            length as i64,
            libc::SYNC_FILE_RANGE_WRITE,
        )
    };
    if result == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

#[cfg(test)]
mod tests;

mod memfd;
pub use memfd::MemfdMemoryCopy;
pub use memfd::MemoryCopyStats;
