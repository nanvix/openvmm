// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Capture-only export of a quiesced private mapping of an immutable RAM file.

// UNSAFETY: Bounded Linux file syscalls, including kernel reads from the live
// guest mapping without creating Rust references to guest-writable bytes.
#![expect(unsafe_code)]

use anyhow::Context;
use guestmem::GuestMemory;
use memory_range::MemoryRange;
use std::fs::File;
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::fs::MetadataExt;

const PAGE_SIZE: u64 = 4096;
const COPY_SIZE: usize = 4 * 1024 * 1024;
const PAGEMAP_ENTRIES: usize = 8192;
const PRESENT: u64 = 1 << 63;
const SWAPPED: u64 = 1 << 62;
const FILE_PAGE: u64 = 1 << 61;
const GUARD: u64 = 1 << 58;

#[derive(Debug, PartialEq, Eq)]
struct FileGeneration {
    device: u64,
    inode: u64,
    length: u64,
    modified: (i64, i64),
    changed: (i64, i64),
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
            changed: (metadata.ctime(), metadata.ctime_nsec()),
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
        validate_mapping(
            &std::fs::read_to_string("/proc/self/maps").context("RAM mappings are unavailable")?,
            mapping.addr() as u64,
            ranges,
            &self.generation,
        )?;

        let mut stats = MemoryExportStats::default();
        let method = match pal::unix::fs::reflink(&self.file, file) {
            Ok(()) => "ficlone",
            Err(_) => {
                // A failed clone need not leave its destination untouched.
                file.set_len(0)?;
                file.set_len(self.generation.length)?;
                stats.base_bytes = copy_sparse_base(&self.file, file, self.generation.length)?;
                "seek-data-hole"
            }
        };
        let mut entries = vec![0_u8; PAGEMAP_ENTRIES * 8];
        for &(range, file_offset) in ranges {
            let mut relative = 0;
            while relative < range.len() {
                let count =
                    ((range.len() - relative) / PAGE_SIZE).min(PAGEMAP_ENTRIES as u64) as usize;
                let address = (mapping.addr() as u64)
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
                        stats.dirty_pages += write_overlay(
                            file,
                            mapping,
                            range.start() + relative,
                            file_offset + relative,
                            first,
                            index,
                        )?;
                    }
                }
                if let Some(first) = run {
                    stats.dirty_pages += write_overlay(
                        file,
                        mapping,
                        range.start() + relative,
                        file_offset + relative,
                        first,
                        count,
                    )?;
                }
                relative += count as u64 * PAGE_SIZE;
            }
        }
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
            "exported restored RAM in worker"
        );
        Ok(stats)
    }
}

/// Work performed by a successful private memory export.
#[derive(Debug, Default)]
pub struct MemoryExportStats {
    /// Allocated base bytes copied, or zero when reflink succeeded.
    pub base_bytes: u64,
    /// Private 4-KiB pages overlaid on the independent base.
    pub dirty_pages: u64,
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

fn validate_mapping(
    maps: &str,
    base: u64,
    ranges: &[(MemoryRange, u64)],
    source: &FileGeneration,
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
            let mapped_offset = u64::from_str_radix(fields[2], 16)?
                .checked_add(cursor.checked_sub(low).context("RAM mapping has a hole")?)
                .context("mapping offset overflow")?;
            anyhow::ensure!(
                low <= cursor
                    && fields[1] == "rw-p"
                    && u32::from_str_radix(major, 16)? == libc::major(source.device)
                    && u32::from_str_radix(minor, 16)? == libc::minor(source.device)
                    && fields[4].parse::<u64>()? == source.inode
                    && mapped_offset == file_offset + (cursor - start),
                "RAM mapping is not the original private file generation at GPA {:#x}",
                range.start() + cursor - start
            );
            cursor = high.min(end);
            if cursor == end {
                break;
            }
        }
        anyhow::ensure!(cursor == end, "RAM mapping has an uncovered range");
    }
    Ok(())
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
    mapping: *mut u8,
    gpa: u64,
    offset: u64,
    first: usize,
    end: usize,
) -> anyhow::Result<u64> {
    let relative = first as u64 * PAGE_SIZE;
    let mut offset = offset + relative;
    let mut address = mapping.wrapping_add(usize::try_from(gpa + relative)?);
    let mut remaining = (end - first) * PAGE_SIZE as usize;
    while remaining != 0 {
        let count = remaining.min(COPY_SIZE);
        // SAFETY: validate_mapping proved that this range belongs to the live
        // GuestMemory's readable mapping. All VM writers are quiesced. Pass the
        // pointer to the kernel instead of constructing a Rust reference to
        // guest memory. A zero private page must overwrite nonzero base bytes.
        let written = unsafe {
            libc::pwrite(
                file.as_raw_fd(),
                address.cast(),
                count,
                i64::try_from(offset)?,
            )
        };
        if written < 0 {
            let error = io::Error::last_os_error();
            if error.kind() == io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error).context("failed to write private RAM pages");
        }
        anyhow::ensure!(written != 0, "short write of private RAM pages");
        let written = written as usize;
        start_writeback(file, offset, written)?;
        remaining -= written;
        offset += written as u64;
        address = address.wrapping_add(written);
    }
    Ok((end - first) as u64)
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
