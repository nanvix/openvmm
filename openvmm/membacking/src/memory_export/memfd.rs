// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;

/// Work performed by a complete cold shmem copy, not a private-page overlay.
#[derive(Debug, Default)]
pub struct MemoryCopyStats {
    /// Allocated source bytes read, including allocated zero pages.
    pub read_bytes: u64,
    /// Nonzero bytes written to the reset destination.
    pub written_bytes: u64,
    /// Allocated zero pages read and left as destination holes.
    pub zero_pages: u64,
    /// Source data extents visited.
    pub extents: u64,
}

/// A worker-owned sealed shmem source and its independently opened disk writer.
pub struct MemfdMemoryCopy {
    source: File,
    destination: File,
    source_identity: FileGeneration,
    destination_identity: FileGeneration,
}

impl MemfdMemoryCopy {
    /// Retains both exact descriptors before guest execution.
    pub fn new(source: File, destination: File) -> anyhow::Result<Self> {
        let source_identity = FileGeneration::read(&source)?;
        let destination_identity = FileGeneration::read(&destination)?;
        anyhow::ensure!(
            source_identity.length == destination_identity.length,
            "cold RAM source/destination size mismatch"
        );
        validate_memfd(&source)?;
        validate_destination(&source, &destination)?;
        Ok(Self {
            source,
            destination,
            source_identity,
            destination_identity,
        })
    }

    /// Checks the original execution-local shared mapping without consulting pagemap.
    pub fn validate_mapping(
        &self,
        guest: &GuestMemory,
        ranges: &[(MemoryRange, u64)],
    ) -> anyhow::Result<()> {
        let source = FileGeneration::read(&self.source)?;
        let destination = FileGeneration::read(&self.destination)?;
        anyhow::ensure!(
            (source.device, source.inode, source.length)
                == (
                    self.source_identity.device,
                    self.source_identity.inode,
                    self.source_identity.length
                )
                && (destination.device, destination.inode)
                    == (
                        self.destination_identity.device,
                        self.destination_identity.inode
                    ),
            "cold RAM copy descriptors changed identity or source size"
        );
        validate_memfd(&self.source)?;
        validate_destination(&self.source, &self.destination)?;
        let (mapping, length) = guest
            .full_mapping()
            .context("cold RAM requires the original full mapping")?;
        validate_ranges(ranges, length as u64, source.length)?;
        let maps = std::fs::read_to_string("/proc/self/maps")?;
        validate_mapping_permissions(&maps, mapping.addr() as u64, ranges, &source, None, "rw-s")?;
        reject_other_mappings(
            &maps,
            mapping.addr() as u64,
            ranges,
            &source,
            (libc::major(source.device), libc::minor(source.device)),
            &|_, _| Ok(true),
        )?;
        Ok(())
    }

    /// Copies complete allocated data; errors leave live shmem untouched and retryable.
    pub fn copy(
        &self,
        guest: &GuestMemory,
        ranges: &[(MemoryRange, u64)],
        after_batch: &mut dyn FnMut() -> anyhow::Result<()>,
    ) -> anyhow::Result<MemoryCopyStats> {
        self.validate_mapping(guest, ranges)?;
        let stats = copy_contents(&self.source, &self.destination, after_batch)?;
        self.validate_mapping(guest, ranges)?;
        Ok(stats)
    }
}

fn validate_destination(source: &File, destination: &File) -> anyhow::Result<()> {
    let a = source.metadata()?;
    let b = destination.metadata()?;
    anyhow::ensure!(
        (a.dev(), a.ino()) != (b.dev(), b.ino()) && b.is_file() && b.nlink() == 1,
        "cold RAM destination aliases its source or is not uniquely owned"
    );
    Ok(())
}

fn validate_memfd(source: &File) -> anyhow::Result<()> {
    // SAFETY: fcntl only reads seals from the retained descriptor.
    let seals = unsafe { libc::fcntl(source.as_raw_fd(), libc::F_GET_SEALS) };
    if seals < 0 {
        return Err(io::Error::last_os_error()).context("cold RAM is not sealed shmem");
    }
    let required = libc::F_SEAL_GROW | libc::F_SEAL_SHRINK | libc::F_SEAL_SEAL;
    anyhow::ensure!(
        seals & required == required,
        "cold RAM size seals are missing"
    );
    Ok(())
}

fn copy_contents(
    source: &File,
    destination: &File,
    after_batch: &mut dyn FnMut() -> anyhow::Result<()>,
) -> anyhow::Result<MemoryCopyStats> {
    validate_destination(source, destination)?;
    let length = source.metadata()?.len();
    anyhow::ensure!(
        length != 0 && length.is_multiple_of(PAGE_SIZE),
        "invalid cold RAM size"
    );
    destination
        .set_len(0)
        .context("failed to reset cold RAM destination")?;
    destination
        .set_len(length)
        .context("failed to extend cold RAM destination")?;
    let mut buffer = vec![0; COPY_SIZE];
    let mut stats = MemoryCopyStats::default();
    let mut work = MemoryExportStats::default();
    let mut position = 0;
    let mut copied_end = 0;
    while let Some(data) = pal::unix::fs::seek_data(source, position)? {
        anyhow::ensure!(
            data >= position && data < length,
            "invalid shmem data extent"
        );
        let hole =
            pal::unix::fs::seek_hole(source, data)?.context("missing shmem hole boundary")?;
        anyhow::ensure!(hole > data && hole <= length, "invalid shmem hole extent");
        stats.extents += 1;
        let end = hole.div_ceil(PAGE_SIZE) * PAGE_SIZE;
        let mut offset = (data / PAGE_SIZE * PAGE_SIZE).max(copied_end);
        while offset < end {
            let count = (end - offset).min(buffer.len() as u64) as usize;
            source
                .read_exact_at(&mut buffer[..count], offset)
                .context("failed to read cold shmem data")?;
            if write_sparse_buffer(
                destination,
                offset,
                &buffer[..count],
                ZeroPolicy::Fresh,
                &mut work,
            )? {
                after_batch()?;
            }
            stats.read_bytes += count as u64;
            offset += count as u64;
        }
        copied_end = end;
        position = hole;
        if position == length {
            break;
        }
    }
    destination
        .sync_all()
        .context("failed to sync cold RAM copy")?;
    anyhow::ensure!(
        destination.metadata()?.len() == length,
        "cold RAM destination changed size"
    );
    stats.zero_pages = work.skipped_zero_pages;
    stats.written_bytes = stats.read_bytes - stats.zero_pages * PAGE_SIZE;
    Ok(stats)
}

#[cfg(test)]
mod tests;
