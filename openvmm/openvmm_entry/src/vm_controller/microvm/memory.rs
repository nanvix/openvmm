// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Bounded export of the restoring worker's private guest RAM.

use anyhow::Context;
use mesh::rpc::RpcSend;
use openvmm_defs::rpc::VmRpc;
use openvmm_helpers::snapshot::microvm::SnapshotMemoryRange;
use openvmm_helpers::snapshot::microvm::canonical_microvm_memory_ranges;
use std::fs::File;
use std::io;
use std::path::Path;

const CHUNK_SIZE: usize = 4 * 1024 * 1024;
const ZERO_PAGE_SIZE: usize = 4096;

pub(super) async fn export_worker_memory(
    parent: &Path,
    memory: u64,
    vm_rpc: &mesh::Sender<VmRpc>,
) -> anyhow::Result<tempfile::NamedTempFile> {
    export_worker_memory_with_io(parent, memory, vm_rpc, &FileExportIo).await
}

async fn export_worker_memory_with_io(
    parent: &Path,
    memory: u64,
    vm_rpc: &mesh::Sender<VmRpc>,
    io: &impl ExportIo,
) -> anyhow::Result<tempfile::NamedTempFile> {
    let ranges = canonical_microvm_memory_ranges(memory)?;
    anyhow::ensure!(
        memory.is_multiple_of(u64::from(crate::system_page_size())),
        "snapshot RAM export length {memory:#x} is not page aligned"
    );
    let file = tempfile::Builder::new()
        .prefix(".openvmm-microvm-memory-")
        .tempfile_in(parent)
        .with_context(|| {
            format!(
                "failed to create snapshot RAM export in {}",
                parent.display()
            )
        })?;
    openvmm_helpers::snapshot::fs::initialize_snapshot_memory_backing_file(file.as_file(), memory)
        .with_context(|| format!("failed to size snapshot RAM export to {memory:#x} bytes"))?;
    export_ranges(file.as_file(), &ranges, vm_rpc, io).await?;
    Ok(file)
}

trait ExportIo {
    fn write_all_at(&self, file: &File, data: &[u8], offset: u64) -> io::Result<()>;
    fn sync_all(&self, file: &File) -> io::Result<()>;
}

struct FileExportIo;

impl ExportIo for FileExportIo {
    fn write_all_at(&self, file: &File, data: &[u8], offset: u64) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            file.write_all_at(data, offset)
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::FileExt;
            let mut data = data;
            let mut offset = offset;
            while !data.is_empty() {
                match file.seek_write(data, offset) {
                    Ok(0) => return Err(io::ErrorKind::WriteZero.into()),
                    Ok(written) => {
                        offset = offset.checked_add(written as u64).ok_or_else(|| {
                            io::Error::other("snapshot RAM export offset overflow")
                        })?;
                        data = &data[written..];
                    }
                    Err(error) if error.kind() == io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error),
                }
            }
            Ok(())
        }
    }

    fn sync_all(&self, file: &File) -> io::Result<()> {
        file.sync_all()
    }
}

async fn export_ranges(
    file: &File,
    ranges: &[SnapshotMemoryRange],
    vm_rpc: &mesh::Sender<VmRpc>,
    io: &impl ExportIo,
) -> anyhow::Result<()> {
    let file_length = file
        .metadata()
        .context("failed to inspect snapshot RAM export")?
        .len();
    let page_size = u64::from(crate::system_page_size());
    let mut last_position = (0, 0);
    for range in ranges {
        let location = || {
            format!(
                "snapshot RAM export range at GPA {:#x}, file offset {:#x}",
                range.gpa_start, range.file_offset
            )
        };
        anyhow::ensure!(
            range.gpa_start.is_multiple_of(page_size)
                && range.file_offset.is_multiple_of(page_size)
                && range.length.is_multiple_of(page_size),
            "{} is not page aligned",
            location()
        );
        range
            .gpa_start
            .checked_add(range.length)
            .with_context(|| format!("{} overflows GPA space", location()))?;
        let file_end = range
            .file_offset
            .checked_add(range.length)
            .with_context(|| format!("{} overflows file space", location()))?;
        anyhow::ensure!(
            file_end <= file_length,
            "{} exceeds export length {file_length:#x}",
            location()
        );
        let mut relative = 0;
        while relative < range.length {
            let length = usize::try_from((range.length - relative).min(CHUNK_SIZE as u64))
                .context("snapshot RAM export chunk length does not fit in usize")?;
            let gpa = range
                .gpa_start
                .checked_add(relative)
                .context("snapshot RAM export GPA overflow")?;
            let offset = range
                .file_offset
                .checked_add(relative)
                .context("snapshot RAM export file offset overflow")?;
            let bytes = vm_rpc.call_failable(VmRpc::ReadMemory, (gpa, length)).await
                .with_context(|| format!("failed to read snapshot RAM at GPA {gpa:#x}, file offset {offset:#x}, length {length:#x}"))?;
            anyhow::ensure!(
                bytes.len() == length,
                "short snapshot RAM read at GPA {gpa:#x}, file offset {offset:#x}: expected {length:#x} bytes, got {:#x}",
                bytes.len()
            );
            write_nonzero_pages(file, &bytes, offset, io)
                .with_context(|| format!("failed to write snapshot RAM at GPA {gpa:#x}, file offset {offset:#x}, length {length:#x}"))?;
            last_position = (gpa, offset);
            relative = relative
                .checked_add(length as u64)
                .context("snapshot RAM export range offset overflow")?;
        }
    }
    io.sync_all(file).with_context(|| {
        format!(
            "failed to flush snapshot RAM export after GPA {:#x}, file offset {:#x}",
            last_position.0, last_position.1
        )
    })?;
    Ok(())
}

fn is_zero(bytes: &[u8]) -> bool {
    let (words, tail) = bytes.as_chunks::<8>();
    let bits = words
        .iter()
        .fold(0_u64, |bits, word| bits | u64::from_ne_bytes(*word));
    bits == 0 && tail.iter().all(|byte| *byte == 0)
}

fn write_nonzero_pages(
    file: &File,
    bytes: &[u8],
    offset: u64,
    io: &impl ExportIo,
) -> io::Result<()> {
    let mut run = None;
    for (index, page) in bytes.chunks(ZERO_PAGE_SIZE).enumerate() {
        let start = index * ZERO_PAGE_SIZE;
        if !is_zero(page) {
            run.get_or_insert(start);
        } else if let Some(first) = run.take() {
            io.write_all_at(file, &bytes[first..start], offset + first as u64)?;
        }
    }
    if let Some(first) = run {
        io.write_all_at(file, &bytes[first..], offset + first as u64)?;
    }
    Ok(())
}

#[cfg(test)]
mod tests;
