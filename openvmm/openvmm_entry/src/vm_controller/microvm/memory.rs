// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Bounded export of the restoring worker's private guest RAM.

use crate::cli_args::microvm::SnapshotMemoryExportCli;
use anyhow::Context;
use mesh::rpc::RpcSend;
use openvmm_defs::rpc::VmRpc;
use openvmm_helpers::snapshot::microvm::SnapshotMemoryRange;
use openvmm_helpers::snapshot::microvm::canonical_microvm_memory_ranges;
use std::fs::File;
use std::io;
use std::path::Path;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;

const CHUNK_SIZE: usize = 4 * 1024 * 1024;
const ZERO_PAGE_SIZE: usize = 4096;

#[derive(Debug, thiserror::Error)]
#[error("in-place RAM capture failed; source cannot resume: {0:#}")]
pub(super) struct InPlaceMemoryCaptureError(#[source] anyhow::Error);

pub(super) async fn copy_worker_memory(
    vm_rpc: &mesh::Sender<VmRpc>,
    observer: &File,
    memory: u64,
    pause: Option<&Path>,
) -> anyhow::Result<openvmm_helpers::snapshot::memory_copy::MemoryCopyReceipt> {
    let copy = openvmm_defs::profile::ProfileSpan::start();
    let stats = vm_rpc
        .call_failable(
            VmRpc::CopyColdMemory,
            openvmm_defs::rpc::MemoryCopyRequest {
                pause_after_batch: pause
                    .map(|path| {
                        path.to_str()
                            .context("copy pause path must be UTF-8")
                            .map(str::to_owned)
                    })
                    .transpose()?,
            },
        )
        .await?;
    anyhow::ensure!(
        stats.read_bytes <= memory
            && stats.read_bytes.is_multiple_of(4096)
            && stats.zero_pages <= stats.read_bytes / 4096
            && stats.written_bytes == stats.read_bytes - stats.zero_pages * 4096,
        "worker returned invalid cold-copy counters"
    );
    copy.complete(
        "capture",
        "memory_copy_out_memfd",
        openvmm_defs::profile::ProfileCounters {
            logical_bytes: Some(memory),
            written_bytes: Some(stats.written_bytes),
            written_pages: Some(stats.read_bytes / 4096),
            copy_zero_pages: Some(stats.zero_pages),
            copy_read_bytes: Some(stats.read_bytes),
            copy_extents: Some(stats.extents),
            punch_operations: Some(0),
            punch_duration_ns: Some(0),
            punched_pages: Some(0),
            ..Default::default()
        },
    );
    let observer_sync = openvmm_defs::profile::ProfileSpan::start();
    let receipt =
        openvmm_helpers::snapshot::memory_copy::MemoryCopyReceipt::observe(stats, observer)?;
    observer_sync.complete(
        "capture",
        "memory_handle_flush",
        openvmm_defs::profile::ProfileCounters {
            logical_bytes: Some(memory),
            ..Default::default()
        },
    );
    Ok(receipt)
}

pub(super) async fn overlay_worker_memory(
    vm_rpc: &mesh::Sender<VmRpc>,
    observer: &File,
    memory: u64,
    pause: Option<&Path>,
) -> anyhow::Result<openvmm_helpers::snapshot::memory_overlay::MemoryOverlayReceipt> {
    let result: anyhow::Result<_> = async {
        let overlay = openvmm_defs::profile::ProfileSpan::start();
        let stats = vm_rpc
            .call_failable(
                VmRpc::OverlayMemoryInPlace,
                openvmm_defs::rpc::MemoryOverlayRequest {
                    pause_after_batch: pause
                        .map(|path| {
                            path.to_str()
                                .context("overlay pause path must be UTF-8")
                                .map(str::to_owned)
                        })
                        .transpose()?,
                },
            )
            .await?;
        anyhow::ensure!(
            stats.punched_pages <= stats.private_pages
                && stats.skipped_zero_pages <= stats.private_pages - stats.punched_pages
                && stats.private_pages <= memory / 4096,
            "worker returned invalid in-place overlay counters"
        );
        overlay.complete(
            "capture",
            "memory_overlay_in_place",
            openvmm_defs::profile::ProfileCounters {
                logical_bytes: Some(memory),
                written_bytes: Some(
                    (stats.private_pages - stats.punched_pages - stats.skipped_zero_pages) * 4096,
                ),
                written_pages: Some(stats.private_pages),
                punched_pages: Some(stats.punched_pages),
                skipped_zero_pages: Some(stats.skipped_zero_pages),
                punch_operations: Some(stats.punch_operations),
                punch_duration_ns: Some(stats.punch_duration_ns),
                hole_probe_operations: Some(stats.hole_probe_operations),
                hole_probe_duration_ns: Some(stats.hole_probe_duration_ns),
                ..Default::default()
            },
        );
        tracing::info!(
            punch_operations = stats.punch_operations,
            punch_duration_ns = stats.punch_duration_ns,
            skipped_zero_pages = stats.skipped_zero_pages,
            hole_probe_operations = stats.hole_probe_operations,
            hole_probe_duration_ns = stats.hole_probe_duration_ns,
            "completed in-place RAM overlay"
        );
        let flush = openvmm_defs::profile::ProfileSpan::start();
        let receipt = openvmm_helpers::snapshot::memory_overlay::MemoryOverlayReceipt::observe(
            stats, observer,
        )?;
        flush.complete(
            "capture",
            "memory_handle_flush",
            openvmm_defs::profile::ProfileCounters {
                logical_bytes: Some(memory),
                ..Default::default()
            },
        );
        Ok(receipt)
    }
    .await;
    result.map_err(|error| InPlaceMemoryCaptureError(error).into())
}

pub(super) async fn export_worker_memory(
    parent: &Path,
    memory: u64,
    vm_rpc: &mesh::Sender<VmRpc>,
    mode: SnapshotMemoryExportCli,
) -> anyhow::Result<tempfile::NamedTempFile> {
    #[cfg(target_os = "linux")]
    if mode != SnapshotMemoryExportCli::M1 {
        let export = openvmm_defs::profile::ProfileSpan::start();
        let (file, ranges) = create_export(parent, memory)?;
        let result: anyhow::Result<_> = async {
            let request = openvmm_defs::rpc::MemoryExportRequest {
                file: file
                    .as_file()
                    .try_clone()
                    .context("failed to duplicate RAM export handle")?,
                ranges: ranges
                    .iter()
                    .map(|range| {
                        (
                            memory_range::MemoryRange::new(
                                range.gpa_start..range.gpa_start + range.length,
                            ),
                            range.file_offset,
                        )
                    })
                    .collect(),
            };
            Ok(vm_rpc.call_failable(VmRpc::ExportMemory, request).await?)
        }
        .await;
        match result {
            Ok(stats) => {
                export.complete(
                    "capture",
                    "memory_export_m2",
                    openvmm_defs::profile::ProfileCounters {
                        logical_bytes: Some(memory),
                        written_bytes: Some(
                            stats.base_bytes
                                + (stats.dirty_pages - stats.punched_pages) * ZERO_PAGE_SIZE as u64,
                        ),
                        written_pages: Some(stats.dirty_pages),
                        copied_bytes: Some(stats.base_bytes),
                        cloned_bytes: Some(if stats.reflink { memory } else { 0 }),
                        punched_pages: Some(stats.punched_pages),
                        ..Default::default()
                    },
                );
                if mode == SnapshotMemoryExportCli::Verify {
                    let verification = openvmm_defs::profile::ProfileSpan::start();
                    let oracle = export_worker_memory_with_io(
                        parent,
                        memory,
                        vm_rpc,
                        &FileExportIo::default(),
                    )
                    .await?;
                    compare_exports(file.as_file(), oracle.as_file(), memory)?;
                    verification.complete(
                        "capture",
                        "memory_export_verify",
                        openvmm_defs::profile::ProfileCounters {
                            logical_bytes: Some(memory),
                            ..Default::default()
                        },
                    );
                    tracing::info!(
                        logical_bytes = memory,
                        "M2 RAM export matches M1 from the same paused VM"
                    );
                }
                return Ok(file);
            }
            Err(error) => {
                export.complete(
                    "capture",
                    "memory_export_m2_failed",
                    openvmm_defs::profile::ProfileCounters {
                        logical_bytes: Some(memory),
                        ..Default::default()
                    },
                );
                anyhow::ensure!(
                    mode != SnapshotMemoryExportCli::Verify,
                    "M2 verification requires a successful worker-local export: {error:#}"
                );
                tracing::warn!(
                    error = error.as_ref() as &dyn std::error::Error,
                    "worker-local RAM export unavailable; using M1"
                );
                // Unlink the entire partial result before M1 skips zero pages.
                // The controller retains ownership across either outcome.
                drop(file);
            }
        }
    }
    #[cfg(not(target_os = "linux"))]
    anyhow::ensure!(
        mode != SnapshotMemoryExportCli::Verify,
        "M2 RAM export verification is unavailable on this host"
    );
    let export = openvmm_defs::profile::ProfileSpan::start();
    let io = FileExportIo::default();
    let file = export_worker_memory_with_io(parent, memory, vm_rpc, &io).await?;
    export.complete(
        "capture",
        "memory_export_m1",
        openvmm_defs::profile::ProfileCounters {
            logical_bytes: Some(memory),
            written_bytes: Some(io.written.load(Ordering::Relaxed)),
            written_pages: Some(
                io.written
                    .load(Ordering::Relaxed)
                    .div_ceil(ZERO_PAGE_SIZE as u64),
            ),
            ..Default::default()
        },
    );
    Ok(file)
}

async fn export_worker_memory_with_io(
    parent: &Path,
    memory: u64,
    vm_rpc: &mesh::Sender<VmRpc>,
    io: &impl ExportIo,
) -> anyhow::Result<tempfile::NamedTempFile> {
    let (file, ranges) = create_export(parent, memory)?;
    export_ranges(file.as_file(), &ranges, vm_rpc, io).await?;
    Ok(file)
}

fn create_export(
    parent: &Path,
    memory: u64,
) -> anyhow::Result<(tempfile::NamedTempFile, Vec<SnapshotMemoryRange>)> {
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
    Ok((file, ranges))
}

trait ExportIo {
    fn write_all_at(&self, file: &File, data: &[u8], offset: u64) -> io::Result<()>;
    fn sync_all(&self, file: &File) -> io::Result<()>;
}

#[derive(Default)]
struct FileExportIo {
    written: AtomicU64,
}

impl ExportIo for FileExportIo {
    fn write_all_at(&self, file: &File, data: &[u8], offset: u64) -> io::Result<()> {
        #[cfg(unix)]
        {
            use std::os::unix::fs::FileExt;
            file.write_all_at(data, offset)?;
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
        }
        self.written.fetch_add(data.len() as u64, Ordering::Relaxed);
        Ok(())
    }

    fn sync_all(&self, file: &File) -> io::Result<()> {
        file.sync_all()
    }
}

#[cfg(target_os = "linux")]
fn compare_exports(actual: &File, expected: &File, length: u64) -> anyhow::Result<()> {
    use std::os::unix::fs::FileExt;
    let mut actual_bytes = vec![0; CHUNK_SIZE];
    let mut expected_bytes = vec![0; CHUNK_SIZE];
    let mut offset = 0;
    while offset < length {
        let count = (length - offset).min(CHUNK_SIZE as u64) as usize;
        actual.read_exact_at(&mut actual_bytes[..count], offset)?;
        expected.read_exact_at(&mut expected_bytes[..count], offset)?;
        anyhow::ensure!(
            actual_bytes[..count] == expected_bytes[..count],
            "M2 RAM export differs from M1 at file offset {offset:#x}"
        );
        offset += count as u64;
    }
    Ok(())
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
