// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Host eligibility and non-cloneable publication proof for in-place RAM.

use super::fs::OpenedFileGeneration;
use super::fs::opened_file_generation;
use super::publish::sync_snapshot_artifact;
use openvmm_defs::rpc::MemoryOverlayStats;
use std::fs::File;

/// Stable pre-arm parity diagnostics for private in-place RAM capture.
#[derive(Debug, thiserror::Error)]
pub enum PrivateMemoryPreflightError {
    /// The kernel does not expose readable pagemap entries.
    #[error("E_IC_PAGEMAP_UNAVAILABLE: {0}")]
    Pagemap(#[source] std::io::Error),
    /// The overlay operates on Linux base pages, not an arbitrary manifest page.
    #[error("E_IC_HOST_PAGE_SIZE: expected 4096-byte host pages, found {0}")]
    PageSize(u32),
    /// HugeTLB migration entries do not have the required pagemap semantics.
    #[error("E_IC_HUGETLB: in-place RAM does not support HugeTLB backing")]
    HugeTlb,
    /// Filesystem inspection failed before ownership transfer.
    #[error("E_IC_MEMORY_FILESYSTEM: {0}")]
    FileSystem(#[source] std::io::Error),
}

/// Checks deterministic host refusals before creating the irreversible claim.
#[cfg(target_os = "linux")]
pub fn preflight_private_memory(
    file: &File,
    page_size: u32,
) -> Result<(), PrivateMemoryPreflightError> {
    if page_size != 4096 {
        return Err(PrivateMemoryPreflightError::PageSize(page_size));
    }
    let filesystem = nix::sys::statfs::fstatfs(file).map_err(|error| {
        PrivateMemoryPreflightError::FileSystem(std::io::Error::from_raw_os_error(error as i32))
    })?;
    if filesystem.filesystem_type() == nix::sys::statfs::HUGETLBFS_MAGIC {
        return Err(PrivateMemoryPreflightError::HugeTlb);
    }
    let pagemap = File::open("/proc/self/pagemap").map_err(PrivateMemoryPreflightError::Pagemap)?;
    probe_pagemap(&pagemap)?;
    Ok(())
}

#[cfg(target_os = "linux")]
fn probe_pagemap(pagemap: &File) -> Result<(), PrivateMemoryPreflightError> {
    use std::os::unix::fs::FileExt;
    pagemap
        .read_exact_at(&mut [0; 8], 0)
        .map_err(PrivateMemoryPreflightError::Pagemap)
}

/// Proof for one successful worker overlay followed by independent observer sync.
///
/// Deliberately non-cloneable: publication consumes the current attempt's proof.
pub struct MemoryOverlayReceipt {
    generation: OpenedFileGeneration,
    stats: MemoryOverlayStats,
}

impl MemoryOverlayReceipt {
    /// Completes an overlay reply by observing writeback on a separate description.
    pub fn observe(stats: MemoryOverlayStats, observer: &File) -> anyhow::Result<Self> {
        sync_snapshot_artifact(observer, "RAM")?;
        Ok(Self {
            generation: opened_file_generation(observer, "overlaid RAM")?,
            stats,
        })
    }

    /// Returns counters from the actual completed worker operation.
    pub fn stats(&self) -> &MemoryOverlayStats {
        &self.stats
    }

    pub(super) fn validate(&self, file: &File) -> anyhow::Result<()> {
        anyhow::ensure!(
            opened_file_generation(file, "overlaid RAM")? == self.generation,
            "RAM overlay receipt does not match the publication generation"
        );
        Ok(())
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
