// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Publication proof for a retryable copy from untouched cold shmem.

use super::fs::OpenedFileGeneration;
use super::fs::opened_file_generation;
use anyhow::Context;
use openvmm_defs::rpc::MemoryCopyStats;
use std::fs::File;

/// Confirms separately opened cold writer/observer descriptions name the same output.
pub fn validate_destination_identity(observer: &File, writer: &File) -> anyhow::Result<()> {
    anyhow::ensure!(
        opened_file_generation(observer, "cold observer")?
            == opened_file_generation(writer, "cold writer")?,
        "cold RAM writer and observer do not name the same file generation"
    );
    Ok(())
}

/// One completed cold copy and independent observer sync, consumed at publication.
pub struct MemoryCopyReceipt {
    generation: OpenedFileGeneration,
    stats: MemoryCopyStats,
}

impl MemoryCopyReceipt {
    /// Observes writer errors without marking an untouched memfd source terminal.
    pub fn observe(stats: MemoryCopyStats, observer: &File) -> anyhow::Result<Self> {
        observer
            .sync_all()
            .context("independent cold RAM copy sync failed")?;
        Ok(Self {
            generation: opened_file_generation(observer, "copied cold RAM")?,
            stats,
        })
    }

    /// Counters for the completed copy, not private overlay zero counts.
    pub fn stats(&self) -> &MemoryCopyStats {
        &self.stats
    }

    pub(super) fn validate(&self, file: &File) -> anyhow::Result<()> {
        anyhow::ensure!(
            opened_file_generation(file, "copied cold RAM")? == self.generation,
            "cold RAM copy receipt does not match the publication generation"
        );
        Ok(())
    }
}

#[cfg(test)]
mod tests;
