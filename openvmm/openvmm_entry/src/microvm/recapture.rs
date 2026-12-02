// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Capture policy inherited from an opened restore generation.
//!
//! The recapture prototype excludes snapshots with host shares, whether a
//! single directory or an aggregate; ordinary restores retain their policies.

use crate::Options;
use crate::cli_args::microvm::SnapshotScratchRestoreModeCli;
use crate::cli_args::microvm::SnapshotTierCli;
use anyhow::Context;
use openvmm_helpers::snapshot::SnapshotManifest;
use openvmm_helpers::snapshot::microvm::is_ram_upper_snapshot;
use std::path::Path;
use std::path::PathBuf;

/// Validated successor policy, computed before scratch materialization or a
/// single-use restore claim. These values, not the caller's cold-boot defaults,
/// describe the next capture.
#[derive(Debug)]
pub(crate) struct RecapturePlan {
    pub(crate) tier: Option<SnapshotTierCli>,
    pub(crate) generation: Option<[u8; 16]>,
    pub(crate) scratch_restore_mode: SnapshotScratchRestoreModeCli,
    pub(crate) memory_capacity: Option<u64>,
    /// Canonical source directory, excluded from capture's temporary files.
    pub(crate) source_directory: PathBuf,
}

impl RecapturePlan {
    pub(super) fn new(opt: &Options, manifest: &SnapshotManifest) -> anyhow::Result<Self> {
        opt.validate_microvm_recapture_options()?;
        let contract = manifest
            .machine_contract
            .as_ref()
            .context("recapturable microVM restore requires a machine contract")?;
        anyhow::ensure!(
            contract.microvm_filesystem.is_none(),
            "recapturable microVM restore does not support host shares"
        );
        let tier = match manifest.snapshot_tier.as_str() {
            "" => {
                anyhow::ensure!(
                    contract.microvm_sandbox_blocks.is_empty(),
                    "recapturable untiered microVM restore requires no sandbox blocks"
                );
                None
            }
            openvmm_helpers::snapshot::format::SNAPSHOT_TIER_WORKLOAD_START => {
                Some(SnapshotTierCli::WorkloadStart)
            }
            openvmm_helpers::snapshot::format::SNAPSHOT_TIER_INSTANCE_CHECKPOINT => {
                Some(SnapshotTierCli::InstanceCheckpoint)
            }
            tier => anyhow::bail!("recapturable microVM restore does not support tier '{tier}'"),
        };
        anyhow::ensure!(
            opt.microvm.snapshot_tier.is_none() || opt.microvm.snapshot_tier == tier,
            "recapturable microVM restore must keep the snapshot tier"
        );
        let ram_upper = is_ram_upper_snapshot(
            &contract.effective_command_line,
            &contract.microvm_sandbox_blocks,
        )?;
        let requested_generation = opt.microvm.snapshot_generation_id.map(|id| id.0);
        let generation = if tier.is_none() {
            anyhow::ensure!(
                requested_generation.is_none(),
                "--snapshot-generation-id requires microVM sandbox blocks"
            );
            None
        } else {
            let recorded = contract
                .microvm_sandbox_blocks
                .first()
                .and_then(|block| <[u8; 16]>::try_from(block.identity.as_slice()).ok())
                .context("recapturable workload snapshot requires a storage generation")?;
            if ram_upper {
                anyhow::ensure!(
                    requested_generation.is_none() || requested_generation == Some(recorded),
                    "RAM-upper recapture must keep the snapshot's storage generation"
                );
                Some(recorded)
            } else {
                let generation = requested_generation
                    .context("paired-scratch recapture requires a new --snapshot-generation-id")?;
                anyhow::ensure!(
                    generation != [0; 16] && generation != recorded,
                    "paired-scratch recapture requires a new nonzero storage generation"
                );
                Some(generation)
            }
        };
        let scratch_restore_mode = opt
            .microvm
            .snapshot_scratch_restore_mode
            .unwrap_or_default();
        if ram_upper || tier.is_none() {
            anyhow::ensure!(
                opt.microvm.snapshot_scratch_restore_mode.is_none(),
                "--snapshot-scratch-restore-mode does not apply to a snapshot without scratch"
            );
        } else if let Some(tier) = tier {
            scratch_restore_mode.validate_for_tier(tier)?;
        }
        let source_directory = fs_err::canonicalize(
            opt.restore_snapshot
                .as_deref()
                .context("recapturable microVM restore requires a snapshot path")?,
        )
        .context("failed to resolve recapture source directory")?;
        validate_snapshot_destination(
            opt.microvm
                .snapshot_destination
                .as_deref()
                .context("recapturable microVM restore requires a destination")?,
            Some(&source_directory),
        )?;
        Ok(Self {
            tier,
            generation,
            scratch_restore_mode,
            memory_capacity: (contract.memory_expansion_version != 0)
                .then_some(contract.memory_capacity_bytes),
            source_directory,
        })
    }
}

/// Checks startup and capture destinations independently of RAM backing.
/// `source_directory`, when present, is the plan's canonical restore directory.
pub(crate) fn validate_snapshot_destination(
    destination: &Path,
    source_directory: Option<&Path>,
) -> anyhow::Result<()> {
    let parent = destination
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let metadata = fs_err::symlink_metadata(parent)
        .with_context(|| format!("failed to inspect snapshot parent {}", parent.display()))?;
    anyhow::ensure!(
        metadata.file_type().is_dir(),
        "snapshot parent is not a directory: {}",
        parent.display()
    );
    anyhow::ensure!(
        fs_err::symlink_metadata(destination)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
        "snapshot destination already exists or cannot be inspected: {}",
        destination.display()
    );
    if let Some(source) = source_directory {
        let parent = fs_err::canonicalize(parent).context("failed to resolve snapshot parent")?;
        anyhow::ensure!(
            !parent.starts_with(source),
            "recapture destination parent must not be the source snapshot or lie inside it: {}",
            destination.display()
        );
    }
    Ok(())
}

#[cfg(test)]
pub(crate) mod tests;
