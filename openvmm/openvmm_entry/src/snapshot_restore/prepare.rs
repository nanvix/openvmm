// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Validation of an opened snapshot generation against the VM configuration,
//! and preparation of the private or claimed shared RAM and saved state it restores.

use crate::Options;
use crate::cli_args::microvm::SnapshotMemoryRestoreModeCli;
use crate::microvm;
use anyhow::Context;
use openvmm_helpers::snapshot::restore::ClaimedSnapshot;
use openvmm_helpers::snapshot::restore::SnapshotMemoryRestoreMode;
use std::path::Path;

/// An opened snapshot generation, validated against the VM configuration and
/// prepared for the VM worker.
pub(crate) struct PreparedSnapshotRestore {
    pub(crate) shared_memory: openvmm_defs::worker::SharedMemoryFd,
    pub(crate) guards: openvmm_defs::worker::SnapshotRestoreGuards,
    pub(crate) saved_state: mesh::payload::message::ProtobufMessage,
    /// The time ABI restore of a microVM.
    pub(crate) restore_time: Option<microvm::TimeAbiRestore>,
    pub(crate) copy_on_write: bool,
    pub(crate) claimed: Option<ClaimedSnapshot>,
    pub(crate) in_place_memory: Option<openvmm_defs::worker::InPlaceMemoryBacking>,
}

pub(crate) struct MemoryRestoreOptions<'a> {
    pub(crate) mode: SnapshotMemoryRestoreMode,
    pub(crate) destination: Option<&'a Path>,
    pub(crate) pause_after_claim: Option<&'a Path>,
}

/// Validate an opened snapshot generation against the current VM config.
/// Returns the shared memory handle, lifetime guards, and saved device state.
pub(super) fn prepare_snapshot_restore(
    snapshot: openvmm_helpers::snapshot::restore::OpenedSnapshot,
    opt: &Options,
    microvm: &microvm::MicrovmLaunch,
    expected_hypervisor: &str,
) -> anyhow::Result<PreparedSnapshotRestore> {
    opt.validate_microvm_recapture_options()?;
    let mode = match opt.microvm.snapshot_memory_restore_mode.unwrap_or_default() {
        SnapshotMemoryRestoreModeCli::CopyOnWrite => SnapshotMemoryRestoreMode::CopyOnWrite,
        SnapshotMemoryRestoreModeCli::DirectClaimed => {
            anyhow::ensure!(
                cfg!(target_os = "linux") && expected_hypervisor == "kvm",
                "direct-claimed RAM requires Linux/KVM"
            );
            SnapshotMemoryRestoreMode::DirectClaimed
        }
    };
    let base_memory_size = snapshot.manifest().memory_size_bytes;
    let expected_microvm_contract =
        microvm.expected_restore_contract(opt, snapshot.manifest(), expected_hypervisor)?;
    let hooks = virt::time_abi::TimeAbiTestHooks::parse(&opt.microvm.x_time_abi_test_hook)?;
    let time_abi = microvm::TimeAbiRestoreOptions {
        cpu_profile: opt.microvm.cpu_profile.as_deref().unwrap_or("auto"),
        hooks: &hooks,
    };
    prepare_snapshot_restore_for_config(
        snapshot,
        base_memory_size,
        opt.memory_size(),
        opt.processors,
        expected_microvm_contract.map(|contract| (contract, time_abi)),
        MemoryRestoreOptions {
            mode,
            destination: opt.microvm.snapshot_destination.as_deref(),
            pause_after_claim: opt.microvm.x_snapshot_restore_pause_after_claim.as_deref(),
        },
    )
}

/// Validates an opened snapshot generation against a VM configuration and
/// prepares it for the VM worker. A microVM restore passes the contract the
/// snapshot must match and the options of its time ABI restore.
pub(crate) fn prepare_snapshot_restore_for_config(
    snapshot: openvmm_helpers::snapshot::restore::OpenedSnapshot,
    expected_memory_size: u64,
    selected_memory_size: u64,
    expected_vp_count: u32,
    microvm: Option<(
        microvm::ExpectedRestoreContract<'_>,
        microvm::TimeAbiRestoreOptions<'_>,
    )>,
    memory: MemoryRestoreOptions<'_>,
) -> anyhow::Result<PreparedSnapshotRestore> {
    let artifact_prepare = openvmm_defs::profile::ProfileSpan::start();
    let manifest = snapshot.manifest();
    // Validate manifest against current VM config.
    openvmm_helpers::snapshot::validate_manifest(
        manifest,
        crate::GUEST_ARCH,
        expected_memory_size,
        expected_vp_count,
        crate::system_page_size(),
    )?;
    let restore_time = microvm
        .map(|(contract, time_abi)| {
            microvm::validate_restore_contract(
                manifest,
                expected_memory_size,
                expected_vp_count,
                contract,
                time_abi,
            )
        })
        .transpose()?;

    // The manifest and state.bin inventories describe the same machine boundary.
    // Require them to agree before worker and partition construction.
    let state_msg: mesh::payload::message::ProtobufMessage =
        mesh::payload::decode(snapshot.state_bytes())
            .context("failed to decode saved state from snapshot")?;
    if let Some(contract) = &manifest.machine_contract {
        let inventory_msg: mesh::payload::message::ProtobufMessage =
            mesh::payload::decode(snapshot.state_bytes())
                .context("failed to decode saved state inventory from snapshot")?;
        let saved_state: openvmm_defs::worker::SavedState = inventory_msg
            .parse()
            .context("failed to parse saved state inventory from snapshot")?;
        anyhow::ensure!(
            saved_state.inventory == contract.state_unit_names,
            "snapshot manifest state-unit inventory does not match state.bin"
        );
    }

    #[cfg(target_os = "linux")]
    if memory.mode == SnapshotMemoryRestoreMode::DirectClaimed {
        snapshot.preflight_private_memory(crate::system_page_size())?;
    }
    let (memory_file, snapshot, claimed) = if manifest.restore_policy
        == openvmm_helpers::snapshot::format::SNAPSHOT_RESTORE_POLICY_RESUME
    {
        let claimed = snapshot.claim_instance(memory.mode, memory.destination)?;
        if let Some(marker) = memory.pause_after_claim {
            pause_after_claim(marker, std::time::Duration::from_secs(60))?;
        }
        let file = claimed.duplicate_memory_file_for_mapping()?;
        (file, None, Some(claimed))
    } else {
        anyhow::ensure!(
            memory.mode == SnapshotMemoryRestoreMode::CopyOnWrite,
            "direct-claimed RAM requires an instance-checkpoint resume snapshot"
        );
        snapshot.claim_for_restore()?;
        let file = snapshot.duplicate_memory_file_for_mapping(expected_memory_size)?;
        (file, Some(snapshot), None)
    };

    artifact_prepare.complete(
        "restore",
        "artifact_prepare",
        openvmm_defs::profile::ProfileCounters {
            logical_bytes: Some(selected_memory_size),
            ..Default::default()
        },
    );

    let cow_section_create = openvmm_defs::profile::ProfileSpan::start();
    let in_place = memory.mode == SnapshotMemoryRestoreMode::DirectClaimed;
    let copy_on_write = true;
    let in_place_memory = if in_place {
        Some(microvm::MicrovmLaunch::private_memory_backing(
            memory_file.try_clone()?,
            expected_memory_size,
            false,
        )?)
    } else {
        None
    };
    let shared_memory = if copy_on_write {
        openvmm_helpers::shared_memory::file_to_copy_on_write_memory_fd(memory_file)?
    } else {
        openvmm_helpers::shared_memory::file_to_shared_memory_fd(memory_file)?
    };
    cow_section_create.complete(
        "restore",
        if !in_place {
            "cow_section_create"
        } else {
            "direct_claimed_section_create"
        },
        openvmm_defs::profile::ProfileCounters {
            logical_bytes: Some(expected_memory_size),
            ..Default::default()
        },
    );
    let guards = if let Some(claimed) = &claimed {
        claimed.duplicate_guards()?
    } else {
        let snapshot = snapshot.context("copy-on-write restore lost its opened generation")?;
        snapshot.validate_memory_generation(expected_memory_size)?;
        let (_, _, guards) = snapshot.into_parts();
        guards
    };

    Ok(PreparedSnapshotRestore {
        shared_memory,
        guards,
        saved_state: state_msg,
        restore_time,
        copy_on_write,
        claimed,
        in_place_memory,
    })
}

fn pause_after_claim(marker: &Path, timeout: std::time::Duration) -> anyhow::Result<()> {
    std::fs::File::create_new(marker)
        .context("failed to create restore-after-claim pause marker")?;
    let start = std::time::Instant::now();
    while marker
        .try_exists()
        .context("failed to inspect restore-after-claim pause marker")?
    {
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            break;
        }
        std::thread::sleep(remaining.min(std::time::Duration::from_millis(10)));
    }
    Ok(())
}

#[cfg(test)]
mod tests;
