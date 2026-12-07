// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! MicroVM launch state carried from the VM configuration to the VM worker
//! and the VM controller.

use super::MicrovmResources;
use super::MicrovmRestore;
use super::restore::ExpectedRestoreContract;
use super::validate_microvm_filesystem_private_storage;
use crate::Options;
use crate::cli_args::microvm::MachineProfileCli;
use crate::cli_args::microvm::SnapshotScratchRestoreModeCli;
use crate::vm_controller::MicrovmController;
use anyhow::Context;
use chipset_resources::microvm::MicrovmSnapshotBoundary;
use chipset_resources::microvm::MicrovmSnapshotBoundaryRequest;
use chipset_resources::microvm::MicrovmSnapshotScratchPolicy;
use openvmm_defs::config::Config;
use openvmm_defs::config::LoadMode;
use openvmm_defs::microvm::MicrovmFilesystemConfig;
use openvmm_defs::microvm::MicrovmNetworkConfig;
use openvmm_defs::worker::SharedMemoryFd;
use openvmm_helpers::snapshot::SnapshotManifest;
use openvmm_helpers::snapshot::microvm::MicrovmFilesystemSource;
use std::path::Path;
use std::path::PathBuf;
use std::time::Duration;

/// The only authoritative source of RAM for a guest-requested capture.
pub(crate) enum CaptureMemory {
    ColdMemfd {
        handle: std::fs::File,
        automatic_file: tempfile::NamedTempFile,
    },
    ColdSharedFile {
        handle: std::fs::File,
        automatic_file: Option<tempfile::NamedTempFile>,
    },
    RestoredWorkerMapping(super::RecapturePlan),
    RestoredClaimedPrivate(super::RecapturePlan),
}

impl CaptureMemory {
    pub(crate) fn supports_sealed_publication(&self) -> bool {
        matches!(
            self,
            Self::ColdMemfd { .. }
                | Self::RestoredWorkerMapping(_)
                | Self::RestoredClaimedPrivate(_)
        )
    }

    pub(crate) fn source_directory(&self) -> Option<&Path> {
        match self {
            Self::ColdSharedFile { .. } | Self::ColdMemfd { .. } => None,
            Self::RestoredWorkerMapping(plan) | Self::RestoredClaimedPrivate(plan) => {
                Some(&plan.source_directory)
            }
        }
    }

    pub(crate) fn validate(&self, memory_path: Option<&Path>, memory: u64) -> anyhow::Result<()> {
        match self {
            Self::ColdSharedFile {
                handle,
                automatic_file,
            } => {
                let path =
                    memory_path.context("microVM snapshot capture requires file-backed RAM")?;
                anyhow::ensure!(
                    handle
                        .metadata()
                        .context("failed to inspect snapshot RAM handle")?
                        .len()
                        == memory,
                    "snapshot RAM handle size does not match the VM"
                );
                if let Some(file) = automatic_file {
                    anyhow::ensure!(
                        file.path() == path,
                        "automatic snapshot memory backing path changed unexpectedly"
                    );
                }
            }
            Self::ColdMemfd {
                handle,
                automatic_file,
            } => {
                openvmm_helpers::snapshot::memory_copy::validate_destination_identity(
                    handle,
                    automatic_file.as_file(),
                )?;
            }
            Self::RestoredWorkerMapping(_) | Self::RestoredClaimedPrivate(_) => {}
        }
        Ok(())
    }
}

/// MicroVM state derived from the VM configuration before the VM worker is
/// launched.
pub(crate) struct MicrovmLaunch {
    active: bool,
    effective_command_line: Option<String>,
    resources: MicrovmResources,
    network: Option<MicrovmNetworkConfig>,
    filesystems: Vec<MicrovmFilesystemConfig>,
    snapshot_destination: Option<PathBuf>,
    snapshot_tier: Option<crate::cli_args::microvm::SnapshotTierCli>,
    memory_capacity: Option<u64>,
    snapshot_generation_id: Option<[u8; 16]>,
    snapshot_scratch_restore_mode: SnapshotScratchRestoreModeCli,
    capture_memory: Option<CaptureMemory>,
    restore: MicrovmRestore,
    claimed_snapshot: Option<openvmm_helpers::snapshot::restore::ClaimedSnapshot>,
    cold_memory_copy: Option<openvmm_defs::worker::ColdMemoryCopyBacking>,
    copy_pause_requested: bool,
    notifications: super::completion::CaptureNotifications,
}

impl MicrovmLaunch {
    /// Captures the microVM state of `vm_config` and prepares the RAM backing
    /// used by guest-requested snapshot capture.
    pub(crate) fn new(
        opt: &Options,
        vm_config: &Config,
        mut resources: MicrovmResources,
        mut restore: MicrovmRestore,
    ) -> anyhow::Result<Self> {
        anyhow::ensure!(
            opt.microvm.x_snapshot_memory_overlay_pause.is_none()
                || (opt.restore_snapshot.is_some()
                    && opt.microvm.snapshot_memory_restore_mode
                        == Some(
                            crate::cli_args::microvm::SnapshotMemoryRestoreModeCli::DirectClaimed
                        )),
            "--x-snapshot-memory-overlay-pause requires a direct-claimed restore"
        );
        if let Some(contract) = &restore.machine_contract {
            resources.console_attachment = super::restore::restore_console_contract_attachment(
                &contract.attachments,
                resources.console_attachment.as_ref(),
            )
            .cloned();
        }
        let effective_command_line = match &vm_config.load_mode {
            LoadMode::Linux {
                cmdline,
                boot_mode: openvmm_defs::config::LinuxDirectBootMode::MpTable,
                ..
            } => Some(cmdline.clone()),
            _ => None,
        };
        let snapshot_destination = opt.microvm.snapshot_destination.as_ref().map(|path| {
            if path.is_absolute() {
                path.clone()
            } else {
                std::env::current_dir().unwrap_or_default().join(path)
            }
        });
        if let Some(destination) = &snapshot_destination {
            super::validate_snapshot_destination(
                destination,
                restore
                    .recapture
                    .as_ref()
                    .map(|plan| plan.source_directory.as_path()),
            )?;
        }
        for root_path in resources
            .filesystem
            .iter()
            .flat_map(super::MicrovmFilesystemHost::root_paths)
        {
            validate_microvm_filesystem_private_storage(
                root_path,
                snapshot_destination.as_deref(),
                opt.restore_snapshot.as_deref(),
                opt.memory_backing_file().map(PathBuf::as_path),
            )?;
        }
        let snapshot_memory_file = if let Some(destination) = &snapshot_destination
            && opt.restore_snapshot.is_none()
            && opt.memory_backing_file().is_none()
        {
            let parent = destination
                .parent()
                .filter(|parent| !parent.as_os_str().is_empty())
                .unwrap_or(Path::new("."));
            let file = tempfile::Builder::new()
                .prefix(".openvmm-microvm-memory-")
                .tempfile_in(parent)
                .context("failed to create snapshot memory backing")?;
            openvmm_helpers::snapshot::fs::initialize_snapshot_memory_backing_file(
                file.as_file(),
                opt.memory_size(),
            )
            .context("failed to initialize snapshot memory backing")?;
            Some(file)
        } else {
            None
        };
        let snapshot_memory_handle =
            if snapshot_destination.is_some() && opt.restore_snapshot.is_none() {
                if let Some(file) = &snapshot_memory_file {
                    Some(
                        file.reopen()
                            .context("failed to duplicate automatic snapshot RAM handle")?,
                    )
                } else {
                    opt.memory_backing_file()
                        .map(|path| {
                            openvmm_helpers::shared_memory::open_memory_backing_file_handle(
                                path,
                                opt.memory_size(),
                            )
                        })
                        .transpose()?
                }
            } else {
                None
            };

        let (snapshot_tier, snapshot_generation_id, snapshot_scratch_restore_mode, memory_capacity) =
            if let Some(plan) = &restore.recapture {
                (
                    plan.tier,
                    plan.generation,
                    plan.scratch_restore_mode,
                    plan.memory_capacity,
                )
            } else {
                (
                    opt.microvm.snapshot_tier,
                    opt.microvm
                        .snapshot_generation_id
                        .map(|generation| generation.0),
                    opt.microvm
                        .snapshot_scratch_restore_mode
                        .unwrap_or_default(),
                    opt.microvm.memory_capacity.map(|capacity| capacity.0),
                )
            };
        let capture_memory = if snapshot_destination.is_none() {
            None
        } else if opt.restore_snapshot.is_some() {
            let plan = restore
                .recapture
                .take()
                .context("restored capture requires a validated recapture plan")?;
            Some(
                if opt.microvm.snapshot_memory_restore_mode
                    == Some(crate::cli_args::microvm::SnapshotMemoryRestoreModeCli::DirectClaimed)
                {
                    CaptureMemory::RestoredClaimedPrivate(plan)
                } else {
                    CaptureMemory::RestoredWorkerMapping(plan)
                },
            )
        } else {
            Some(CaptureMemory::ColdSharedFile {
                handle: snapshot_memory_handle
                    .context("microVM snapshot capture lost its exact RAM handle")?,
                automatic_file: snapshot_memory_file,
            })
        };
        Ok(Self {
            active: opt.machine == MachineProfileCli::Microvm,
            effective_command_line,
            resources,
            network: vm_config.microvm.network.clone(),
            filesystems: vm_config.microvm.filesystems.clone(),
            snapshot_destination,
            snapshot_tier,
            memory_capacity,
            snapshot_generation_id,
            snapshot_scratch_restore_mode,
            capture_memory,
            restore,
            claimed_snapshot: None,
            cold_memory_copy: None,
            copy_pause_requested: opt.microvm.x_snapshot_memory_copy_pause.is_some(),
            notifications: Default::default(),
        })
    }

    pub(crate) fn retain_claimed_snapshot(
        &mut self,
        lease: Option<openvmm_helpers::snapshot::restore::ClaimedSnapshot>,
    ) {
        self.claimed_snapshot = lease;
    }

    pub(crate) fn set_capture_notifications(
        &mut self,
        notifications: super::completion::CaptureNotifications,
    ) {
        self.notifications = notifications;
    }

    /// Duplicates the exact RAM handle used for guest-requested snapshot
    /// capture, as the VM worker's shared guest RAM.
    pub(crate) fn capture_shared_memory(
        &mut self,
        source_hypervisor: &str,
    ) -> anyhow::Result<Option<SharedMemoryFd>> {
        let cold_memfd = self.active
            && cfg!(target_os = "linux")
            && source_hypervisor == "kvm"
            && matches!(
                &self.capture_memory,
                Some(CaptureMemory::ColdSharedFile {
                    automatic_file: Some(_),
                    ..
                })
            );
        anyhow::ensure!(
            !self.copy_pause_requested || cold_memfd,
            "--x-snapshot-memory-copy-pause requires automatic Linux/KVM cold memfd RAM"
        );
        if cold_memfd {
            let Some(CaptureMemory::ColdSharedFile {
                handle,
                automatic_file,
            }) = self.capture_memory.take()
            else {
                unreachable!("memfd selection requires automatic cold output");
            };
            let file = automatic_file
                .as_ref()
                .context("missing automatic RAM owner")?
                .reopen()
                .context("failed to reopen automatic RAM for the worker")?;
            openvmm_helpers::snapshot::memory_copy::validate_destination_identity(&handle, &file)?;
            file.try_lock()
                .context("automatic RAM is locked by another holder")?;
            self.cold_memory_copy = Some(openvmm_defs::worker::ColdMemoryCopyBacking {
                ranges: Self::memory_ranges(handle.metadata()?.len())?,
                file,
            });
            self.capture_memory = Some(CaptureMemory::ColdMemfd {
                handle,
                automatic_file: automatic_file.context("missing automatic RAM output")?,
            });
            return Ok(None);
        }
        let Some(CaptureMemory::ColdSharedFile { handle: file, .. }) = &self.capture_memory else {
            return Ok(None);
        };
        let file = file
            .try_clone()
            .context("failed to duplicate snapshot RAM handle for worker")?;
        let shared_memory = openvmm_helpers::shared_memory::file_to_shared_memory_fd(file)?;
        Ok(Some(shared_memory))
    }

    pub(crate) fn private_memory_backing(
        file: std::fs::File,
        memory: u64,
    ) -> anyhow::Result<openvmm_defs::worker::InPlaceMemoryBacking> {
        Ok(openvmm_defs::worker::InPlaceMemoryBacking {
            file,
            ranges: Self::memory_ranges(memory)?,
        })
    }

    fn memory_ranges(memory: u64) -> anyhow::Result<Vec<(memory_range::MemoryRange, u64)>> {
        Ok(
            openvmm_helpers::snapshot::microvm::canonical_microvm_memory_ranges(memory)?
                .into_iter()
                .map(|range| {
                    (
                        memory_range::MemoryRange::new(
                            range.gpa_start..range.gpa_start + range.length,
                        ),
                        range.file_offset,
                    )
                })
                .collect(),
        )
    }

    pub(crate) fn take_cold_memory_copy(
        &mut self,
    ) -> Option<openvmm_defs::worker::ColdMemoryCopyBacking> {
        self.cold_memory_copy.take()
    }

    /// Returns the time allowed for post-restore guest repair, if required.
    pub(crate) fn restore_gate_timeout(&self, opt: &Options) -> Option<Duration> {
        self.restore
            .gate_required
            .then_some(Duration::from_millis(opt.microvm.restore_gate_timeout_ms))
    }

    /// Takes the sender that seals the time fields of a time ABI restore
    /// packet, for the restoring worker.
    pub(crate) fn take_restore_time_record(
        &mut self,
    ) -> Option<mesh::OneshotSender<chipset_resources::microvm_time::RestoreTimeRecord>> {
        self.resources.restore_time_record.take()
    }

    /// Takes the receiver notified when the guest first selects a time ABI
    /// restore packet, for the restoring worker's profile.
    pub(crate) fn take_restore_packet_selected(&mut self) -> Option<mesh::OneshotReceiver<()>> {
        self.resources.restore_packet_selected.take()
    }

    /// Creates the channels that carry restore-acknowledgement and capture
    /// boundaries from the VM worker to the VM controller.
    pub(crate) fn snapshot_channels(
        &mut self,
    ) -> (
        Option<mesh::Receiver<MicrovmSnapshotBoundaryRequest>>,
        Option<mesh::Sender<MicrovmSnapshotBoundary>>,
        Option<mesh::Receiver<MicrovmSnapshotBoundary>>,
    ) {
        let snapshot_boundary_requests = self.resources.snapshot_requests.take();
        let (snapshot_ready, snapshot_requests) = if snapshot_boundary_requests.is_some() {
            let (ready, requests) = mesh::channel();
            (Some(ready), Some(requests))
        } else {
            (None, None)
        };
        (
            snapshot_boundary_requests,
            snapshot_ready,
            snapshot_requests,
        )
    }

    /// Returns the machine contract a microVM snapshot must match to be
    /// restored with this configuration.
    pub(crate) fn expected_restore_contract<'a>(
        &'a self,
        opt: &Options,
        manifest: &SnapshotManifest,
        expected_hypervisor: &'a str,
    ) -> anyhow::Result<Option<ExpectedRestoreContract<'a>>> {
        if opt.machine != MachineProfileCli::Microvm {
            return Ok(None);
        }
        let scratch_policy = if manifest
            .machine_contract
            .as_ref()
            .and_then(|contract| contract.microvm_sandbox_blocks.last())
            .is_some_and(|block| {
                block.artifact == openvmm_helpers::snapshot::format::SCRATCH_FILE_NAME
            }) {
            MicrovmSnapshotScratchPolicy::Paired
        } else {
            MicrovmSnapshotScratchPolicy::Fresh
        };
        let saved_blocks = manifest
            .machine_contract
            .as_ref()
            .context("microVM restore requires a machine contract")?
            .microvm_sandbox_blocks
            .as_slice();
        let sandbox_blocks = crate::storage_builder::microvm::restore_snapshot_block_contract(
            &self.resources.sandbox_block_sources,
            scratch_policy,
            saved_blocks,
            opt.microvm
                .restore_generation_id
                .map(|generation| generation.0),
        )?;
        let resources = &self.resources;
        Ok(Some((
            expected_hypervisor,
            self.effective_command_line
                .as_deref()
                .context("microVM restore requires an effective command line")?,
            self.network
                .as_ref()
                .zip(resources.egress_policy.as_ref())
                .zip(resources.network_attachment.as_ref())
                .map(|((network, policy), attachment)| (network, policy, attachment)),
            self.filesystems
                .first()
                .zip(resources.filesystem.as_ref())
                .map(|(config, host)| MicrovmFilesystemSource {
                    config,
                    canonical_host_path: &host.root_path,
                    attachment: host.attachment.clone(),
                    children: host
                        .children
                        .iter()
                        .map(|(root_path, attachment)| (root_path.as_path(), attachment))
                        .collect(),
                }),
            resources.console_attachment.as_ref(),
            resources.control_console_attachment.as_ref(),
            sandbox_blocks,
        )))
    }

    /// Returns the path of the file backing guest RAM, including the automatic
    /// snapshot RAM backing.
    pub(crate) fn memory_backing_file(&self, opt: &Options) -> Option<PathBuf> {
        if opt.restore_snapshot.is_some() {
            return None;
        }
        opt.memory_backing_file()
            .cloned()
            .or_else(|| match &self.capture_memory {
                Some(CaptureMemory::ColdSharedFile {
                    automatic_file: Some(file),
                    ..
                }) => Some(file.path().to_owned()),
                _ => None,
            })
    }

    /// Hands the microVM state over to the VM controller.
    pub(crate) fn into_controller(
        self,
        opt: &Options,
        source_hypervisor: String,
        snapshot_requests: Option<mesh::Receiver<MicrovmSnapshotBoundary>>,
    ) -> MicrovmController {
        MicrovmController {
            active: self.active,
            capture_memory: self.capture_memory,
            memory_capacity: self.memory_capacity,
            snapshot_requests,
            snapshot_destination: self.snapshot_destination,
            snapshot_publish_pause: opt.microvm.x_snapshot_publish_pause.clone(),
            snapshot_publish_pause_before_staging: opt
                .microvm
                .x_snapshot_publish_pause_before_staging
                .clone(),
            snapshot_publish_pause_after_rename: opt
                .microvm
                .x_snapshot_publish_pause_after_rename
                .clone(),
            snapshot_memory_overlay_pause: opt.microvm.x_snapshot_memory_overlay_pause.clone(),
            snapshot_memory_copy_pause: opt.microvm.x_snapshot_memory_copy_pause.clone(),
            snapshot_memory_export: opt.microvm.x_snapshot_memory_export.unwrap_or_default(),
            snapshot_tier: self.snapshot_tier,
            snapshot_generation_id: self.snapshot_generation_id,
            snapshot_scratch_restore_mode: self.snapshot_scratch_restore_mode,
            source_hypervisor,
            effective_command_line: self.effective_command_line,
            resources: self.resources,
            network: self.network,
            filesystems: self.filesystems,
            _private_scratch_dir: self.restore.private_scratch_dir,
            claimed_snapshot: self.claimed_snapshot,
            single_process: opt.single_process,
            notifications: self.notifications,
            ..Default::default()
        }
    }
}

#[cfg(test)]
pub(crate) mod tests;
