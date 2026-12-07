// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! MicroVM snapshot capture, guest exit, and teardown handling of the VM controller.

mod memory;
#[cfg(test)]
mod recapture_tests;
#[cfg(all(test, target_os = "linux"))]
mod seal_tests;

use super::VmController;
use super::VmControllerEvent;
use crate::microvm::CaptureMemory;
use crate::microvm::MicrovmResources;
use anyhow::Context;
use chipset_resources::microvm::MicrovmSnapshotBoundary;
use chipset_resources::microvm::MicrovmSnapshotBoundaryKind;
use mesh::rpc::RpcSend;
use openvmm_defs::rpc::SnapshotQuiesceError;
use openvmm_defs::rpc::VmRpc;
use std::path::PathBuf;

/// MicroVM state owned by the VM controller.
#[derive(Default)]
pub(crate) struct MicrovmController {
    /// Whether the microVM machine profile is selected.
    pub(crate) active: bool,
    /// Cold shared/private RAM, reusable restored RAM, or claimed private RAM.
    pub(crate) capture_memory: Option<CaptureMemory>,
    /// Immutable RAM capacity reserved in captured snapshots.
    pub(crate) memory_capacity: Option<u64>,
    /// Restore-acknowledgement or capture boundaries established by the VM worker.
    pub(crate) snapshot_requests: Option<mesh::Receiver<MicrovmSnapshotBoundary>>,
    /// Directory receiving a guest-requested snapshot.
    pub(crate) snapshot_destination: Option<PathBuf>,
    /// Testing-only marker at which publication waits before its final rename.
    pub(crate) snapshot_publish_pause: Option<PathBuf>,
    pub(crate) snapshot_publish_pause_before_staging: Option<PathBuf>,
    pub(crate) snapshot_publish_pause_after_rename: Option<PathBuf>,
    pub(crate) snapshot_memory_overlay_pause: Option<PathBuf>,
    pub(crate) snapshot_memory_copy_pause: Option<PathBuf>,
    /// Testing-only exporter selection and same-paused-memory verification.
    pub(crate) snapshot_memory_export: crate::cli_args::microvm::SnapshotMemoryExportCli,
    /// Sandbox capture tier of a guest-requested snapshot.
    pub(crate) snapshot_tier: Option<crate::cli_args::microvm::SnapshotTierCli>,
    /// Caller-supplied immutable storage generation of the sandbox blocks,
    /// which a capture of a tier that binds them records.
    pub(crate) snapshot_generation_id: Option<[u8; 16]>,
    /// Restore-time materialization policy recorded for paired scratch.
    pub(crate) snapshot_scratch_restore_mode:
        crate::cli_args::microvm::SnapshotScratchRestoreModeCli,
    /// Hypervisor backend recorded in captured machine contracts.
    pub(crate) source_hypervisor: String,
    /// Effective kernel command line of the MP-table boot.
    pub(crate) effective_command_line: Option<String>,
    /// Host attachments and cleanup guards of the microVM devices.
    pub(crate) resources: MicrovmResources,
    /// Static identity of the microVM virtio-net device.
    pub(crate) network: Option<openvmm_defs::microvm::MicrovmNetworkConfig>,
    /// Guest-visible policies of the active microVM filesystems, in virtio-fs
    /// slot order.
    pub(crate) filesystems: Vec<openvmm_defs::microvm::MicrovmFilesystemConfig>,
    /// Private copy of a paired scratch image, kept alive for the VM lifetime.
    pub(crate) _private_scratch_dir: Option<tempfile::TempDir>,
    /// Durable instance claim and inode locks, retained through worker teardown.
    pub(crate) claimed_snapshot: Option<openvmm_helpers::snapshot::restore::ClaimedSnapshot>,
    pub(crate) single_process: bool,
    pub(crate) notifications: crate::microvm::completion::CaptureNotifications,
    pub(crate) publication_memory: Option<tempfile::NamedTempFile>,
    pub(crate) _sealed_files: Vec<openvmm_defs::worker::CloseOnly<std::fs::File>>,
    pub(crate) _sealed_claim: Option<
        openvmm_defs::worker::CloseOnly<openvmm_helpers::snapshot::restore::ClaimedSnapshot>,
    >,
}

fn capture_pidfds_available() -> bool {
    #[cfg(target_os = "linux")]
    {
        pal::unix::process::pidfd_open(std::process::id()).is_ok()
    }
    #[cfg(not(target_os = "linux"))]
    false
}

#[cfg(target_os = "linux")]
fn retire_automatic_capture_file(
    temporary: tempfile::NamedTempFile,
) -> anyhow::Result<(std::fs::File, PathBuf)> {
    use std::os::unix::fs::MetadataExt;

    let (file, path) = temporary.into_parts();
    let path = path
        .keep()
        .context("failed to disarm capture temporary pathname cleanup")?;
    let expected = file.metadata()?;
    match std::fs::symlink_metadata(&path) {
        Ok(actual) => {
            anyhow::ensure!(
                actual.is_file()
                    && !actual.file_type().is_symlink()
                    && (actual.dev(), actual.ino()) == (expected.dev(), expected.ino()),
                "capture temporary pathname no longer names the owned file"
            );
            std::fs::remove_file(&path).context("failed to remove owned capture temporary")?;
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => return Err(error.into()),
    }
    let parent = path
        .parent()
        .context("capture temporary has no parent")?
        .to_owned();
    Ok((file, parent))
}

impl MicrovmController {
    pub(crate) fn supports_sealed_publication(&self) -> bool {
        self.active
            && self.single_process
            && self.source_hypervisor == "kvm"
            && self
                .capture_memory
                .as_ref()
                .is_some_and(CaptureMemory::supports_sealed_publication)
            && capture_pidfds_available()
    }

    fn seal_local_capture_files(&mut self, destination: &std::path::Path) -> anyhow::Result<()> {
        #[cfg(target_os = "linux")]
        {
            use openvmm_defs::worker::CloseOnly;
            use std::os::unix::fs::MetadataExt;

            let mut parents = vec![
                destination
                    .parent()
                    .context("capture destination has no parent")?
                    .to_owned(),
            ];
            if let Some(memory) = self.capture_memory.take() {
                match memory {
                    CaptureMemory::ColdMemfd {
                        handle,
                        automatic_file,
                    } => {
                        let (file, parent) = retire_automatic_capture_file(automatic_file)?;
                        parents.push(parent);
                        self._sealed_files
                            .extend([CloseOnly::new(handle), CloseOnly::new(file)]);
                    }
                    CaptureMemory::RestoredWorkerMapping(_)
                    | CaptureMemory::RestoredClaimedPrivate(_) => {}
                    CaptureMemory::ColdSharedFile { .. } => {
                        anyhow::bail!("shared RAM cannot be sealed")
                    }
                }
            }
            if let Some(temporary) = self.publication_memory.take() {
                let (file, parent) = retire_automatic_capture_file(temporary)?;
                parents.push(parent);
                self._sealed_files.push(CloseOnly::new(file));
            }
            for source in &mut self.resources.sandbox_block_sources {
                if let Some(file) = source.file.take() {
                    self._sealed_files.push(CloseOnly::new(file));
                }
            }
            self._sealed_claim = self.claimed_snapshot.take().map(CloseOnly::new);
            if let Some(directory) = self._private_scratch_dir.take() {
                parents.push(
                    directory
                        .path()
                        .parent()
                        .context("private scratch has no parent")?
                        .to_owned(),
                );
                directory
                    .close()
                    .context("failed to remove owned private scratch copy")?;
            }
            for cleanup in [
                self.resources.console_socket_cleanup.take(),
                self.resources.control_console_socket_cleanup.take(),
            ]
            .into_iter()
            .flatten()
            {
                parents.push(cleanup.remove_for_capture()?);
            }
            let mut synced = std::collections::BTreeSet::new();
            for parent in parents {
                let directory = std::fs::File::open(&parent)?;
                let metadata = directory.metadata()?;
                anyhow::ensure!(
                    metadata.is_dir(),
                    "capture cleanup parent is not a directory"
                );
                if synced.insert((metadata.dev(), metadata.ino())) {
                    directory
                        .sync_all()
                        .context("failed to sync pre-acknowledgement capture cleanup")?;
                }
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = destination;
            anyhow::bail!("capture sealing requires Linux")
        }
    }

    fn validate_snapshot_capture(
        &self,
        scratch_policy: chipset_resources::microvm::MicrovmSnapshotScratchPolicy,
    ) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.active,
            "guest-requested snapshot capture requires the microVM profile"
        );
        anyhow::ensure!(
            matches!(self.source_hypervisor.as_str(), "kvm" | "mshv" | "whp"),
            "microVM snapshot source backend must be KVM, MSHV, or WHP"
        );
        let command_line = self
            .effective_command_line
            .as_deref()
            .context("microVM snapshot capture requires an effective command line")?;
        let ram_upper = openvmm_defs::microvm::ramfs_overlay_requested(command_line)?;
        let sources = &self.resources.sandbox_block_sources;
        if ram_upper {
            anyhow::ensure!(
                sources.len() == 1
                    && sources[0].role == openvmm_defs::microvm::MicrovmSandboxBlockRole::Distro
                    && sources[0].read_only
                    && sources[0].file.is_some(),
                "RAM-upper workload snapshot requires exactly one read-only file-backed distro block and no scratch"
            );
        } else {
            anyhow::ensure!(
                sources.is_empty()
                    || (sources.len() == 2
                        && sources.last().is_some_and(|source| {
                            source.role == openvmm_defs::microvm::MicrovmSandboxBlockRole::Scratch
                        })),
                "microVM snapshot requires either no blocks or a distro layer and scratch"
            );
        }
        if sources.is_empty() {
            anyhow::ensure!(
                self.snapshot_tier.is_none(),
                "blockless microVM snapshot capture does not use a tier"
            );
        } else {
            let tier = self
                .snapshot_tier
                .context("microVM sandbox snapshot capture requires a tier")?;
            let paired_scratch =
                scratch_policy == chipset_resources::microvm::MicrovmSnapshotScratchPolicy::Paired;
            anyhow::ensure!(
                paired_scratch == tier.requires_paired_scratch(),
                "snapshot tier '{}' requires {} scratch capture",
                tier.manifest_name(),
                if tier.requires_paired_scratch() {
                    "paired"
                } else {
                    "fresh"
                }
            );
            if ram_upper {
                anyhow::ensure!(
                    tier.binds_blocks(),
                    "RAM-upper snapshot capture requires a workload tier"
                );
                let generation = self
                    .snapshot_generation_id
                    .context("RAM-upper snapshot capture requires a storage generation")?;
                let blocks = crate::storage_builder::microvm::capture_snapshot_block_contract(
                    sources,
                    scratch_policy,
                    Some(generation),
                    self.snapshot_scratch_restore_mode.manifest_name(),
                )?;
                openvmm_helpers::snapshot::microvm::is_ram_upper_snapshot(command_line, &blocks)?;
            }
        }
        Ok(())
    }

    fn snapshot_scratch_file(
        &self,
        blocks: &[openvmm_helpers::snapshot::microvm::SnapshotMicrovmSandboxBlock],
    ) -> anyhow::Result<Option<&std::fs::File>> {
        blocks
            .iter()
            .any(|block| {
                block.role == "scratch"
                    && block.artifact == openvmm_helpers::snapshot::format::SCRATCH_FILE_NAME
            })
            .then(|| {
                self.resources
                    .sandbox_block_sources
                    .iter()
                    .find(|source| {
                        source.role == openvmm_defs::microvm::MicrovmSandboxBlockRole::Scratch
                    })
                    .and_then(|source| source.file.as_ref())
                    .context("paired snapshot lost its scratch backing handle")
            })
            .transpose()
    }
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct MicrovmTeardownStatus {
    pub(crate) vm_worker_stopped: bool,
    pub(crate) auxiliary_workers_stopped: bool,
}

impl MicrovmTeardownStatus {
    pub(crate) fn complete(self) -> bool {
        self.vm_worker_stopped && self.auxiliary_workers_stopped
    }

    /// Fails a run whose workers did not stop cleanly when `enforce` is set.
    pub(crate) fn enforce(self, enforce: bool, result: anyhow::Result<i32>) -> anyhow::Result<i32> {
        if enforce && !self.complete() {
            let teardown_error = MicrovmTeardownError(self);
            return match result {
                Ok(_) => Err(teardown_error.into()),
                Err(error) => Err(error.context(teardown_error)),
            };
        }
        result
    }
}

#[derive(Debug)]
pub(crate) struct MicrovmTeardownError(pub(crate) MicrovmTeardownStatus);

impl std::fmt::Display for MicrovmTeardownError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str("one or more microVM workers failed to stop cleanly")
    }
}

impl std::error::Error for MicrovmTeardownError {}

pub(super) enum GuestSnapshotAction {
    Continue,
    Terminate { exit_code: i32 },
    Failed { error: String },
}

struct SnapshotBoundaryController<'a> {
    microvm: &'a mut MicrovmController,
    vm_rpc: &'a mesh::Sender<VmRpc>,
    memory_backing_file: Option<&'a std::path::Path>,
    memory: u64,
    processors: u32,
}

async fn guest_exit_event(
    code: i32,
    drain: Option<crate::microvm::output::MicrovmOutputDrain>,
) -> VmControllerEvent {
    if let Some(drain) = drain
        && let Err(error) = drain.drain().await
    {
        tracing::error!(
            error = error.as_ref() as &dyn std::error::Error,
            "failed to drain microVM console output before exit"
        );
        return VmControllerEvent::ExitFailed {
            error: format!("failed to drain microVM console output: {error:#}"),
        };
    }
    VmControllerEvent::ExitRequested { code }
}

impl VmController {
    pub(super) async fn request_exit(
        &mut self,
        code: i32,
        events: &mesh::Sender<VmControllerEvent>,
    ) {
        events.send(guest_exit_event(code, self.microvm.resources.output_drain.take()).await);
    }

    pub(super) async fn handle_guest_snapshot_request(
        &mut self,
        boundary: MicrovmSnapshotBoundary,
    ) -> GuestSnapshotAction {
        SnapshotBoundaryController {
            microvm: &mut self.microvm,
            vm_rpc: &self.vm_rpc,
            memory_backing_file: self.memory_backing_file.as_deref(),
            memory: self.memory,
            processors: self.processors,
        }
        .handle_guest_snapshot_request(boundary)
        .await
    }
}

impl SnapshotBoundaryController<'_> {
    async fn handle_guest_snapshot_request(
        &mut self,
        boundary: MicrovmSnapshotBoundary,
    ) -> GuestSnapshotAction {
        if boundary.kind == MicrovmSnapshotBoundaryKind::RestoreAck {
            return self.release_snapshot_boundary_without_capture().await;
        }
        let scratch_policy = boundary.scratch_policy;
        let Some(destination) = self.microvm.snapshot_destination.clone() else {
            tracelimit::warn_ratelimited!(
                "ignoring microVM snapshot request because no destination is configured"
            );
            return self.release_snapshot_boundary_without_capture().await;
        };

        let preflight = (|| -> anyhow::Result<()> {
            self.microvm.validate_snapshot_capture(scratch_policy)?;
            let capture_memory = self
                .microvm
                .capture_memory
                .as_ref()
                .context("microVM snapshot capture lost its RAM provenance")?;
            // Losing the parent after launch is a post-quiesce rollback,
            // not a reason to bypass the capture transaction.
            anyhow::ensure!(
                fs_err::symlink_metadata(&destination)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
                "snapshot destination already exists or cannot be inspected: {}",
                destination.display()
            );
            capture_memory.validate(self.memory_backing_file, self.memory)?;
            Ok(())
        })();
        if let Err(error) = preflight {
            tracing::error!(
                error = error.as_ref() as &dyn std::error::Error,
                "microVM snapshot preflight failed; guest continues"
            );
            return self.release_snapshot_boundary_without_capture().await;
        }

        // The source terminates once the snapshot commits, so deliver the
        // console output the guest wrote before its request while the endpoint
        // is still open. The flush has no deadline, as the capture has none.
        if let Some(drain) = &self.microvm.resources.output_drain {
            let output_flush = openvmm_defs::profile::ProfileSpan::start();
            match drain.flush().await {
                Ok(()) => output_flush.complete("capture", "output_flush", Default::default()),
                Err(error) => tracelimit::warn_ratelimited!(
                    error = error.as_ref() as &dyn std::error::Error,
                    "failed to flush microVM console output before snapshot; undelivered bytes stay in the snapshot"
                ),
            }
        }

        let response = match self.vm_rpc.call(VmRpc::QuiesceForSnapshot, ()).await {
            Ok(Ok(response)) => response,
            Ok(Err(SnapshotQuiesceError::Rejected(error))) => {
                tracing::error!(
                    error = &error as &dyn std::error::Error,
                    "microVM snapshot request was rejected; guest continues"
                );
                return self.release_snapshot_boundary_without_capture().await;
            }
            Ok(Err(SnapshotQuiesceError::RollbackSafe(error))) => {
                return self.rollback_failed_guest_snapshot(error.into()).await;
            }
            Ok(Err(SnapshotQuiesceError::Unrecoverable(error))) => {
                tracing::error!(
                    error = &error as &dyn std::error::Error,
                    "microVM snapshot quiesce left the VM unable to run again; terminating source"
                );
                return GuestSnapshotAction::Failed {
                    error: format!("non-retryable snapshot quiesce failure: {error:#}"),
                };
            }
            Err(error) => {
                tracing::error!(
                    error = &error as &dyn std::error::Error,
                    "lost VM worker during snapshot quiesce; terminating source"
                );
                return GuestSnapshotAction::Terminate { exit_code: 1 };
            }
        };
        let command_line = response.effective_command_line;

        let result: anyhow::Result<()> = async {
            let capture_memory = self.microvm.capture_memory.as_ref()
                .context("microVM snapshot capture lost its RAM provenance")?;
            crate::microvm::validate_snapshot_destination(
                &destination, capture_memory.source_directory(),
            )?;
            let network = self
                .microvm
                .network
                .as_ref()
                .zip(self.microvm.resources.egress_policy.as_ref())
                .zip(self.microvm.resources.network_attachment.clone())
                .map(|((network, policy), attachment)| (network, policy, attachment));
            let filesystem = self
                .microvm
                .filesystems
                .first()
                .zip(self.microvm.resources.filesystem.as_ref())
                .map(|(config, host)| {
                    openvmm_helpers::snapshot::microvm::MicrovmFilesystemSource {
                        config,
                        canonical_host_path: &host.root_path,
                        attachment: host.attachment.clone(),
                        children: host
                            .children
                            .iter()
                            .map(|(root_path, attachment)| (root_path.as_path(), attachment))
                            .collect(),
                    }
                });
            // A platform capture binds no block, whatever generation it took.
            let generation = self
                .microvm
                .snapshot_tier
                .filter(|tier| tier.binds_blocks())
                .and(self.microvm.snapshot_generation_id);
            let blocks = crate::storage_builder::microvm::capture_snapshot_block_contract(
                &self.microvm.resources.sandbox_block_sources,
                scratch_policy,
                generation,
                self.microvm.snapshot_scratch_restore_mode.manifest_name(),
            )?;
            let scratch_file = self.microvm.snapshot_scratch_file(&blocks)?;
            let machine_contract = openvmm_helpers::snapshot::microvm::microvm_machine_contract(
                &self.microvm.source_hypervisor,
                openvmm_helpers::snapshot::microvm::MICROVM_BOOT_LAYOUT_VERSION,
                command_line,
                network,
                filesystem,
                self.microvm.resources.console_attachment.clone(),
                self.microvm.resources.control_console_attachment.clone(),
                blocks,
                self.processors,
                self.memory,
                self.microvm.memory_capacity,
                response.state_unit_names,
                response.time.time,
                response.time.cpu_profile,
            )?;
            let manifest = openvmm_helpers::snapshot::SnapshotManifest {
                version: openvmm_helpers::snapshot::MANIFEST_VERSION,
                created_at: std::time::SystemTime::now().into(),
                openvmm_version: env!("CARGO_PKG_VERSION").to_owned(),
                memory_size_bytes: self.memory,
                vp_count: self.processors,
                page_size: crate::system_page_size(),
                architecture: crate::GUEST_ARCH.to_owned(),
                state_size_bytes: 0,
                machine_contract: Some(machine_contract),
                format_magic: openvmm_helpers::snapshot::format::SNAPSHOT_FORMAT_MAGIC.to_vec(),
                saved_state_schema_version:
                    openvmm_helpers::snapshot::format::SAVED_STATE_SCHEMA_VERSION,
                saved_state_root_type: openvmm_helpers::snapshot::format::SAVED_STATE_ROOT_TYPE
                    .to_owned(),
                snapshot_tier: self
                    .microvm
                    .snapshot_tier
                    .map(crate::cli_args::microvm::SnapshotTierCli::manifest_name)
                    .unwrap_or_default()
                    .to_owned(),
                restore_policy: self
                    .microvm
                    .snapshot_tier
                    .map(crate::cli_args::microvm::SnapshotTierCli::restore_policy)
                    .unwrap_or_default()
                    .to_owned(),
                consumed_config_sections: match self.microvm.snapshot_tier {
                    Some(crate::cli_args::microvm::SnapshotTierCli::Platform) => {
                        openvmm_helpers::snapshot::format::SNAPSHOT_CONFIG_INVARIANTS
                    }
                    Some(
                        crate::cli_args::microvm::SnapshotTierCli::WorkloadStart
                        | crate::cli_args::microvm::SnapshotTierCli::InstanceCheckpoint,
                    ) => {
                        openvmm_helpers::snapshot::format::SNAPSHOT_CONFIG_INVARIANTS
                            | openvmm_helpers::snapshot::format::SNAPSHOT_CONFIG_IMAGE_BINDING
                            | openvmm_helpers::snapshot::format::SNAPSHOT_CONFIG_SANDBOX
                    }
                    None => 0,
                },
                // A microVM capture records no snapshot ID.
                snapshot_id: guid::Guid::ZERO,
            };
            let saved_state_bytes = mesh::payload::encode(response.saved_state);
            let copy_receipt = if let CaptureMemory::ColdMemfd { handle, .. } = capture_memory {
                Some(memory::copy_worker_memory(self.vm_rpc, handle, self.memory,
                    self.microvm.snapshot_memory_copy_pause.as_deref()).await?)
            } else { None };
            let overlay_receipt = match capture_memory {
                CaptureMemory::RestoredClaimedPrivate(_) => {
                    let lease = self.microvm.claimed_snapshot.as_ref()
                        .context("private capture lost its claimed lease")?;
                    Some(memory::overlay_worker_memory(self.vm_rpc,
                        lease.memory_observer_for_capture(&destination)?, self.memory,
                        self.microvm.snapshot_memory_overlay_pause.as_deref()).await?)
                }
                _ => None,
            };
            let exported_memory = if let CaptureMemory::RestoredWorkerMapping(_) = capture_memory {
                let export = openvmm_defs::profile::ProfileSpan::start();
                let parent = destination.parent()
                    .filter(|parent| !parent.as_os_str().is_empty())
                    .unwrap_or(std::path::Path::new("."));
                let file = memory::export_worker_memory(
                    parent, self.memory, self.vm_rpc, self.microvm.snapshot_memory_export,
                ).await?;
                export.complete_milestone(
                    "capture", "memory_export",
                    openvmm_defs::profile::ProfileCounters {
                        logical_bytes: Some(self.memory),
                        ..Default::default()
                    },
                );
                Some(file)
            } else {
                None
            };
            let (memory_file, owned_memory) = match capture_memory {
                CaptureMemory::ColdMemfd { handle, .. } => (handle, true),
                CaptureMemory::ColdSharedFile { handle, automatic_file } => {
                    let memory_handle_flush = openvmm_defs::profile::ProfileSpan::start();
                    openvmm_helpers::snapshot::publish::sync_snapshot_artifact(handle, "RAM")?;
                    memory_handle_flush.complete(
                        "capture", "memory_handle_flush",
                        openvmm_defs::profile::ProfileCounters {
                            logical_bytes: Some(self.memory),
                            ..Default::default()
                        },
                    );
                    (handle, automatic_file.is_some())
                }
                CaptureMemory::RestoredWorkerMapping(_) => (
                    exported_memory.as_ref().context("restored capture lost its RAM export")?.as_file(),
                    true,
                ),
                CaptureMemory::RestoredClaimedPrivate(_) => (
                    self.microvm.claimed_snapshot.as_ref()
                        .context("direct capture lost its claimed RAM lease")?
                        .memory_for_capture(&destination)?,
                    true,
                ),
            };
            crate::microvm::validate_snapshot_destination(
                &destination, capture_memory.source_directory(),
            )?;
            let publication = openvmm_defs::profile::ProfileSpan::start();
            let vm_rpc = self.vm_rpc;
            let check_source = || {
                anyhow::ensure!(!vm_rpc.is_closed(), "VM worker was lost before snapshot publication completed");
                Ok(())
            };
            let publication_options = openvmm_helpers::snapshot::publish::SnapshotPublicationOptions {
                pause_before_commit: self.microvm.snapshot_publish_pause.as_deref(),
                pause_before_staging: self.microvm.snapshot_publish_pause_before_staging.as_deref(),
                pause_after_commit: self.microvm.snapshot_publish_pause_after_rename.as_deref(),
                check_source: Some(&check_source),
            };
            let write_result = if matches!(capture_memory, CaptureMemory::RestoredClaimedPrivate(_)) {
                openvmm_helpers::snapshot::publish::write_snapshot_from_overlaid_claimed_memory_and_scratch_files(
                    &destination, &manifest, &saved_state_bytes,
                    self.microvm.claimed_snapshot.as_ref().context("direct capture lost its claimed RAM lease")?,
                    scratch_file, publication_options,
                    overlay_receipt.context("private RAM publication requires an overlay receipt")?,
                )
            } else if matches!(capture_memory, CaptureMemory::ColdMemfd { .. }) {
                openvmm_helpers::snapshot::publish::write_snapshot_from_copied_owned_memory_and_scratch_files(
                    &destination, &manifest, &saved_state_bytes, memory_file, scratch_file,
                    publication_options, copy_receipt,
                )
            } else if let Some(lease) = &self.microvm.claimed_snapshot
                && lease.has_direct_scratch() {
                openvmm_helpers::snapshot::publish::write_snapshot_from_claimed_scratch_and_synced_memory_files(
                    &destination, &manifest, &saved_state_bytes, memory_file,
                    lease, scratch_file, publication_options,
                )
            } else if exported_memory.is_some() {
                openvmm_helpers::snapshot::publish::write_snapshot_from_synced_memory_and_scratch_files(
                    &destination,
                    &manifest,
                    &saved_state_bytes,
                    memory_file,
                    scratch_file,
                    publication_options,
                )
            } else if owned_memory {
                openvmm_helpers::snapshot::publish::write_snapshot_from_owned_memory_and_scratch_files(
                    &destination,
                    &manifest,
                    &saved_state_bytes,
                    memory_file,
                    scratch_file,
                    publication_options,
                )
            } else {
                openvmm_helpers::snapshot::publish::write_snapshot_from_memory_and_scratch_files(
                    &destination,
                    &manifest,
                    &saved_state_bytes,
                    memory_file,
                    scratch_file,
                    publication_options,
                )
            };
            if write_result.is_ok() {
                publication.complete_milestone(
                    "capture",
                    "publication",
                    openvmm_defs::profile::ProfileCounters {
                        logical_bytes: Some(self.memory),
                        ..Default::default()
                    },
                );
                if self.microvm.supports_sealed_publication()
                    && self.microvm.notifications.requested() {
                    self.microvm.publication_memory = exported_memory;
                }
            }
            write_result.map_err(anyhow::Error::new)
        }.await;

        self.finish_guest_snapshot_capture(&destination, result)
            .await
    }

    async fn finish_guest_snapshot_capture(
        &mut self,
        destination: &std::path::Path,
        result: anyhow::Result<()>,
    ) -> GuestSnapshotAction {
        match result {
            Ok(()) => {
                let seal = self.microvm.supports_sealed_publication()
                    && self.microvm.notifications.requested();
                if seal {
                    let sealed: anyhow::Result<()> = async {
                        self.vm_rpc
                            .call_failable(VmRpc::SealSnapshotCaptureFiles, ())
                            .await?;
                        self.microvm.seal_local_capture_files(destination)?;
                        self.microvm.notifications.notify(destination)
                    }
                    .await;
                    if let Err(error) = sealed {
                        tracing::error!(
                            error = error.as_ref() as &dyn std::error::Error,
                            "snapshot committed but close-only sealing failed"
                        );
                        return GuestSnapshotAction::Terminate { exit_code: 1 };
                    }
                } else {
                    for cleanup in [
                        self.microvm.resources.console_socket_cleanup.take(),
                        self.microvm.resources.control_console_socket_cleanup.take(),
                    ]
                    .into_iter()
                    .flatten()
                    {
                        if let Err(error) = cleanup.remove_if_owned() {
                            tracing::error!(
                                error = error.as_ref() as &dyn std::error::Error,
                                "snapshot committed but a source console socket could not be removed"
                            );
                            return GuestSnapshotAction::Terminate { exit_code: 1 };
                        }
                    }
                }
                tracing::info!(
                    path = %destination.display(),
                    "microVM snapshot committed; terminating source process"
                );
                GuestSnapshotAction::Terminate { exit_code: 0 }
            }
            Err(error) => {
                let write_error =
                    error.downcast_ref::<openvmm_helpers::snapshot::publish::SnapshotWriteError>();
                if error.is::<memory::InPlaceMemoryCaptureError>()
                    || error.is::<openvmm_helpers::snapshot::publish::SnapshotWritebackError>()
                    || matches!(
                        write_error,
                        Some(openvmm_helpers::snapshot::publish::SnapshotWriteError::Writeback(_))
                    )
                {
                    GuestSnapshotAction::Failed {
                        error: format!("{error:#}"),
                    }
                } else if write_error.is_some_and(|error| error.is_committed()) {
                    if let Some(cleanup) = self.microvm.resources.console_socket_cleanup.take()
                        && let Err(cleanup_error) = cleanup.remove_if_owned()
                    {
                        tracing::error!(
                            error = cleanup_error.as_ref() as &dyn std::error::Error,
                            "committed snapshot console socket could not be removed"
                        );
                    }
                    if let Some(cleanup) =
                        self.microvm.resources.control_console_socket_cleanup.take()
                        && let Err(cleanup_error) = cleanup.remove_if_owned()
                    {
                        tracing::error!(
                            error = cleanup_error.as_ref() as &dyn std::error::Error,
                            "committed snapshot control console socket could not be removed"
                        );
                    }
                    tracing::error!(
                        error = error.as_ref() as &dyn std::error::Error,
                        path = %destination.display(),
                        "snapshot committed but final durability reporting failed; terminating source"
                    );
                    GuestSnapshotAction::Terminate { exit_code: 1 }
                } else if write_error.is_some_and(|error| !error.is_rollback_safe()) {
                    tracing::error!(
                        error = error.as_ref() as &dyn std::error::Error,
                        "snapshot failed before commit but staging cleanup is uncertain; terminating source"
                    );
                    GuestSnapshotAction::Terminate { exit_code: 1 }
                } else {
                    self.rollback_failed_guest_snapshot(error).await
                }
            }
        }
    }

    async fn rollback_failed_guest_snapshot(
        &mut self,
        error: anyhow::Error,
    ) -> GuestSnapshotAction {
        tracing::error!(
            error = error.as_ref() as &dyn std::error::Error,
            "microVM snapshot failed before commit; attempting rollback"
        );
        match self
            .vm_rpc
            .call_failable(VmRpc::ResumeAfterFailedSnapshot, ())
            .await
        {
            Ok(()) => {
                tracing::info!("microVM snapshot rollback succeeded; guest resumed");
                GuestSnapshotAction::Continue
            }
            Err(rollback_error) => {
                tracing::error!(
                    error = &rollback_error as &dyn std::error::Error,
                    "microVM snapshot rollback failed; terminating source"
                );
                GuestSnapshotAction::Terminate { exit_code: 1 }
            }
        }
    }

    async fn release_snapshot_boundary_without_capture(&mut self) -> GuestSnapshotAction {
        match self
            .vm_rpc
            .call_failable(VmRpc::ReleaseSnapshotBoundary, ())
            .await
        {
            Ok(()) => GuestSnapshotAction::Continue,
            Err(error) => {
                tracing::error!(
                    error = &error as &dyn std::error::Error,
                    "failed to release microVM snapshot boundary; terminating source"
                );
                GuestSnapshotAction::Terminate { exit_code: 1 }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cli_args::microvm::SnapshotTierCli;
    use crate::microvm::output::MicrovmOutputDrain;
    use crate::storage_builder::microvm::MicrovmSandboxBlockSource;
    use crate::storage_builder::microvm::capture_snapshot_block_contract;
    use chipset_resources::microvm::MicrovmPortbDrain;
    use chipset_resources::microvm::MicrovmSnapshotScratchPolicy;
    use futures::StreamExt;
    use futures::executor::block_on;
    use mesh::error::RemoteError;
    use mesh::rpc::FailableRpc;
    use openvmm_defs::microvm::MicrovmSandboxBlockRole;
    use test_with_tracing::test;

    #[derive(Debug, PartialEq, Eq)]
    enum SnapshotOperation {
        OutputFlush,
        Quiesce,
        Release,
    }

    async fn handle_boundary(
        boundary: MicrovmSnapshotBoundary,
        destination: Option<&std::path::Path>,
    ) -> (GuestSnapshotAction, Vec<SnapshotOperation>) {
        let memory = tempfile::NamedTempFile::new().unwrap();
        memory.as_file().set_len(4096).unwrap();
        let (vm_rpc, vm_requests) = mesh::channel();
        let (drain, output_requests) = MicrovmOutputDrain::new(None, None);
        let mut microvm = MicrovmController {
            active: true,
            source_hypervisor: "kvm".to_owned(),
            effective_command_line: Some("init=/test".to_owned()),
            snapshot_destination: destination.map(std::path::Path::to_owned),
            capture_memory: Some(CaptureMemory::ColdSharedFile {
                handle: memory.reopen().unwrap(),
                automatic_file: None,
            }),
            resources: MicrovmResources {
                output_drain: Some(drain),
                ..Default::default()
            },
            ..Default::default()
        };
        let mut controller = SnapshotBoundaryController {
            microvm: &mut microvm,
            vm_rpc: &vm_rpc,
            memory_backing_file: Some(memory.path()),
            memory: 4096,
            processors: 1,
        };
        enum Request {
            Vm(VmRpc),
            Output(FailableRpc<MicrovmPortbDrain, ()>),
        }
        let mut requests = futures::stream::select(
            vm_requests.map(Request::Vm),
            output_requests.map(Request::Output),
        );
        futures::join!(controller.handle_guest_snapshot_request(boundary), async {
            let mut operations = Vec::new();
            while let Some(request) = requests.next().await {
                match request {
                    Request::Output(rpc) => {
                        assert_eq!(*rpc.input(), MicrovmPortbDrain::Flush);
                        operations.push(SnapshotOperation::OutputFlush);
                        rpc.complete(Ok(()));
                    }
                    Request::Vm(VmRpc::QuiesceForSnapshot(rpc)) => {
                        operations.push(SnapshotOperation::Quiesce);
                        rpc.complete(Err(SnapshotQuiesceError::Rejected(RemoteError::new(
                            anyhow::anyhow!("test stops before saving or publishing"),
                        ))));
                    }
                    Request::Vm(VmRpc::ReleaseSnapshotBoundary(rpc)) => {
                        operations.push(SnapshotOperation::Release);
                        rpc.complete(Ok(()));
                        break;
                    }
                    Request::Vm(_) => panic!("unexpected snapshot RPC"),
                }
            }
            operations
        })
    }

    #[test]
    fn restore_ack_with_capture_destination_only_releases_boundary() {
        block_on(async {
            let directory = tempfile::tempdir().unwrap();
            let destination = directory.path().join("capture");
            for scratch_policy in [
                MicrovmSnapshotScratchPolicy::Fresh,
                MicrovmSnapshotScratchPolicy::Paired,
            ] {
                let (action, operations) = handle_boundary(
                    MicrovmSnapshotBoundary {
                        kind: MicrovmSnapshotBoundaryKind::RestoreAck,
                        scratch_policy,
                    },
                    Some(&destination),
                )
                .await;
                assert!(matches!(action, GuestSnapshotAction::Continue));
                assert_eq!(operations, [SnapshotOperation::Release]);
                assert!(!destination.exists());
            }
        });
    }

    #[test]
    fn capture_boundary_with_destination_reaches_quiesce() {
        block_on(async {
            let directory = tempfile::tempdir().unwrap();
            let destination = directory.path().join("capture");
            let (action, operations) = handle_boundary(
                MicrovmSnapshotBoundary {
                    kind: MicrovmSnapshotBoundaryKind::CaptureRequest,
                    scratch_policy: MicrovmSnapshotScratchPolicy::Paired,
                },
                Some(&destination),
            )
            .await;
            assert!(matches!(action, GuestSnapshotAction::Continue));
            assert_eq!(
                operations,
                [
                    SnapshotOperation::OutputFlush,
                    SnapshotOperation::Quiesce,
                    SnapshotOperation::Release,
                ]
            );
            assert!(!destination.exists());
        });
    }

    fn block_source(role: MicrovmSandboxBlockRole) -> MicrovmSandboxBlockSource {
        let file = tempfile::tempfile().unwrap();
        file.set_len(512).unwrap();
        MicrovmSandboxBlockSource {
            role,
            read_only: role.is_read_only(),
            length: 512,
            logical_block_size: 512,
            physical_block_size: 4096,
            file: Some(file),
        }
    }

    fn ram_upper_controller(tier: SnapshotTierCli) -> MicrovmController {
        MicrovmController {
            active: true,
            source_hypervisor: "kvm".to_owned(),
            effective_command_line: Some(format!(
                "nvx_overlay_upper=ramfs nvx_snapshot_tier={}",
                tier.manifest_name()
            )),
            snapshot_tier: Some(tier),
            snapshot_generation_id: Some([0x11; 16]),
            resources: MicrovmResources {
                sandbox_block_sources: vec![block_source(MicrovmSandboxBlockRole::Distro)],
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn ram_upper_capture_preflight_requires_one_bound_distro() {
        for tier in [
            SnapshotTierCli::WorkloadStart,
            SnapshotTierCli::InstanceCheckpoint,
        ] {
            let mut controller = ram_upper_controller(tier);
            controller
                .validate_snapshot_capture(MicrovmSnapshotScratchPolicy::Paired)
                .unwrap();
            assert!(
                controller
                    .validate_snapshot_capture(MicrovmSnapshotScratchPolicy::Fresh)
                    .is_err()
            );
            for generation in [None, Some([0; 16])] {
                controller.snapshot_generation_id = generation;
                assert!(
                    controller
                        .validate_snapshot_capture(MicrovmSnapshotScratchPolicy::Paired)
                        .is_err()
                );
            }
            controller.snapshot_generation_id = Some([0x11; 16]);
            controller
                .resources
                .sandbox_block_sources
                .push(block_source(MicrovmSandboxBlockRole::Scratch));
            assert!(
                controller
                    .validate_snapshot_capture(MicrovmSnapshotScratchPolicy::Paired)
                    .is_err()
            );
            controller.resources.sandbox_block_sources.pop();
            controller.resources.sandbox_block_sources[0].file = None;
            assert!(
                controller
                    .validate_snapshot_capture(MicrovmSnapshotScratchPolicy::Paired)
                    .is_err()
            );
        }
        for tier in [None, Some(SnapshotTierCli::Platform)] {
            let mut controller = ram_upper_controller(SnapshotTierCli::WorkloadStart);
            controller.snapshot_tier = tier;
            for policy in [
                MicrovmSnapshotScratchPolicy::Fresh,
                MicrovmSnapshotScratchPolicy::Paired,
            ] {
                assert!(controller.validate_snapshot_capture(policy).is_err());
            }
        }
        for command_line in [
            "nvx_snapshot_tier=workload-start",
            "nvx_overlay_upper",
            "nvx_overlay_upper=ramfs nvx_overlay_upper=ramfs",
        ] {
            let mut controller = ram_upper_controller(SnapshotTierCli::WorkloadStart);
            controller.effective_command_line = Some(command_line.to_owned());
            assert!(
                controller
                    .validate_snapshot_capture(MicrovmSnapshotScratchPolicy::Paired)
                    .is_err()
            );
        }
        let mut controller = ram_upper_controller(SnapshotTierCli::WorkloadStart);
        controller.resources.sandbox_block_sources[0].read_only = false;
        assert!(
            controller
                .validate_snapshot_capture(MicrovmSnapshotScratchPolicy::Paired)
                .is_err()
        );
        controller.resources.sandbox_block_sources.clear();
        assert!(
            controller
                .validate_snapshot_capture(MicrovmSnapshotScratchPolicy::Paired)
                .is_err()
        );
    }

    #[test]
    fn ram_upper_paired_request_supplies_no_scratch_file() {
        for tier in [
            SnapshotTierCli::WorkloadStart,
            SnapshotTierCli::InstanceCheckpoint,
        ] {
            let controller = ram_upper_controller(tier);
            controller
                .validate_snapshot_capture(MicrovmSnapshotScratchPolicy::Paired)
                .unwrap();
            let blocks = capture_snapshot_block_contract(
                &controller.resources.sandbox_block_sources,
                MicrovmSnapshotScratchPolicy::Paired,
                controller.snapshot_generation_id,
                controller.snapshot_scratch_restore_mode.manifest_name(),
            )
            .unwrap();
            assert_eq!(blocks.len(), 1);
            assert_eq!(blocks[0].identity, [0x11; 16]);
            assert!(blocks[0].artifact.is_empty());
            assert!(blocks[0].restore_mode.is_empty());
            assert!(controller.snapshot_scratch_file(&blocks).unwrap().is_none());
        }
    }

    #[test]
    fn paired_capture_requires_its_declared_scratch_file() {
        let mut controller = ram_upper_controller(SnapshotTierCli::WorkloadStart);
        controller
            .resources
            .sandbox_block_sources
            .push(block_source(MicrovmSandboxBlockRole::Scratch));
        let blocks = capture_snapshot_block_contract(
            &controller.resources.sandbox_block_sources,
            MicrovmSnapshotScratchPolicy::Paired,
            controller.snapshot_generation_id,
            controller.snapshot_scratch_restore_mode.manifest_name(),
        )
        .unwrap();
        let scratch = controller.resources.sandbox_block_sources[1]
            .file
            .as_ref()
            .unwrap();
        assert!(std::ptr::eq(
            controller.snapshot_scratch_file(&blocks).unwrap().unwrap(),
            scratch
        ));
        controller.resources.sandbox_block_sources[1].file = None;
        assert_eq!(
            controller
                .snapshot_scratch_file(&blocks)
                .unwrap_err()
                .to_string(),
            "paired snapshot lost its scratch backing handle"
        );
    }

    #[test]
    fn successful_drain_preserves_guest_exit_status() {
        block_on(async {
            for code in [0, 37] {
                let (drain, mut requests) = MicrovmOutputDrain::new(None, None);
                let (event, ()) = futures::join!(guest_exit_event(code, Some(drain)), async {
                    requests.recv().await.unwrap().complete(Ok(()));
                });
                assert!(matches!(
                    event,
                    VmControllerEvent::ExitRequested { code: actual } if actual == code
                ));
            }
        });
    }

    #[test]
    fn failed_drain_requests_process_exit_not_worker_stopped() {
        let (drain, requests) = MicrovmOutputDrain::new(None, None);
        drop(requests);
        let event = block_on(guest_exit_event(0, Some(drain)));
        assert!(matches!(
            event,
            VmControllerEvent::ExitFailed { error }
                if error.contains("failed to drain microVM console output")
        ));
    }
}
