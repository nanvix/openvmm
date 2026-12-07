// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! RPC types for communicating with the VM worker.

use crate::config::DeviceVtl;
use guid::Guid;
use memory_range::MemoryRange;
use mesh::CancelContext;
use mesh::MeshPayload;
use mesh::error::RemoteError;
use mesh::payload::message::ProtobufMessage;
use mesh::rpc::FailableRpc;
use mesh::rpc::Rpc;
use std::fmt;
use std::fs::File;
use vm_resource::Resource;
use vm_resource::kind::PciDeviceHandleKind;
use vm_resource::kind::VmbusDeviceHandleKind;

#[derive(MeshPayload)]
pub enum VmRpc {
    Save(FailableRpc<(), ProtobufMessage>),
    /// Quiesce the VM and return saved state while leaving it stopped.
    ///
    /// The quiesce has no deadline: the process that drives the VM bounds the
    /// capture.
    QuiesceForSnapshot(Rpc<(), Result<SnapshotSaveResponse, SnapshotQuiesceError>>),
    /// Resume a VM after a snapshot failure that followed a complete quiesce,
    /// before commit.
    ResumeAfterFailedSnapshot(FailableRpc<(), ()>),
    /// Release a post-OUT boundary without starting a snapshot transaction.
    ReleaseSnapshotBoundary(FailableRpc<(), ()>),
    Resume(FailableRpc<(), bool>),
    /// Pause the VM, returning whether it was running.
    ///
    /// Fails if a state unit does not stop; the worker then tears the VM
    /// down, since that unit can never start again.
    Pause(FailableRpc<(), bool>),
    ClearHalt(Rpc<(), bool>),
    Reset(FailableRpc<(), ()>),
    Nmi(Rpc<u32, ()>),
    AddVmbusDevice(FailableRpc<(DeviceVtl, Resource<VmbusDeviceHandleKind>), ()>),
    ConnectHvsock(FailableRpc<(CancelContext, Guid, DeviceVtl), unix_socket::UnixStream>),
    AddHvsockListener(FailableRpc<(DeviceVtl, Guid, unix_socket::UnixListener), ()>),
    RemoveHvsockListener(FailableRpc<(DeviceVtl, Guid), ()>),
    PulseSaveRestore(Rpc<(), Result<(), PulseSaveRestoreError>>),
    StartReloadIgvm(FailableRpc<File, ()>),
    CompleteReloadIgvm(FailableRpc<bool, ()>),
    ReadMemory(FailableRpc<(u64, usize), Vec<u8>>),
    /// Materialize a restored microVM's private RAM into an owned temporary.
    /// Only accepted after a complete snapshot quiesce.
    ExportMemory(FailableRpc<MemoryExportRequest, MemoryExportStats>),
    /// Overlay private pages into the worker's retained owned RAM inode.
    OverlayMemoryInPlace(FailableRpc<MemoryOverlayRequest, MemoryOverlayStats>),
    /// Copy the stopped cold memfd to its retained, resettable disk destination.
    CopyColdMemory(FailableRpc<MemoryCopyRequest, MemoryCopyStats>),
    WriteMemory(FailableRpc<(u64, Vec<u8>), ()>),
    /// Updates the command line parameters that will be passed to the boot shim
    /// on the *next* VM load. This will replace the existing command line parameters.
    UpdateCliParams(FailableRpc<String, ()>),
    /// Hot-add a PCIe device to a named port at runtime.
    /// Tuple is (port_name, device_resource).
    AddPcieDevice(FailableRpc<(String, Resource<PciDeviceHandleKind>), ()>),
    /// Hot-remove a PCIe device from a named port at runtime.
    RemovePcieDevice(FailableRpc<String, ()>),
    /// Hot-add a VPCI device to VTL0 at runtime with the supplied instance ID.
    AddVpciDevice(FailableRpc<(Guid, Resource<PciDeviceHandleKind>), ()>),
    /// Hot-remove a dynamically added VPCI device by instance ID.
    RemoveVpciDevice(FailableRpc<Guid, ()>),
    /// Dump VM state (VP registers + memory) to a `.vmrs` file.
    ///
    /// The worker pauses the VM internally, collects state, and restores
    /// the prior running state afterward. The caller provides an open file
    /// handle to write to (typically a temporary file that gets renamed
    /// into place on success).
    DumpState(FailableRpc<File, ()>),
    /// Make retained capture descriptors close-only after durable publication.
    SealSnapshotCaptureFiles(FailableRpc<(), ()>),
}

/// An already-created destination and its canonical RAM layout.
#[derive(MeshPayload)]
pub struct MemoryExportRequest {
    /// Controller-owned temporary, never the source snapshot's memory file.
    pub file: File,
    /// Guest physical ranges paired with their packed offsets in the file.
    pub ranges: Vec<(MemoryRange, u64)>,
}

/// Testing boundary for one stopped in-place overlay attempt.
#[derive(Default, MeshPayload)]
pub struct MemoryOverlayRequest {
    /// Bounded pause after a real mutation; never a snapshot artifact.
    pub pause_after_batch: Option<String>,
}

/// Testing boundary for one stopped cold-copy attempt.
#[derive(Default, MeshPayload)]
pub struct MemoryCopyRequest {
    /// Bounded pause after a nonzero destination write.
    pub pause_after_batch: Option<String>,
}

/// Completed cold copy and writer sync, not private-overlay accounting.
#[derive(Debug, Default, MeshPayload)]
pub struct MemoryCopyStats {
    /// Allocated shmem bytes read, including zero pages.
    pub read_bytes: u64,
    /// Nonzero bytes written to the reset output.
    pub written_bytes: u64,
    /// Allocated zero shmem pages read and omitted from the output.
    pub zero_pages: u64,
    /// Source extents visited.
    pub extents: u64,
}

/// Completed writer-side overlay and fsync; observer sync is still required.
#[derive(Debug, Default, MeshPayload)]
pub struct MemoryOverlayStats {
    /// Private 4-KiB pages processed.
    pub private_pages: u64,
    /// Zero pages successfully punched.
    pub punched_pages: u64,
    /// Selected private zero pages already proven holes, never cold shmem zeros.
    pub skipped_zero_pages: u64,
    /// Successful punch operations.
    pub punch_operations: u64,
    /// Time spent trying punches.
    pub punch_duration_ns: u64,
    /// SEEK_DATA checks of selected restored zero runs.
    pub hole_probe_operations: u64,
    /// Time spent checking those runs.
    pub hole_probe_duration_ns: u64,
}

/// I/O performed by a successful worker-local memory export.
#[derive(Debug, Default, MeshPayload)]
pub struct MemoryExportStats {
    /// Base-file bytes copied; zero when the filesystem cloned its extents.
    pub base_bytes: u64,
    /// Private pages overlaid on the independent base.
    pub dirty_pages: u64,
    /// Zero private pages processed by hole punching.
    pub punched_pages: u64,
    /// Whether the base was materialized by filesystem cloning.
    pub reflink: bool,
}

/// State returned after a successful snapshot quiesce.
#[derive(Debug, MeshPayload)]
pub struct SnapshotSaveResponse {
    /// Encoded VM saved state.
    pub saved_state: ProtobufMessage,
    /// Complete state-unit inventory in stable registration order.
    pub state_unit_names: Vec<String>,
    /// Effective Linux direct command line loaded into the guest.
    pub effective_command_line: String,
    /// The NVX time ABI records of the capture.
    pub time: crate::time_abi::TimeCapture,
}

/// Failure classification for a snapshot quiesce/save operation.
#[derive(Debug, MeshPayload, thiserror::Error)]
pub enum SnapshotQuiesceError {
    /// The request was rejected before any state transition began.
    #[error("snapshot quiesce request was rejected")]
    Rejected(#[source] RemoteError),
    /// The VM quiesced completely; the controller may request rollback.
    #[error("snapshot failed after the VM quiesced")]
    RollbackSafe(#[source] RemoteError),
    /// A state unit did not stop, or shared writeback failed and cannot be
    /// safely retried. The controller terminates the source.
    #[error("snapshot quiesce left the VM unable to capture or run safely again")]
    Unrecoverable(#[source] RemoteError),
}

#[derive(Debug, MeshPayload, thiserror::Error)]
pub enum PulseSaveRestoreError {
    #[error("reset not supported")]
    ResetNotSupported,
    #[error("pulse save+restore failed")]
    Other(#[source] RemoteError),
    #[error("save and restore are unavailable for this machine profile")]
    UnsupportedMachineProfile,
}

impl From<anyhow::Error> for PulseSaveRestoreError {
    fn from(err: anyhow::Error) -> Self {
        Self::Other(RemoteError::new(err))
    }
}

impl fmt::Debug for VmRpc {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            VmRpc::Reset(_) => "Reset",
            VmRpc::Save(_) => "Save",
            VmRpc::QuiesceForSnapshot(_) => "QuiesceForSnapshot",
            VmRpc::ResumeAfterFailedSnapshot(_) => "ResumeAfterFailedSnapshot",
            VmRpc::ReleaseSnapshotBoundary(_) => "ReleaseSnapshotBoundary",
            VmRpc::Resume(_) => "Resume",
            VmRpc::Pause(_) => "Pause",
            VmRpc::ClearHalt(_) => "ClearHalt",
            VmRpc::Nmi(_) => "Nmi",
            VmRpc::AddVmbusDevice(_) => "AddVmbusDevice",
            VmRpc::ConnectHvsock(_) => "ConnectHvsock",
            VmRpc::AddHvsockListener(_) => "AddHvsockListener",
            VmRpc::RemoveHvsockListener(_) => "RemoveHvsockListener",
            VmRpc::PulseSaveRestore(_) => "PulseSaveRestore",
            VmRpc::StartReloadIgvm(_) => "StartReloadIgvm",
            VmRpc::CompleteReloadIgvm(_) => "CompleteReloadIgvm",
            VmRpc::ReadMemory(_) => "ReadMemory",
            VmRpc::ExportMemory(_) => "ExportMemory",
            VmRpc::OverlayMemoryInPlace(_) => "OverlayMemoryInPlace",
            VmRpc::CopyColdMemory(_) => "CopyColdMemory",
            VmRpc::WriteMemory(_) => "WriteMemory",
            VmRpc::UpdateCliParams(_) => "UpdateCliParams",
            VmRpc::AddPcieDevice(_) => "AddPcieDevice",
            VmRpc::RemovePcieDevice(_) => "RemovePcieDevice",
            VmRpc::AddVpciDevice(_) => "AddVpciDevice",
            VmRpc::RemoveVpciDevice(_) => "RemoveVpciDevice",
            VmRpc::DumpState(_) => "DumpState",
            VmRpc::SealSnapshotCaptureFiles(_) => "SealSnapshotCaptureFiles",
        };
        f.pad(s)
    }
}
