// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! microVM profile of the virtio-fs resource.
//!
//! [`VirtioFsProfile`] selects the standard virtio-fs device or the microVM
//! device, which serves an attached host folder, an aggregate of host folders
//! backed by [`super::VirtioFsBackend::Aggregate`], or a dormant slot backed
//! by [`super::VirtioFsBackend::Dormant`].

use mesh::MeshPayload;

/// Host identity used by a microVM filesystem attachment.
#[derive(Debug, Clone, Copy, PartialEq, Eq, MeshPayload)]
pub enum MicrovmFsOwner {
    /// Run guest operations as the VMM.
    Vmm,
    /// Run guest operations as their root-squashed callers on Linux.
    Caller,
    /// Preserve unsquashed creation identity and modes on Linux.
    Passthrough,
}

/// Fixed capacity preset of a microVM filesystem attachment.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, MeshPayload)]
pub enum MicrovmFsLimits {
    /// Keep the existing small-attachment bounds.
    #[default]
    Default,
    /// Provisional larger bounds, pending workload measurements.
    Workload,
}

#[derive(MeshPayload)]
pub enum VirtioFsProfile {
    Standard,
    Microvm {
        stable_id: String,
        root_identity: Vec<u8>,
        read_only: bool,
        /// Canonical share-relative paths hidden from the guest.
        denied_paths: Vec<String>,
        /// Canonical share-relative paths inside `denied_paths` that the guest
        /// can reach again.
        allowed_paths: Vec<String>,
        /// Canonical share-relative paths that are the only parts of a
        /// read-write share that the guest can modify; none makes the whole
        /// share writable.
        writable_paths: Vec<String>,
        /// Host identity of guest operations.
        owner: MicrovmFsOwner,
        /// Fixed capacity preset.
        limits: MicrovmFsLimits,
    },
    /// An aggregate whose synthetic, read-only root lists one directory or
    /// regular file per child. The children of the `Aggregate` backend must
    /// have the same names, in the same order.
    MicrovmAggregate {
        stable_id: String,
        children: Vec<MicrovmAggregateChild>,
        /// Host identity of guest operations; Caller requires uniform child owners.
        owner: MicrovmFsOwner,
        /// Fixed capacity preset, shared by every child.
        limits: MicrovmFsLimits,
        /// Save the dormant slot only if the aggregate is uninitialized and empty.
        retire_on_capture: bool,
    },
    MicrovmDormant {
        stable_id: String,
    },
}

/// The identity and access policy of one child of a
/// [`VirtioFsProfile::MicrovmAggregate`], with the meaning of the
/// corresponding fields of [`VirtioFsProfile::Microvm`].
#[derive(MeshPayload)]
pub struct MicrovmAggregateChild {
    /// Name of the child under the synthetic root.
    pub name: String,
    /// The kind of host object that the child's root path names.
    pub kind: MicrovmAggregateChildKind,
    pub root_identity: Vec<u8>,
    pub read_only: bool,
    pub denied_paths: Vec<String>,
    pub allowed_paths: Vec<String>,
    pub writable_paths: Vec<String>,
}

/// The kind of host object that a [`MicrovmAggregateChild`] exposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, MeshPayload)]
pub enum MicrovmAggregateChildKind {
    /// A host directory, with its own denied, allowed, and writable paths.
    Directory,
    /// A regular host file, without its directory. Its access mode applies to
    /// the whole file, so it takes no denied, allowed, or writable paths.
    File,
}
