// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Snapshot publication. Artifacts are written and flushed in a private
//! staging directory next to the destination, which is then renamed into
//! place in one operation; failures roll back and clean up the staging
//! directory. A failure is rollback-safe only once the staging directory is
//! proven to hold neither a snapshot that restore can open nor an alias to
//! live source RAM.

use super::SnapshotManifest;
use super::format::MANIFEST_FILE_NAME;
use super::format::MAX_MANIFEST_SIZE_BYTES;
use super::format::MAX_SAVED_STATE_SIZE_BYTES;
use super::format::MEMORY_FILE_NAME;
use super::format::SCRATCH_FILE_NAME;
use super::format::STATE_FILE_NAME;
use super::format::validate_manifest_contents;
use super::format::validate_manifest_header;
use super::fs::OpenedSnapshotDirectory;
use super::fs::allocated_file_bytes;
use super::fs::copy_exact;
use super::fs::create_hard_link_from_handle;
use super::fs::create_private_directory;
use super::fs::ensure_path_absent;
use super::fs::hard_link_is_unsupported;
use super::fs::open_regular_file;
use super::fs::path_exists;
use super::fs::rename_no_replace;
use super::fs::snapshot_parent;
use super::fs::sync_directory;
use super::fs::validate_directory;
use super::fs::verify_hard_link_identity;
use super::fs::write_bytes;
use super::memory_copy::MemoryCopyReceipt;
use super::memory_overlay::MemoryOverlayReceipt;
use super::microvm;
use super::restore::ClaimedSnapshot;
use anyhow::Context;
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::AtomicU64;
use std::sync::atomic::Ordering;
use std::time::Duration;
use std::time::Instant;

static STAGING_SEQUENCE: AtomicU64 = AtomicU64::new(0);

/// Explicit options for a snapshot publication transaction.
#[derive(Default)]
pub struct SnapshotPublicationOptions<'a> {
    /// Testing only: create this marker after staging is synced, then wait
    /// for its removal or 60 seconds before committing the rename.
    pub pause_before_commit: Option<&'a Path>,
    /// Testing only: pause after flush but before any staging is allocated.
    pub pause_before_staging: Option<&'a Path>,
    /// Testing only: pause after rename, before the final parent sync.
    pub pause_after_commit: Option<&'a Path>,
    /// Refuse publication once the execution owner is known to have failed.
    pub check_source: Option<&'a dyn Fn() -> anyhow::Result<()>>,
}

/// Checks that `dir` can receive a new snapshot. The destination must not
/// exist yet, so existing data is never overwritten or deleted.
pub fn check_snapshot_destination(dir: &Path) -> anyhow::Result<()> {
    match std::fs::symlink_metadata(dir) {
        Ok(_) => anyhow::bail!("snapshot destination {} already exists", dir.display()),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(err)
            .with_context(|| format!("failed to access snapshot destination {}", dir.display())),
    }
}

/// Error publishing a snapshot.
#[derive(Debug, thiserror::Error)]
pub enum SnapshotWriteError {
    /// A private source cannot publish with a missing or foreign overlay proof.
    #[error("in-place RAM overlay receipt is invalid: {0:#}")]
    Overlay(anyhow::Error),
    /// A shared artifact's failed writeback may not be reported again.
    /// Retrying capture could therefore publish bytes that were never durable.
    #[error(transparent)]
    Writeback(#[from] SnapshotWritebackError),
    /// Nothing was published at the final destination, and nothing that
    /// remains of the staging directory is a snapshot that restore can open or
    /// an alias to live source RAM.
    #[error(transparent)]
    BeforeCommit(#[from] anyhow::Error),
    /// Publication did not commit, but its staging directory may still hold a
    /// snapshot that restore can open, or an alias to live source RAM.
    ///
    /// Callers must terminate rather than resume the source, so that the
    /// staged snapshot cannot start a second copy of it. The reported private
    /// staging path may require operator cleanup after termination.
    #[error(
        "snapshot failed before commit at {path:?}, and staging cleanup is uncertain: publication error: {error:#}; cleanup error: {cleanup_error:#}"
    )]
    CleanupUncertain {
        /// Staging directory that may retain a snapshot that restore can open,
        /// or an alias to live source RAM.
        path: PathBuf,
        /// Original publication failure.
        error: anyhow::Error,
        /// Failure removing or proving absence of the staged manifest or alias.
        #[source]
        cleanup_error: anyhow::Error,
    },
    /// The directory rename committed, but its parent could not be flushed.
    #[error("snapshot committed to {path:?}, but flushing its parent directory failed: {error:#}")]
    Committed {
        /// Final committed snapshot path.
        path: PathBuf,
        /// Parent-directory flush failure.
        #[source]
        error: anyhow::Error,
    },
}

/// Non-retryable writeback failure, reusable for RAM and directly owned scratch.
#[derive(Debug, thiserror::Error)]
#[error("{artifact} writeback failed; capture cannot be retried safely: {error}")]
pub struct SnapshotWritebackError {
    artifact: &'static str,
    #[source]
    error: std::io::Error,
}

/// Syncs a shared artifact. An error forbids resuming this capture source.
pub fn sync_snapshot_artifact(
    file: &std::fs::File,
    artifact: &'static str,
) -> Result<(), SnapshotWritebackError> {
    file.sync_all()
        .map_err(|error| SnapshotWritebackError { artifact, error })
}

impl SnapshotWriteError {
    /// Returns whether the final snapshot directory has been published.
    pub fn is_committed(&self) -> bool {
        matches!(self, Self::Committed { .. })
    }

    /// Returns whether a quiesced source may safely roll back and resume.
    pub fn is_rollback_safe(&self) -> bool {
        matches!(self, Self::BeforeCommit(_))
    }
}

/// Write a snapshot to the given directory.
///
/// The final directory must not already exist. The snapshot consists of:
/// - `manifest.bin` — protobuf-encoded [`SnapshotManifest`]
/// - `state.bin` — raw device saved-state bytes
/// - `memory.bin` — private copy of the memory backing file
///
/// The files are written and flushed in a unique sibling staging directory.
/// The completed staging directory is then renamed to `dir` in one operation.
pub fn write_snapshot(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    memory_file_path: &Path,
) -> Result<(), SnapshotWriteError> {
    let memory_file = open_regular_file(memory_file_path, "memory backing file")?;
    write_snapshot_from_memory_file(dir, manifest, saved_state_bytes, &memory_file)
}

/// Writes a snapshot from the exact open file handle backing guest RAM.
///
/// Capture callers should prefer this over [`write_snapshot`] so replacing the
/// backing pathname cannot substitute different bytes after VM construction.
pub fn write_snapshot_from_memory_file(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    memory_file: &std::fs::File,
) -> Result<(), SnapshotWriteError> {
    write_snapshot_from_memory_and_scratch_files(
        dir,
        manifest,
        saved_state_bytes,
        memory_file,
        None,
        SnapshotPublicationOptions::default(),
    )
}

/// Writes a snapshot with an optional scratch image paired to the VM state.
pub fn write_snapshot_from_memory_and_scratch_files(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    memory_file: &std::fs::File,
    scratch_file: Option<&std::fs::File>,
    options: SnapshotPublicationOptions<'_>,
) -> Result<(), SnapshotWriteError> {
    write_snapshot_with_memory_publication(
        dir,
        manifest,
        saved_state_bytes,
        PublicationMemory {
            file: memory_file,
            mode: MemoryPublication::IndependentCopy,
        },
        scratch_file,
        None,
        options,
    )
}

/// Writes a snapshot by promoting OpenVMM-owned guest RAM as an exact file.
///
/// The caller must use this only for automatic backing or a private RAM export
/// whose lifetime it owns, and must stop all writers before calling. It must
/// terminate the source after success or [`SnapshotWriteError::Committed`]. A
/// [`SnapshotWriteError::BeforeCommit`] proves that staging holds neither an
/// alias of the source's RAM nor a snapshot that restore can open, so the
/// source may resume. [`SnapshotWriteError::CleanupUncertain`] requires source
/// termination because either may remain. Unsupported hard links fall back to
/// an independent sparse-aware copy.
pub fn write_snapshot_from_owned_memory_and_scratch_files(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    memory_file: &std::fs::File,
    scratch_file: Option<&std::fs::File>,
    options: SnapshotPublicationOptions<'_>,
) -> Result<(), SnapshotWriteError> {
    write_snapshot_with_memory_publication(
        dir,
        manifest,
        saved_state_bytes,
        PublicationMemory {
            file: memory_file,
            mode: MemoryPublication::OwnedExactFile,
        },
        scratch_file,
        None,
        options,
    )
}

/// Publishes an owned RAM export that the caller has already flushed.
///
/// The ownership and termination requirements of
/// [`write_snapshot_from_owned_memory_and_scratch_files`] apply. The caller must
/// have successfully called `sync_all` after its last write, and must not write
/// to the file again before this transaction ends.
pub fn write_snapshot_from_synced_memory_and_scratch_files(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    memory_file: &std::fs::File,
    scratch_file: Option<&std::fs::File>,
    options: SnapshotPublicationOptions<'_>,
) -> Result<(), SnapshotWriteError> {
    write_snapshot_with_memory_publication(
        dir,
        manifest,
        saved_state_bytes,
        PublicationMemory {
            file: memory_file,
            mode: MemoryPublication::SyncedOwnedExactFile,
        },
        scratch_file,
        None,
        options,
    )
}

/// Publishes a fresh synced CoW RAM export alongside incoming direct scratch.
pub fn write_snapshot_from_claimed_scratch_and_synced_memory_files(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    memory: &std::fs::File,
    lease: &ClaimedSnapshot,
    scratch_file: Option<&std::fs::File>,
    options: SnapshotPublicationOptions<'_>,
) -> Result<(), SnapshotWriteError> {
    if !lease.has_direct_scratch() {
        return Err(anyhow::anyhow!(
            "claimed scratch publication requires incoming direct scratch"
        )
        .into());
    }
    lease
        .validate_independent_memory_for_capture(memory)
        .map_err(SnapshotWriteError::Overlay)?;
    write_claimed_snapshot(
        dir,
        manifest,
        saved_state_bytes,
        PublicationMemory {
            file: memory,
            mode: MemoryPublication::SyncedOwnedExactFile,
        },
        lease,
        scratch_file,
        options,
        None,
    )
}

/// Publishes private claimed RAM only with a consumed current-overlay receipt.
pub fn write_snapshot_from_overlaid_claimed_memory_and_scratch_files(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    lease: &ClaimedSnapshot,
    scratch_file: Option<&std::fs::File>,
    options: SnapshotPublicationOptions<'_>,
    receipt: MemoryOverlayReceipt,
) -> Result<(), SnapshotWriteError> {
    let memory = lease.memory_for_capture(dir)?;
    receipt
        .validate(memory)
        .map_err(SnapshotWriteError::Overlay)?;
    write_claimed_snapshot(
        dir,
        manifest,
        saved_state_bytes,
        PublicationMemory {
            file: memory,
            mode: MemoryPublication::ClaimedExactFile,
        },
        lease,
        scratch_file,
        options,
        Some(receipt),
    )
}

/// Publishes a private automatic backing after overlay and independent observation.
pub fn write_snapshot_from_overlaid_owned_memory_and_scratch_files(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    memory: &std::fs::File,
    scratch_file: Option<&std::fs::File>,
    options: SnapshotPublicationOptions<'_>,
    receipt: MemoryOverlayReceipt,
) -> Result<(), SnapshotWriteError> {
    receipt
        .validate(memory)
        .map_err(SnapshotWriteError::Overlay)?;
    write_snapshot_from_synced_memory_and_scratch_files(
        dir,
        manifest,
        saved_state_bytes,
        memory,
        scratch_file,
        options,
    )
}

/// Publishes cold copied RAM only after writer and independent-observer sync.
pub fn write_snapshot_from_copied_owned_memory_and_scratch_files(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    memory: &std::fs::File,
    scratch_file: Option<&std::fs::File>,
    options: SnapshotPublicationOptions<'_>,
    receipt: Option<MemoryCopyReceipt>,
) -> Result<(), SnapshotWriteError> {
    receipt
        .context("cold RAM publication requires a completed copy receipt")?
        .validate(memory)
        .map_err(SnapshotWriteError::BeforeCommit)?;
    write_snapshot_with_memory_publication(
        dir,
        manifest,
        saved_state_bytes,
        PublicationMemory {
            file: memory,
            mode: MemoryPublication::SyncedColdFile,
        },
        scratch_file,
        None,
        options,
    )
}

fn write_claimed_snapshot(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    memory: PublicationMemory<'_>,
    lease: &ClaimedSnapshot,
    scratch_file: Option<&std::fs::File>,
    options: SnapshotPublicationOptions<'_>,
    overlay: Option<MemoryOverlayReceipt>,
) -> Result<(), SnapshotWriteError> {
    if memory.mode == MemoryPublication::ClaimedExactFile && overlay.is_none() {
        return Err(SnapshotWriteError::Overlay(anyhow::anyhow!(
            "claimed private RAM publication requires a completed overlay receipt"
        )));
    }
    let direct_scratch = lease.scratch_for_capture(dir, scratch_file)?;
    if let Some(scratch) = direct_scratch {
        let flush = openvmm_defs::profile::ProfileSpan::start();
        sync_snapshot_artifact(scratch, "scratch")?;
        flush.complete(
            "capture",
            "scratch_handle_flush",
            openvmm_defs::profile::ProfileCounters {
                logical_bytes: microvm::paired_scratch_block(manifest).map(|block| block.length),
                ..Default::default()
            },
        );
    }
    let result = write_snapshot_with_memory_publication(
        dir,
        manifest,
        saved_state_bytes,
        memory,
        scratch_file,
        direct_scratch,
        options,
    );
    let validate = |committed: bool| {
        lease.validate_memory_links(
            if committed && memory.mode == MemoryPublication::ClaimedExactFile {
                2
            } else {
                1
            },
        )?;
        lease.validate_scratch_links(if committed && direct_scratch.is_some() {
            2
        } else {
            1
        })
    };
    match result {
        Err(SnapshotWriteError::BeforeCommit(error)) => match validate(false) {
            Ok(()) => Err(SnapshotWriteError::BeforeCommit(error)),
            Err(cleanup_error) => Err(SnapshotWriteError::CleanupUncertain {
                path: dir.to_owned(),
                error,
                cleanup_error,
            }),
        },
        Ok(()) => validate(true).map_err(|error| SnapshotWriteError::Committed {
            path: dir.to_owned(),
            error,
        }),
        Err(error) => Err(error),
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MemoryPublication {
    IndependentCopy,
    OwnedExactFile,
    SyncedOwnedExactFile,
    /// Synced cold output whose real data cache remains available after exit.
    SyncedColdFile,
    ClaimedExactFile,
}

#[derive(Clone, Copy)]
struct PublicationMemory<'a> {
    file: &'a std::fs::File,
    mode: MemoryPublication,
}

fn write_snapshot_with_memory_publication(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    memory: PublicationMemory<'_>,
    scratch_file: Option<&std::fs::File>,
    direct_scratch: Option<&std::fs::File>,
    options: SnapshotPublicationOptions<'_>,
) -> Result<(), SnapshotWriteError> {
    if let Some(check) = options.check_source {
        check()?;
    }
    if let Some(marker) = options.pause_before_staging {
        pause_snapshot_publication(marker, Duration::from_secs(60), options.check_source)?;
    }
    let mut staging = stage_snapshot(
        dir,
        manifest,
        saved_state_bytes,
        memory.file,
        scratch_file,
        direct_scratch,
        memory.mode,
    )?;
    if let Some(marker) = options.pause_before_commit
        && let Err(error) =
            pause_snapshot_publication(marker, Duration::from_secs(60), options.check_source)
    {
        return Err(staging.rollback(error));
    }
    let commit = openvmm_defs::profile::ProfileSpan::start();
    if let Some(check) = options.check_source
        && let Err(error) = check()
    {
        return Err(staging.rollback(error));
    }
    if let Err(error) =
        ensure_path_absent(dir, "snapshot destination").and_then(|()| staging.publish(dir))
    {
        return Err(staging.rollback(error));
    }
    commit.complete("capture", "publication_commit", Default::default());
    if let Some(marker) = options.pause_after_commit {
        pause_snapshot_publication(marker, Duration::from_secs(60), options.check_source).map_err(
            |error| SnapshotWriteError::Committed {
                path: dir.to_owned(),
                error,
            },
        )?;
    }

    let parent = snapshot_parent(dir);
    let parent_sync = openvmm_defs::profile::ProfileSpan::start();
    sync_directory(parent).map_err(|error| SnapshotWriteError::Committed {
        path: dir.to_owned(),
        error,
    })?;
    parent_sync.complete("capture", "publication_parent_sync", Default::default());
    Ok(())
}

fn pause_snapshot_publication(
    marker: &Path,
    timeout: Duration,
    check_source: Option<&dyn Fn() -> anyhow::Result<()>>,
) -> anyhow::Result<()> {
    fs_err::File::create_new(marker)
        .context("failed to create snapshot publication pause marker")?;
    let start = Instant::now();
    loop {
        if let Some(check) = check_source {
            check()?;
        }
        match fs_err::symlink_metadata(marker) {
            Ok(_) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(error).context("failed to inspect snapshot publication pause marker");
            }
        }
        let remaining = timeout.saturating_sub(start.elapsed());
        if remaining.is_zero() {
            return Ok(());
        }
        std::thread::sleep(remaining.min(Duration::from_millis(10)));
    }
}

fn stage_snapshot(
    dir: &Path,
    manifest: &SnapshotManifest,
    saved_state_bytes: &[u8],
    memory_file: &std::fs::File,
    scratch_file: Option<&std::fs::File>,
    direct_scratch: Option<&std::fs::File>,
    memory_publication: MemoryPublication,
) -> Result<StagingDirectory, SnapshotWriteError> {
    validate_manifest_header(manifest)?;
    validate_manifest_contents(manifest)?;
    if let Some(contract) = &manifest.machine_contract {
        microvm::validate_machine_contract_shape(
            contract,
            manifest.memory_size_bytes,
            manifest.vp_count,
        )?;
    }

    if u64::try_from(saved_state_bytes.len()).unwrap_or(u64::MAX) > MAX_SAVED_STATE_SIZE_BYTES {
        return Err(anyhow::anyhow!(
            "saved state exceeds the maximum size of {MAX_SAVED_STATE_SIZE_BYTES} bytes"
        )
        .into());
    }

    let parent = snapshot_parent(dir);
    validate_directory(parent, "snapshot parent directory")?;
    ensure_path_absent(dir, "snapshot destination")?;

    let mut staging = StagingDirectory::create(parent, dir)?;
    let state_path = staging.path().join(STATE_FILE_NAME);
    let memory_path = staging.path().join(MEMORY_FILE_NAME);
    let manifest_path = staging.path().join(MANIFEST_FILE_NAME);

    let result = (|| -> anyhow::Result<()> {
        let state_write = openvmm_defs::profile::ProfileSpan::start();
        write_bytes(&state_path, saved_state_bytes, "saved state")?;
        state_write.complete(
            "capture",
            "publication_state",
            profile_path_counters(&state_path, saved_state_bytes.len() as u64),
        );
        if memory_publication == MemoryPublication::IndependentCopy {
            let memory_publish = openvmm_defs::profile::ProfileSpan::start();
            copy_exact(
                memory_file,
                &memory_path,
                manifest.memory_size_bytes,
                "memory backing file",
                "snapshot memory",
            )?;
            memory_publish.complete(
                "capture",
                "publication_memory",
                profile_path_counters(&memory_path, manifest.memory_size_bytes),
            );
        }
        match (microvm::paired_scratch_block(manifest), scratch_file) {
            (Some(scratch), Some(scratch_file)) => {
                let scratch_path = staging.path().join(SCRATCH_FILE_NAME);
                let scratch_publish = openvmm_defs::profile::ProfileSpan::start();
                if let Some(exact) = direct_scratch {
                    publish_claimed_scratch_file(&mut staging, exact, scratch.length)?;
                } else {
                    copy_exact(
                        scratch_file,
                        &scratch_path,
                        scratch.length,
                        "scratch backing file",
                        "snapshot scratch",
                    )?;
                }
                scratch_publish.complete(
                    "capture",
                    "publication_scratch",
                    profile_path_counters(&scratch_path, scratch.length),
                );
            }
            (Some(_), None) => anyhow::bail!("snapshot contract requires a paired scratch image"),
            (None, Some(_)) => {
                anyhow::bail!("snapshot contract does not declare a scratch image")
            }
            (None, None) => {}
        }

        let mut published_manifest = manifest.clone();
        published_manifest.state_size_bytes = saved_state_bytes.len() as u64;

        let manifest_bytes = mesh::payload::encode(published_manifest);
        anyhow::ensure!(
            manifest_bytes.len() as u64 <= MAX_MANIFEST_SIZE_BYTES,
            "snapshot manifest exceeds the maximum size of {MAX_MANIFEST_SIZE_BYTES} bytes",
        );
        let manifest_write = openvmm_defs::profile::ProfileSpan::start();
        // From this point, the staging directory may be a snapshot that
        // restore can open, until its manifest is proven absent.
        staging.mark_staged_manifest();
        write_bytes(&manifest_path, &manifest_bytes, "snapshot manifest")?;
        manifest_write.complete(
            "capture",
            "publication_manifest",
            profile_path_counters(&manifest_path, manifest_bytes.len() as u64),
        );

        if memory_publication != MemoryPublication::IndependentCopy {
            let memory_publish = openvmm_defs::profile::ProfileSpan::start();
            publish_owned_memory_file(
                &mut staging,
                memory_file,
                manifest.memory_size_bytes,
                memory_publication,
            )?;
            memory_publish.complete(
                "capture",
                "publication_memory",
                profile_path_counters(&memory_path, manifest.memory_size_bytes),
            );
        }

        let staging_sync = openvmm_defs::profile::ProfileSpan::start();
        sync_directory(staging.path())?;
        staging_sync.complete("capture", "publication_staging_sync", Default::default());
        Ok(())
    })();
    match result {
        Ok(()) => Ok(staging),
        Err(error) => Err(staging.rollback(error)),
    }
}

struct StagingDirectory {
    path: Option<PathBuf>,
    source_memory_alias: bool,
    source_scratch_alias: bool,
    /// Whether the staging directory may hold a manifest, which makes it a
    /// snapshot that restore can open.
    staged_manifest: bool,
    #[cfg(test)]
    inject_cleanup_failure: bool,
    #[cfg(test)]
    inject_directory_removal_failure: bool,
}

impl StagingDirectory {
    fn create(parent: &Path, destination: &Path) -> anyhow::Result<Self> {
        let destination_name = destination
            .file_name()
            .context("snapshot destination must name a directory")?
            .to_string_lossy();
        let sequence = STAGING_SEQUENCE.fetch_add(1, Ordering::Relaxed);

        for attempt in 0..100_u32 {
            let path = parent.join(format!(
                ".{destination_name}.staging-{}-{sequence}-{attempt}",
                std::process::id()
            ));
            match create_private_directory(&path) {
                Ok(()) => {
                    return Ok(Self {
                        path: Some(path),
                        source_memory_alias: false,
                        source_scratch_alias: false,
                        staged_manifest: false,
                        #[cfg(test)]
                        inject_cleanup_failure: false,
                        #[cfg(test)]
                        inject_directory_removal_failure: false,
                    });
                }
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => {
                    return Err(err).with_context(|| {
                        format!("failed to create staging directory {}", path.display())
                    });
                }
            }
        }

        anyhow::bail!(
            "failed to allocate a unique snapshot staging directory in {}",
            parent.display()
        )
    }

    fn path(&self) -> &Path {
        self.path.as_deref().expect("staging path is present")
    }

    fn publish(&mut self, destination: &Path) -> anyhow::Result<()> {
        let staging_path = self.path();
        rename_no_replace(staging_path, destination).with_context(|| {
            format!(
                "failed to publish snapshot {} to {}",
                staging_path.display(),
                destination.display()
            )
        })?;
        self.path = None;
        Ok(())
    }

    fn mark_source_memory_alias(&mut self) {
        self.source_memory_alias = true;
    }

    fn mark_staged_manifest(&mut self) {
        self.staged_manifest = true;
    }

    fn rollback(mut self, error: anyhow::Error) -> SnapshotWriteError {
        let Err(cleanup_error) = self.remove_staging_directory() else {
            return classify_cleaned_failure(error);
        };
        // What remains is safe to leave behind a resumed source only when it
        // is neither a snapshot that restore can open, which would start a
        // second copy of the source, nor an alias to its live RAM or scratch.
        if self.source_memory_alias || self.source_scratch_alias || self.staged_manifest {
            return SnapshotWriteError::CleanupUncertain {
                path: self
                    .path
                    .clone()
                    .expect("unpublished staging path is present"),
                error,
                cleanup_error,
            };
        }
        tracing::warn!(
            error = cleanup_error.as_ref() as &dyn std::error::Error,
            "failed to remove snapshot staging artifacts that restore cannot open"
        );
        classify_cleaned_failure(error)
    }

    fn remove_staging_directory(&mut self) -> anyhow::Result<()> {
        #[cfg(test)]
        if self.inject_cleanup_failure {
            anyhow::bail!("injected snapshot staging cleanup failure");
        }
        let Some(path) = self.path.as_ref() else {
            return Ok(());
        };
        if self.staged_manifest {
            // Without its manifest, restore cannot open what the rest of the
            // removal may leave behind.
            remove_staged_manifest(path)?;
            self.staged_manifest = false;
        }
        #[cfg(test)]
        if self.inject_directory_removal_failure {
            anyhow::bail!("injected snapshot staging directory removal failure");
        }
        let parent = snapshot_parent(path).to_owned();
        match fs_err::remove_dir_all(path) {
            Ok(()) => {}
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(error) => {
                return Err(error).with_context(|| {
                    format!("failed to remove staging directory {}", path.display())
                });
            }
        }
        anyhow::ensure!(
            !path_exists(path)?,
            "snapshot staging directory still exists after removal: {}",
            path.display()
        );
        sync_directory(&parent).context("failed to flush snapshot staging cleanup")?;
        self.path = None;
        self.source_memory_alias = false;
        self.source_scratch_alias = false;
        Ok(())
    }
}

/// Removes the manifest from the staging directory at `path`, proves it
/// absent, and flushes the directory where directories can be flushed, so that
/// the directory is no longer a snapshot that restore can open.
fn remove_staged_manifest(path: &Path) -> anyhow::Result<()> {
    let manifest_path = path.join(MANIFEST_FILE_NAME);
    match fs_err::remove_file(&manifest_path) {
        Ok(()) => {}
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
        Err(error) => {
            return Err(error).with_context(|| {
                format!(
                    "failed to remove staged snapshot manifest {}",
                    manifest_path.display()
                )
            });
        }
    }
    anyhow::ensure!(
        !path_exists(&manifest_path)?,
        "staged snapshot manifest still exists after removal: {}",
        manifest_path.display()
    );
    sync_directory(path).context("failed to flush staged snapshot manifest removal")
}

impl Drop for StagingDirectory {
    fn drop(&mut self) {
        if let Some(path) = &self.path {
            if let Err(error) = fs_err::remove_dir_all(path) {
                tracing::error!(
                    error = &error as &dyn std::error::Error,
                    source_memory_alias = self.source_memory_alias,
                    source_scratch_alias = self.source_scratch_alias,
                    staged_manifest = self.staged_manifest,
                    path = %path.display(),
                    "failed to remove dropped snapshot staging directory"
                );
            }
        }
    }
}

fn classify_cleaned_failure(error: anyhow::Error) -> SnapshotWriteError {
    match error.downcast::<SnapshotWritebackError>() {
        Ok(error) => SnapshotWriteError::Writeback(error),
        Err(error) => SnapshotWriteError::BeforeCommit(error),
    }
}

fn profile_path_counters(
    path: &Path,
    logical_bytes: u64,
) -> openvmm_defs::profile::ProfileCounters {
    if !openvmm_defs::profile::enabled() {
        return Default::default();
    }
    let allocated_bytes = std::fs::File::open(path)
        .ok()
        .and_then(|file| allocated_file_bytes(&file, logical_bytes).ok());
    openvmm_defs::profile::ProfileCounters {
        logical_bytes: Some(logical_bytes),
        allocated_bytes,
        ..Default::default()
    }
}

fn publish_claimed_scratch_file(
    staging: &mut StagingDirectory,
    source: &std::fs::File,
    expected_length: u64,
) -> anyhow::Result<()> {
    let directory = OpenedSnapshotDirectory::open_for_publication(staging.path())?;
    staging.source_scratch_alias = true;
    create_hard_link_from_handle(source, &directory.file, SCRATCH_FILE_NAME)
        .context("failed to exact-link directly claimed scratch")?;
    let linked = directory.open_regular_file_for_identity(SCRATCH_FILE_NAME, "linked scratch")?;
    verify_hard_link_identity(source, &linked, expected_length)?;
    #[cfg(target_os = "linux")]
    super::fs::InstanceFileIdentity::read(source, expected_length, 2, SCRATCH_FILE_NAME)?
        .validate(&linked, 2, SCRATCH_FILE_NAME)?;
    Ok(())
}

fn publish_owned_memory_file(
    staging: &mut StagingDirectory,
    source: &std::fs::File,
    expected_length: u64,
    memory_publication: MemoryPublication,
) -> anyhow::Result<()> {
    let source_metadata = source
        .metadata()
        .context("failed to inspect automatic snapshot RAM handle")?;
    anyhow::ensure!(
        source_metadata.file_type().is_file(),
        "automatic snapshot RAM handle is not a regular file"
    );
    anyhow::ensure!(
        source_metadata.len() == expected_length,
        "automatic snapshot RAM size ({} bytes) doesn't match manifest ({expected_length} bytes)",
        source_metadata.len()
    );

    // The caller has stopped all writers. An exported file is already durable;
    // ordinary automatic backing still needs its exact handle flushed here.
    if !matches!(
        memory_publication,
        MemoryPublication::SyncedOwnedExactFile
            | MemoryPublication::SyncedColdFile
            | MemoryPublication::ClaimedExactFile
    ) {
        sync_snapshot_artifact(source, "RAM")?;
    }

    let memory_path = staging.path().join(MEMORY_FILE_NAME);
    let directory = OpenedSnapshotDirectory::open_for_publication(staging.path())?;
    // From this point, any failure is treated as though the link may have been
    // installed until the complete staging directory is proven absent.
    staging.mark_source_memory_alias();
    let method = match create_hard_link_from_handle(source, &directory.file, MEMORY_FILE_NAME) {
        Ok(method) => method,
        Err(error)
            if memory_publication != MemoryPublication::ClaimedExactFile
                && hard_link_is_unsupported(&error) =>
        {
            tracing::info!(
                error = &error as &dyn std::error::Error,
                "exact-file snapshot RAM publication is unavailable; using independent copy"
            );
            drop(directory);
            let copy = if memory_publication == MemoryPublication::SyncedColdFile {
                super::fs::copy_exact_cold
            } else {
                copy_exact
            };
            return copy(
                source,
                &memory_path,
                expected_length,
                "automatic snapshot RAM handle",
                "snapshot memory",
            );
        }
        Err(error) => {
            return Err(error).context("failed to create automatic RAM staging hard link");
        }
    };
    let linked =
        directory.open_regular_file_for_identity(MEMORY_FILE_NAME, "linked snapshot memory")?;
    verify_hard_link_identity(source, &linked, expected_length)?;
    #[cfg(target_os = "linux")]
    if memory_publication == MemoryPublication::ClaimedExactFile {
        super::fs::InstanceFileIdentity::read(source, expected_length, 2, MEMORY_FILE_NAME)?
            .validate(&linked, 2, MEMORY_FILE_NAME)?;
    }
    tracing::info!(
        method,
        logical_bytes = expected_length,
        "published exact snapshot memory artifact"
    );
    Ok(())
}

#[cfg(all(test, target_os = "linux"))]
mod claimed_tests;

#[cfg(test)]
mod tests {
    #[cfg(any(target_os = "linux", windows))]
    use super::super::fs::initialize_snapshot_memory_backing_file;
    use super::super::microvm::paired_scratch_manifest;
    use super::super::microvm::ram_upper_workload_manifest;
    use super::super::restore::open_paired_scratch_file;
    use super::super::restore::read_snapshot_manifest;
    use super::super::tests::test_manifest;
    use super::*;
    #[cfg(any(target_os = "linux", windows))]
    use std::io::Seek;
    #[cfg(any(target_os = "linux", windows))]
    use std::io::SeekFrom;
    #[cfg(any(target_os = "linux", windows))]
    use std::io::Write;
    use test_with_tracing::test;

    #[test]
    fn publication_pause_waits_after_staging_before_commit() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("snapshot");
        let marker = directory.path().join(".openvmm-publication-pause");
        let memory = tempfile::tempfile_in(directory.path()).unwrap();
        memory.set_len(1024).unwrap();
        std::thread::scope(|scope| {
            let worker = scope.spawn(|| {
                write_snapshot_from_owned_memory_and_scratch_files(
                    &destination,
                    &test_manifest(),
                    b"state",
                    &memory,
                    None,
                    SnapshotPublicationOptions {
                        pause_before_commit: Some(&marker),
                        ..Default::default()
                    },
                )
            });
            let deadline = Instant::now() + Duration::from_secs(5);
            while !marker.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }

            assert!(marker.exists(), "publication did not reach its pause");
            let staging = fs_err::read_dir(directory.path())
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .find(|path| path.is_dir())
                .unwrap();
            let staged = read_snapshot_manifest(&staging).is_ok();
            let paused = !destination.exists() && !worker.is_finished();
            fs_err::remove_file(&marker).unwrap();
            worker.join().unwrap().unwrap();
            assert!(staged, "the pause must follow complete staging");
            assert!(paused, "publication must not commit before marker removal");
        });
        read_snapshot_manifest(&destination).unwrap();
    }

    #[test]
    fn publication_pause_timeout_continues() {
        let directory = tempfile::tempdir().unwrap();
        let marker = directory.path().join("pause");
        let timeout = Duration::from_millis(30);
        let start = Instant::now();
        pause_snapshot_publication(&marker, timeout, None).unwrap();
        assert!(start.elapsed() >= timeout);
        assert!(marker.is_file());
    }

    #[test]
    fn publication_pause_marker_failure_rolls_back_without_overwriting() {
        let directory = tempfile::tempdir().unwrap();
        let destination = directory.path().join("snapshot");
        let marker = directory.path().join("pause");
        fs_err::write(&marker, b"existing").unwrap();
        let memory = tempfile::tempfile_in(directory.path()).unwrap();
        memory.set_len(1024).unwrap();
        let error = write_snapshot_from_owned_memory_and_scratch_files(
            &destination,
            &test_manifest(),
            b"state",
            &memory,
            None,
            SnapshotPublicationOptions {
                pause_before_commit: Some(&marker),
                ..Default::default()
            },
        )
        .unwrap_err();
        assert!(error.is_rollback_safe());
        assert_eq!(fs_err::read(&marker).unwrap(), b"existing");
        assert!(!destination.exists());
        assert_eq!(fs_err::read_dir(directory.path()).unwrap().count(), 1);
    }

    #[test]
    fn ram_upper_workload_snapshot_publishes_without_scratch() {
        use super::super::format::SNAPSHOT_RESTORE_POLICY_CLONE;
        use super::super::format::SNAPSHOT_RESTORE_POLICY_RESUME;
        use super::super::format::SNAPSHOT_TIER_INSTANCE_CHECKPOINT;
        use super::super::format::SNAPSHOT_TIER_WORKLOAD_START;

        for (tier, policy) in [
            (SNAPSHOT_TIER_WORKLOAD_START, SNAPSHOT_RESTORE_POLICY_CLONE),
            (
                SNAPSHOT_TIER_INSTANCE_CHECKPOINT,
                SNAPSHOT_RESTORE_POLICY_RESUME,
            ),
        ] {
            let dir = tempfile::tempdir().unwrap();
            let snap_dir = dir.path().join("snap");
            let memory_path = dir.path().join("memory.bin");
            std::fs::write(&memory_path, vec![0xa5; 1024]).unwrap();
            let memory_file = std::fs::File::open(memory_path).unwrap();
            let mut manifest = ram_upper_workload_manifest();
            manifest.snapshot_tier = tier.to_owned();
            manifest.restore_policy = policy.to_owned();
            let contract = manifest.machine_contract.as_mut().unwrap();
            contract.set_effective_command_line(format!(
                "console=hvc0 nvx_overlay_upper=ramfs nvx_snapshot_tier={tier}"
            ));
            microvm::validate_machine_contract_shape(
                contract,
                manifest.memory_size_bytes,
                manifest.vp_count,
            )
            .unwrap();

            write_snapshot_from_memory_and_scratch_files(
                &snap_dir,
                &manifest,
                b"state",
                &memory_file,
                None,
                SnapshotPublicationOptions::default(),
            )
            .unwrap();

            let opened = read_snapshot_manifest(&snap_dir).unwrap();
            assert_eq!(opened.snapshot_tier, tier);
            assert_eq!(opened.restore_policy, policy);
            assert!(
                open_paired_scratch_file(&snap_dir, &opened)
                    .unwrap()
                    .is_none()
            );
            assert_eq!(
                std::fs::read(snap_dir.join(STATE_FILE_NAME)).unwrap(),
                b"state"
            );
            assert_eq!(
                std::fs::read(snap_dir.join(MEMORY_FILE_NAME)).unwrap(),
                vec![0xa5; 1024]
            );
            let mut entries = std::fs::read_dir(&snap_dir)
                .unwrap()
                .map(|entry| entry.unwrap().file_name().into_string().unwrap())
                .collect::<Vec<_>>();
            entries.sort();
            let mut expected = [MANIFEST_FILE_NAME, MEMORY_FILE_NAME, STATE_FILE_NAME];
            expected.sort();
            assert_eq!(entries, expected);
        }
    }

    #[test]
    fn paired_scratch_is_published_exactly() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let memory_path = dir.path().join("memory.bin");
        let scratch_path = dir.path().join("scratch.img");
        let scratch = vec![0x5a_u8; 1024];
        std::fs::write(&memory_path, vec![0_u8; 1024]).unwrap();
        std::fs::write(&scratch_path, &scratch).unwrap();
        let memory_file = std::fs::File::open(memory_path).unwrap();
        let scratch_file = std::fs::File::open(scratch_path).unwrap();
        let manifest = paired_scratch_manifest(&scratch);

        write_snapshot_from_memory_and_scratch_files(
            &snap_dir,
            &manifest,
            b"state",
            &memory_file,
            Some(&scratch_file),
            SnapshotPublicationOptions::default(),
        )
        .unwrap();

        let read_manifest = read_snapshot_manifest(&snap_dir).unwrap();
        let published = snap_dir.join(SCRATCH_FILE_NAME);
        assert_eq!(std::fs::read(&published).unwrap(), scratch);
        open_paired_scratch_file(&snap_dir, &read_manifest)
            .unwrap()
            .unwrap();

        // A scratch.img of another length, shorter or longer, is refused.
        for length in [512, 1536] {
            std::fs::write(&published, vec![0_u8; length]).unwrap();
            assert!(
                open_paired_scratch_file(&snap_dir, &read_manifest)
                    .unwrap_err()
                    .to_string()
                    .contains("doesn't match manifest")
            );
        }

        std::fs::remove_file(&published).unwrap();
        let error = match read_snapshot_manifest(&snap_dir) {
            Ok(_) => panic!("snapshot without scratch.img unexpectedly validated"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("incomplete"));
    }

    /// Snapshot fixtures below a directory beyond the legacy Win32 limits of
    /// directory and file paths.
    struct LongPathPublication {
        _dir: tempfile::TempDir,
        parent: PathBuf,
        memory_path: PathBuf,
        scratch_path: PathBuf,
        manifest: SnapshotManifest,
    }

    impl LongPathPublication {
        fn new() -> Self {
            let dir = tempfile::tempdir().unwrap();
            let mut long = dir.path().to_owned();
            while long.as_os_str().len() <= 320 {
                long.push("long-snapshot-path-component");
            }
            let fixtures = long.join("fixtures");
            let parent = long.join("snapshots");
            std::fs::create_dir_all(&fixtures).unwrap();
            std::fs::create_dir(&parent).unwrap();
            let memory_path = fixtures.join("memory.bin");
            let scratch_path = fixtures.join("scratch.img");
            let scratch = vec![0x5a_u8; 1024];
            std::fs::write(&memory_path, vec![0xa5_u8; 1024]).unwrap();
            std::fs::write(&scratch_path, &scratch).unwrap();
            Self {
                _dir: dir,
                parent,
                memory_path,
                scratch_path,
                manifest: paired_scratch_manifest(&scratch),
            }
        }

        /// Checks that the parent holds only `snap_dir`, a published snapshot
        /// whose manifest, state, memory, and paired scratch read back intact.
        fn check_published(&self, snap_dir: &Path) {
            let read_manifest = read_snapshot_manifest(snap_dir).unwrap();
            open_paired_scratch_file(snap_dir, &read_manifest)
                .unwrap()
                .unwrap();
            assert_eq!(
                std::fs::read(snap_dir.join(SCRATCH_FILE_NAME)).unwrap(),
                vec![0x5a_u8; 1024]
            );
            assert_eq!(
                std::fs::read(snap_dir.join(MEMORY_FILE_NAME)).unwrap(),
                vec![0xa5_u8; 1024]
            );
            assert_eq!(
                std::fs::read(snap_dir.join(STATE_FILE_NAME)).unwrap(),
                b"state"
            );
            let entries: Vec<_> = std::fs::read_dir(&self.parent)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect();
            assert_eq!(entries, vec![snap_dir.file_name().unwrap().to_owned()]);
        }
    }

    #[test]
    fn snapshots_are_published_under_long_paths() {
        let publication = LongPathPublication::new();
        let snap_dir = publication.parent.join("snap");
        write_snapshot_from_memory_and_scratch_files(
            &snap_dir,
            &publication.manifest,
            b"state",
            &std::fs::File::open(&publication.memory_path).unwrap(),
            Some(&std::fs::File::open(&publication.scratch_path).unwrap()),
            SnapshotPublicationOptions::default(),
        )
        .unwrap();
        publication.check_published(&snap_dir);
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn owned_memory_snapshots_are_published_under_long_paths() {
        let publication = LongPathPublication::new();
        let snap_dir = publication.parent.join("snap");
        let memory_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&publication.memory_path)
            .unwrap();
        write_snapshot_from_owned_memory_and_scratch_files(
            &snap_dir,
            &publication.manifest,
            b"state",
            &memory_file,
            Some(&std::fs::File::open(&publication.scratch_path).unwrap()),
            SnapshotPublicationOptions::default(),
        )
        .unwrap();
        let published = std::fs::File::open(snap_dir.join(MEMORY_FILE_NAME)).unwrap();
        verify_hard_link_identity(&memory_file, &published, 1024).unwrap();
        publication.check_published(&snap_dir);
    }

    #[test]
    fn generation_identity_uses_structure_without_rehashing_scratch() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let memory_path = dir.path().join("memory.bin");
        let scratch_path = dir.path().join("scratch.img");
        std::fs::write(&memory_path, vec![0_u8; 1024]).unwrap();
        std::fs::write(&scratch_path, vec![0x5a_u8; 1024]).unwrap();
        let memory_file = std::fs::File::open(memory_path).unwrap();
        let scratch_file = std::fs::File::open(scratch_path).unwrap();
        let manifest = paired_scratch_manifest(&[0x5a; 1024]);

        write_snapshot_from_memory_and_scratch_files(
            &snap_dir,
            &manifest,
            b"state",
            &memory_file,
            Some(&scratch_file),
            SnapshotPublicationOptions::default(),
        )
        .unwrap();

        // The storage generation alone vouches for the content of scratch.img,
        // which the restore never reads to verify, so a same-length change goes
        // undetected.
        let read_manifest = read_snapshot_manifest(&snap_dir).unwrap();
        std::fs::write(snap_dir.join(SCRATCH_FILE_NAME), vec![0xa5_u8; 1024]).unwrap();
        open_paired_scratch_file(&snap_dir, &read_manifest)
            .unwrap()
            .unwrap();
    }

    #[test]
    fn paired_scratch_of_another_length_is_not_published() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let memory_path = dir.path().join("memory.bin");
        let scratch_path = dir.path().join("scratch.img");
        std::fs::write(&memory_path, vec![0_u8; 1024]).unwrap();
        std::fs::write(&scratch_path, vec![0x5a_u8; 1536]).unwrap();
        let memory_file = std::fs::File::open(memory_path).unwrap();
        let scratch_file = std::fs::File::open(scratch_path).unwrap();
        let manifest = paired_scratch_manifest(&[0x5a; 1024]);

        let error = write_snapshot_from_memory_and_scratch_files(
            &snap_dir,
            &manifest,
            b"state",
            &memory_file,
            Some(&scratch_file),
            SnapshotPublicationOptions::default(),
        )
        .unwrap_err();
        assert!(
            format!("{error:#}").contains(
                "scratch backing file size (1536 bytes) doesn't match manifest (1024 bytes)"
            ),
            "{error:#}"
        );
        assert!(!snap_dir.exists());
    }

    #[test]
    fn write_snapshot_rejects_missing_parent() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("a").join("b").join("c");

        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();

        let err = write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap_err();
        assert!(!err.is_committed());
        assert!(err.to_string().contains("snapshot parent directory"));
        assert!(!snap_dir.exists());
    }

    #[test]
    fn write_snapshot_copies_memory() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, b"SAMEFILE").unwrap();

        let mut manifest = test_manifest();
        manifest.memory_size_bytes = 8;
        write_snapshot(&snap_dir, &manifest, b"state", &mem_path).unwrap();
        std::fs::write(&mem_path, b"MODIFIED").unwrap();

        assert_eq!(
            std::fs::read(snap_dir.join(MEMORY_FILE_NAME)).unwrap(),
            b"SAMEFILE"
        );
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn owned_memory_snapshot_publishes_exact_file() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let memory_path = dir.path().join("automatic-memory.bin");
        std::fs::write(&memory_path, vec![0x5a_u8; 1024]).unwrap();
        let memory_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&memory_path)
            .unwrap();

        write_snapshot_from_owned_memory_and_scratch_files(
            &snap_dir,
            &test_manifest(),
            b"state",
            &memory_file,
            None,
            SnapshotPublicationOptions::default(),
        )
        .unwrap();

        let published = std::fs::File::open(snap_dir.join(MEMORY_FILE_NAME)).unwrap();
        verify_hard_link_identity(&memory_file, &published, 1024).unwrap();
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn owned_memory_link_uses_exact_handle_after_path_replacement() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let memory_path = dir.path().join("automatic-memory.bin");
        let moved_path = dir.path().join("mapped-memory.bin");
        std::fs::write(&memory_path, vec![0x5a_u8; 1024]).unwrap();
        let memory_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&memory_path)
            .unwrap();
        std::fs::rename(&memory_path, &moved_path).unwrap();
        std::fs::write(&memory_path, vec![0xa5_u8; 1024]).unwrap();

        write_snapshot_from_owned_memory_and_scratch_files(
            &snap_dir,
            &test_manifest(),
            b"state",
            &memory_file,
            None,
            SnapshotPublicationOptions::default(),
        )
        .unwrap();

        let published = std::fs::File::open(snap_dir.join(MEMORY_FILE_NAME)).unwrap();
        verify_hard_link_identity(&memory_file, &published, 1024).unwrap();
        assert_eq!(
            std::fs::read(snap_dir.join(MEMORY_FILE_NAME)).unwrap(),
            vec![0x5a_u8; 1024]
        );
    }

    #[cfg(any(target_os = "linux", windows))]
    #[test]
    fn injected_failure_removes_live_memory_staging_alias() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let memory_path = dir.path().join("automatic-memory.bin");
        std::fs::write(&memory_path, vec![0x5a_u8; 1024]).unwrap();
        let memory_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&memory_path)
            .unwrap();
        let staging = stage_snapshot(
            &snap_dir,
            &test_manifest(),
            b"state",
            &memory_file,
            None,
            None,
            MemoryPublication::OwnedExactFile,
        )
        .unwrap();
        assert!(staging.source_memory_alias);
        let staging_path = staging.path().to_owned();

        let error = staging.rollback(anyhow::anyhow!("injected failure after memory link"));

        assert!(error.is_rollback_safe());
        assert!(!staging_path.exists());
        assert!(!snap_dir.exists());
        std::fs::write(&memory_path, vec![0xa5_u8; 1024]).unwrap();
    }

    #[test]
    fn uncertain_live_alias_cleanup_is_not_rollback_safe() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mut staging = StagingDirectory::create(dir.path(), &snap_dir).unwrap();
        staging.mark_source_memory_alias();
        staging.inject_cleanup_failure = true;

        let error = staging.rollback(anyhow::anyhow!("injected publication failure"));

        assert!(!error.is_committed());
        assert!(!error.is_rollback_safe());
        assert!(matches!(error, SnapshotWriteError::CleanupUncertain { .. }));
    }

    #[test]
    fn uncertain_cleanup_of_complete_independent_staging_is_not_rollback_safe() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let memory_path = dir.path().join("memory.bin");
        std::fs::write(&memory_path, vec![0x5a_u8; 1024]).unwrap();
        let memory_file = std::fs::File::open(&memory_path).unwrap();
        let mut staging = stage_snapshot(
            &snap_dir,
            &test_manifest(),
            b"state",
            &memory_file,
            None,
            None,
            MemoryPublication::IndependentCopy,
        )
        .unwrap();
        // Restore can open the complete staging directory as a snapshot.
        read_snapshot_manifest(staging.path()).unwrap();
        let staging_path = staging.path().to_owned();

        // The final rename fails, and so does the removal of the staging
        // directory.
        std::fs::create_dir(&snap_dir).unwrap();
        std::fs::write(snap_dir.join("sentinel"), b"keep").unwrap();
        let publish_error = staging.publish(&snap_dir).unwrap_err();
        staging.inject_cleanup_failure = true;
        let error = staging.rollback(publish_error);

        assert!(!error.is_committed());
        assert!(!error.is_rollback_safe());
        assert!(matches!(
            error,
            SnapshotWriteError::CleanupUncertain { ref path, .. } if *path == staging_path
        ));
        assert_eq!(std::fs::read(snap_dir.join("sentinel")).unwrap(), b"keep");
    }

    #[test]
    fn independent_staging_without_its_manifest_is_rollback_safe() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let memory_path = dir.path().join("memory.bin");
        std::fs::write(&memory_path, vec![0x5a_u8; 1024]).unwrap();
        let memory_file = std::fs::File::open(&memory_path).unwrap();
        let mut staging = stage_snapshot(
            &snap_dir,
            &test_manifest(),
            b"state",
            &memory_file,
            None,
            None,
            MemoryPublication::IndependentCopy,
        )
        .unwrap();
        let staging_path = staging.path().to_owned();

        // The removal stops after the manifest, which it removes first, so
        // restore cannot open what it leaves behind.
        staging.inject_directory_removal_failure = true;
        staging.remove_staging_directory().unwrap_err();
        assert!(!staging_path.join(MANIFEST_FILE_NAME).exists());
        assert!(staging_path.join(STATE_FILE_NAME).exists());
        assert!(staging_path.join(MEMORY_FILE_NAME).exists());
        let open_error = match read_snapshot_manifest(&staging_path) {
            Ok(_) => panic!("staging without its manifest unexpectedly opened"),
            Err(error) => error,
        };
        assert!(
            format!("{open_error:#}").contains("failed to open snapshot manifest"),
            "{open_error:#}"
        );

        let error = staging.rollback(anyhow::anyhow!("injected publication failure"));

        assert!(!error.is_committed());
        assert!(error.is_rollback_safe());
    }

    #[test]
    fn uncertain_cleanup_of_staging_that_never_held_a_manifest_is_rollback_safe() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mut staging = StagingDirectory::create(dir.path(), &snap_dir).unwrap();
        std::fs::write(staging.path().join(STATE_FILE_NAME), b"state").unwrap();
        staging.inject_cleanup_failure = true;

        let error = staging.rollback(anyhow::anyhow!("injected staging failure"));

        assert!(!error.is_committed());
        assert!(error.is_rollback_safe());
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn write_snapshot_preserves_sparse_memory_and_clone_independence() {
        const MEMORY_SIZE: u64 = 16 * 1024 * 1024;
        let dir = tempfile::tempdir().unwrap();
        for (case, sparse) in [("zero", true), ("mixed", true), ("dense", false)] {
            let case_dir = dir.path().join(case);
            std::fs::create_dir(&case_dir).unwrap();
            let snap_dir = case_dir.join("snap");
            let mem_path = case_dir.join("memory.bin");
            let mut memory_file = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .open(&mem_path)
                .unwrap();
            assert_eq!(
                initialize_snapshot_memory_backing_file(&memory_file, MEMORY_SIZE).unwrap(),
                0
            );

            let mut expected = vec![0_u8; MEMORY_SIZE as usize];
            match case {
                "zero" => {}
                "mixed" => {
                    let tail_offset = expected.len() - 4;
                    expected[..4].copy_from_slice(b"head");
                    expected[tail_offset..].copy_from_slice(b"tail");
                    memory_file.write_all(b"head").unwrap();
                    memory_file.seek(SeekFrom::End(-4)).unwrap();
                    memory_file.write_all(b"tail").unwrap();
                }
                "dense" => {
                    expected.fill(0x5a);
                    memory_file.seek(SeekFrom::Start(0)).unwrap();
                    memory_file.write_all(&expected).unwrap();
                }
                _ => unreachable!(),
            }
            memory_file.sync_all().unwrap();

            let mut manifest = test_manifest();
            manifest.memory_size_bytes = MEMORY_SIZE;
            write_snapshot_from_memory_file(&snap_dir, &manifest, b"state", &memory_file).unwrap();

            memory_file.seek(SeekFrom::Start(0)).unwrap();
            memory_file.write_all(b"xxxx").unwrap();
            memory_file.sync_all().unwrap();

            let published_path = snap_dir.join(MEMORY_FILE_NAME);
            let published = std::fs::File::open(&published_path).unwrap();
            assert_eq!(published.metadata().unwrap().len(), MEMORY_SIZE);
            if sparse {
                let allocated = allocated_file_bytes(&published, MEMORY_SIZE).unwrap();
                assert!(
                    allocated < MEMORY_SIZE / 4,
                    "{case} snapshot allocated {allocated} bytes for a {MEMORY_SIZE}-byte file",
                );
            }
            assert_eq!(std::fs::read(published_path).unwrap(), expected, "{case}");
        }
    }

    #[cfg(windows)]
    #[test]
    fn write_snapshot_uses_dense_memory_files_on_windows() {
        use std::os::windows::fs::MetadataExt;

        const FILE_ATTRIBUTE_SPARSE_FILE: u32 = 0x200;
        const MEMORY_SIZE: u64 = 4 * 1024 * 1024;

        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        let mut memory_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create_new(true)
            .open(mem_path)
            .unwrap();
        initialize_snapshot_memory_backing_file(&memory_file, MEMORY_SIZE).unwrap();
        assert_eq!(
            memory_file.metadata().unwrap().file_attributes() & FILE_ATTRIBUTE_SPARSE_FILE,
            0
        );

        memory_file.write_all(b"head").unwrap();
        memory_file.seek(SeekFrom::End(-4)).unwrap();
        memory_file.write_all(b"tail").unwrap();
        memory_file.sync_all().unwrap();

        let mut manifest = test_manifest();
        manifest.memory_size_bytes = MEMORY_SIZE;
        write_snapshot_from_memory_file(&snap_dir, &manifest, b"state", &memory_file).unwrap();

        let published_path = snap_dir.join(MEMORY_FILE_NAME);
        let published = std::fs::File::open(&published_path).unwrap();
        assert_eq!(
            published.metadata().unwrap().file_attributes() & FILE_ATTRIBUTE_SPARSE_FILE,
            0
        );

        let mut expected = vec![0_u8; MEMORY_SIZE as usize];
        expected[..4].copy_from_slice(b"head");
        let tail_offset = expected.len() - 4;
        expected[tail_offset..].copy_from_slice(b"tail");
        assert_eq!(std::fs::read(published_path).unwrap(), expected);
    }

    #[test]
    fn exact_memory_handle_survives_path_replacement_before_publish() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        let moved_path = dir.path().join("mapped-memory.bin");
        std::fs::write(&mem_path, vec![0x5a_u8; 1024]).unwrap();
        let memory_file = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .open(&mem_path)
            .unwrap();
        std::fs::rename(&mem_path, &moved_path).unwrap();
        std::fs::write(&mem_path, vec![0xa5_u8; 1024]).unwrap();

        write_snapshot_from_memory_file(&snap_dir, &test_manifest(), b"state", &memory_file)
            .unwrap();

        assert_eq!(
            std::fs::read(snap_dir.join(MEMORY_FILE_NAME)).unwrap(),
            vec![0x5a_u8; 1024]
        );
    }

    #[test]
    fn write_snapshot_rejects_existing_destination() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        std::fs::create_dir(&snap_dir).unwrap();
        std::fs::write(snap_dir.join("sentinel"), b"keep").unwrap();
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();

        let err = write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap_err();
        assert!(err.to_string().contains("already exists"));
        assert_eq!(std::fs::read(snap_dir.join("sentinel")).unwrap(), b"keep");
    }

    #[test]
    fn publish_does_not_replace_destination_created_after_staging() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mut staging = StagingDirectory::create(dir.path(), &snap_dir).unwrap();
        std::fs::create_dir(&snap_dir).unwrap();
        std::fs::write(snap_dir.join("sentinel"), b"keep").unwrap();

        assert!(staging.publish(&snap_dir).is_err());
        assert_eq!(std::fs::read(snap_dir.join("sentinel")).unwrap(), b"keep");
    }

    #[test]
    fn publish_does_not_replace_empty_destination_created_after_staging() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let memory_path = dir.path().join("memory.bin");
        std::fs::write(&memory_path, vec![0x5a_u8; 1024]).unwrap();
        let memory_file = std::fs::File::open(&memory_path).unwrap();
        let mut staging = stage_snapshot(
            &snap_dir,
            &test_manifest(),
            b"state",
            &memory_file,
            None,
            None,
            MemoryPublication::IndependentCopy,
        )
        .unwrap();
        let staging_path = staging.path().to_owned();

        // Another process creates the destination, empty, after the
        // publisher's last check that it is absent. A plain rename would
        // replace it with the snapshot.
        std::fs::create_dir(&snap_dir).unwrap();
        let publish_error = staging.publish(&snap_dir).unwrap_err();
        let error = staging.rollback(publish_error);

        assert!(!error.is_committed());
        assert!(error.is_rollback_safe());
        assert!(!staging_path.exists());
        assert!(std::fs::read_dir(&snap_dir).unwrap().next().is_none());
    }

    #[test]
    fn write_snapshot_rejects_oversized_memory_without_publishing() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1025]).unwrap();

        let err = write_snapshot(&snap_dir, &test_manifest(), b"state", &mem_path).unwrap_err();
        assert!(err.to_string().contains("doesn't match manifest"));
        assert!(!snap_dir.exists());
        assert!(std::fs::read_dir(dir.path()).unwrap().all(|entry| {
            !entry
                .unwrap()
                .file_name()
                .to_string_lossy()
                .contains("staging")
        }));
    }

    #[test]
    fn write_snapshot_rejects_oversized_manifest_without_publishing() {
        let dir = tempfile::tempdir().unwrap();
        let snap_dir = dir.path().join("snap");
        let mem_path = dir.path().join("memory.bin");
        std::fs::write(&mem_path, vec![0_u8; 1024]).unwrap();
        let mut manifest = test_manifest();
        manifest.openvmm_version = "x".repeat(MAX_MANIFEST_SIZE_BYTES as usize);

        let err = write_snapshot(&snap_dir, &manifest, b"state", &mem_path).unwrap_err();
        assert!(err.to_string().contains("manifest exceeds"));
        assert!(!snap_dir.exists());
    }
}
