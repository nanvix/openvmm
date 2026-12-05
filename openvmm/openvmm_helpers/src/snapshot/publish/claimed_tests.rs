// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::snapshot::restore::OpenedSnapshot;
use crate::snapshot::restore::SnapshotMemoryRestoreMode;
use crate::snapshot::restore::claimed_tests::write_instance;
use std::os::fd::AsRawFd;
use std::os::unix::fs::FileExt;
use std::os::unix::fs::MetadataExt;
use test_with_tracing::test;

fn write_snapshot_from_claimed_memory_and_scratch_files(
    dir: &Path,
    manifest: &SnapshotManifest,
    state: &[u8],
    lease: &ClaimedSnapshot,
    scratch: Option<&std::fs::File>,
    options: SnapshotPublicationOptions<'_>,
) -> Result<(), SnapshotWriteError> {
    let receipt =
        MemoryOverlayReceipt::observe(Default::default(), lease.memory_observer_for_capture(dir)?)?;
    write_snapshot_from_overlaid_claimed_memory_and_scratch_files(
        dir, manifest, state, lease, scratch, options, receipt,
    )
}

#[test]
fn skipping_overlay_cannot_publish_claimed_private_ram() {
    let directory = tempfile::tempdir().unwrap();
    let (a, manifest) = write_instance(directory.path(), false);
    let b = directory.path().join("B");
    let lease = OpenedSnapshot::open(&a)
        .unwrap()
        .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, Some(&b))
        .unwrap();
    let error = write_claimed_snapshot(
        &b,
        &manifest,
        b"state",
        PublicationMemory {
            file: lease.memory_for_capture(&b).unwrap(),
            mode: MemoryPublication::ClaimedExactFile,
        },
        &lease,
        None,
        Default::default(),
        None,
    )
    .unwrap_err();
    assert!(!error.is_rollback_safe());
    assert!(matches!(error, SnapshotWriteError::Overlay(_)));
    assert!(!b.exists());
}

#[test]
fn mixed_scratch_publisher_cannot_bypass_the_ram_overlay_receipt() {
    let directory = tempfile::tempdir().unwrap();
    let (a, manifest) = direct_scratch_instance(directory.path());
    let b = directory.path().join("B");
    let lease = OpenedSnapshot::open(&a)
        .unwrap()
        .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, Some(&b))
        .unwrap();
    let error = write_snapshot_from_claimed_scratch_and_synced_memory_files(
        &b,
        &manifest,
        b"state",
        lease.memory_for_capture(&b).unwrap(),
        &lease,
        None,
        Default::default(),
    )
    .unwrap_err();
    assert!(matches!(error, SnapshotWriteError::Overlay(_)));
    assert!(!b.exists());
}

fn direct_scratch_instance(parent: &Path) -> (PathBuf, SnapshotManifest) {
    let (a, _) = write_instance(parent, true);
    let mut manifest = crate::snapshot::restore::read_snapshot_manifest(&a).unwrap();
    manifest
        .machine_contract
        .as_mut()
        .unwrap()
        .microvm_sandbox_blocks
        .last_mut()
        .unwrap()
        .restore_mode = microvm::SNAPSHOT_SCRATCH_RESTORE_DIRECT_CLAIMED.to_owned();
    std::fs::write(
        a.join(MANIFEST_FILE_NAME),
        mesh::payload::encode(manifest.clone()),
    )
    .unwrap();
    (a, manifest)
}

#[test]
fn incoming_direct_scratch_links_with_cow_or_direct_ram_despite_successor_policy() {
    for mode in [
        SnapshotMemoryRestoreMode::CopyOnWrite,
        SnapshotMemoryRestoreMode::DirectClaimed,
    ] {
        let directory = tempfile::tempdir().unwrap();
        let (a, mut manifest) = direct_scratch_instance(directory.path());
        let b = directory.path().join("B");
        let opened = OpenedSnapshot::open(&a).unwrap();
        opened.lock_instance_files(mode).unwrap();
        let scratch = opened.open_direct_claimed_scratch_file().unwrap();
        let lease = opened.claim_instance(mode, Some(&b)).unwrap();
        scratch.write_all_at(&[0x5c; 512], 0).unwrap();
        scratch.set_modified(std::time::UNIX_EPOCH).unwrap();
        lease.validate_scratch_links(1).unwrap();
        for block in &mut manifest
            .machine_contract
            .as_mut()
            .unwrap()
            .microvm_sandbox_blocks
        {
            block.identity = vec![0x22; 16];
        }
        manifest
            .machine_contract
            .as_mut()
            .unwrap()
            .microvm_sandbox_blocks
            .last_mut()
            .unwrap()
            .restore_mode = microvm::SNAPSHOT_SCRATCH_RESTORE_PRIVATE_COPY.to_owned();
        if mode == SnapshotMemoryRestoreMode::DirectClaimed {
            write_snapshot_from_claimed_memory_and_scratch_files(
                &b,
                &manifest,
                b"successor",
                &lease,
                Some(&scratch),
                Default::default(),
            )
            .unwrap();
        } else {
            let export = tempfile::tempfile_in(directory.path()).unwrap();
            export.set_len(manifest.memory_size_bytes).unwrap();
            export.sync_all().unwrap();
            write_snapshot_from_claimed_scratch_and_synced_memory_files(
                &b,
                &manifest,
                b"successor",
                &export,
                &lease,
                Some(&scratch),
                Default::default(),
            )
            .unwrap();
            assert_ne!(
                std::fs::metadata(a.join(MEMORY_FILE_NAME)).unwrap().ino(),
                std::fs::metadata(b.join(MEMORY_FILE_NAME)).unwrap().ino()
            );
        }
        assert_eq!(
            std::fs::metadata(a.join(SCRATCH_FILE_NAME)).unwrap().ino(),
            std::fs::metadata(b.join(SCRATCH_FILE_NAME)).unwrap().ino()
        );
        assert_eq!(
            std::fs::read(b.join(SCRATCH_FILE_NAME)).unwrap(),
            vec![0x5c; 512]
        );
        lease.validate_scratch_links(2).unwrap();
        let error = OpenedSnapshot::open(&b)
            .unwrap()
            .lock_instance_files(mode)
            .unwrap_err();
        assert!(error.to_string().contains("nlink == 1"), "{error:#}");
    }
}

#[test]
fn scratch_only_alias_cleanup_uncertainty_is_terminal() {
    let directory = tempfile::tempdir().unwrap();
    let (a, manifest) = direct_scratch_instance(directory.path());
    let b = directory.path().join("B");
    let opened = OpenedSnapshot::open(&a).unwrap();
    let attached = opened.open_direct_claimed_scratch_file().unwrap();
    let lease = opened
        .claim_instance(SnapshotMemoryRestoreMode::CopyOnWrite, Some(&b))
        .unwrap();
    let scratch = lease
        .scratch_for_capture(&b, Some(&attached))
        .unwrap()
        .unwrap();
    let memory = tempfile::tempfile_in(directory.path()).unwrap();
    memory.set_len(manifest.memory_size_bytes).unwrap();
    let mut staging = stage_snapshot(
        &b,
        &manifest,
        b"state",
        &memory,
        Some(scratch),
        Some(scratch),
        MemoryPublication::IndependentCopy,
    )
    .unwrap();
    assert!(!staging.source_memory_alias && staging.source_scratch_alias);
    staging.inject_directory_removal_failure = true;
    let error = staging.rollback(anyhow::anyhow!("injected scratch-only alias failure"));
    assert!(matches!(error, SnapshotWriteError::CleanupUncertain { .. }));
    assert!(!error.is_rollback_safe());
}

#[test]
fn cold_external_scratch_is_copied_even_when_successor_policy_is_direct() {
    let directory = tempfile::tempdir().unwrap();
    let (_, manifest) = direct_scratch_instance(directory.path());
    let memory = tempfile::tempfile_in(directory.path()).unwrap();
    memory.set_len(manifest.memory_size_bytes).unwrap();
    let scratch = tempfile::tempfile_in(directory.path()).unwrap();
    scratch.set_len(512).unwrap();
    write_snapshot_from_owned_memory_and_scratch_files(
        &directory.path().join("B"),
        &manifest,
        b"state",
        &memory,
        Some(&scratch),
        Default::default(),
    )
    .unwrap();
    assert_ne!(
        scratch.metadata().unwrap().ino(),
        std::fs::metadata(directory.path().join("B").join(SCRATCH_FILE_NAME))
            .unwrap()
            .ino()
    );
}

#[test]
fn source_loss_at_staging_rolls_back_both_aliases_and_after_rename_preserves_b() {
    for committed in [false, true] {
        let dir = tempfile::tempdir().unwrap();
        let (a, manifest) = direct_scratch_instance(dir.path());
        let b = dir.path().join("B");
        let marker = dir.path().join("pause");
        let opened = OpenedSnapshot::open(&a).unwrap();
        opened
            .lock_instance_files(SnapshotMemoryRestoreMode::DirectClaimed)
            .unwrap();
        let attached = opened.open_direct_claimed_scratch_file().unwrap();
        let lease = opened
            .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, Some(&b))
            .unwrap();
        let alive = std::sync::atomic::AtomicBool::new(true);
        std::thread::scope(|scope| {
            let publication = scope.spawn(|| {
                let check = || {
                    anyhow::ensure!(alive.load(Ordering::SeqCst), "lost writer");
                    Ok(())
                };
                let options = if committed {
                    SnapshotPublicationOptions {
                        pause_after_commit: Some(&marker),
                        check_source: Some(&check),
                        ..Default::default()
                    }
                } else {
                    SnapshotPublicationOptions {
                        pause_before_commit: Some(&marker),
                        check_source: Some(&check),
                        ..Default::default()
                    }
                };
                write_snapshot_from_claimed_memory_and_scratch_files(
                    &b,
                    &manifest,
                    b"state",
                    &lease,
                    Some(&attached),
                    options,
                )
            });
            let deadline = Instant::now() + Duration::from_secs(5);
            while !marker.exists() && Instant::now() < deadline {
                std::thread::sleep(Duration::from_millis(1));
            }
            assert!(marker.exists());
            alive.store(false, Ordering::SeqCst);
            let error = publication.join().unwrap().unwrap_err();
            assert_eq!(error.is_committed(), committed);
            assert_eq!(b.exists(), committed);
            lease
                .validate_memory_links(if committed { 2 } else { 1 })
                .unwrap();
            lease
                .validate_scratch_links(if committed { 2 } else { 1 })
                .unwrap();
            assert_eq!(error.is_rollback_safe(), !committed);
        });
    }
}

#[test]
fn shared_ram_and_scratch_sync_failures_stay_non_retryable_after_cleanup() {
    for artifact in ["RAM", "scratch"] {
        let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
        let fd: std::os::fd::OwnedFd = socket.into();
        let error = sync_snapshot_artifact(&std::fs::File::from(fd), artifact).unwrap_err();
        assert!(error.to_string().contains("cannot be retried safely"));
        let directory = tempfile::tempdir().unwrap();
        let staging =
            StagingDirectory::create(directory.path(), &directory.path().join("B")).unwrap();
        let error = staging.rollback(anyhow::Error::new(error));
        assert!(matches!(error, SnapshotWriteError::Writeback(_)));
        assert!(!error.is_rollback_safe());
    }
}

#[test]
fn direct_ram_and_paired_private_scratch_publish_the_correct_files() {
    let dir = tempfile::tempdir().unwrap();
    let (a, manifest) = write_instance(dir.path(), true);
    let b = dir.path().join("B");
    let lease = OpenedSnapshot::open(&a)
        .unwrap()
        .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, Some(&b))
        .unwrap();
    let scratch = tempfile::tempfile_in(dir.path()).unwrap();
    scratch.set_len(512).unwrap();
    scratch.write_all_at(&[0xa7; 512], 0).unwrap();
    write_snapshot_from_claimed_memory_and_scratch_files(
        &b,
        &manifest,
        b"successor",
        &lease,
        Some(&scratch),
        Default::default(),
    )
    .unwrap();
    assert_eq!(
        std::fs::metadata(a.join(MEMORY_FILE_NAME)).unwrap().ino(),
        std::fs::metadata(b.join(MEMORY_FILE_NAME)).unwrap().ino()
    );
    assert_ne!(
        scratch.metadata().unwrap().ino(),
        std::fs::metadata(b.join(SCRATCH_FILE_NAME)).unwrap().ino()
    );
    assert_eq!(
        std::fs::read(b.join(SCRATCH_FILE_NAME)).unwrap(),
        vec![0xa7; 512]
    );
    assert_eq!(
        std::fs::read(a.join(SCRATCH_FILE_NAME)).unwrap(),
        vec![0; 512]
    );
}

#[test]
fn unexpected_link_counts_reclassify_failed_and_committed_publication() {
    for fail_commit in [true, false] {
        let dir = tempfile::tempdir().unwrap();
        let (a, manifest) = write_instance(dir.path(), false);
        let b = dir.path().join("B");
        let marker = dir.path().join("pause");
        let foreign = dir.path().join("unexpected-link");
        let lease = OpenedSnapshot::open(&a)
            .unwrap()
            .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, Some(&b))
            .unwrap();
        std::thread::scope(|scope| {
            let publication = scope.spawn(|| {
                write_snapshot_from_claimed_memory_and_scratch_files(
                    &b,
                    &manifest,
                    b"successor",
                    &lease,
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
            assert!(marker.exists());
            std::fs::hard_link(a.join(MEMORY_FILE_NAME), &foreign).unwrap();
            if fail_commit {
                std::fs::create_dir(&b).unwrap();
            }
            std::fs::remove_file(&marker).unwrap();
            let error = publication.join().unwrap().unwrap_err();
            if fail_commit {
                assert!(
                    matches!(error, SnapshotWriteError::CleanupUncertain { .. }),
                    "{error:#}"
                );
                assert!(!b.join(MANIFEST_FILE_NAME).exists());
            } else {
                assert!(
                    matches!(error, SnapshotWriteError::Committed { .. }),
                    "{error:#}"
                );
                assert!(b.join(MANIFEST_FILE_NAME).is_file());
            }
            assert!(!error.is_rollback_safe());
        });
    }
}

#[test]
fn direct_ram_links_exact_inode_and_successor_refuses_predecessor_alias() {
    let dir = tempfile::tempdir().unwrap();
    let (a, manifest) = write_instance(dir.path(), false);
    let b = dir.path().join("B");
    let lease = OpenedSnapshot::open(&a)
        .unwrap()
        .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, Some(&b))
        .unwrap();
    let memory = lease.duplicate_memory_file_for_mapping().unwrap();
    memory.write_all_at(b"resumed", 0).unwrap();
    memory.set_modified(std::time::UNIX_EPOCH).unwrap();
    write_snapshot_from_claimed_memory_and_scratch_files(
        &b,
        &manifest,
        b"successor",
        &lease,
        None,
        Default::default(),
    )
    .unwrap();
    assert_eq!(
        memory.metadata().unwrap().ino(),
        std::fs::metadata(b.join(MEMORY_FILE_NAME)).unwrap().ino()
    );
    assert_eq!(
        &std::fs::read(b.join(MEMORY_FILE_NAME)).unwrap()[..7],
        b"resumed"
    );
    drop(memory);
    drop(lease);
    for mode in [
        SnapshotMemoryRestoreMode::CopyOnWrite,
        SnapshotMemoryRestoreMode::DirectClaimed,
    ] {
        let error = OpenedSnapshot::open(&b)
            .unwrap()
            .claim_instance(mode, None)
            .err()
            .unwrap();
        assert!(error.to_string().contains("nlink == 1"), "{error:#}");
        assert!(!b.join("resume.claim").exists());
    }
    std::fs::remove_dir_all(&a).unwrap();
    std::fs::File::open(dir.path()).unwrap().sync_all().unwrap();
    OpenedSnapshot::open(&b)
        .unwrap()
        .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, None)
        .unwrap();
}

#[test]
fn direct_ram_rollback_removes_and_syncs_staged_alias() {
    let dir = tempfile::tempdir().unwrap();
    let (a, manifest) = write_instance(dir.path(), false);
    let b = dir.path().join("B");
    let marker = dir.path().join("pause");
    std::fs::write(&marker, b"force rollback").unwrap();
    let lease = OpenedSnapshot::open(&a)
        .unwrap()
        .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, Some(&b))
        .unwrap();
    let error = write_snapshot_from_claimed_memory_and_scratch_files(
        &b,
        &manifest,
        b"successor",
        &lease,
        None,
        SnapshotPublicationOptions {
            pause_before_commit: Some(&marker),
            ..Default::default()
        },
    )
    .unwrap_err();
    assert!(error.is_rollback_safe(), "{error:#}");
    assert!(!b.exists());
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 2);
    lease.validate_memory_links(1).unwrap();
    lease
        .duplicate_memory_file_for_mapping()
        .unwrap()
        .write_all_at(b"continued", 0)
        .unwrap();
    assert!(a.join("resume.claim").is_file());
}

#[test]
fn failed_exact_link_never_falls_back_to_copy() {
    use nix::fcntl::OFlag;
    use nix::sys::stat::Mode;

    let dir = tempfile::tempdir().unwrap();
    let parent = std::fs::File::open(dir.path()).unwrap();
    // O_EXCL makes an O_TMPFILE permanently unlinkable, producing the same
    // unsupported-link path on any filesystem that supports the probe.
    let file = std::fs::File::from(
        nix::fcntl::openat(
            &parent,
            ".",
            OFlag::O_RDWR | OFlag::O_TMPFILE | OFlag::O_EXCL,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )
        .unwrap(),
    );
    file.set_len(1024).unwrap();
    let mut staging = StagingDirectory::create(dir.path(), &dir.path().join("B")).unwrap();
    let result = publish_owned_memory_file(
        &mut staging,
        &file,
        1024,
        MemoryPublication::ClaimedExactFile,
    );
    assert!(
        result.is_err(),
        "direct publication must not copy on unsupported linkat"
    );
    assert!(!staging.path().join(MEMORY_FILE_NAME).exists());
    assert!(staging.rollback(result.unwrap_err()).is_rollback_safe());
}

fn unlinkable_cold_memory(parent: &Path, contents: &[u8]) -> std::fs::File {
    use nix::fcntl::OFlag;
    use nix::sys::stat::Mode;

    let parent = std::fs::File::open(parent).unwrap();
    let file = std::fs::File::from(
        nix::fcntl::openat(
            &parent,
            ".",
            OFlag::O_RDWR | OFlag::O_TMPFILE | OFlag::O_EXCL | OFlag::O_CLOEXEC,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )
        .unwrap(),
    );
    file.write_all_at(contents, 0).unwrap();
    file.sync_all().unwrap();
    file
}

#[test]
fn cold_owned_memory_falls_back_to_copy_when_linking_is_unsupported() {
    let directory = tempfile::tempdir().unwrap();
    let contents = [0x5a; 4096];
    let memory = unlinkable_cold_memory(directory.path(), &contents);
    let mut staging =
        StagingDirectory::create(directory.path(), &directory.path().join("B")).unwrap();
    publish_owned_memory_file(
        &mut staging,
        &memory,
        contents.len() as u64,
        MemoryPublication::SyncedColdFile,
    )
    .unwrap();
    let published = staging.path().join(MEMORY_FILE_NAME);
    assert_eq!(std::fs::read(&published).unwrap(), contents);
    assert_ne!(
        memory.metadata().unwrap().ino(),
        std::fs::metadata(published).unwrap().ino()
    );
}

#[test]
fn copied_cold_snapshot_falls_back_to_copy_with_its_receipt() {
    let directory = tempfile::tempdir().unwrap();
    let (_, manifest) = write_instance(directory.path(), false);
    let contents = vec![0xa5; manifest.memory_size_bytes as usize];
    let memory = unlinkable_cold_memory(directory.path(), &contents);
    let observer = std::fs::File::open(format!("/proc/self/fd/{}", memory.as_raw_fd())).unwrap();
    let receipt = MemoryCopyReceipt::observe(Default::default(), &observer).unwrap();
    let destination = directory.path().join("B");
    write_snapshot_from_copied_owned_memory_and_scratch_files(
        &destination,
        &manifest,
        b"state",
        &memory,
        None,
        Default::default(),
        Some(receipt),
    )
    .unwrap();
    let published = destination.join(MEMORY_FILE_NAME);
    assert_eq!(std::fs::read(&published).unwrap(), contents);
    assert_ne!(
        memory.metadata().unwrap().ino(),
        std::fs::metadata(published).unwrap().ino()
    );
}

#[test]
fn failed_exact_scratch_link_never_falls_back_to_copy() {
    use nix::fcntl::OFlag;
    use nix::sys::stat::Mode;

    let directory = tempfile::tempdir().unwrap();
    let (a, manifest) = direct_scratch_instance(directory.path());
    let b = directory.path().join("B");
    let lease = OpenedSnapshot::open(&a)
        .unwrap()
        .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, Some(&b))
        .unwrap();
    let parent = std::fs::File::open(directory.path()).unwrap();
    let scratch = std::fs::File::from(
        nix::fcntl::openat(
            &parent,
            ".",
            OFlag::O_RDWR | OFlag::O_TMPFILE | OFlag::O_EXCL,
            Mode::S_IRUSR | Mode::S_IWUSR,
        )
        .unwrap(),
    );
    scratch.set_len(512).unwrap();
    let mut staging = StagingDirectory::create(directory.path(), &b).unwrap();
    publish_owned_memory_file(
        &mut staging,
        lease.memory_for_capture(&b).unwrap(),
        manifest.memory_size_bytes,
        MemoryPublication::ClaimedExactFile,
    )
    .unwrap();
    lease.validate_memory_links(2).unwrap();
    let result = publish_claimed_scratch_file(&mut staging, &scratch, 512);
    assert!(
        result.is_err(),
        "direct scratch publication must not copy on unsupported linkat"
    );
    assert!(!staging.path().join(SCRATCH_FILE_NAME).exists());
    assert!(staging.source_memory_alias && staging.source_scratch_alias);
    let staged_path = staging.path().to_owned();
    assert!(staging.rollback(result.unwrap_err()).is_rollback_safe());
    assert!(!staged_path.exists() && !b.exists());
    lease.validate_memory_links(1).unwrap();
    lease.validate_scratch_links(1).unwrap();
    assert_eq!(scratch.metadata().unwrap().nlink(), 0);
}

#[test]
fn uncertain_direct_alias_cleanup_is_terminal() {
    let dir = tempfile::tempdir().unwrap();
    let (a, manifest) = write_instance(dir.path(), false);
    let b = dir.path().join("B");
    let lease = OpenedSnapshot::open(&a)
        .unwrap()
        .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, Some(&b))
        .unwrap();
    let mut staging = stage_snapshot(
        &b,
        &manifest,
        b"successor",
        lease.memory_for_capture(&b).unwrap(),
        None,
        None,
        MemoryPublication::ClaimedExactFile,
    )
    .unwrap();
    lease.validate_memory_links(2).unwrap();
    staging.inject_directory_removal_failure = true;
    let error = staging.rollback(anyhow::anyhow!("injected publication failure"));
    assert!(matches!(error, SnapshotWriteError::CleanupUncertain { .. }));
    assert!(!error.is_rollback_safe());
    assert!(a.join("resume.claim").is_file());
}
