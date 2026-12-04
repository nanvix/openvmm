// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::snapshot::restore::OpenedSnapshot;
use crate::snapshot::restore::SnapshotMemoryRestoreMode;
use crate::snapshot::restore::claimed_tests::write_instance;
use std::os::unix::fs::FileExt;
use std::os::unix::fs::MetadataExt;
use test_with_tracing::test;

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
