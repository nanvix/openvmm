// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::snapshot::restore::OpenedSnapshot;
use crate::snapshot::restore::SnapshotMemoryRestoreMode;
use crate::snapshot::restore::claimed_tests::write_instance;
use test_with_tracing::test;

#[test]
fn direct_scratch_probe_refuses_another_mount_without_naming_source_artifacts() {
    let dir = tempfile::tempdir().unwrap();
    let (a, _) = write_instance(dir.path(), false);
    let directory = OpenedSnapshotDirectory::open(&a).unwrap();
    let memory = std::fs::File::open(a.join("memory.bin")).unwrap();
    let scratch = std::fs::File::open("/proc/self/mountinfo").unwrap();
    let error =
        ExactFilePublication::probe(&directory, &memory, Some(&scratch), &dir.path().join("B"))
            .err()
            .unwrap();
    assert!(
        error.to_string().contains("scratch and link probe"),
        "{error:#}"
    );
    assert_eq!(std::fs::read_dir(&a).unwrap().count(), 3);
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 1);
}

#[test]
fn probe_creates_unnamed_file_through_retained_source_not_parent() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().unwrap();
    let destination = tempfile::tempdir().unwrap();
    let (source, _) = write_instance(dir.path(), false);
    let snapshot = OpenedSnapshot::open(&source).unwrap();
    let permissions = std::fs::metadata(dir.path()).unwrap().permissions();
    std::fs::set_permissions(dir.path(), std::fs::Permissions::from_mode(0o500)).unwrap();
    let claimed = snapshot.claim_instance(
        SnapshotMemoryRestoreMode::DirectClaimed,
        Some(&destination.path().join("B")),
    );
    std::fs::set_permissions(dir.path(), permissions).unwrap();
    claimed.unwrap();
    assert_eq!(std::fs::read_dir(&source).unwrap().count(), 4);
    assert_eq!(std::fs::read_dir(destination.path()).unwrap().count(), 0);
}

#[test]
fn real_tmpfile_probe_is_cleaned_before_the_claim() {
    let dir = tempfile::tempdir().unwrap();
    let (source, _) = write_instance(dir.path(), false);
    let destination_parent = dir.path().join("destination");
    std::fs::create_dir(&destination_parent).unwrap();
    let destination = destination_parent.join("B");
    let lease = OpenedSnapshot::open(&source)
        .unwrap()
        .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, Some(&destination))
        .unwrap();
    assert_eq!(std::fs::read_dir(&destination_parent).unwrap().count(), 0);
    lease.memory_for_capture(&destination).unwrap();
    std::fs::rename(&destination_parent, dir.path().join("old-destination")).unwrap();
    std::fs::create_dir(&destination_parent).unwrap();
    let error = lease.memory_for_capture(&destination).unwrap_err();
    assert!(error.to_string().contains("parent changed"), "{error:#}");
}

#[test]
fn exact_probe_refuses_exdev_without_copy_or_source_names() {
    let dir = tempfile::tempdir().unwrap();
    let parent = OpenedSnapshotDirectory::open(dir.path()).unwrap();
    let temporary = tempfile::tempfile_in(dir.path()).unwrap();
    let error = probe_exact_link(&temporary, &parent, "probe", |_, _, _| {
        Err(std::io::Error::from_raw_os_error(libc::EXDEV))
    })
    .unwrap_err();
    assert!(format!("{error:#}").contains("exact linkat"));
    assert_eq!(std::fs::read_dir(dir.path()).unwrap().count(), 0);
}
