// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;

#[test]
fn claimed_ram_observer_has_an_independent_open_description() {
    use std::io::Seek;
    let parent = tempfile::tempdir().unwrap();
    let (a, _) = write_instance(parent.path(), true);
    let b = parent.path().join("B");
    let lease = OpenedSnapshot::open(&a)
        .unwrap()
        .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, Some(&b))
        .unwrap();
    let mut writer = lease.duplicate_memory_file_for_mapping().unwrap();
    let mut observer = lease.memory_observer_for_capture(&b).unwrap();
    writer.seek(std::io::SeekFrom::Start(17)).unwrap();
    assert_eq!(observer.stream_position().unwrap(), 0);
    observer.seek(std::io::SeekFrom::Start(31)).unwrap();
    assert_eq!(writer.stream_position().unwrap(), 17);
}
use crate::snapshot::format::SNAPSHOT_TIER_INSTANCE_CHECKPOINT;
use crate::snapshot::microvm::paired_scratch_manifest;
use crate::snapshot::microvm::ram_upper_workload_manifest;
use crate::snapshot::publish::write_snapshot_from_memory_and_scratch_files;
use std::io::BufRead;
use std::io::Read;
use std::io::Write;
use std::os::unix::fs::FileExt;
use std::os::unix::fs::MetadataExt;
use test_with_tracing::test;

#[test]
fn scratch_observer_is_separate_from_device_and_times_are_not_identity() {
    use std::io::{Seek, SeekFrom};
    let dir = tempfile::tempdir().unwrap();
    let (a, _) = write_instance(dir.path(), true);
    let mut manifest = read_snapshot_manifest(&a).unwrap();
    manifest
        .machine_contract
        .as_mut()
        .unwrap()
        .microvm_sandbox_blocks
        .last_mut()
        .unwrap()
        .restore_mode = microvm::SNAPSHOT_SCRATCH_RESTORE_DIRECT_CLAIMED.to_owned();
    std::fs::write(a.join(MANIFEST_FILE_NAME), mesh::payload::encode(manifest)).unwrap();
    let snapshot = OpenedSnapshot::open(&a).unwrap();
    snapshot
        .lock_instance_files(SnapshotMemoryRestoreMode::DirectClaimed)
        .unwrap();
    let mut observer = snapshot.duplicate_scratch_observer().unwrap().unwrap();
    let mut device = snapshot.open_direct_claimed_scratch_file().unwrap();
    device.seek(SeekFrom::Start(17)).unwrap();
    assert_eq!(observer.stream_position().unwrap(), 0);
    let lease = snapshot
        .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, None)
        .unwrap();
    let mut guards = lease.duplicate_guards().unwrap();
    assert_eq!(
        guards.scratch.as_mut().unwrap().stream_position().unwrap(),
        0
    );
    device.set_modified(std::time::UNIX_EPOCH).unwrap();
    lease.validate_scratch_links(1).unwrap();
    lease.duplicate_guards().unwrap();
}
pub(crate) fn write_instance(
    parent: &Path,
    scratch: bool,
) -> (std::path::PathBuf, SnapshotManifest) {
    let path = parent.join("A");
    let mut manifest = if scratch {
        paired_scratch_manifest(&[0x5a; 512])
    } else {
        ram_upper_workload_manifest()
    };
    manifest.snapshot_tier = SNAPSHOT_TIER_INSTANCE_CHECKPOINT.to_owned();
    manifest.restore_policy = SNAPSHOT_RESTORE_POLICY_RESUME.to_owned();
    let contract = manifest.machine_contract.as_mut().unwrap();
    contract.set_effective_command_line(format!(
        "console=hvc0 {}nvx_snapshot_tier=instance-checkpoint",
        if scratch {
            ""
        } else {
            "nvx_overlay_upper=ramfs "
        }
    ));
    let memory = tempfile::tempfile_in(parent).unwrap();
    memory.set_len(manifest.memory_size_bytes).unwrap();
    let scratch_file = tempfile::tempfile_in(parent).unwrap();
    scratch_file.set_len(512).unwrap();
    write_snapshot_from_memory_and_scratch_files(
        &path,
        &manifest,
        b"state",
        &memory,
        scratch.then_some(&scratch_file),
        Default::default(),
    )
    .unwrap();
    (path, manifest)
}

#[test]
fn direct_claim_precedes_private_ram_and_checks_generation_until_worker_handoff() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = write_instance(dir.path(), false);
    let snapshot = OpenedSnapshot::open(&path).unwrap();
    let lease = snapshot
        .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, None)
        .unwrap();
    assert!(path.join(RESUME_CLAIM_FILE_NAME).is_file());
    let memory = lease.duplicate_memory_file_for_mapping().unwrap();
    lease.duplicate_guards().unwrap();
    let duplicate = lease.duplicate_memory_file_for_mapping().unwrap();
    memory.write_all_at(b"changed", 0).unwrap();
    memory.set_modified(std::time::UNIX_EPOCH).unwrap();
    memory.sync_all().unwrap();
    lease.validate_memory_links(1).unwrap();
    assert!(lease.duplicate_guards().is_err());
    assert!(lease.duplicate_memory_file_for_mapping().is_err());
    assert_eq!(
        duplicate.metadata().unwrap().ino(),
        memory.metadata().unwrap().ino()
    );
    assert_eq!(
        &std::fs::read(path.join(MEMORY_FILE_NAME)).unwrap()[..7],
        b"changed"
    );
    assert!(
        OpenedSnapshot::open(&path)
            .err()
            .unwrap()
            .to_string()
            .contains("already been claimed")
    );
}

#[test]
fn claimed_ram_rejects_replaced_paths_before_claim() {
    let dir = tempfile::tempdir().unwrap();
    let (path, manifest) = write_instance(dir.path(), false);
    let snapshot = OpenedSnapshot::open(&path).unwrap();
    std::fs::rename(path.join(MEMORY_FILE_NAME), dir.path().join("original")).unwrap();
    std::fs::write(
        path.join(MEMORY_FILE_NAME),
        vec![0; manifest.memory_size_bytes as usize],
    )
    .unwrap();
    let error = snapshot
        .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, None)
        .err()
        .unwrap();
    assert!(error.to_string().contains("identity changed"), "{error:#}");
    assert!(!path.join(RESUME_CLAIM_FILE_NAME).exists());
}

#[test]
fn cow_instance_rechecks_immutable_generation_before_worker_handoff() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = write_instance(dir.path(), false);
    let lease = OpenedSnapshot::open(&path)
        .unwrap()
        .claim_instance(SnapshotMemoryRestoreMode::CopyOnWrite, None)
        .unwrap();
    let _mapping_file = lease.duplicate_memory_file_for_mapping().unwrap();
    let writer = std::fs::OpenOptions::new()
        .write(true)
        .open(path.join(MEMORY_FILE_NAME))
        .unwrap();
    writer.write_all_at(b"changed", 0).unwrap();
    writer.set_modified(std::time::UNIX_EPOCH).unwrap();
    let error = lease.duplicate_guards().err().unwrap();
    assert!(
        error.to_string().contains("memory generation changed"),
        "{error:#}"
    );
}

#[test]
fn instance_ram_and_scratch_refuse_extra_links_in_both_ram_modes() {
    for mode in [
        SnapshotMemoryRestoreMode::CopyOnWrite,
        SnapshotMemoryRestoreMode::DirectClaimed,
    ] {
        for name in [MEMORY_FILE_NAME, SCRATCH_FILE_NAME] {
            let dir = tempfile::tempdir().unwrap();
            let (path, _) = write_instance(dir.path(), true);
            let alias = dir.path().join("alias");
            std::fs::hard_link(path.join(name), &alias).unwrap();
            let error = OpenedSnapshot::open(&path)
                .unwrap()
                .claim_instance(mode, None)
                .err()
                .unwrap();
            assert!(
                error.to_string().contains("nlink == 1"),
                "{mode:?} {name}: {error:#}"
            );
            assert!(!path.join(RESUME_CLAIM_FILE_NAME).exists());
            std::fs::remove_file(alias).unwrap();
            OpenedSnapshot::open(&path)
                .unwrap()
                .claim_instance(mode, None)
                .unwrap();
        }
    }
}

#[test]
fn worker_guard_duplicates_retain_ram_and_scratch_locks() {
    let dir = tempfile::tempdir().unwrap();
    let (path, _) = write_instance(dir.path(), true);
    let lease = OpenedSnapshot::open(&path)
        .unwrap()
        .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, None)
        .unwrap();
    let guards = lease.duplicate_guards().unwrap();
    drop(lease);
    for name in [MEMORY_FILE_NAME, SCRATCH_FILE_NAME] {
        assert!(
            std::fs::File::open(path.join(name))
                .unwrap()
                .try_lock()
                .is_err()
        );
    }
    drop(guards);
    for name in [MEMORY_FILE_NAME, SCRATCH_FILE_NAME] {
        std::fs::File::open(path.join(name))
            .unwrap()
            .try_lock()
            .unwrap();
    }
}

#[test]
fn instance_lock_subprocess() {
    let Some(path) = std::env::var_os("OPENVMM_INSTANCE_LOCK_TEST") else {
        return;
    };
    let file = std::fs::File::open(path).unwrap();
    file.try_lock().unwrap();
    println!("INSTANCE-LOCKED");
    std::io::stdout().flush().unwrap();
    std::io::stdin().read_exact(&mut [0]).unwrap();
}

#[test]
fn instance_refuses_a_subprocess_holder_without_claiming() {
    for name in [MEMORY_FILE_NAME, SCRATCH_FILE_NAME] {
        let dir = tempfile::tempdir().unwrap();
        let (path, _) = write_instance(dir.path(), true);
        let mut holder = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "snapshot::restore::claimed_tests::instance_lock_subprocess",
                "--nocapture",
            ])
            .env("OPENVMM_INSTANCE_LOCK_TEST", path.join(name))
            .stdin(std::process::Stdio::piped())
            .stdout(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let mut output = std::io::BufReader::new(holder.stdout.take().unwrap());
        let mut line = String::new();
        loop {
            assert_ne!(
                output.read_line(&mut line).unwrap(),
                0,
                "lock subprocess exited early: {line}"
            );
            if line.contains("INSTANCE-LOCKED") {
                break;
            }
            line.clear();
        }
        let error = OpenedSnapshot::open(&path)
            .unwrap()
            .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, None)
            .err();
        let unclaimed = !path.join(RESUME_CLAIM_FILE_NAME).exists();
        holder.stdin.take().unwrap().write_all(b"x").unwrap();
        assert!(holder.wait().unwrap().success());
        let error = error.expect("a competing inode holder must refuse");
        assert!(
            error.to_string().contains("locked by another holder"),
            "{error:#}"
        );
        assert!(unclaimed);
        OpenedSnapshot::open(&path)
            .unwrap()
            .claim_instance(SnapshotMemoryRestoreMode::DirectClaimed, None)
            .unwrap();
    }
}
