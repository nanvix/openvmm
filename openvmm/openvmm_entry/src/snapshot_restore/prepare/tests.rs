// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::cli_args::microvm::SnapshotTierCli;
use crate::microvm::RecaptureFixture;
use openvmm_helpers::snapshot::restore::OpenedSnapshot;
use test_with_tracing::test;

#[cfg(target_os = "linux")]
#[test]
fn scratch_links_are_rechecked_after_claim_before_worker_handoff() {
    let fixture = RecaptureFixture::new(Some(SnapshotTierCli::InstanceCheckpoint), false, None);
    let marker = fixture.directory.path().join("after-claim");
    let snapshot = OpenedSnapshot::open(&fixture.source).unwrap();
    let memory = fixture.manifest.memory_size_bytes;
    std::thread::scope(|scope| {
        let prepared = scope.spawn(|| {
            prepare_snapshot_restore_for_config(
                snapshot,
                memory,
                memory,
                1,
                None,
                MemoryRestoreOptions {
                    mode: SnapshotMemoryRestoreMode::DirectClaimed,
                    destination: None,
                    pause_after_claim: Some(&marker),
                },
            )
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !marker.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        assert!(marker.exists());
        std::fs::hard_link(
            fixture.source.join("scratch.img"),
            fixture.directory.path().join("alias"),
        )
        .unwrap();
        std::fs::remove_file(&marker).unwrap();
        let error = prepared.join().unwrap().err().unwrap();
        assert!(
            error
                .to_string()
                .contains("scratch.img requires nlink == 1"),
            "{error:#}"
        );
        assert!(fixture.source.join("resume.claim").exists());
    });
}

#[cfg(target_os = "linux")]
#[test]
fn direct_ram_is_claimed_before_mapping_and_worker_guards_retain_the_lock() {
    let fixture = RecaptureFixture::new(Some(SnapshotTierCli::InstanceCheckpoint), true, None);
    let marker = fixture.directory.path().join("after-claim");
    let snapshot = OpenedSnapshot::open(&fixture.source).unwrap();
    let memory = fixture.manifest.memory_size_bytes;
    std::thread::scope(|scope| {
        let prepared = scope.spawn(|| {
            prepare_snapshot_restore_for_config(
                snapshot,
                memory,
                memory,
                1,
                None,
                MemoryRestoreOptions {
                    mode: SnapshotMemoryRestoreMode::DirectClaimed,
                    destination: None,
                    pause_after_claim: Some(&marker),
                },
            )
        });
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(5);
        while !marker.exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(1));
        }
        let claimed = fixture.source.join("resume.claim").is_file();
        let pending = !prepared.is_finished();
        std::fs::remove_file(&marker).unwrap();
        let prepared = prepared.join().unwrap().unwrap();
        assert!(
            claimed && pending,
            "the pause must follow the durable claim and precede mapping"
        );
        assert!(prepared.copy_on_write);
        assert!(prepared.in_place_memory.is_some());
        assert!(prepared.claimed.is_some());
        drop(prepared.claimed);
        let contender = std::fs::File::open(fixture.source.join("memory.bin")).unwrap();
        assert!(contender.try_lock().is_err());
        drop(prepared.guards);
        drop(prepared.shared_memory);
        drop(prepared.in_place_memory);
        contender.try_lock().unwrap();
    });
}

#[test]
fn invalid_state_inventory_refuses_before_claim_or_mapping() {
    let fixture = RecaptureFixture::new(Some(SnapshotTierCli::InstanceCheckpoint), true, None);
    let state = openvmm_defs::worker::SavedState {
        units: Vec::new(),
        inventory: vec!["wrong".to_owned()],
    };
    let bytes = mesh::payload::encode(state);
    let mut manifest = fixture.manifest.clone();
    manifest.state_size_bytes = bytes.len() as u64;
    std::fs::write(
        fixture.source.join("manifest.bin"),
        mesh::payload::encode(manifest),
    )
    .unwrap();
    std::fs::write(fixture.source.join("state.bin"), bytes).unwrap();
    let snapshot = OpenedSnapshot::open(&fixture.source).unwrap();
    let error = prepare_snapshot_restore_for_config(
        snapshot,
        fixture.manifest.memory_size_bytes,
        fixture.manifest.memory_size_bytes,
        1,
        None,
        MemoryRestoreOptions {
            mode: SnapshotMemoryRestoreMode::DirectClaimed,
            destination: None,
            pause_after_claim: None,
        },
    )
    .err()
    .unwrap();
    assert!(error.to_string().contains("inventory"), "{error:#}");
    assert!(!fixture.source.join("resume.claim").exists());
}
