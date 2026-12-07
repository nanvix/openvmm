// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use std::fs::OpenOptions;
use test_with_tracing::test;

#[test]
fn sealed_cold_destination_keeps_its_original_lock_until_worker_exit() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("memory.bin");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    file.set_len(4096).unwrap();
    file.try_lock().unwrap();
    let mut state = SnapshotRestore {
        cold_memory_copy: Some(ColdMemoryCopy::Pending(
            openvmm_defs::worker::ColdMemoryCopyBacking {
                file,
                ranges: Vec::new(),
            },
        )),
        ..Default::default()
    };
    state.seal_capture_files();
    let observer = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    assert!(
        observer.try_lock().is_err(),
        "sealing must not release the cold destination lock"
    );
    drop(state);
    observer.try_lock().unwrap();
    assert_eq!(observer.metadata().unwrap().len(), 4096);
}

#[test]
fn sealing_retains_the_export_source_duplicate_until_worker_exit() {
    use std::os::unix::fs::MetadataExt;
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("memory.bin");
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create_new(true)
        .open(&path)
        .unwrap();
    file.set_len(4096).unwrap();
    file.try_lock().unwrap();
    let before = file.metadata().unwrap();
    let mut state = SnapshotRestore {
        memory_export: Some(membacking::MemoryExportSource::new(&file).unwrap()),
        ..Default::default()
    };
    drop(file);
    state.seal_capture_files();
    let observer = OpenOptions::new()
        .read(true)
        .write(true)
        .open(&path)
        .unwrap();
    assert!(
        observer.try_lock().is_err(),
        "the retained export duplicate still owns the lock"
    );
    drop(state);
    observer.try_lock().unwrap();
    let after = observer.metadata().unwrap();
    assert_eq!(
        (before.dev(), before.ino(), before.len()),
        (after.dev(), after.ino(), after.len())
    );
}
