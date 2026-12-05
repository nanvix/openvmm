// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::snapshot::publish;

#[test]
fn cold_copy_receipt_binds_the_exact_output_generation() {
    let output = tempfile::NamedTempFile::new().unwrap();
    output.as_file().set_len(4096).unwrap();
    let other = tempfile::NamedTempFile::new().unwrap();
    other.as_file().set_len(4096).unwrap();
    let receipt = MemoryCopyReceipt::observe(Default::default(), output.as_file()).unwrap();
    receipt.validate(output.as_file()).unwrap();
    assert!(receipt.validate(other.as_file()).is_err());
    output.as_file().set_len(8192).unwrap();
    assert!(receipt.validate(output.as_file()).is_err());
}

#[cfg(target_os = "linux")]
#[test]
fn missing_cold_copy_cannot_publish_zero_or_stale_ram() {
    let directory = tempfile::tempdir().unwrap();
    let (_, manifest) =
        crate::snapshot::restore::claimed_tests::write_instance(directory.path(), false);
    let output = tempfile::NamedTempFile::new_in(directory.path()).unwrap();
    output
        .as_file()
        .set_len(manifest.memory_size_bytes)
        .unwrap();
    let destination = directory.path().join("snapshot");
    let error = publish::write_snapshot_from_copied_owned_memory_and_scratch_files(
        &destination,
        &manifest,
        b"state",
        output.as_file(),
        None,
        Default::default(),
        None,
    )
    .unwrap_err();
    assert!(error.is_rollback_safe());
    assert!(!destination.exists());
    let receipt = MemoryCopyReceipt::observe(Default::default(), output.as_file()).unwrap();
    publish::write_snapshot_from_copied_owned_memory_and_scratch_files(
        &destination,
        &manifest,
        b"state",
        output.as_file(),
        None,
        Default::default(),
        Some(receipt),
    )
    .unwrap();
    assert!(destination.join("memory.bin").is_file());
}

#[cfg(target_os = "linux")]
#[test]
fn cold_observer_error_is_not_a_terminal_shared_writeback_error() {
    let file = File::open("/proc/self/stat").unwrap();
    let error = match MemoryCopyReceipt::observe(Default::default(), &file) {
        Err(error) => error,
        Ok(_) => panic!("proc stat fsync must fail"),
    };
    assert!(!error.is::<publish::SnapshotWritebackError>());
}
