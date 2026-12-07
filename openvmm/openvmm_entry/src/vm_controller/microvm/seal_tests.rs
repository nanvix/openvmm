// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use std::fs::{self, OpenOptions};
use test_with_tracing::test;

fn cold_controller(parent: &std::path::Path) -> MicrovmController {
    let automatic_file = tempfile::Builder::new()
        .prefix(".openvmm-microvm-memory-")
        .tempfile_in(parent)
        .unwrap();
    automatic_file.as_file().set_len(4096).unwrap();
    let handle = automatic_file.reopen().unwrap();
    MicrovmController {
        active: true,
        single_process: true,
        source_hypervisor: "kvm".to_owned(),
        capture_memory: Some(CaptureMemory::ColdMemfd {
            handle,
            automatic_file,
        }),
        ..Default::default()
    }
}

#[test]
fn sealed_publication_requires_single_process_kvm_and_non_shared_ram() {
    let parent = tempfile::tempdir().unwrap();
    let mut controller = cold_controller(parent.path());
    assert_eq!(
        controller.supports_sealed_publication(),
        capture_pidfds_available()
    );
    controller.single_process = false;
    assert!(!controller.supports_sealed_publication());
    controller.single_process = true;
    controller.source_hypervisor = "mshv".to_owned();
    assert!(!controller.supports_sealed_publication());
    controller.source_hypervisor = "whp".to_owned();
    assert!(!controller.supports_sealed_publication());
    controller.source_hypervisor = "kvm".to_owned();
    let Some(CaptureMemory::ColdMemfd {
        handle,
        automatic_file,
    }) = controller.capture_memory.take()
    else {
        panic!("cold fixture");
    };
    controller.capture_memory = Some(CaptureMemory::ColdSharedFile {
        handle,
        automatic_file: Some(automatic_file),
    });
    assert!(!controller.supports_sealed_publication());
}

#[test]
fn automatic_ram_and_private_scratch_retire_before_sealing_but_locks_and_caller_state_stay() {
    let parent = tempfile::tempdir().unwrap();
    let destination = parent.path().join("B");
    fs::create_dir(&destination).unwrap();
    let mut controller = cold_controller(parent.path());
    let Some(CaptureMemory::ColdMemfd { automatic_file, .. }) = &controller.capture_memory else {
        panic!("cold fixture");
    };
    let temporary = automatic_file.path().to_owned();
    automatic_file.as_file().try_lock().unwrap();
    fs::hard_link(&temporary, destination.join("memory.bin")).unwrap();
    let private = tempfile::Builder::new()
        .prefix(".openvmm-private-scratch-")
        .tempdir_in(parent.path())
        .unwrap();
    let private_copy = private.path().to_owned();
    fs::write(private_copy.join("scratch.img"), b"private scratch copy").unwrap();
    fs::copy(
        private_copy.join("scratch.img"),
        destination.join("scratch.img"),
    )
    .unwrap();
    let scratch_identity = fs::metadata(destination.join("scratch.img")).unwrap();
    let predecessor = parent.path().join("A");
    fs::create_dir(&predecessor).unwrap();
    fs::write(predecessor.join("scratch.img"), b"caller-owned A").unwrap();
    controller._private_scratch_dir = Some(private);
    controller.seal_local_capture_files(&destination).unwrap();
    assert!(!temporary.exists());
    assert!(!private_copy.exists());
    let observer = OpenOptions::new()
        .read(true)
        .write(true)
        .open(destination.join("memory.bin"))
        .unwrap();
    assert!(observer.try_lock().is_err());
    assert!(predecessor.join("scratch.img").exists());
    drop(controller);
    observer.try_lock().unwrap();
    assert!(
        predecessor.join("scratch.img").exists(),
        "no post-seal namespace cleanup"
    );
    use std::os::unix::fs::MetadataExt;
    let after = fs::metadata(destination.join("scratch.img")).unwrap();
    assert_eq!(
        (after.dev(), after.ino(), after.len()),
        (
            scratch_identity.dev(),
            scratch_identity.ino(),
            scratch_identity.len()
        )
    );
    assert_eq!(
        fs::read(destination.join("scratch.img")).unwrap(),
        b"private scratch copy"
    );
}

#[test]
fn automatic_cleanup_does_not_unlink_a_replacement_name() {
    let parent = tempfile::tempdir().unwrap();
    let temporary = tempfile::NamedTempFile::new_in(parent.path()).unwrap();
    let path = temporary.path().to_owned();
    fs::rename(&path, parent.path().join("original")).unwrap();
    fs::write(&path, b"foreign replacement").unwrap();
    assert!(retire_automatic_capture_file(temporary).is_err());
    assert_eq!(fs::read(path).unwrap(), b"foreign replacement");
}

#[test]
fn export_temporary_retires_before_sealing_without_releasing_its_inode_lock() {
    let parent = tempfile::tempdir().unwrap();
    let destination = parent.path().join("B");
    fs::create_dir(&destination).unwrap();
    let temporary = tempfile::Builder::new()
        .prefix(".openvmm-microvm-memory-")
        .tempfile_in(parent.path())
        .unwrap();
    let name = temporary.path().to_owned();
    temporary.as_file().set_len(4096).unwrap();
    temporary.as_file().try_lock().unwrap();
    fs::hard_link(&name, destination.join("memory.bin")).unwrap();
    let mut controller = MicrovmController {
        publication_memory: Some(temporary),
        ..Default::default()
    };
    controller.seal_local_capture_files(&destination).unwrap();
    assert!(!name.exists());
    let observer = OpenOptions::new()
        .read(true)
        .write(true)
        .open(destination.join("memory.bin"))
        .unwrap();
    assert!(observer.try_lock().is_err());
    drop(controller);
    observer.try_lock().unwrap();
    assert_eq!(observer.metadata().unwrap().len(), 4096);
}
