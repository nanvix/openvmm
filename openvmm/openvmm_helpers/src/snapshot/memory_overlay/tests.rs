// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use test_with_tracing::test;

#[test]
fn private_memory_preflight_checks_real_pagemap_and_typed_failures() {
    let file = tempfile::tempfile().unwrap();
    preflight_private_memory(&file, 4096).unwrap();
    assert!(matches!(
        preflight_private_memory(&file, 65536),
        Err(PrivateMemoryPreflightError::PageSize(65536))
    ));
    assert!(matches!(
        probe_pagemap(&file),
        Err(PrivateMemoryPreflightError::Pagemap(_))
    ));
}

#[test]
fn overlay_receipt_rejects_another_or_modified_publication_file() {
    let file = tempfile::tempfile().unwrap();
    file.set_len(4096).unwrap();
    let receipt = MemoryOverlayReceipt::observe(Default::default(), &file).unwrap();
    receipt.validate(&file).unwrap();
    let other = tempfile::tempfile().unwrap();
    other.set_len(4096).unwrap();
    assert!(receipt.validate(&other).is_err());
    let output = tempfile::tempdir().unwrap();
    let destination = output.path().join("B");
    let error = super::super::publish::write_snapshot_from_overlaid_owned_memory_and_scratch_files(
        &destination,
        &Default::default(),
        &[],
        &other,
        None,
        Default::default(),
        receipt,
    )
    .unwrap_err();
    assert!(!error.is_rollback_safe());
    assert!(!destination.exists());
    let receipt = MemoryOverlayReceipt::observe(Default::default(), &file).unwrap();
    file.set_len(8192).unwrap();
    assert!(receipt.validate(&file).is_err());
}

#[test]
fn private_memory_preflight_refuses_hugetlb_without_allocating_huge_pages() {
    use nix::sys::memfd::MFdFlags;
    let fd = nix::sys::memfd::memfd_create(
        c"instance-preflight",
        MFdFlags::MFD_CLOEXEC | MFdFlags::MFD_HUGETLB,
    )
    .unwrap();
    let file = File::from(fd);
    assert!(matches!(
        preflight_private_memory(&file, 4096),
        Err(PrivateMemoryPreflightError::HugeTlb)
    ));
}
