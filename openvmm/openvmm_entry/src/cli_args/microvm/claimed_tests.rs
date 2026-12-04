// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use clap::Parser;
use test_with_tracing::test;

fn restore(arguments: &[&str]) -> Options {
    Options::try_parse_from(
        ["openvmm", "--machine", "microvm", "--restore-snapshot", "A"]
            .into_iter()
            .chain(arguments.iter().copied()),
    )
    .unwrap()
}

#[test]
fn incoming_ram_defaults_to_cow_and_requires_a_source() {
    let default = restore(&[]);
    assert_eq!(
        default
            .microvm
            .snapshot_memory_restore_mode
            .unwrap_or_default(),
        SnapshotMemoryRestoreModeCli::CopyOnWrite
    );
    for mode in ["copy-on-write", "direct-claimed"] {
        assert!(
            Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--snapshot-memory-restore-mode",
                mode
            ])
            .is_err()
        );
    }
    assert!(
        Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--restore-snapshot",
            "A",
            "--snapshot-memory-restore-mode",
            "unknown"
        ])
        .is_err()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn direct_ram_rejects_non_instance_inputs_before_claim() {
    for (tier, ram_upper) in [
        (None, false),
        (Some(SnapshotTierCli::Platform), false),
        (Some(SnapshotTierCli::WorkloadStart), true),
    ] {
        let fixture = crate::microvm::RecaptureFixture::new(tier, ram_upper, None);
        let mut opt = fixture.options();
        opt.microvm.snapshot_memory_restore_mode =
            Some(SnapshotMemoryRestoreModeCli::DirectClaimed);
        let error = crate::microvm::prepare_restore(&mut opt, Some(&fixture.opened()))
            .err()
            .unwrap();
        assert!(
            error.to_string().contains("instance-checkpoint resume"),
            "{error:#}"
        );
        assert!(!fixture.source.join("resume.claim").exists());
    }
}

#[test]
fn direct_ram_applies_fixed_resource_refusals_without_recapture() {
    for arguments in [
        vec!["--restore-memory", "256M"],
        vec!["--restore-processors", "1"],
        vec!["--restore-network-policy"],
        vec!["--restore-activation-record", "activation"],
        vec!["--restore-absent-scratch"],
        vec!["--memory-capacity", "256M", "--snapshot-destination", "B"],
        vec!["--mount-owner", "caller"],
    ] {
        let mut args = vec!["--snapshot-memory-restore-mode", "direct-claimed"];
        args.extend(arguments);
        let opt = restore(&args);
        assert!(
            opt.validate_microvm_recapture_options().is_err(),
            "{args:?}"
        );
    }
    let mut opt = restore(&["--snapshot-memory-restore-mode", "direct-claimed"]);
    assert_eq!(
        opt.validate_microvm_recapture_options().is_ok(),
        cfg!(target_os = "linux")
    );
    opt.hypervisor = Some("mshv".to_owned());
    assert!(opt.validate_microvm_recapture_options().is_err());
    opt.hypervisor = Some("kvm".to_owned());
    opt.microvm.x_snapshot_memory_export = Some(SnapshotMemoryExportCli::Verify);
    assert!(opt.validate_microvm_recapture_options().is_err());
}
