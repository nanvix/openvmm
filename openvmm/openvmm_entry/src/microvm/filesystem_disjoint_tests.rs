// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(all(target_os = "linux", guest_arch = "x86_64"))]

use super::*;
use crate::Options;
use clap::Parser as _;
use openvmm_defs::microvm::MicrovmFilesystemLimits;
use openvmm_defs::microvm::MicrovmFilesystemOwner;
use openvmm_helpers::snapshot::microvm::SnapshotMachineContract;

fn options(root: &Path, aggregate: bool, owner: &str, limits: Option<&str>) -> Options {
    let mut args = vec![
        "openvmm".to_owned(),
        "--machine".to_owned(),
        "microvm".to_owned(),
    ];
    if aggregate {
        args.extend([
            "--mount-aggregate".to_owned(),
            "/mnt/share".to_owned(),
            "--mount-child".to_owned(),
            format!("data,{},ro", root.display()),
        ]);
    } else {
        args.extend([
            "--mount".to_owned(),
            format!("/mnt/share,{},ro", root.display()),
        ]);
    }
    args.extend(["--mount-owner".to_owned(), owner.to_owned()]);
    if let Some(limits) = limits {
        args.extend(["--mount-limits".to_owned(), limits.to_owned()]);
    }
    let options = Options::try_parse_from(args).unwrap();
    options.validate_microvm_options().unwrap();
    options
}

fn effective(
    options: &Options,
    saved: Option<&SnapshotMachineContract>,
) -> anyhow::Result<EffectiveMicrovmFilesystem> {
    effective_microvm_filesystem(
        MicrovmFilesystemRequest::from_options(options),
        MicrovmFilesystemPolicyPaths::default(),
        options
            .microvm
            .microvm_mount_owner
            .map_or(MicrovmFilesystemOwner::Vmm, Into::into),
        options
            .microvm
            .microvm_mount_limits
            .map_or(MicrovmFilesystemLimits::Default, Into::into),
        saved,
    )?
    .context("expected an active filesystem")
}

#[test]
fn owner_and_limits_survive_cli_defs_mesh_contract_and_same_path_restore() {
    let root = tempfile::tempdir().unwrap();
    for (owner, expected_owner) in [
        ("vmm", MicrovmFilesystemOwner::Vmm),
        ("passthrough", MicrovmFilesystemOwner::Passthrough),
    ] {
        for (limits, expected_limits, saved_mode) in [
            (None, MicrovmFilesystemLimits::Default, ""),
            (Some("default"), MicrovmFilesystemLimits::Default, ""),
            (
                Some("workload"),
                MicrovmFilesystemLimits::Workload,
                "workload",
            ),
        ] {
            for aggregate in [false, true] {
                let requested = options(root.path(), aggregate, owner, limits);
                let live = effective(&requested, None).unwrap();
                assert_eq!(live.config.owner, expected_owner);
                assert_eq!(live.config.limits, expected_limits);
                let contract = tests::effective_contract(Some(&live));
                assert_eq!(
                    contract.microvm_filesystem.as_ref().unwrap().limits_mode,
                    saved_mode
                );
                let bytes = mesh::payload::encode(contract.clone());
                let decoded: SnapshotMachineContract = mesh::payload::decode(&bytes).unwrap();
                assert_eq!(decoded, contract);
                let restored = effective(&requested, Some(&decoded)).unwrap();
                assert_eq!(restored.config, live.config);
                assert_eq!(restored.attachment, live.attachment);
                assert_eq!(restored.children, live.children);
            }
        }
    }
}

#[test]
fn limits_presence_and_unknown_values_are_not_silently_defaulted() {
    for limits in ["default", "workload"] {
        let requested =
            Options::try_parse_from(["openvmm", "--machine", "microvm", "--mount-limits", limits])
                .unwrap();
        assert!(
            requested
                .validate_microvm_options()
                .unwrap_err()
                .to_string()
                .contains("require --mount or --mount-aggregate")
        );
        let standard = Options::try_parse_from(["openvmm", "--mount-limits", limits]).unwrap();
        assert!(standard.validate_microvm_options().is_err());
    }
    assert!(
        Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--mount-limits",
            "unknown"
        ])
        .is_err()
    );
    let root = tempfile::tempdir().unwrap();
    let omitted = effective(&options(root.path(), false, "vmm", None), None).unwrap();
    let explicit = effective(&options(root.path(), false, "vmm", Some("default")), None).unwrap();
    assert_eq!(omitted.config, explicit.config);
    for aggregate in [false, true] {
        let requested = options(root.path(), aggregate, "passthrough", Some("workload"));
        let live = effective(&requested, None).unwrap();
        let mut contract = tests::effective_contract(Some(&live));
        let different_limits = options(root.path(), aggregate, "passthrough", Some("default"));
        let error = effective(&different_limits, Some(&contract)).err().unwrap();
        assert!(error.to_string().contains("--mount-limits default"));
        let different_owner = options(root.path(), aggregate, "vmm", Some("workload"));
        assert!(
            effective(&different_owner, Some(&contract))
                .err()
                .unwrap()
                .to_string()
                .contains("--mount-owner vmm")
        );
        for invalid in ["default", "unknown", "Workload"] {
            contract.microvm_filesystem.as_mut().unwrap().limits_mode = invalid.to_owned();
            assert!(
                microvm_filesystem_from_snapshot(contract.microvm_filesystem.as_ref().unwrap())
                    .is_err()
            );
        }
        contract.microvm_filesystem.as_mut().unwrap().limits_mode = "workload".to_owned();
        contract.microvm_filesystem.as_mut().unwrap().owner_mode = "unknown".to_owned();
        assert!(
            microvm_filesystem_from_snapshot(contract.microvm_filesystem.as_ref().unwrap())
                .is_err()
        );
    }
}

#[test]
fn overlay_instances_are_disjoint_but_reexposed_merged_namespaces_are_not() {
    const BASE: &str = "\
1 0 8:1 / / rw - ext4 /dev/root rw
2 1 0:50 / /workspace rw - overlay overlay rw,lowerdir=/lower,upperdir=/upper1,workdir=/work1
3 1 0:51 / /tools ro - overlay overlay ro,lowerdir=/lower,upperdir=/upper2,workdir=/work2
";
    let roots = [Path::new("/workspace"), Path::new("/tools")];
    mount_sources::validate_disjoint(BASE, &roots).unwrap();
    let duplicate = format!("{BASE}4 1 0:50 / /tools ro - overlay overlay ro\n");
    assert!(mount_sources::validate_disjoint(&duplicate, &roots).is_err());
    let nested = format!("{BASE}4 2 0:51 / /workspace/tools ro - overlay overlay ro\n");
    assert!(mount_sources::validate_disjoint(&nested, &roots).is_err());
}
