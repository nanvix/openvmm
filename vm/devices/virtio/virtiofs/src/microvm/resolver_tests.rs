// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::profile::MICROVM_ATTACHMENT_ID;
use super::profile::MICROVM_MOUNT_TAG;
use super::profile::MicroVmFsLimits;
use super::profile::MicroVmOwnerMode;
use super::profile::microvm_root_identity;
use super::resolver::resolve;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::path::Path;
use virtio_resources::fs::VirtioFsAggregateChild;
use virtio_resources::fs::VirtioFsBackend;
use virtio_resources::fs::VirtioFsHandle;
use virtio_resources::fs::microvm::MicrovmAggregateChild;
use virtio_resources::fs::microvm::MicrovmAggregateChildKind;
use virtio_resources::fs::microvm::MicrovmFsLimits as ResourceLimits;
use virtio_resources::fs::microvm::MicrovmFsOwner;
use virtio_resources::fs::microvm::VirtioFsProfile;
use vmcore::vm_task::SingleDriverBackend;
use vmcore::vm_task::VmTaskDriverSource;

fn resource(
    identity_root: &Path,
    backend_root: &Path,
    aggregate: bool,
    owner: MicrovmFsOwner,
    limits: ResourceLimits,
) -> VirtioFsHandle {
    let identity = microvm_root_identity(identity_root).unwrap();
    let path = backend_root.to_str().unwrap().to_owned();
    let (fs, profile) = if aggregate {
        (
            VirtioFsBackend::Aggregate {
                children: vec![VirtioFsAggregateChild {
                    name: "data".to_owned(),
                    root_path: path,
                    mount_options: String::new(),
                }],
            },
            VirtioFsProfile::MicrovmAggregate {
                stable_id: MICROVM_ATTACHMENT_ID.to_owned(),
                children: vec![MicrovmAggregateChild {
                    name: "data".to_owned(),
                    kind: MicrovmAggregateChildKind::Directory,
                    root_identity: identity,
                    read_only: true,
                    denied_paths: Vec::new(),
                    allowed_paths: Vec::new(),
                    writable_paths: Vec::new(),
                }],
                owner,
                limits,
                retire_on_capture: false,
            },
        )
    } else {
        (
            VirtioFsBackend::HostFs {
                root_path: path,
                mount_options: String::new(),
                windows_options: None,
            },
            VirtioFsProfile::Microvm {
                stable_id: MICROVM_ATTACHMENT_ID.to_owned(),
                root_identity: identity,
                read_only: true,
                denied_paths: Vec::new(),
                allowed_paths: Vec::new(),
                writable_paths: Vec::new(),
                owner,
                limits,
            },
        )
    };
    VirtioFsHandle {
        tag: MICROVM_MOUNT_TAG.to_owned(),
        fs,
        profile,
    }
}

#[async_test]
async fn aggregate_retirement_resource_selects_dormant_save(driver: DefaultDriver) {
    use super::saved_state::SavedState;
    use virtio::VirtioDevice;

    let root = tempfile::tempdir().unwrap();
    let driver = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    for retire in [false, true] {
        let mut resource = resource(
            root.path(),
            root.path(),
            true,
            MicrovmFsOwner::Vmm,
            ResourceLimits::Default,
        );
        let VirtioFsProfile::MicrovmAggregate {
            retire_on_capture, ..
        } = &mut resource.profile
        else {
            unreachable!("the test requests an aggregate");
        };
        *retire_on_capture = retire;
        let mut device = resolve(&resource, &driver).unwrap().unwrap();
        device.quiesce_input().await.unwrap();
        let saved = device
            .save_device()
            .unwrap()
            .unwrap()
            .parse::<SavedState>()
            .unwrap();
        assert_eq!(saved.dormant, retire);
        if retire {
            assert!(saved.attachment_root_identity.is_empty());
            assert!(saved.aggregate_children.is_empty());
        } else {
            assert_eq!(saved.aggregate_children.len(), 1);
        }
    }
}

#[async_test]
async fn resource_presets_and_existing_owners_reach_both_backend_profiles(driver: DefaultDriver) {
    let root = tempfile::tempdir().unwrap();
    let driver = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    for (owner, expected_owner) in [
        (MicrovmFsOwner::Vmm, MicroVmOwnerMode::Vmm),
        (MicrovmFsOwner::Caller, MicroVmOwnerMode::Caller),
    ] {
        if owner == MicrovmFsOwner::Caller && !cfg!(target_os = "linux") {
            continue;
        }
        for (limits, expected_limits) in [
            (ResourceLimits::Default, MicroVmFsLimits::Default),
            (ResourceLimits::Workload, MicroVmFsLimits::Workload),
        ] {
            for aggregate in [false, true] {
                let resource = resource(root.path(), root.path(), aggregate, owner, limits);
                let device = resolve(&resource, &driver).unwrap().unwrap();
                let profile = device.microvm_profile.as_ref().unwrap();
                assert_eq!(profile.owner_mode(), expected_owner);
                assert_eq!(profile.limits(), expected_limits);
                assert_eq!(profile.is_aggregate(), aggregate);
                assert_eq!(
                    device.stateful_fs.as_ref().unwrap().microvm_profile(),
                    Some(profile)
                );
            }
        }
    }
}

#[cfg(target_os = "linux")]
#[async_test]
async fn passthrough_startup_follows_real_permitted_caps_before_host_open(driver: DefaultDriver) {
    let root = tempfile::tempdir().unwrap();
    let driver = VmTaskDriverSource::new(SingleDriverBackend::new(driver));
    let permitted = lxutil::ensure_passthrough_capabilities();
    let missing = root.path().join("does-not-exist");
    for aggregate in [false, true] {
        let backend = if permitted.is_ok() {
            root.path()
        } else {
            &missing
        };
        let resource = resource(
            root.path(),
            backend,
            aggregate,
            MicrovmFsOwner::Passthrough,
            ResourceLimits::Workload,
        );
        let resolved = resolve(&resource, &driver);
        if permitted.is_ok() {
            let device = resolved.unwrap().unwrap();
            let profile = device.microvm_profile.as_ref().unwrap();
            assert_eq!(profile.owner_mode(), MicroVmOwnerMode::Passthrough);
            assert_eq!(profile.limits(), MicroVmFsLimits::Workload);
            println!("PASSTHROUGH_CAPABILITY_BRANCH=permitted aggregate={aggregate}");
        } else {
            let error = resolved
                .err()
                .expect("missing permitted caps must refuse startup");
            assert_eq!(error.downcast_ref::<lx::Error>(), Some(&lx::Error::EPERM));
            assert!(
                error
                    .to_string()
                    .contains("permitted filesystem capabilities")
            );
            println!(
                "PASSTHROUGH_CAPABILITY_BRANCH=missing-refused-before-open aggregate={aggregate}"
            );
        }
    }
}
