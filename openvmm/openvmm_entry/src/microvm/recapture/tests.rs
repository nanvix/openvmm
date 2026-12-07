// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::cli_args::microvm::MachineProfileCli;
use crate::cli_args::microvm::SnapshotGenerationIdCli;
use crate::microvm::prepare_restore;
use clap::Parser;
use openvmm_defs::microvm::MICROVM_FILESYSTEM_SLOTS;
use openvmm_defs::microvm::MicrovmSandboxBlockRole;
use openvmm_helpers::snapshot::format;
use openvmm_helpers::snapshot::microvm;
use openvmm_helpers::snapshot::restore::OpenedSnapshot;
use test_with_tracing::test;

pub(crate) const PARENT_GENERATION: [u8; 16] = [0x11; 16];
pub(crate) const NEXT_GENERATION: [u8; 16] = [0x22; 16];
pub(crate) const MEMORY_SIZE: u64 = 128 << 20;

#[cfg(target_os = "linux")]
#[test]
fn instance_scratch_checks_precede_private_copy_materialization() {
    use std::os::unix::fs::PermissionsExt;

    for held in [false, true] {
        let fixture = RecaptureFixture::new(Some(SnapshotTierCli::InstanceCheckpoint), false, None);
        let scratch = fixture.source.join("scratch.img");
        let holder = std::fs::File::open(&scratch).unwrap();
        if held {
            holder.try_lock().unwrap();
        } else {
            std::fs::hard_link(&scratch, fixture.directory.path().join("alias")).unwrap();
        }
        let mut opt = fixture.options();
        let snapshot = fixture.opened();
        let permissions = std::fs::metadata(fixture.directory.path())
            .unwrap()
            .permissions();
        std::fs::set_permissions(
            fixture.directory.path(),
            std::fs::Permissions::from_mode(0o500),
        )
        .unwrap();
        let result = prepare_restore(&mut opt, Some(&snapshot));
        std::fs::set_permissions(fixture.directory.path(), permissions).unwrap();
        let error = result.err().unwrap();
        assert!(
            error.to_string().contains(if held {
                "locked by another holder"
            } else {
                "nlink == 1"
            }),
            "{error:#}"
        );
        assert!(!fixture.source.join("resume.claim").exists());
        assert!(
            !opt.microvm
                .microvm_sandbox_block
                .iter()
                .any(|block| block.role == MicrovmSandboxBlockRole::Scratch)
        );
        assert!(
            !std::fs::read_dir(fixture.directory.path())
                .unwrap()
                .any(|entry| entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".openvmm-private-scratch-"))
        );
    }
}

pub(crate) struct RecaptureFixture {
    pub(crate) directory: tempfile::TempDir,
    pub(crate) source: PathBuf,
    pub(crate) manifest: SnapshotManifest,
}

impl RecaptureFixture {
    pub(crate) fn new(
        tier: Option<SnapshotTierCli>,
        ram_upper: bool,
        capacity: Option<u64>,
    ) -> Self {
        Self::with_filesystem(tier, ram_upper, capacity, None)
    }

    fn with_filesystem(
        tier: Option<SnapshotTierCli>,
        ram_upper: bool,
        capacity: Option<u64>,
        filesystem: Option<microvm::MicrovmFilesystemSource<'_>>,
    ) -> Self {
        Self::with_attachments(
            tempfile::tempdir().unwrap(),
            tier,
            ram_upper,
            capacity,
            filesystem,
            None,
            None,
        )
    }

    #[cfg(unix)]
    pub(crate) fn with_disconnected_console() -> Self {
        let opt = Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--virtio-console",
            "none",
        ])
        .unwrap();
        let (_, _, attachment) = super::super::console::microvm_console_attachment_from_cli(
            opt.virtio_console.as_ref().unwrap(),
        )
        .unwrap();
        Self::with_attachments(
            tempfile::tempdir().unwrap(),
            None,
            false,
            None,
            None,
            Some(attachment),
            None,
        )
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn with_console_listeners(tier: Option<SnapshotTierCli>, ram_upper: bool) -> Self {
        use std::os::unix::fs::PermissionsExt;

        let directory = tempfile::tempdir().unwrap();
        fs_err::set_permissions(directory.path(), std::fs::Permissions::from_mode(0o700)).unwrap();
        let boot = crate::cli_args::SerialConfigCli::Pipe(directory.path().join("saved-boot.sock"));
        let control =
            crate::cli_args::SerialConfigCli::Pipe(directory.path().join("saved-control.sock"));
        let (_, _, boot) = super::super::console::effective_microvm_console(Some(&boot), None)
            .unwrap()
            .unwrap();
        let (_, _, control) =
            super::super::console::effective_microvm_control_console(Some(&control), None)
                .unwrap()
                .unwrap();
        Self::with_attachments(
            directory,
            tier,
            ram_upper,
            None,
            None,
            Some(boot),
            Some(control),
        )
    }

    pub(crate) fn console_resources(&self, opt: &Options) -> crate::microvm::MicrovmResources {
        let contract = self.manifest.machine_contract.as_ref().unwrap();
        crate::microvm::MicrovmResources {
            console_attachment: super::super::console::effective_microvm_console(
                opt.virtio_console.as_ref(),
                Some(contract),
            )
            .unwrap()
            .map(|(_, _, attachment)| attachment),
            control_console_attachment: super::super::console::effective_microvm_control_console(
                opt.microvm.microvm_control_console.as_ref(),
                Some(contract),
            )
            .unwrap()
            .map(|(_, _, attachment)| attachment),
            ..Default::default()
        }
    }

    fn with_attachments(
        directory: tempfile::TempDir,
        tier: Option<SnapshotTierCli>,
        ram_upper: bool,
        capacity: Option<u64>,
        filesystem: Option<microvm::MicrovmFilesystemSource<'_>>,
        console: Option<microvm::SnapshotAttachment>,
        control_console: Option<microvm::SnapshotAttachment>,
    ) -> Self {
        let source = directory.path().join("A");
        let mut command_line = format!(
            "earlycon=xe9 {}",
            MICROVM_FILESYSTEM_SLOTS[0].discovery_token()
        );
        if let Some(filesystem) = &filesystem {
            command_line.push(' ');
            command_line.push_str(
                &filesystem
                    .config
                    .command_line_fragment(&MICROVM_FILESYSTEM_SLOTS[0]),
            );
        }
        let mut state_units = [
            "partition",
            "vmtime",
            "pic",
            "ioapic",
            "pit",
            "rtc",
            "microvm-portb",
            "microvm-shutdown",
            "microvm-snapshot-request",
        ]
        .map(str::to_owned)
        .to_vec();
        state_units.push(format!(
            "virtiofs-{}",
            MICROVM_FILESYSTEM_SLOTS[0].mmio_base
        ));
        if console.is_some() {
            use openvmm_defs::microvm::MICROVM_VIRTIO_CONSOLE_IRQ;
            use openvmm_defs::microvm::MICROVM_VIRTIO_CONSOLE_MMIO_BASE;
            use openvmm_defs::microvm::MICROVM_VIRTIO_MMIO_LEN;
            command_line.push_str(&format!(
                " console=hvc1 virtio_mmio.device={MICROVM_VIRTIO_MMIO_LEN:#x}@{MICROVM_VIRTIO_CONSOLE_MMIO_BASE:#x}:{MICROVM_VIRTIO_CONSOLE_IRQ}"
            ));
            state_units.push(format!("virtio-console-{MICROVM_VIRTIO_CONSOLE_MMIO_BASE}"));
        }
        let mut blocks = Vec::new();
        if let Some(tier) = tier {
            command_line.push_str(&format!(" nvx_snapshot_tier={}", tier.manifest_name()));
            if ram_upper {
                command_line.push_str(" nvx_overlay_upper=ramfs");
            }
            for role in [
                MicrovmSandboxBlockRole::Distro,
                MicrovmSandboxBlockRole::Scratch,
            ] {
                if ram_upper && role == MicrovmSandboxBlockRole::Scratch {
                    continue;
                }
                command_line.push_str(&format!(
                    " virtio_mmio.device={:#x}@{:#x}:{}",
                    openvmm_defs::microvm::MICROVM_VIRTIO_MMIO_LEN,
                    role.mmio_base(),
                    role.irq()
                ));
                state_units.push(format!("virtio-blk-{}", role.mmio_base()));
                let scratch = role == MicrovmSandboxBlockRole::Scratch;
                blocks.push(microvm::SnapshotMicrovmSandboxBlock {
                    role: role.as_str().to_owned(),
                    read_only: !scratch,
                    length: 4096,
                    logical_block_size: 512,
                    physical_block_size: 4096,
                    identity_kind: if tier.binds_blocks() {
                        microvm::SNAPSHOT_BLOCK_IDENTITY_GENERATION
                    } else if scratch {
                        "fresh"
                    } else {
                        "unbound"
                    }
                    .to_owned(),
                    identity: if tier.binds_blocks() {
                        PARENT_GENERATION.to_vec()
                    } else {
                        Vec::new()
                    },
                    artifact: if scratch && tier.binds_blocks() {
                        format::SCRATCH_FILE_NAME.to_owned()
                    } else {
                        String::new()
                    },
                    restore_mode: if scratch && tier.binds_blocks() {
                        microvm::SNAPSHOT_SCRATCH_RESTORE_PRIVATE_COPY.to_owned()
                    } else {
                        String::new()
                    },
                });
            }
        }
        if control_console.is_some() {
            use openvmm_defs::microvm::MICROVM_CONTROL_TTY_COMMAND_LINE;
            use openvmm_defs::microvm::MICROVM_VIRTIO_CONTROL_CONSOLE_IRQ;
            use openvmm_defs::microvm::MICROVM_VIRTIO_CONTROL_CONSOLE_MMIO_BASE;
            use openvmm_defs::microvm::MICROVM_VIRTIO_MMIO_LEN;
            command_line.push_str(&format!(
                " {MICROVM_CONTROL_TTY_COMMAND_LINE} virtio_mmio.device={MICROVM_VIRTIO_MMIO_LEN:#x}@{MICROVM_VIRTIO_CONTROL_CONSOLE_MMIO_BASE:#x}:{MICROVM_VIRTIO_CONTROL_CONSOLE_IRQ}"
            ));
            state_units.push(format!(
                "virtio-control-console-{MICROVM_VIRTIO_CONTROL_CONSOLE_MMIO_BASE}"
            ));
        }
        let contract = microvm::microvm_machine_contract(
            "kvm",
            microvm::MICROVM_BOOT_LAYOUT_VERSION,
            command_line,
            None,
            filesystem,
            console,
            control_console,
            blocks,
            1,
            MEMORY_SIZE,
            capacity,
            state_units,
            crate::microvm::restore::tests::test_time_contract(),
            crate::microvm::restore::tests::test_cpu_profile(),
        )
        .unwrap();
        let manifest = SnapshotManifest {
            version: openvmm_helpers::snapshot::MANIFEST_VERSION,
            created_at: std::time::SystemTime::now().into(),
            openvmm_version: env!("CARGO_PKG_VERSION").to_owned(),
            memory_size_bytes: MEMORY_SIZE,
            vp_count: 1,
            page_size: 4096,
            architecture: "x86_64".to_owned(),
            state_size_bytes: 0,
            machine_contract: Some(contract),
            format_magic: format::SNAPSHOT_FORMAT_MAGIC.to_vec(),
            saved_state_schema_version: format::SAVED_STATE_SCHEMA_VERSION,
            saved_state_root_type: format::SAVED_STATE_ROOT_TYPE.to_owned(),
            snapshot_tier: tier
                .map(SnapshotTierCli::manifest_name)
                .unwrap_or_default()
                .to_owned(),
            restore_policy: tier
                .map(SnapshotTierCli::restore_policy)
                .unwrap_or_default()
                .to_owned(),
            consumed_config_sections: match tier {
                None => 0,
                Some(SnapshotTierCli::Platform) => format::SNAPSHOT_CONFIG_INVARIANTS,
                Some(_) => {
                    format::SNAPSHOT_CONFIG_INVARIANTS
                        | format::SNAPSHOT_CONFIG_IMAGE_BINDING
                        | format::SNAPSHOT_CONFIG_SANDBOX
                }
            },
            snapshot_id: guid::Guid::ZERO,
        };
        let memory = tempfile::tempfile_in(directory.path()).unwrap();
        memory.set_len(MEMORY_SIZE).unwrap();
        let scratch = tempfile::tempfile_in(directory.path()).unwrap();
        scratch.set_len(4096).unwrap();
        let state = openvmm_defs::worker::SavedState {
            units: Vec::new(),
            inventory: manifest
                .machine_contract
                .as_ref()
                .unwrap()
                .state_unit_names
                .clone(),
        };
        openvmm_helpers::snapshot::publish::write_snapshot_from_owned_memory_and_scratch_files(
            &source,
            &manifest,
            &mesh::payload::encode(state),
            &memory,
            tier.filter(|tier| tier.binds_blocks() && !ram_upper)
                .map(|_| &scratch),
            Default::default(),
        )
        .unwrap();
        Self {
            directory,
            source,
            manifest,
        }
    }

    pub(crate) fn options(&self) -> Options {
        let mut args = vec![
            "openvmm".to_owned(),
            "--machine".to_owned(),
            "microvm".to_owned(),
            "--restore-snapshot".to_owned(),
            self.source.to_str().unwrap().to_owned(),
            "--snapshot-destination".to_owned(),
            self.directory.path().join("B").to_str().unwrap().to_owned(),
        ];
        if !self.manifest.snapshot_tier.is_empty() {
            args.extend(["--restore-generation-id".to_owned(), "11".repeat(16)]);
        }
        if self
            .manifest
            .machine_contract
            .as_ref()
            .unwrap()
            .microvm_sandbox_blocks
            .len()
            == 2
        {
            args.extend(["--snapshot-generation-id".to_owned(), "22".repeat(16)]);
        }
        Options::try_parse_from(args).unwrap()
    }

    pub(crate) fn opened(&self) -> OpenedSnapshot {
        OpenedSnapshot::open(&self.source).unwrap()
    }

    fn assert_no_leftovers(&self) {
        assert!(!self.source.join("resume.claim").exists());
        let entries = fs_err::read_dir(self.directory.path())
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect::<Vec<_>>();
        assert_eq!(entries, ["A"]);
    }
}

#[cfg(unix)]
struct ReadOnlySnapshotParent {
    path: PathBuf,
    permissions: std::fs::Permissions,
}

#[cfg(unix)]
impl ReadOnlySnapshotParent {
    fn new(fixture: &RecaptureFixture) -> Option<Self> {
        use std::os::unix::fs::PermissionsExt;

        let guard = Self {
            path: fixture.directory.path().to_owned(),
            permissions: fs_err::metadata(fixture.directory.path())
                .unwrap()
                .permissions(),
        };
        fs_err::set_permissions(&guard.path, std::fs::Permissions::from_mode(0o500)).unwrap();
        match tempfile::tempdir_in(&guard.path) {
            Err(error) => {
                assert_eq!(error.kind(), std::io::ErrorKind::PermissionDenied);
                Some(guard)
            }
            Ok(directory) => {
                drop(directory);
                tracing::warn!(
                    "skipping permission-ordering test: process bypasses directory write permissions"
                );
                None
            }
        }
    }
}

#[cfg(unix)]
impl Drop for ReadOnlySnapshotParent {
    fn drop(&mut self) {
        fs_err::set_permissions(&self.path, self.permissions.clone()).unwrap();
    }
}

#[test]
fn recapturable_restore_policy_is_inherited() {
    for tier in [
        SnapshotTierCli::WorkloadStart,
        SnapshotTierCli::InstanceCheckpoint,
    ] {
        for ram_upper in [false, true] {
            for capacity in [None, Some(MEMORY_SIZE * 2)] {
                let fixture = RecaptureFixture::new(Some(tier), ram_upper, capacity);
                for explicit_tier in [None, Some(tier)] {
                    let mut opt = fixture.options();
                    opt.microvm.snapshot_tier = explicit_tier;
                    opt.validate_microvm_options().unwrap();
                    let restore = prepare_restore(&mut opt, Some(&fixture.opened())).unwrap();
                    let plan = restore.recapture.as_ref().unwrap();
                    assert_eq!(plan.tier, Some(tier));
                    assert_eq!(plan.memory_capacity, capacity);
                    assert_eq!(
                        plan.generation,
                        Some(if ram_upper {
                            PARENT_GENERATION
                        } else {
                            NEXT_GENERATION
                        })
                    );
                    assert_eq!(
                        plan.scratch_restore_mode,
                        SnapshotScratchRestoreModeCli::PrivateCopy
                    );
                    assert_eq!(opt.memory_size(), MEMORY_SIZE);
                    assert_eq!(
                        opt.microvm.restore_generation_id.unwrap().0,
                        PARENT_GENERATION
                    );
                }
                fixture.assert_no_leftovers();
                let mut opt = fixture.options();
                opt.microvm.snapshot_tier = Some(if tier == SnapshotTierCli::WorkloadStart {
                    SnapshotTierCli::InstanceCheckpoint
                } else {
                    SnapshotTierCli::WorkloadStart
                });
                assert!(prepare_restore(&mut opt, Some(&fixture.opened())).is_err());
                fixture.assert_no_leftovers();
                for generation in [
                    None,
                    Some(PARENT_GENERATION),
                    Some(NEXT_GENERATION),
                    Some([0; 16]),
                ] {
                    let mut opt = fixture.options();
                    opt.microvm.snapshot_generation_id = generation.map(SnapshotGenerationIdCli);
                    let restore = prepare_restore(&mut opt, Some(&fixture.opened()));
                    let accepted = if ram_upper {
                        generation.is_none() || generation == Some(PARENT_GENERATION)
                    } else {
                        generation == Some(NEXT_GENERATION)
                    };
                    assert_eq!(
                        restore.is_ok(),
                        accepted,
                        "{tier:?} RAM={ram_upper} generation={generation:?}"
                    );
                    drop(restore);
                    fixture.assert_no_leftovers();
                }
                for generation in [None, Some(NEXT_GENERATION)] {
                    let mut opt = fixture.options();
                    opt.microvm.restore_generation_id = generation.map(SnapshotGenerationIdCli);
                    assert!(prepare_restore(&mut opt, Some(&fixture.opened())).is_err());
                    fixture.assert_no_leftovers();
                }
                for mode in [
                    SnapshotScratchRestoreModeCli::PrivateCopy,
                    SnapshotScratchRestoreModeCli::CopyOnWrite,
                    SnapshotScratchRestoreModeCli::DirectClaimed,
                ] {
                    let mut opt = fixture.options();
                    opt.microvm.snapshot_scratch_restore_mode = Some(mode);
                    let restore = prepare_restore(&mut opt, Some(&fixture.opened()));
                    let accepted = !ram_upper
                        && match mode {
                            SnapshotScratchRestoreModeCli::PrivateCopy => true,
                            SnapshotScratchRestoreModeCli::CopyOnWrite => {
                                cfg!(target_os = "linux") && tier == SnapshotTierCli::WorkloadStart
                            }
                            SnapshotScratchRestoreModeCli::DirectClaimed => {
                                tier == SnapshotTierCli::InstanceCheckpoint
                            }
                        };
                    assert_eq!(
                        restore.is_ok(),
                        accepted,
                        "{tier:?} RAM={ram_upper} mode={mode:?}"
                    );
                    if let Ok(restore) = &restore {
                        assert_eq!(
                            restore.recapture.as_ref().unwrap().scratch_restore_mode,
                            mode
                        );
                    }
                    drop(restore);
                    fixture.assert_no_leftovers();
                }
            }
        }
    }
    let fixture = RecaptureFixture::new(None, false, None);
    let mut opt = fixture.options();
    let restore = prepare_restore(&mut opt, Some(&fixture.opened())).unwrap();
    let plan = restore.recapture.as_ref().unwrap();
    assert_eq!(plan.tier, None);
    assert_eq!(plan.generation, None);
    assert_eq!(plan.memory_capacity, None);
    for change in [
        |opt: &mut Options| opt.microvm.snapshot_tier = Some(SnapshotTierCli::WorkloadStart),
        |opt: &mut Options| {
            opt.microvm.snapshot_generation_id = Some(SnapshotGenerationIdCli(NEXT_GENERATION))
        },
        |opt: &mut Options| {
            opt.microvm.snapshot_scratch_restore_mode =
                Some(SnapshotScratchRestoreModeCli::PrivateCopy)
        },
    ] {
        let mut opt = fixture.options();
        change(&mut opt);
        assert!(prepare_restore(&mut opt, Some(&fixture.opened())).is_err());
    }
    let platform = RecaptureFixture::new(Some(SnapshotTierCli::Platform), false, None);
    let mut opt = platform.options();
    assert!(prepare_restore(&mut opt, Some(&platform.opened())).is_err());
    platform.assert_no_leftovers();
}

#[test]
fn recapturable_restore_refuses_option_presence_before_private_scratch() {
    let fixture = RecaptureFixture::new(
        Some(SnapshotTierCli::InstanceCheckpoint),
        false,
        Some(MEMORY_SIZE * 2),
    );
    let destination = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let Some(_parent_permissions) = ReadOnlySnapshotParent::new(&fixture) else {
        return;
    };
    let cases: [(&str, fn(&mut Options)); 7] = [
        ("--restore-memory", |opt| {
            opt.microvm.restore_memory = Some(vmm_cli::MemorySize(MEMORY_SIZE))
        }),
        ("--restore-processors", |opt| {
            opt.microvm.restore_processors = Some(1)
        }),
        ("--restore-absent-scratch", |opt| {
            opt.microvm.restore_absent_scratch = true
        }),
        ("--restore-network-policy", |opt| {
            opt.microvm.restore_network_policy = true
        }),
        ("--restore-activation-record", |opt| {
            opt.microvm.restore_activation_record = Some("missing".into())
        }),
        ("--memory-capacity", |opt| {
            opt.microvm.memory_capacity = Some(vmm_cli::MemorySize(MEMORY_SIZE * 2))
        }),
        ("--machine microvm", |opt| {
            opt.machine = MachineProfileCli::Standard
        }),
    ];
    for (option, change) in cases {
        let mut opt = fixture.options();
        opt.microvm.snapshot_destination = Some(destination.path().join("B"));
        change(&mut opt);
        assert!(
            opt.validate_microvm_recapture_options()
                .unwrap_err()
                .to_string()
                .contains(option)
        );
        assert!(
            opt.validate_microvm_options()
                .unwrap_err()
                .to_string()
                .contains(option)
        );
        let error = prepare_restore(&mut opt, Some(&fixture.opened()))
            .err()
            .unwrap();
        assert!(error.to_string().contains(option), "{error:#}");
        fixture.assert_no_leftovers();
    }
}

#[test]
fn recapture_destination_is_validated_before_private_scratch() {
    let fixture = RecaptureFixture::new(Some(SnapshotTierCli::InstanceCheckpoint), false, None);
    let output = tempfile::tempdir().unwrap();
    let existing = output.path().join("B");
    fs_err::create_dir(&existing).unwrap();
    #[cfg(unix)]
    let Some(_parent_permissions) = ReadOnlySnapshotParent::new(&fixture) else {
        return;
    };
    for (destination, message) in [
        (
            existing,
            "snapshot destination already exists or cannot be inspected",
        ),
        (
            fixture.source.clone(),
            "snapshot destination already exists or cannot be inspected",
        ),
        (
            fixture.source.join("next"),
            "recapture destination parent must not be the source snapshot",
        ),
        (
            output.path().join("missing").join("next"),
            "failed to inspect snapshot parent",
        ),
        (
            fixture.source.join("memory.bin").join("next"),
            "snapshot parent is not a directory",
        ),
    ] {
        let mut opt = fixture.options();
        opt.microvm.snapshot_destination = Some(destination);
        let error = prepare_restore(&mut opt, Some(&fixture.opened()))
            .err()
            .unwrap();
        assert!(error.to_string().contains(message), "{error:#}");
        fixture.assert_no_leftovers();
    }
    fixture.assert_no_leftovers();
}

#[test]
fn malformed_recapture_shape_is_rejected_by_strict_open() {
    let fixture = RecaptureFixture::new(Some(SnapshotTierCli::InstanceCheckpoint), true, None);
    let mut manifest = fixture.opened().manifest().clone();
    manifest
        .machine_contract
        .as_mut()
        .unwrap()
        .microvm_sandbox_blocks
        .clear();
    fs_err::write(
        fixture.source.join("manifest.bin"),
        mesh::payload::encode(manifest),
    )
    .unwrap();
    assert!(OpenedSnapshot::open(&fixture.source).is_err());
    fixture.assert_no_leftovers();
}

#[test]
fn recapture_destination_canonical_parent_excludes_descendants() {
    let fixture = RecaptureFixture::new(Some(SnapshotTierCli::InstanceCheckpoint), false, None);
    let opened = fixture.opened();
    let child = fixture.source.join("child");
    fs_err::create_dir(&child).unwrap();
    let parents = vec![child.clone()];
    #[cfg(unix)]
    let link = fixture.directory.path().join("alias");
    #[cfg(unix)]
    let parents = {
        let mut parents = parents;
        std::os::unix::fs::symlink(&fixture.source, &link).unwrap();
        parents.push(link.join("child"));
        parents
    };
    for parent in parents {
        let mut opt = fixture.options();
        opt.microvm.snapshot_destination = Some(parent.join("B"));
        let error = prepare_restore(&mut opt, Some(&opened)).err().unwrap();
        assert!(
            error
                .to_string()
                .contains("must not be the source snapshot or lie inside it"),
            "{error:#}"
        );
    }
    #[cfg(unix)]
    fs_err::remove_file(link).unwrap();
    fs_err::remove_dir(child).unwrap();
    fixture.assert_no_leftovers();
}

#[cfg(unix)]
#[test]
fn inaccessible_recapture_destination_fails_before_restore_side_effects() {
    use std::os::unix::fs::PermissionsExt;

    let fixture = RecaptureFixture::new(Some(SnapshotTierCli::InstanceCheckpoint), false, None);
    let parent = fixture.directory.path().join("inaccessible");
    fs_err::create_dir(&parent).unwrap();
    let mut opt = fixture.options();
    opt.microvm.snapshot_destination = Some(parent.join("B"));
    fs_err::set_permissions(&parent, std::fs::Permissions::from_mode(0o0)).unwrap();
    let access_denied =
        fs_err::symlink_metadata(opt.microvm.snapshot_destination.as_ref().unwrap())
            .is_err_and(|error| error.kind() == std::io::ErrorKind::PermissionDenied);
    let restore = prepare_restore(&mut opt, Some(&fixture.opened()));
    fs_err::set_permissions(&parent, std::fs::Permissions::from_mode(0o700)).unwrap();
    if access_denied {
        let error = restore.err().unwrap();
        assert!(
            error
                .to_string()
                .contains("snapshot destination already exists or cannot be inspected"),
            "{error:#}"
        );
    } else {
        drop(restore);
    }
    fs_err::remove_dir(parent).unwrap();
    fixture.assert_no_leftovers();
}

#[test]
fn recapturable_restore_refuses_host_share_option_presence() {
    let fixture = RecaptureFixture::new(Some(SnapshotTierCli::InstanceCheckpoint), false, None);
    let destination = tempfile::tempdir().unwrap();
    #[cfg(unix)]
    let Some(_parent_permissions) = ReadOnlySnapshotParent::new(&fixture) else {
        return;
    };
    let cases: [(&str, fn(&mut Options)); 7] = [
        ("--mount", |opt| {
            opt.microvm.microvm_mount = Some("/mnt,missing,ro".parse().unwrap())
        }),
        ("--mount-aggregate", |opt| {
            opt.microvm.microvm_mount_aggregate = Some("/mnt".to_owned())
        }),
        ("--mount-child", |opt| {
            opt.microvm
                .microvm_mount_child
                .push("data,missing,ro".parse().unwrap())
        }),
        ("--mount-deny", |opt| {
            opt.microvm.microvm_mount_deny.push("missing".into())
        }),
        ("--mount-allow", |opt| {
            opt.microvm.microvm_mount_allow.push("missing".into())
        }),
        ("--mount-write", |opt| {
            opt.microvm.microvm_mount_write.push("missing".into())
        }),
        ("--mount-owner", |opt| {
            opt.microvm.microvm_mount_owner =
                Some(crate::cli_args::microvm::MicrovmMountOwnerCli::Vmm)
        }),
    ];
    for (option, change) in cases {
        let mut opt = fixture.options();
        opt.microvm.snapshot_destination = Some(destination.path().join("B"));
        change(&mut opt);
        for error in [
            opt.validate_microvm_recapture_options().unwrap_err(),
            opt.validate_microvm_options().unwrap_err(),
            prepare_restore(&mut opt, Some(&fixture.opened()))
                .err()
                .unwrap(),
        ] {
            assert_eq!(
                error.to_string(),
                "recapturable microVM restore does not support host shares",
                "{option}"
            );
        }
        fixture.assert_no_leftovers();
    }
}

#[cfg(unix)]
#[test]
fn recapture_policy_errors_precede_private_scratch_materialization() {
    let fixture = RecaptureFixture::new(Some(SnapshotTierCli::InstanceCheckpoint), false, None);
    let destination = tempfile::tempdir().unwrap();
    let Some(_parent_permissions) = ReadOnlySnapshotParent::new(&fixture) else {
        return;
    };
    let options = || {
        let mut opt = fixture.options();
        opt.microvm.snapshot_destination = Some(destination.path().join("B"));
        opt
    };
    let error = prepare_restore(&mut options(), Some(&fixture.opened()))
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "failed to create private restore scratch directory"
    );
    for (message, change) in [
        (
            "paired-scratch recapture requires a new --snapshot-generation-id",
            (|opt: &mut Options| opt.microvm.snapshot_generation_id = None) as fn(&mut Options),
        ),
        (
            "recapturable microVM restore must keep the snapshot tier",
            |opt: &mut Options| opt.microvm.snapshot_tier = Some(SnapshotTierCli::WorkloadStart),
        ),
    ] {
        let mut opt = options();
        change(&mut opt);
        let error = prepare_restore(&mut opt, Some(&fixture.opened()))
            .err()
            .unwrap();
        assert_eq!(error.to_string(), message);
    }
    fixture.assert_no_leftovers();
}

#[cfg(unix)]
#[test]
fn recapturable_restore_refuses_a_snapshot_with_host_shares() {
    use openvmm_defs::microvm::MicrovmFilesystemAccess;
    use openvmm_defs::microvm::MicrovmFilesystemConfig;

    let share = tempfile::tempdir().unwrap();
    let slot = &MICROVM_FILESYSTEM_SLOTS[0];
    let config =
        MicrovmFilesystemConfig::new("/share".to_owned(), MicrovmFilesystemAccess::ReadOnly)
            .unwrap();
    let (path, attachment) =
        crate::microvm::filesystem::microvm_filesystem_attachment(share.path(), slot).unwrap();
    let path = PathBuf::from(path);
    let fixture = RecaptureFixture::with_filesystem(
        Some(SnapshotTierCli::InstanceCheckpoint),
        false,
        None,
        Some(microvm::MicrovmFilesystemSource {
            config: &config,
            canonical_host_path: &path,
            attachment,
            children: Vec::new(),
        }),
    );
    let output = tempfile::tempdir().unwrap();
    let Some(_parent_permissions) = ReadOnlySnapshotParent::new(&fixture) else {
        return;
    };
    let mut opt = fixture.options();
    opt.microvm.snapshot_destination = Some(output.path().join("B"));
    let error = prepare_restore(&mut opt, Some(&fixture.opened()))
        .err()
        .unwrap();
    assert_eq!(
        error.to_string(),
        "recapturable microVM restore does not support host shares"
    );
    fixture.assert_no_leftovers();
}
