// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::cli_args::DiskCliKind;
#[cfg(unix)]
use crate::cli_args::SerialConfigCli;
use crate::cli_args::microvm::SnapshotTierCli;
use crate::microvm::MicrovmLaunch;
use crate::microvm::RecaptureFixture;
use crate::storage_builder::microvm::MicrovmSandboxBlockSource;
use chipset_resources::microvm::MicrovmSnapshotScratchPolicy;
use futures::StreamExt;
use futures::executor::block_on;
use openvmm_defs::microvm::MicrovmSandboxBlockRole;
use openvmm_defs::rpc::SnapshotSaveResponse;
use openvmm_helpers::snapshot::publish::SnapshotWriteError;
use openvmm_helpers::snapshot::restore::OpenedSnapshot;
use std::io::Read;
use std::io::Seek;
use std::io::SeekFrom;
use std::io::Write;
use std::path::Path;
use test_with_tracing::test;

const PRIVATE_SCRATCH_BYTE: u8 = 0x73;
const STATUS_WORD: [u8; 4] = [0x12, 0x34, 0x56, 0x78];
const LAST_BYTE: u8 = 0xe7;

#[cfg(target_os = "linux")]
fn request_completion_report(
    fixture: &RecaptureFixture,
    controller: &mut MicrovmController,
) -> PathBuf {
    let path = fixture.directory.path().join("outcome.json");
    let mut options = fixture.options();
    options.microvm.snapshot_destination = Some(fixture.directory.path().join("B"));
    options.microvm.microvm_report = Some(path.clone());
    controller.notifications.report = Some(std::sync::Arc::new(
        crate::microvm::report::MicrovmReportPlan::from_options(&options)
            .unwrap()
            .unwrap(),
    ));
    path
}

#[cfg(target_os = "linux")]
#[test]
fn qualified_capture_publishes_pending_success_before_its_termination_action() {
    use crate::microvm::report::MicrovmReportPlan;
    use std::sync::Arc;
    if !capture_pidfds_available() {
        return;
    }
    for fault in [CaptureFault::None, CaptureFault::RejectSeal] {
        let fixture = RecaptureFixture::new(Some(SnapshotTierCli::WorkloadStart), false, None);
        let report_path = fixture.directory.path().join("outcome.json");
        let mut options = fixture.options();
        options.single_process = true;
        options.microvm.snapshot_destination = Some(fixture.directory.path().join("B"));
        options.microvm.microvm_report = Some(report_path.clone());
        let report = Arc::new(MicrovmReportPlan::from_options(&options).unwrap().unwrap());
        let mut controller = restored_controller_with_options(&fixture, options);
        controller.notifications.report = Some(Arc::clone(&report));
        let (action, _) = block_on(capture(
            &mut controller,
            fixture.manifest.memory_size_bytes,
            next_capture(&fixture),
            fault,
        ));
        if fault == CaptureFault::None {
            assert!(matches!(
                action,
                GuestSnapshotAction::Terminate { exit_code: 0 }
            ));
            let before = std::fs::read(&report_path).unwrap();
            let value: serde_json::Value = serde_json::from_slice(&before).unwrap();
            assert_eq!(value["retirement"], "pending");
            assert_eq!(value["producer"]["pid"], std::process::id());
            report
                .write(&Err(anyhow::anyhow!("injected later teardown failure")))
                .unwrap();
            assert_eq!(std::fs::read(&report_path).unwrap(), before);
        } else {
            assert!(matches!(
                action,
                GuestSnapshotAction::Terminate { exit_code: 1 }
            ));
            assert!(
                !report_path.exists(),
                "a rejected seal must not acknowledge publication"
            );
        }
    }
}

#[cfg(target_os = "linux")]
#[test]
fn qualified_publication_seals_worker_before_retaining_controller_files_close_only() {
    if !capture_pidfds_available() {
        return;
    }
    let fixture = RecaptureFixture::new(Some(SnapshotTierCli::WorkloadStart), false, None);
    let mut controller = restored_controller(&fixture);
    controller.single_process = true;
    request_completion_report(&fixture, &mut controller);
    let private_scratch = controller
        ._private_scratch_dir
        .as_ref()
        .unwrap()
        .path()
        .join("scratch.img");
    let scratch = controller
        .resources
        .sandbox_block_sources
        .iter()
        .find(|source| source.role == MicrovmSandboxBlockRole::Scratch)
        .unwrap()
        .file
        .as_ref()
        .unwrap();
    scratch.try_lock().unwrap();
    let observer = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&private_scratch)
        .unwrap();
    let (action, operations) = block_on(capture(
        &mut controller,
        fixture.manifest.memory_size_bytes,
        next_capture(&fixture),
        CaptureFault::None,
    ));
    assert!(matches!(
        action,
        GuestSnapshotAction::Terminate { exit_code: 0 }
    ));
    assert_eq!(operations.last(), Some(&Operation::Seal));
    assert!(controller.capture_memory.is_none());
    assert!(!controller._sealed_files.is_empty());
    assert!(!private_scratch.exists());
    assert!(
        observer.try_lock().is_err(),
        "the retained scratch descriptor still owns its lock"
    );
    assert!(
        fixture
            .directory
            .path()
            .join("B")
            .join("scratch.img")
            .exists()
    );
    use std::os::unix::fs::MetadataExt;
    let output = fixture.directory.path().join("B").join("scratch.img");
    let before = std::fs::metadata(&output).unwrap();
    drop(controller);
    observer.try_lock().unwrap();
    let after = std::fs::metadata(&output).unwrap();
    assert_eq!(
        (before.dev(), before.ino(), before.len()),
        (after.dev(), after.ino(), after.len())
    );
}

#[cfg(target_os = "linux")]
#[test]
fn close_only_refusal_preserves_committed_output_but_cannot_complete_capture() {
    if !capture_pidfds_available() {
        return;
    }
    let fixture = RecaptureFixture::new(Some(SnapshotTierCli::WorkloadStart), false, None);
    let mut controller = restored_controller(&fixture);
    controller.single_process = true;
    request_completion_report(&fixture, &mut controller);
    let (action, operations) = block_on(capture(
        &mut controller,
        fixture.manifest.memory_size_bytes,
        next_capture(&fixture),
        CaptureFault::RejectSeal,
    ));
    assert!(matches!(
        action,
        GuestSnapshotAction::Terminate { exit_code: 1 }
    ));
    assert_eq!(operations.last(), Some(&Operation::Seal));
    assert!(controller.capture_memory.is_some());
    assert!(
        fixture
            .directory
            .path()
            .join("B")
            .join("memory.bin")
            .exists()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn restored_export_and_claimed_overlay_are_the_other_two_sealable_modes() {
    let fixture = RecaptureFixture::new(None, false, None);
    let mut controller = restored_controller(&fixture);
    controller.single_process = true;
    assert_eq!(
        controller.supports_sealed_publication(),
        capture_pidfds_available()
    );
    let Some(CaptureMemory::RestoredWorkerMapping(plan)) = controller.capture_memory.take() else {
        panic!("export fixture");
    };
    controller.capture_memory = Some(CaptureMemory::RestoredClaimedPrivate(plan));
    assert_eq!(
        controller.supports_sealed_publication(),
        capture_pidfds_available()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn eligible_capture_without_a_transport_does_not_seal_or_fail_on_a_seal_refusal() {
    let fixture = RecaptureFixture::new(Some(SnapshotTierCli::WorkloadStart), false, None);
    let mut controller = restored_controller(&fixture);
    controller.single_process = true;
    let (action, operations) = block_on(capture(
        &mut controller,
        fixture.manifest.memory_size_bytes,
        next_capture(&fixture),
        CaptureFault::RejectSeal,
    ));
    assert!(matches!(
        action,
        GuestSnapshotAction::Terminate { exit_code: 0 }
    ));
    assert!(!operations.contains(&Operation::Seal));
    assert!(controller.capture_memory.is_some());
    assert!(controller._sealed_files.is_empty());
    assert_no_capture_temporaries(&fixture);
}

#[cfg(target_os = "linux")]
#[test]
fn private_scratch_removal_failure_preserves_output_without_acknowledging() {
    if !capture_pidfds_available() {
        return;
    }
    let fixture = RecaptureFixture::new(Some(SnapshotTierCli::WorkloadStart), false, None);
    let mut controller = restored_controller(&fixture);
    controller.single_process = true;
    let report = request_completion_report(&fixture, &mut controller);
    let private = controller
        ._private_scratch_dir
        .as_ref()
        .unwrap()
        .path()
        .to_owned();
    fs_err::rename(
        &private,
        fixture.directory.path().join("moved-private-copy"),
    )
    .unwrap();
    fs_err::write(&private, b"replacement is not a directory").unwrap();
    let (action, _) = block_on(capture(
        &mut controller,
        fixture.manifest.memory_size_bytes,
        next_capture(&fixture),
        CaptureFault::None,
    ));
    assert!(matches!(
        action,
        GuestSnapshotAction::Terminate { exit_code: 1 }
    ));
    assert!(!report.exists());
    assert!(
        fixture
            .directory
            .path()
            .join("B")
            .join("memory.bin")
            .exists()
    );
    assert_eq!(
        fs_err::read(&private).unwrap(),
        b"replacement is not a directory"
    );
}

fn read_bytes(path: &Path, offset: u64, length: usize) -> Vec<u8> {
    let mut file = fs_err::File::open(path).unwrap();
    file.seek(SeekFrom::Start(offset)).unwrap();
    let mut data = vec![0; length];
    file.read_exact(&mut data).unwrap();
    data
}

fn restored_controller(fixture: &RecaptureFixture) -> MicrovmController {
    restored_controller_at(fixture, &fixture.directory.path().join("B"))
}

fn restored_controller_at(fixture: &RecaptureFixture, destination: &Path) -> MicrovmController {
    let mut opt = fixture.options();
    opt.microvm.snapshot_destination = Some(destination.to_owned());
    restored_controller_with_options(fixture, opt)
}

fn restored_controller_with_options(
    fixture: &RecaptureFixture,
    mut opt: crate::Options,
) -> MicrovmController {
    let restore = crate::microvm::prepare_restore(&mut opt, Some(&fixture.opened())).unwrap();
    crate::microvm::MicrovmConfigBuilder::new(&opt, &restore).unwrap();
    restored_controller_from_restore(fixture, &opt, restore)
}

fn restored_controller_from_restore(
    fixture: &RecaptureFixture,
    opt: &crate::Options,
    restore: crate::microvm::MicrovmRestore,
) -> MicrovmController {
    let saved = fixture.manifest.machine_contract.as_ref().unwrap();
    let mut sources = Vec::new();
    for block in &saved.microvm_sandbox_blocks {
        let role = if block.role == "scratch" {
            MicrovmSandboxBlockRole::Scratch
        } else {
            MicrovmSandboxBlockRole::Distro
        };
        let file = if role == MicrovmSandboxBlockRole::Scratch {
            let private = opt
                .microvm
                .microvm_sandbox_block
                .iter()
                .find(|block| block.role == role)
                .unwrap();
            let DiskCliKind::File { path, .. } = &private.disk.kind else {
                panic!("restore must attach its private scratch file");
            };
            assert!(!path.starts_with(&fixture.source));
            let mut file = fs_err::OpenOptions::new()
                .read(true)
                .write(true)
                .open(path)
                .unwrap();
            file.write_all(&vec![PRIVATE_SCRATCH_BYTE; block.length as usize])
                .unwrap();
            file.into()
        } else {
            let file = tempfile::tempfile_in(fixture.directory.path()).unwrap();
            file.set_len(block.length).unwrap();
            file
        };
        sources.push(MicrovmSandboxBlockSource {
            role,
            read_only: block.read_only,
            length: block.length,
            logical_block_size: block.logical_block_size,
            physical_block_size: block.physical_block_size,
            file: Some(file),
        });
    }
    let config = crate::microvm::launch_config(&saved.effective_command_line);
    let mut resources = fixture.console_resources(opt);
    resources.sandbox_block_sources = sources;
    MicrovmLaunch::new(opt, &config, resources, restore)
        .unwrap()
        .into_controller(opt, "kvm".to_owned(), None)
}

fn next_capture(fixture: &RecaptureFixture) -> SnapshotSaveResponse {
    let contract = fixture.manifest.machine_contract.as_ref().unwrap();
    let mut time = contract.time.clone().unwrap();
    time.capture_generation += 1;
    time.capture_tsc += 1000;
    time.capture_utc_ns += 2000;
    time.capture_monotonic_ns += 3000;
    time.vm_time_cut_to_anchor_ns = 17;
    time.host_boot_id = vec![0x31; 16];
    let mut cpu_profile = contract.cpu_profile.clone().unwrap();
    cpu_profile.capture_cpu_signature = 0x1234;
    SnapshotSaveResponse {
        saved_state: mesh::payload::message::ProtobufMessage::new(
            openvmm_defs::worker::SavedState {
                units: Vec::new(),
                inventory: contract.state_unit_names.clone(),
            },
        ),
        state_unit_names: contract.state_unit_names.clone(),
        effective_command_line: contract.effective_command_line.clone(),
        time: openvmm_defs::time_abi::TimeCapture { time, cpu_profile },
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum CaptureFault {
    None,
    Read,
    ShortReply,
    #[cfg(unix)]
    ParentMovesIntoSource,
    RejectQuiesce,
    RejectSeal,
}

#[derive(Debug, PartialEq, Eq)]
enum Operation {
    Quiesce,
    ReadMemory,
    Rollback,
    Release,
    Seal,
}

async fn capture(
    microvm: &mut MicrovmController,
    memory: u64,
    response: SnapshotSaveResponse,
    fault: CaptureFault,
) -> (GuestSnapshotAction, Vec<Operation>) {
    let destination = microvm.snapshot_destination.clone().unwrap();
    #[cfg(unix)]
    let source_directory = microvm
        .capture_memory
        .as_ref()
        .unwrap()
        .source_directory()
        .unwrap()
        .to_owned();
    let policy = if microvm.snapshot_tier.is_some() {
        MicrovmSnapshotScratchPolicy::Paired
    } else {
        MicrovmSnapshotScratchPolicy::Fresh
    };
    let (vm_rpc, mut requests) = mesh::channel();
    futures::join!(
        async {
            let action = {
                let mut controller = SnapshotBoundaryController {
                    microvm,
                    vm_rpc: &vm_rpc,
                    memory_backing_file: None,
                    memory,
                    processors: 1,
                };
                controller
                    .handle_guest_snapshot_request(MicrovmSnapshotBoundary {
                        kind: MicrovmSnapshotBoundaryKind::CaptureRequest,
                        scratch_policy: policy,
                    })
                    .await
            };
            drop(vm_rpc);
            action
        },
        async {
            let mut operations = Vec::new();
            let mut response = Some(response);
            let mut stopped = false;
            let mut reads = 0;
            while let Some(request) = requests.next().await {
                match request {
                    VmRpc::SealSnapshotCaptureFiles(rpc) => {
                        assert!(stopped && destination.exists());
                        operations.push(Operation::Seal);
                        if fault == CaptureFault::RejectSeal {
                            rpc.fail(anyhow::anyhow!("injected close-only sealing refusal"));
                        } else {
                            rpc.complete(Ok(()));
                        }
                    }
                    VmRpc::QuiesceForSnapshot(rpc) => {
                        assert!(!stopped);
                        operations.push(Operation::Quiesce);
                        if fault == CaptureFault::RejectQuiesce {
                            rpc.complete(Err(SnapshotQuiesceError::Rejected(
                                mesh::error::RemoteError::new(anyhow::anyhow!("quiesce refused")),
                            )));
                        } else {
                            stopped = true;
                            rpc.complete(Ok(response.take().unwrap()));
                        }
                    }
                    VmRpc::ExportMemory(rpc) => {
                        assert!(
                            stopped,
                            "RAM must be exported only after successful quiesce"
                        );
                        rpc.fail(anyhow::anyhow!("test responder uses the portable exporter"));
                    }
                    VmRpc::ReadMemory(rpc) => {
                        assert!(stopped, "RAM must be read only after successful quiesce");
                        assert!(
                            !destination.exists(),
                            "publication must follow the full export"
                        );
                        let parent = destination.parent().unwrap();
                        assert!(!fs_err::read_dir(parent).unwrap().any(|entry| {
                            entry
                                .unwrap()
                                .file_name()
                                .to_string_lossy()
                                .contains(".staging-")
                        }));
                        assert!(fs_err::read_dir(parent).unwrap().any(|entry| {
                            entry
                                .unwrap()
                                .file_name()
                                .to_string_lossy()
                                .starts_with(".openvmm-microvm-memory-")
                        }));
                        operations.push(Operation::ReadMemory);
                        let (gpa, length) = *rpc.input();
                        assert!(length <= 4 * 1024 * 1024);
                        reads += 1;
                        if reads == 2 {
                            match fault {
                                CaptureFault::Read => {
                                    rpc.complete(Err(mesh::error::RemoteError::new(
                                        anyhow::anyhow!("injected ReadMemory failure"),
                                    )));
                                    continue;
                                }
                                CaptureFault::ShortReply => {
                                    rpc.complete(Ok(vec![0; length - 1]));
                                    continue;
                                }
                                _ => {}
                            }
                        }
                        let mut data = vec![0; length];
                        if gpa == 0 {
                            data[0x30000..0x30004].copy_from_slice(&STATUS_WORD);
                        }
                        if gpa + length as u64 == memory {
                            data[length - 1] = LAST_BYTE;
                            #[cfg(unix)]
                            if fault == CaptureFault::ParentMovesIntoSource {
                                let root = destination.parent().unwrap().parent().unwrap();
                                let moved = source_directory.join(root.file_name().unwrap());
                                fs_err::rename(root, &moved).unwrap();
                                std::os::unix::fs::symlink(&moved, root).unwrap();
                            }
                        }
                        rpc.complete(Ok(data));
                    }
                    VmRpc::ResumeAfterFailedSnapshot(rpc) => {
                        assert!(stopped);
                        operations.push(Operation::Rollback);
                        stopped = false;
                        rpc.complete(Ok(()));
                    }
                    VmRpc::ReleaseSnapshotBoundary(rpc) => {
                        assert!(
                            !stopped,
                            "a quiesced capture must use rollback, not a bare boundary release"
                        );
                        operations.push(Operation::Release);
                        rpc.complete(Ok(()));
                    }
                    _ => panic!("unexpected capture RPC"),
                }
            }
            operations
        },
    )
}

fn assert_no_capture_temporaries(fixture: &RecaptureFixture) {
    for entry in fs_err::read_dir(fixture.directory.path()).unwrap() {
        let name = entry.unwrap().file_name();
        let name = name.to_string_lossy();
        assert!(!name.starts_with(".openvmm-microvm-memory-"), "{name}");
        assert!(!name.contains(".staging-"), "{name}");
    }
}

#[cfg(unix)]
#[test]
fn recapture_keeps_a_substituted_consoles_saved_attachment() {
    block_on(async {
        let fixture = RecaptureFixture::with_disconnected_console();
        let mut opt = fixture.options();
        opt.virtio_console = Some(SerialConfigCli::Pipe(
            fixture.directory.path().join("console.sock"),
        ));
        let mut microvm = restored_controller_with_options(&fixture, opt);
        let response = next_capture(&fixture);
        let (action, _) = capture(
            &mut microvm,
            fixture.manifest.memory_size_bytes,
            response,
            CaptureFault::None,
        )
        .await;
        assert!(matches!(
            action,
            GuestSnapshotAction::Terminate { exit_code: 0 }
        ));
        let destination = microvm.snapshot_destination.as_ref().unwrap();
        let opened = OpenedSnapshot::open(destination).unwrap();
        let saved = &fixture
            .manifest
            .machine_contract
            .as_ref()
            .unwrap()
            .attachments;
        assert_eq!(
            &opened
                .manifest()
                .machine_contract
                .as_ref()
                .unwrap()
                .attachments,
            saved
        );
        let mut opt = fixture.options();
        opt.restore_snapshot = Some(destination.clone());
        opt.microvm.snapshot_destination = None;
        let restore = crate::microvm::prepare_restore(&mut opt, Some(&opened)).unwrap();
        crate::microvm::MicrovmConfigBuilder::new(&opt, &restore).unwrap();
        opt.virtio_console = Some(SerialConfigCli::Pipe(
            fixture.directory.path().join("another.sock"),
        ));
        crate::microvm::MicrovmConfigBuilder::new(&opt, &restore).unwrap();
        assert_no_capture_temporaries(&fixture);
    });
}

#[cfg(unix)]
#[test]
fn recapture_listener_must_be_beside_both_snapshot_directories() {
    let fixture = RecaptureFixture::with_disconnected_console();
    let mut opt = fixture.options();
    opt.virtio_console = Some(SerialConfigCli::Pipe(
        fixture.directory.path().join("console.sock"),
    ));
    let restore = crate::microvm::prepare_restore(&mut opt, Some(&fixture.opened())).unwrap();
    crate::microvm::MicrovmConfigBuilder::new(&opt, &restore).unwrap();
    let elsewhere = tempfile::tempdir().unwrap();
    opt.microvm.snapshot_destination = Some(elsewhere.path().join("B"));
    let error = crate::microvm::MicrovmConfigBuilder::new(&opt, &restore)
        .err()
        .expect("destination outside the listener namespace must be refused");
    assert!(
        error
            .to_string()
            .contains("console socket must be inside the snapshot parent namespace")
    );
    assert!(!opt.microvm.snapshot_destination.as_ref().unwrap().exists());
    std::mem::swap(
        &mut opt.restore_snapshot,
        &mut opt.microvm.snapshot_destination,
    );
    assert!(crate::microvm::MicrovmConfigBuilder::new(&opt, &restore).is_err());
}

#[cfg(target_os = "linux")]
fn with_control_capability(name: &str, test: impl FnOnce()) {
    use std::process::Command;
    use std::process::Stdio;
    use std::time::Duration;
    use std::time::Instant;

    const CHILD: &str = "OPENVMM_TEST_RECAPTURE_CONTROL_CHILD";
    if std::env::var(CHILD).as_deref() == Ok(name) {
        test();
        return;
    }
    let (read, mut write) = pal::pipe_pair().unwrap();
    write.write_all(&[0x5a; 32]).unwrap();
    drop(write);
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            &format!("vm_controller::microvm::recapture_tests::{name}"),
            "--nocapture",
        ])
        .env(CHILD, name)
        .stdin(Stdio::from(read))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    while child.try_wait().unwrap().is_none() {
        if Instant::now() >= deadline {
            child.kill().unwrap();
            let output = child.wait_with_output().unwrap();
            panic!("control-console capture test timed out: {output:?}");
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().unwrap();
    assert!(output.status.success(), "{name}: {output:?}");
}

#[cfg(target_os = "linux")]
fn live_console_options(fixture: &RecaptureFixture) -> crate::Options {
    let mut opt = fixture.options();
    opt.virtio_console = Some(SerialConfigCli::Pipe(
        fixture.directory.path().join("live-boot.sock"),
    ));
    opt.microvm.microvm_control_console = Some(SerialConfigCli::Pipe(
        fixture.directory.path().join("live-control.sock"),
    ));
    opt.microvm.microvm_control_auth_stdin = true;
    opt
}

#[cfg(target_os = "linux")]
async fn assert_live_listener_capture(
    fixture: &RecaptureFixture,
    opt: &crate::Options,
    microvm: &mut MicrovmController,
) {
    let expected = fixture.console_resources(opt);
    let expected = vec![
        expected.console_attachment.unwrap(),
        expected.control_console_attachment.unwrap(),
    ];
    let saved = &fixture
        .manifest
        .machine_contract
        .as_ref()
        .unwrap()
        .attachments;
    for attachment in &expected {
        assert_ne!(
            attachment.identity,
            saved
                .iter()
                .find(|saved| saved.stable_id == attachment.stable_id)
                .unwrap()
                .identity
        );
    }
    let (action, _) = capture(
        microvm,
        fixture.manifest.memory_size_bytes,
        next_capture(fixture),
        CaptureFault::None,
    )
    .await;
    assert!(matches!(
        action,
        GuestSnapshotAction::Terminate { exit_code: 0 }
    ));
    let opened = OpenedSnapshot::open(microvm.snapshot_destination.as_ref().unwrap()).unwrap();
    assert_eq!(
        opened
            .manifest()
            .machine_contract
            .as_ref()
            .unwrap()
            .attachments,
        expected
    );
    assert_no_capture_temporaries(fixture);
}

#[cfg(target_os = "linux")]
#[test]
fn recapture_keeps_rebound_boot_and_control_listener_identities() {
    with_control_capability(
        "recapture_keeps_rebound_boot_and_control_listener_identities",
        || {
            block_on(async {
                let fixture = RecaptureFixture::with_console_listeners(None, false);
                let opt = live_console_options(&fixture);
                let mut microvm =
                    restored_controller_with_options(&fixture, live_console_options(&fixture));
                assert_live_listener_capture(&fixture, &opt, &mut microvm).await;
            });
        },
    );
}

#[cfg(target_os = "linux")]
#[test]
fn recapture_control_listener_namespace_is_checked_before_claim() {
    use std::os::unix::fs::PermissionsExt;

    with_control_capability(
        "recapture_control_listener_namespace_is_checked_before_claim",
        || {
            block_on(async {
                let fixture = RecaptureFixture::with_console_listeners(
                    Some(SnapshotTierCli::InstanceCheckpoint),
                    true,
                );
                let elsewhere = tempfile::tempdir().unwrap();
                fs_err::set_permissions(elsewhere.path(), std::fs::Permissions::from_mode(0o700))
                    .unwrap();
                let mut opt = live_console_options(&fixture);
                opt.microvm.microvm_control_console =
                    Some(SerialConfigCli::Pipe(elsewhere.path().join("control.sock")));
                let opened = fixture.opened();
                let restore = crate::microvm::prepare_restore(&mut opt, Some(&opened)).unwrap();
                let error = crate::microvm::MicrovmConfigBuilder::new(&opt, &restore)
                    .err()
                    .expect("control listener outside both snapshot parents must be refused");
                assert!(
                    error
                        .to_string()
                        .contains("console socket must be inside the snapshot parent namespace")
                );
                assert!(!fixture.source.join("resume.claim").exists());
                assert!(!opt.microvm.snapshot_destination.as_ref().unwrap().exists());

                opt.microvm.microvm_control_console = live_console_options(&fixture)
                    .microvm
                    .microvm_control_console;
                let mut microvm = restored_controller_from_restore(&fixture, &opt, restore);
                opened.claim_for_restore().unwrap();
                assert!(fixture.source.join("resume.claim").is_file());
                assert_live_listener_capture(&fixture, &opt, &mut microvm).await;
            });
        },
    );
}

#[test]
fn successor_publish_open_preserves_capacity_geometry_and_fresh_time_records() {
    block_on(async {
        for (tier, ram_upper, capacity) in [
            (None, false, None),
            (Some(SnapshotTierCli::WorkloadStart), true, None),
            (
                Some(SnapshotTierCli::InstanceCheckpoint),
                true,
                Some(256 << 20),
            ),
            (Some(SnapshotTierCli::WorkloadStart), false, Some(256 << 20)),
            (Some(SnapshotTierCli::InstanceCheckpoint), false, None),
        ] {
            let fixture = RecaptureFixture::new(tier, ram_upper, capacity);
            let mut microvm = restored_controller(&fixture);
            let destination = microvm.snapshot_destination.clone().unwrap();
            let response = next_capture(&fixture);
            let next_time = response.time.time.clone();
            let next_cpu = response.time.cpu_profile.clone();
            let memory = fixture.manifest.memory_size_bytes;
            let (action, operations) =
                capture(&mut microvm, memory, response, CaptureFault::None).await;
            assert!(matches!(
                action,
                GuestSnapshotAction::Terminate { exit_code: 0 }
            ));
            assert_eq!(operations.first(), Some(&Operation::Quiesce));
            assert!(
                operations[1..]
                    .iter()
                    .all(|op| *op == Operation::ReadMemory)
            );
            let opened = OpenedSnapshot::open(&destination).unwrap();
            let manifest = opened.manifest();
            assert_eq!(manifest.memory_size_bytes, memory);
            assert_eq!(manifest.vp_count, fixture.manifest.vp_count);
            assert_eq!(manifest.snapshot_tier, fixture.manifest.snapshot_tier);
            assert_eq!(manifest.restore_policy, fixture.manifest.restore_policy);
            assert!(manifest.snapshot_id.is_zero());
            let saved = fixture.manifest.machine_contract.as_ref().unwrap();
            let contract = manifest.machine_contract.as_ref().unwrap();
            assert_eq!(
                contract.effective_command_line,
                saved.effective_command_line
            );
            assert_eq!(contract.memory_ranges, saved.memory_ranges);
            assert_eq!(
                contract.memory_expansion_version,
                saved.memory_expansion_version
            );
            assert_eq!(contract.memory_capacity_bytes, capacity.unwrap_or(0));
            assert_eq!(
                contract.memory_expansion_ranges,
                saved.memory_expansion_ranges
            );
            assert_eq!(contract.time.as_ref(), Some(&next_time));
            assert_ne!(contract.time, saved.time);
            assert_eq!(contract.cpu_profile.as_ref(), Some(&next_cpu));
            assert_eq!(contract.devices, saved.devices);
            assert_eq!(contract.state_unit_names, saved.state_unit_names);
            let state: openvmm_defs::worker::SavedState =
                mesh::payload::decode(opened.state_bytes()).unwrap();
            assert_eq!(state.inventory, contract.state_unit_names);
            for (block, parent) in contract
                .microvm_sandbox_blocks
                .iter()
                .zip(&saved.microvm_sandbox_blocks)
            {
                assert_eq!(
                    (
                        block.length,
                        block.logical_block_size,
                        block.physical_block_size
                    ),
                    (
                        parent.length,
                        parent.logical_block_size,
                        parent.physical_block_size
                    )
                );
                assert_eq!(
                    block.identity,
                    if ram_upper {
                        vec![0x11; 16]
                    } else {
                        vec![0x22; 16]
                    }
                );
                if block.role == "scratch" {
                    assert_eq!(block.restore_mode, "private-copy");
                    assert_eq!(
                        read_bytes(&destination.join("scratch.img"), 0, block.length as usize),
                        vec![PRIVATE_SCRATCH_BYTE; block.length as usize]
                    );
                    assert_eq!(
                        read_bytes(
                            &fixture.source.join("scratch.img"),
                            0,
                            block.length as usize
                        ),
                        vec![0; block.length as usize]
                    );
                }
            }
            assert_eq!(
                read_bytes(&destination.join("memory.bin"), 0x30000, 4),
                STATUS_WORD
            );
            assert_eq!(
                read_bytes(&destination.join("memory.bin"), memory - 1, 1),
                [LAST_BYTE]
            );
            assert_eq!(
                read_bytes(&fixture.source.join("memory.bin"), 0x30000, 4),
                [0; 4]
            );
            #[cfg(target_os = "linux")]
            {
                use std::os::unix::fs::MetadataExt;
                let parent = fs_err::metadata(fixture.source.join("memory.bin")).unwrap();
                let child = fs_err::metadata(destination.join("memory.bin")).unwrap();
                assert_ne!((parent.dev(), parent.ino()), (child.dev(), child.ino()));
            }
            if ram_upper || tier.is_none() {
                assert!(!destination.join("scratch.img").exists());
            }
            assert_no_capture_temporaries(&fixture);
            drop(opened);
            fs_err::remove_dir_all(&fixture.source).unwrap();
            OpenedSnapshot::open(&destination).unwrap();
        }
    });
}

#[test]
fn successor_uses_private_scratch_not_parent_image() {
    block_on(async {
        let fixture = RecaptureFixture::new(Some(SnapshotTierCli::WorkloadStart), false, None);
        let mut microvm = restored_controller(&fixture);
        #[cfg(target_os = "linux")]
        let scratch = microvm
            .resources
            .sandbox_block_sources
            .iter()
            .find(|source| source.role == MicrovmSandboxBlockRole::Scratch)
            .unwrap();
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::fs::MetadataExt;
            let private = scratch.file.as_ref().unwrap().metadata().unwrap();
            let parent = fs_err::metadata(fixture.source.join("scratch.img")).unwrap();
            assert_ne!((private.dev(), private.ino()), (parent.dev(), parent.ino()));
        }
        let destination = microvm.snapshot_destination.clone().unwrap();
        let (action, _) = capture(
            &mut microvm,
            fixture.manifest.memory_size_bytes,
            next_capture(&fixture),
            CaptureFault::None,
        )
        .await;
        assert!(matches!(
            action,
            GuestSnapshotAction::Terminate { exit_code: 0 }
        ));
        assert_eq!(
            read_bytes(&destination.join("scratch.img"), 0, 4096),
            vec![PRIVATE_SCRATCH_BYTE; 4096]
        );
        assert_eq!(
            read_bytes(&fixture.source.join("scratch.img"), 0, 4096),
            vec![0; 4096]
        );
        assert_no_capture_temporaries(&fixture);
    });
}

#[test]
fn restored_capture_read_failures_roll_back_without_artifacts() {
    block_on(async {
        for fault in [CaptureFault::Read, CaptureFault::ShortReply] {
            let fixture = RecaptureFixture::new(Some(SnapshotTierCli::WorkloadStart), true, None);
            let mut microvm = restored_controller(&fixture);
            let destination = microvm.snapshot_destination.clone().unwrap();
            let (action, operations) = capture(
                &mut microvm,
                fixture.manifest.memory_size_bytes,
                next_capture(&fixture),
                fault,
            )
            .await;
            assert!(matches!(action, GuestSnapshotAction::Continue));
            assert_eq!(
                operations,
                [
                    Operation::Quiesce,
                    Operation::ReadMemory,
                    Operation::ReadMemory,
                    Operation::Rollback
                ]
            );
            assert!(!destination.exists());
            assert_no_capture_temporaries(&fixture);
            assert_eq!(
                fs_err::read_dir(fixture.directory.path()).unwrap().count(),
                1
            );
        }
    });
}

#[cfg(unix)]
#[test]
fn restored_capture_rechecks_destination_before_publication() {
    block_on(async {
        let fixture = RecaptureFixture::new(None, false, None);
        let capture_root = fixture.directory.path().join("capture-root");
        let parent = capture_root.join("parent");
        fs_err::create_dir_all(&parent).unwrap();
        let destination = parent.join("B");
        let mut microvm = restored_controller_at(&fixture, &destination);
        let (action, operations) = capture(
            &mut microvm,
            fixture.manifest.memory_size_bytes,
            next_capture(&fixture),
            CaptureFault::ParentMovesIntoSource,
        )
        .await;
        // The immediate parent remains a directory, so publication's ordinary
        // parent/absence checks cannot detect this source-directory alias.
        assert!(fs_err::symlink_metadata(&parent).unwrap().is_dir());
        assert!(
            fs_err::canonicalize(&parent)
                .unwrap()
                .starts_with(&fixture.source)
        );
        assert!(matches!(action, GuestSnapshotAction::Continue));
        assert_eq!(operations.last(), Some(&Operation::Rollback));
        assert!(!destination.exists());
        assert_eq!(fs_err::read_dir(&parent).unwrap().count(), 0);
        fs_err::remove_file(&capture_root).unwrap();
        fs_err::rename(fixture.source.join("capture-root"), &capture_root).unwrap();
        OpenedSnapshot::open(&fixture.source).unwrap();
        assert_no_capture_temporaries(&fixture);
    });
}

#[test]
fn rejected_quiesce_never_exports_restored_memory() {
    block_on(async {
        let fixture = RecaptureFixture::new(None, false, None);
        let mut microvm = restored_controller(&fixture);
        let (action, operations) = capture(
            &mut microvm,
            fixture.manifest.memory_size_bytes,
            next_capture(&fixture),
            CaptureFault::RejectQuiesce,
        )
        .await;
        assert!(matches!(action, GuestSnapshotAction::Continue));
        assert_eq!(operations, [Operation::Quiesce, Operation::Release]);
        assert_no_capture_temporaries(&fixture);
    });
}

#[test]
fn losing_the_destination_parent_after_launch_rolls_back_after_quiesce() {
    block_on(async {
        let fixture = RecaptureFixture::new(None, false, None);
        let mut microvm = restored_controller(&fixture);
        let parent = fixture.directory.path().join("capture-parent");
        fs_err::create_dir(&parent).unwrap();
        let destination = parent.join("B");
        microvm.snapshot_destination = Some(destination.clone());
        fs_err::remove_dir(&parent).unwrap();
        let (action, operations) = capture(
            &mut microvm,
            fixture.manifest.memory_size_bytes,
            next_capture(&fixture),
            CaptureFault::None,
        )
        .await;
        assert!(matches!(action, GuestSnapshotAction::Continue));
        assert_eq!(operations, [Operation::Quiesce, Operation::Rollback]);
        assert!(!destination.exists());
        assert!(!parent.exists());
        assert_no_capture_temporaries(&fixture);
    });
}

#[cfg(unix)]
#[test]
fn shared_ram_and_scratch_writeback_failures_terminate_without_rollback() {
    block_on(async {
        for (artifact, nested) in [("RAM", false), ("RAM", true), ("scratch", true)] {
            let (socket, _peer) = std::os::unix::net::UnixStream::pair().unwrap();
            let fd: std::os::fd::OwnedFd = socket.into();
            let error = openvmm_helpers::snapshot::publish::sync_snapshot_artifact(
                &std::fs::File::from(fd),
                artifact,
            )
            .unwrap_err();
            let (vm_rpc, mut requests) = mesh::channel();
            let mut microvm = MicrovmController::default();
            let error = if nested {
                anyhow::Error::new(SnapshotWriteError::Writeback(error))
            } else {
                anyhow::Error::new(error)
            };
            let (action, rollbacks) = futures::join!(
                async {
                    let action = SnapshotBoundaryController {
                        microvm: &mut microvm,
                        vm_rpc: &vm_rpc,
                        memory_backing_file: None,
                        memory: 4096,
                        processors: 1,
                    }
                    .finish_guest_snapshot_capture(Path::new("B"), Err(error))
                    .await;
                    drop(vm_rpc);
                    action
                },
                async {
                    let mut count = 0;
                    while let Some(request) = requests.next().await {
                        let VmRpc::ResumeAfterFailedSnapshot(rpc) = request else {
                            panic!("unexpected writeback recovery RPC");
                        };
                        count += 1;
                        rpc.complete(Err(mesh::error::RemoteError::new(anyhow::anyhow!(
                            "unexpected rollback"
                        ))));
                    }
                    count
                }
            );
            let GuestSnapshotAction::Failed { error } = action else {
                panic!("writeback failure must terminate, not resume");
            };
            assert!(error.contains(artifact) && error.contains("cannot be retried safely"));
            assert_eq!(rollbacks, 0, "writeback must not request rollback");
        }
    });
}

#[test]
fn overlay_rpc_errors_are_terminal_even_after_remote_error_type_erasure() {
    block_on(async {
        let observer = tempfile::tempfile().unwrap();
        observer.set_len(4096).unwrap();
        let (send, mut receive) = mesh::channel();
        let (action, rollbacks) = futures::join!(
            async {
                let error = memory::overlay_worker_memory(&send, &observer, 4096, None)
                    .await
                    .err()
                    .unwrap();
                let mut microvm = MicrovmController::default();
                let action = SnapshotBoundaryController {
                    microvm: &mut microvm,
                    vm_rpc: &send,
                    memory_backing_file: None,
                    memory: 4096,
                    processors: 1,
                }
                .finish_guest_snapshot_capture(Path::new("B"), Err(error))
                .await;
                drop(send);
                action
            },
            async {
                let mut rollbacks = 0;
                while let Some(request) = receive.next().await {
                    match request {
                        VmRpc::OverlayMemoryInPlace(rpc) => {
                            rpc.fail(anyhow::anyhow!("partial overlay failed"))
                        }
                        VmRpc::ResumeAfterFailedSnapshot(rpc) => {
                            rollbacks += 1;
                            rpc.complete(Ok(()));
                        }
                        _ => panic!("unexpected overlay RPC"),
                    }
                }
                rollbacks
            }
        );
        assert!(matches!(action, GuestSnapshotAction::Failed { .. }));
        assert_eq!(rollbacks, 0);
    });
}

#[test]
fn publication_errors_keep_termination_classification() {
    block_on(async {
        for (error, safe) in [
            (
                SnapshotWriteError::BeforeCommit(anyhow::anyhow!("safe publication failure")),
                true,
            ),
            (
                SnapshotWriteError::CleanupUncertain {
                    path: "staging".into(),
                    error: anyhow::anyhow!("publication failure"),
                    cleanup_error: anyhow::anyhow!("uncertain staging cleanup"),
                },
                false,
            ),
            (
                SnapshotWriteError::Committed {
                    path: "B".into(),
                    error: anyhow::anyhow!("parent sync failed"),
                },
                false,
            ),
        ] {
            let (vm_rpc, mut requests) = mesh::channel();
            let mut microvm = MicrovmController::default();
            let (action, operations) = futures::join!(
                async {
                    let result = {
                        let mut controller = SnapshotBoundaryController {
                            microvm: &mut microvm,
                            vm_rpc: &vm_rpc,
                            memory_backing_file: None,
                            memory: 4096,
                            processors: 1,
                        };
                        controller.finish_guest_snapshot_capture(Path::new("B"),
                            Err(anyhow::Error::new(error).context("capture publication failed"))).await
                    };
                    drop(vm_rpc);
                    result
                },
                async {
                    let mut operations = Vec::new();
                    while let Some(request) = requests.next().await {
                        let VmRpc::ResumeAfterFailedSnapshot(rpc) = request else {
                            panic!("unexpected capture RPC");
                        };
                        operations.push(Operation::Rollback);
                        rpc.complete(Ok(()));
                    }

                    operations
                },
            );
            if safe {
                assert!(matches!(action, GuestSnapshotAction::Continue));
                assert_eq!(operations, [Operation::Rollback]);
            } else {
                assert!(matches!(
                    action,
                    GuestSnapshotAction::Terminate { exit_code: 1 }
                ));
                assert!(operations.is_empty());
            }
        }
    });
}
