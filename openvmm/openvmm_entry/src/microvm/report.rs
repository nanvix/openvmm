// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Bounded local outcome reporting for direct microVM runs.

use super::completion::CaptureNotifications;
#[cfg(target_os = "linux")]
use super::completion::{CaptureCompletion, FileIdentity, ProducerReference, UpperIdentity};
use crate::cli_args::Options;
use crate::cli_args::microvm::MachineProfileCli;
use crate::cli_args::microvm::MicrovmLifecycleCli;
use crate::cli_args::microvm::MicrovmNetworkActionCli;
use crate::meshworker::VmmMesh;
use anyhow::Context as _;
use pal_async::DefaultDriver;
use serde::Serialize;
use std::io::Write as _;
use std::path::Path;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Serialize)]
struct MicrovmOutcomeReport {
    schema_version: u32,
    instance_id: String,
    backend: String,
    outcome: Outcome,
    network_policy: NetworkPolicyOutcome,
    teardown: TeardownOutcome,
    #[cfg(target_os = "linux")]
    #[serde(skip_serializing_if = "Option::is_none")]
    retirement: Option<&'static str>,
    #[cfg(target_os = "linux")]
    #[serde(skip_serializing_if = "Option::is_none")]
    producer: Option<ProducerReference>,
    #[cfg(target_os = "linux")]
    #[serde(skip_serializing_if = "Option::is_none")]
    a_raw_mono_ns: Option<u64>,
    #[cfg(target_os = "linux")]
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_directory: Option<FileIdentity>,
    #[cfg(target_os = "linux")]
    #[serde(skip_serializing_if = "Option::is_none")]
    uppers: Option<std::collections::BTreeMap<&'static str, UpperIdentity>>,
}

#[derive(Serialize)]
struct Outcome {
    operation: &'static str,
    category: &'static str,
    status_code: i32,
}

#[derive(Serialize)]
struct NetworkPolicyOutcome {
    status: &'static str,
    status_code: u32,
    mode: &'static str,
    allow_rule_count: usize,
    deny_rule_count: usize,
    host_loopback: &'static str,
}

#[derive(Serialize, Default)]
struct TeardownOutcome {
    guest_workload_stopped: Option<bool>,
    vm_stopped: Option<bool>,
    openvmm_process_terminated: Option<bool>,
    virtiofs_released: Option<bool>,
    network_released: Option<bool>,
    temporary_storage_removed: Option<bool>,
    control_channels_closed: Option<bool>,
}

pub(crate) struct MicrovmReportPlan {
    path: PathBuf,
    instance_id: String,
    backend: String,
    operation: &'static str,
    policy_requested: bool,
    policy_mode: &'static str,
    allow_rule_count: usize,
    deny_rule_count: usize,
    host_loopback: &'static str,
    pending_written: AtomicBool,
}

impl MicrovmReportPlan {
    pub(crate) fn from_options(opt: &Options) -> anyhow::Result<Option<Self>> {
        let Some(path) = &opt.microvm.microvm_report else {
            return Ok(None);
        };
        anyhow::ensure!(
            opt.machine == MachineProfileCli::Microvm,
            "--microvm-report requires a microVM machine"
        );
        let path = if path.is_absolute() {
            path.clone()
        } else {
            std::env::current_dir()
                .context("failed to resolve the microVM report path")?
                .join(path)
        };
        validate_destination(&path)?;

        let mut instance = [0u8; 16];
        getrandom::fill(&mut instance).context("failed to generate a report instance ID")?;
        let instance_id = instance
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect::<String>();
        let backend = opt
            .hypervisor
            .as_deref()
            .and_then(|value| value.split(':').next())
            .unwrap_or("auto");
        anyhow::ensure!(
            matches!(backend, "auto" | "kvm" | "mshv" | "whp"),
            "microVM report backend category is unsupported"
        );
        let operation = if opt.microvm.snapshot_destination.is_some() {
            "capture"
        } else if opt.restore_snapshot.is_some() {
            "restore"
        } else if opt.microvm.microvm_lifecycle == Some(MicrovmLifecycleCli::Managed) {
            "managed"
        } else {
            "run"
        };
        let policy_requested = !opt.net.is_empty()
            || opt.microvm.network_profile.is_some()
            || opt.microvm.network_egress.is_some()
            || opt.microvm.network_ingress.is_some()
            || !opt.microvm.network_egress_allow.is_empty()
            || !opt.microvm.network_egress_deny.is_empty()
            || !opt.microvm.allow_host.is_empty()
            || !opt.microvm.block_host.is_empty()
            || !opt.microvm.allow_endpoint.is_empty()
            || opt.microvm.host_loopback.is_some()
            || opt.microvm.network_proxy.is_some()
            || !opt.microvm.host_loopback_forward.is_empty();
        let policy_mode = if !opt.microvm.network_egress_allow.is_empty()
            || !opt.microvm.network_egress_deny.is_empty()
        {
            "rules"
        } else if !opt.microvm.allow_host.is_empty() {
            "allow-list"
        } else if !opt.microvm.block_host.is_empty() {
            "block-list"
        } else if !opt.microvm.allow_endpoint.is_empty() {
            "endpoint"
        } else if opt.microvm.network_egress == Some(MicrovmNetworkActionCli::Deny) {
            "deny-all"
        } else if policy_requested {
            "allow-all"
        } else {
            "none"
        };
        let allow_rule_count = opt.microvm.network_egress_allow.len()
            + opt.microvm.allow_host.len()
            + opt.microvm.allow_endpoint.len();
        let deny_rule_count = opt.microvm.network_egress_deny.len() + opt.microvm.block_host.len();
        let host_loopback = if policy_requested {
            match opt
                .microvm
                .host_loopback
                .unwrap_or(MicrovmNetworkActionCli::Allow)
            {
                MicrovmNetworkActionCli::Allow => "allow",
                MicrovmNetworkActionCli::Deny => "deny",
            }
        } else {
            "none"
        };
        Ok(Some(Self {
            path,
            instance_id,
            backend: backend.to_owned(),
            operation,
            policy_requested,
            policy_mode,
            allow_rule_count,
            deny_rule_count,
            host_loopback,
            pending_written: AtomicBool::new(false),
        }))
    }

    pub(crate) fn write(&self, result: &anyhow::Result<i32>) -> anyhow::Result<()> {
        if self.pending_written.load(Ordering::Acquire) {
            return Ok(());
        }
        let teardown_failure = result
            .as_ref()
            .err()
            .and_then(|error| error.downcast_ref::<crate::vm_controller::MicrovmTeardownError>());
        let (category, status_code) = match (result, teardown_failure) {
            (_, Some(_)) => ("teardown-failure", 1),
            (Ok(0), None) => ("success", 0),
            (Ok(code), None) => ("guest-exit", *code),
            (Err(_), None) => ("vmm-failure", 1),
        };
        let policy_status = if !self.policy_requested {
            ("not-requested", 0)
        } else if result.is_ok() || teardown_failure.is_some() {
            ("applied", 0)
        } else {
            ("failed", 1)
        };
        let teardown = teardown_failure.map(|error| error.0).unwrap_or(
            crate::vm_controller::MicrovmTeardownStatus {
                vm_worker_stopped: true,
                auxiliary_workers_stopped: true,
            },
        );
        let report = MicrovmOutcomeReport {
            schema_version: 1,
            instance_id: self.instance_id.clone(),
            backend: self.backend.clone(),
            outcome: Outcome {
                operation: self.operation,
                category,
                status_code,
            },
            network_policy: NetworkPolicyOutcome {
                status: policy_status.0,
                status_code: policy_status.1,
                mode: self.policy_mode,
                allow_rule_count: self.allow_rule_count,
                deny_rule_count: self.deny_rule_count,
                host_loopback: self.host_loopback,
            },
            teardown: TeardownOutcome {
                guest_workload_stopped: Some(teardown.vm_worker_stopped),
                vm_stopped: Some(teardown.vm_worker_stopped),
                openvmm_process_terminated: Some(true),
                virtiofs_released: Some(teardown.vm_worker_stopped),
                network_released: Some(teardown.vm_worker_stopped),
                temporary_storage_removed: Some(true),
                control_channels_closed: Some(
                    teardown.vm_worker_stopped && teardown.auxiliary_workers_stopped,
                ),
            },
            #[cfg(target_os = "linux")]
            retirement: None,
            #[cfg(target_os = "linux")]
            producer: None,
            #[cfg(target_os = "linux")]
            a_raw_mono_ns: None,
            #[cfg(target_os = "linux")]
            raw_directory: None,
            #[cfg(target_os = "linux")]
            uppers: None,
        };
        // `tempfile` publishes the report with Win32 functions that take a path
        // beyond the legacy MAX_PATH limits only in its extended-length form.
        #[cfg(windows)]
        let path = pal::windows::fs::extended_length_path(&self.path)
            .context("failed to resolve the microVM report path")?;
        #[cfg(not(windows))]
        let path = self.path.clone();
        let parent = path.parent().unwrap_or(Path::new("."));
        let mut temporary = tempfile::NamedTempFile::new_in(parent)
            .context("failed to create the microVM report staging file")?;
        serde_json::to_writer_pretty(temporary.as_file_mut(), &report)
            .context("failed to encode the microVM report")?;
        temporary
            .as_file_mut()
            .write_all(b"\n")
            .context("failed to terminate the microVM report")?;
        temporary
            .as_file_mut()
            .sync_all()
            .context("failed to flush the microVM report")?;
        temporary
            .persist_noclobber(&path)
            .map_err(|error| error.error)
            .context("failed to publish the microVM report")?;
        Ok(())
    }

    #[cfg(target_os = "linux")]
    pub(crate) fn write_pending(&self, completion: &CaptureCompletion) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.pending_written.load(Ordering::Acquire),
            "sealed report was already published"
        );
        anyhow::ensure!(
            self.operation == "capture",
            "sealed report requires a capture operation"
        );
        let report = MicrovmOutcomeReport {
            schema_version: 1,
            instance_id: self.instance_id.clone(),
            backend: self.backend.clone(),
            outcome: Outcome {
                operation: "capture",
                category: "success",
                status_code: 0,
            },
            network_policy: NetworkPolicyOutcome {
                status: if self.policy_requested {
                    "applied"
                } else {
                    "not-requested"
                },
                status_code: 0,
                mode: self.policy_mode,
                allow_rule_count: self.allow_rule_count,
                deny_rule_count: self.deny_rule_count,
                host_loopback: self.host_loopback,
            },
            teardown: TeardownOutcome::default(),
            retirement: Some("pending"),
            producer: Some(completion.producer.clone()),
            a_raw_mono_ns: Some(completion.a_raw_mono_ns),
            raw_directory: Some(completion.raw_directory.clone()),
            uppers: Some(completion.uppers.clone()),
        };
        let mut bytes = serde_json::to_vec_pretty(&report)?;
        bytes.push(b'\n');
        anyhow::ensure!(bytes.len() <= 4096, "sealed report exceeds its bound");
        publish_pending_report(&self.path, &bytes)?;
        self.pending_written.store(true, Ordering::Release);
        Ok(())
    }
}

#[cfg(target_os = "linux")]
fn publish_pending_report(path: &Path, bytes: &[u8]) -> anyhow::Result<()> {
    let parent = path.parent().context("sealed report has no parent")?;
    let directory = std::fs::File::open(parent)?;
    let mut temporary = tempfile::NamedTempFile::new_in(parent)?;
    temporary.write_all(bytes)?;
    let (file, temporary) = temporary.into_parts();
    let temporary = temporary
        .keep()
        .context("failed to disarm report staging cleanup")?;
    let result = pal::unix::fs::rename_no_replace_at(
        &directory,
        Path::new(
            temporary
                .file_name()
                .context("report staging name is missing")?,
        ),
        &directory,
        Path::new(
            path.file_name()
                .context("report destination name is missing")?,
        ),
    );
    if let Err(error) = result {
        let _ = std::fs::remove_file(&temporary);
        return Err(error).context("failed to publish sealed report without replacement");
    }
    // The rename is the last namespace operation. This same-boot report needs
    // no fsync, and the remaining plain descriptors only close.
    drop(file);
    Ok(())
}

fn validate_destination(path: &Path) -> anyhow::Result<()> {
    anyhow::ensure!(!path.as_os_str().is_empty(), "microVM report path is empty");
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let metadata = fs_err::symlink_metadata(parent).with_context(|| {
        format!(
            "failed to inspect the microVM report parent {}",
            parent.display()
        )
    })?;
    anyhow::ensure!(
        metadata.is_dir() && !metadata.file_type().is_symlink(),
        "microVM report parent is not a plain directory"
    );
    anyhow::ensure!(
        fs_err::symlink_metadata(path)
            .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound),
        "microVM report destination already exists or cannot be inspected"
    );
    Ok(())
}

/// Rejects microVM options that must fail before any host resource is opened,
/// writing the bounded outcome report for the failure.
pub(crate) fn validate_early_options(opt: &Options) -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    anyhow::ensure!(
        opt.microvm.snapshot_completion_fd.is_none()
            || (opt.ttrpc.is_none() && opt.grpc.is_none() && opt.rpc.is_none()),
        "--snapshot-completion-fd is unavailable in RPC server mode"
    );
    if let Err(error) = opt.validate_microvm_host_loopback() {
        let result = Err(error);
        if let Some(report) = MicrovmReportPlan::from_options(opt)? {
            report.write(&result)?;
        }
        return result.map(|_: i32| ());
    }
    Ok(())
}

/// Runs the VM control process and, when requested, writes the bounded microVM
/// outcome report after the run completes.
pub(crate) async fn run_control(
    driver: &DefaultDriver,
    opt: Options,
    pidfile: Option<crate::pidfile::PidfileRetention>,
) -> anyhow::Result<i32> {
    let report = MicrovmReportPlan::from_options(&opt)?;
    let mut notifications = match CaptureNotifications::from_options(&opt) {
        Ok(notifications) => notifications,
        Err(error) => {
            let result = Err(error);
            if let Some(report) = report {
                report.write(&result)?;
            }
            return result;
        }
    };
    notifications.pidfile = pidfile;
    let Some(report) = report else {
        return crate::run_control(driver, opt, notifications).await;
    };
    let report = Arc::new(report);
    notifications.report = Some(Arc::clone(&report));
    let mut mesh = match VmmMesh::new(&driver, opt.single_process) {
        Ok(mesh) => Some(mesh),
        Err(error) => {
            let result = Err(error);
            report.write(&result)?;
            return result;
        }
    };
    let result = crate::run_control_inner(driver, &mut mesh, opt, notifications).await;
    // If setup failed before the mesh was handed to the controller, shut it
    // down so the child host process exits cleanly without noisy logs.
    if let Some(mesh) = mesh {
        mesh.shutdown().await;
    }
    let report_result = report.write(&result);
    match (result, report_result) {
        (Ok(code), Ok(())) => Ok(code),
        (Ok(_), Err(error)) => Err(error),
        (Err(error), Ok(())) => Err(error),
        (Err(error), Err(report_error)) => Err(error.context(format!(
            "microVM run failed and its bounded report could not be written: {report_error:#}"
        ))),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vm_controller::MicrovmTeardownError;
    use crate::vm_controller::MicrovmTeardownStatus;
    use clap::Parser;
    use serde_json::Value;
    use test_with_tracing::test;

    fn test_plan(path: PathBuf) -> MicrovmReportPlan {
        MicrovmReportPlan {
            path,
            instance_id: "0123456789abcdef0123456789abcdef".to_owned(),
            backend: "whp".to_owned(),
            operation: "run",
            policy_requested: true,
            policy_mode: "rules",
            allow_rule_count: 2,
            deny_rule_count: 1,
            host_loopback: "deny",
            pending_written: AtomicBool::new(false),
        }
    }

    fn read_report(path: &Path) -> Value {
        serde_json::from_str(&fs_err::read_to_string(path).expect("the report should be readable"))
            .expect("the report should be valid JSON")
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pending_capture_preserves_all_sections_and_is_not_rewritten_after_teardown_failure() {
        let directory = tempfile::tempdir().unwrap();
        let capture = directory.path().join("capture");
        std::fs::create_dir(&capture).unwrap();
        std::fs::write(capture.join("memory.bin"), vec![0x51; 4096]).unwrap();
        let info = CaptureCompletion::from_published(&capture).unwrap();
        let path = directory.path().join("outcome.json");
        let mut plan = test_plan(path.clone());
        plan.operation = "capture";
        plan.backend = "kvm".to_owned();
        plan.write_pending(&info).unwrap();
        let before = std::fs::read(&path).unwrap();
        let report = read_report(&path);
        assert_eq!(report.as_object().unwrap().len(), 11);
        assert_eq!(
            report["outcome"],
            serde_json::json!({"operation":"capture","category":"success","status_code":0})
        );
        assert_eq!(report["retirement"], "pending");
        assert_eq!(report["teardown"].as_object().unwrap().len(), 7);
        assert!(
            report["teardown"]
                .as_object()
                .unwrap()
                .values()
                .all(Value::is_null)
        );
        assert_eq!(report["network_policy"].as_object().unwrap().len(), 6);
        assert_eq!(report["producer"]["pid"], std::process::id());
        let result = Err(anyhow::Error::new(MicrovmTeardownError(
            MicrovmTeardownStatus {
                vm_worker_stopped: false,
                auxiliary_workers_stopped: false,
            },
        )));
        plan.write(&result).unwrap();
        assert_eq!(std::fs::read(&path).unwrap(), before);
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn pending_report_rename_never_replaces_an_existing_report_or_leaves_a_staging_name() {
        let directory = tempfile::tempdir().unwrap();
        let capture = directory.path().join("capture");
        std::fs::create_dir(&capture).unwrap();
        std::fs::write(capture.join("memory.bin"), vec![0x51; 4096]).unwrap();
        let info = CaptureCompletion::from_published(&capture).unwrap();
        let path = directory.path().join("outcome.json");
        let mut plan = test_plan(path.clone());
        plan.operation = "capture";
        std::fs::write(&path, b"previous report").unwrap();
        assert!(plan.write_pending(&info).is_err());
        assert!(!plan.pending_written.load(Ordering::Acquire));
        assert_eq!(std::fs::read(&path).unwrap(), b"previous report");
        assert_eq!(std::fs::read_dir(directory.path()).unwrap().count(), 2);
    }

    #[test]
    fn report_has_an_exact_bounded_schema() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("outcome.json");
        test_plan(path.clone()).write(&Ok(23)).unwrap();

        let report = read_report(&path);
        assert_eq!(report["schema_version"], 1);
        assert_eq!(report["instance_id"], "0123456789abcdef0123456789abcdef");
        assert_eq!(report["backend"], "whp");
        assert_eq!(
            report["outcome"],
            serde_json::json!({
                "operation": "run",
                "category": "guest-exit",
                "status_code": 23,
            })
        );
        assert_eq!(
            report["network_policy"],
            serde_json::json!({
                "status": "applied",
                "status_code": 0,
                "mode": "rules",
                "allow_rule_count": 2,
                "deny_rule_count": 1,
                "host_loopback": "deny",
            })
        );
        assert_eq!(
            report["teardown"],
            serde_json::json!({
                "guest_workload_stopped": true,
                "vm_stopped": true,
                "openvmm_process_terminated": true,
                "virtiofs_released": true,
                "network_released": true,
                "temporary_storage_removed": true,
                "control_channels_closed": true,
            })
        );
        assert_eq!(report.as_object().unwrap().len(), 6);

        let encoded = serde_json::to_string(&report).unwrap();
        for forbidden in [
            "command",
            "environment",
            "path",
            "destination",
            "proxy",
            "output",
            "credential",
            "error",
        ] {
            assert!(
                !encoded.contains(forbidden),
                "report exposed forbidden field category {forbidden:?}"
            );
        }
    }

    #[test]
    fn recapture_reports_the_capture_operation() {
        let directory = tempfile::tempdir().unwrap();
        let mut opt = Options::try_parse_from(["openvmm", "--machine", "microvm"]).unwrap();
        opt.restore_snapshot = Some(directory.path().join("A"));
        opt.microvm.snapshot_destination = Some(directory.path().join("B"));
        for (result, category) in [
            (Ok(0), "success"),
            (Err(anyhow::anyhow!("capture failed")), "vmm-failure"),
        ] {
            let path = directory.path().join(format!("{category}.json"));
            opt.microvm.microvm_report = Some(path.clone());
            MicrovmReportPlan::from_options(&opt)
                .unwrap()
                .unwrap()
                .write(&result)
                .unwrap();
            let report = read_report(&path);
            assert_eq!(report["outcome"]["operation"], "capture");
            assert_eq!(report["outcome"]["category"], category);
        }
    }

    #[test]
    fn teardown_failures_are_structured() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("outcome.json");
        let result = Err(anyhow::Error::new(MicrovmTeardownError(
            MicrovmTeardownStatus {
                vm_worker_stopped: false,
                auxiliary_workers_stopped: true,
            },
        )));
        test_plan(path.clone()).write(&result).unwrap();

        let report = read_report(&path);
        assert_eq!(report["outcome"]["category"], "teardown-failure");
        assert_eq!(report["outcome"]["status_code"], 1);
        assert_eq!(report["network_policy"]["status"], "applied");
        assert_eq!(report["teardown"]["guest_workload_stopped"], false);
        assert_eq!(report["teardown"]["vm_stopped"], false);
        assert_eq!(report["teardown"]["virtiofs_released"], false);
        assert_eq!(report["teardown"]["network_released"], false);
        assert_eq!(report["teardown"]["temporary_storage_removed"], true);
        assert_eq!(report["teardown"]["control_channels_closed"], false);
    }

    #[test]
    fn destination_must_not_exist() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("outcome.json");
        fs_err::write(&path, b"existing").unwrap();
        let error = validate_destination(&path).unwrap_err();
        assert!(error.to_string().contains("destination already exists"));
    }

    #[cfg(windows)]
    #[test]
    fn reports_are_published_below_long_paths() {
        use std::os::windows::ffi::OsStrExt;

        // The report's path exceeds the legacy MAX_PATH limits of the Win32
        // functions with which `tempfile` publishes it.
        let directory = tempfile::tempdir().unwrap();
        let mut parent = directory.path().to_path_buf();
        while parent.as_os_str().encode_wide().count() < 300 {
            parent.push("long-report-parent-component");
        }
        fs_err::create_dir_all(&parent).unwrap();
        let path = parent.join("outcome.json");
        test_plan(path.clone()).write(&Ok(0)).unwrap();
        assert_eq!(read_report(&path)["outcome"]["category"], "success");

        // A second report replaces nothing, and neither leaves a staging file.
        test_plan(path.clone()).write(&Ok(1)).unwrap_err();
        assert_eq!(read_report(&path)["outcome"]["category"], "success");
        assert_eq!(fs_err::read_dir(&parent).unwrap().count(), 1);
    }
}
