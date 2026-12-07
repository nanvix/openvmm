// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! One sealed-publication notification, never an exit proof or a raw outcome report.

use super::report::MicrovmReportPlan;
#[cfg(target_os = "linux")]
use anyhow::Context;
#[cfg(target_os = "linux")]
use serde::Serialize;
#[cfg(target_os = "linux")]
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;

#[derive(Clone, Debug, Serialize)]
#[cfg(target_os = "linux")]
pub(crate) struct ProducerReference {
    pid: u32,
    #[serde(rename = "startTime")]
    start_time: u64,
    boot: String,
}

#[derive(Clone, Debug, Serialize)]
#[cfg(target_os = "linux")]
pub(crate) struct FileIdentity {
    device: u64,
    inode: u64,
}

#[derive(Clone, Debug, Serialize)]
#[cfg(target_os = "linux")]
pub(crate) struct UpperIdentity {
    device: u64,
    inode: u64,
    length: u64,
}

#[derive(Clone, Debug, Serialize)]
#[cfg(target_os = "linux")]
pub(crate) struct CaptureCompletion {
    pub(crate) a_raw_mono_ns: u64,
    pub(crate) producer: ProducerReference,
    pub(crate) raw_directory: FileIdentity,
    pub(crate) uppers: BTreeMap<&'static str, UpperIdentity>,
}

#[cfg(target_os = "linux")]
impl CaptureCompletion {
    pub(super) fn from_published(directory: &Path) -> anyhow::Result<Self> {
        use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
        let raw = std::fs::symlink_metadata(directory)?;
        anyhow::ensure!(
            raw.is_dir() && !raw.file_type().is_symlink(),
            "sealed capture directory was replaced"
        );
        let mut uppers = BTreeMap::new();
        for name in ["memory.bin", "scratch.img"] {
            let path = directory.join(name);
            if name == "scratch.img"
                && std::fs::symlink_metadata(&path)
                    .is_err_and(|error| error.kind() == std::io::ErrorKind::NotFound)
            {
                continue;
            }
            let file = std::fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&path)
                .with_context(|| format!("failed to identify sealed capture {name}"))?;
            let metadata = file.metadata()?;
            anyhow::ensure!(
                metadata.is_file() && metadata.len() > 0,
                "sealed upper is not a nonempty regular file"
            );
            uppers.insert(
                name,
                UpperIdentity {
                    device: metadata.dev(),
                    inode: metadata.ino(),
                    length: metadata.len(),
                },
            );
        }
        let stat = std::fs::read_to_string("/proc/self/stat")?;
        let start_time = stat
            .rsplit_once(')')
            .context("invalid producer stat")?
            .1
            .split_whitespace()
            .nth(19)
            .context("producer stat lacks start time")?
            .parse()
            .context("invalid producer start time")?;
        let boot = std::fs::read_to_string("/proc/sys/kernel/random/boot_id")?
            .trim()
            .replace('-', "");
        anyhow::ensure!(
            boot.len() == 32
                && boot
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || matches!(byte, b'a'..=b'f')),
            "invalid producer boot ID"
        );
        Ok(Self {
            a_raw_mono_ns: pal::unix::inherited_io::monotonic_time_ns()?,
            producer: ProducerReference {
                pid: std::process::id(),
                start_time,
                boot,
            },
            raw_directory: FileIdentity {
                device: raw.dev(),
                inode: raw.ino(),
            },
            uppers,
        })
    }
}

#[cfg(target_os = "linux")]
pub(crate) struct CompletionPipe {
    file: std::fs::File,
    atomic_limit: usize,
}

#[cfg(target_os = "linux")]
impl CompletionPipe {
    fn new(fd: i32) -> anyhow::Result<Self> {
        let file = pal::unix::inherited_io::duplicate_pipe_writer(fd)
            .context("invalid --snapshot-completion-fd")?;
        let atomic_limit = pal::unix::inherited_io::pipe_atomic_write_limit(&file)?.min(4096);
        Ok(Self { file, atomic_limit })
    }

    fn write(mut self, completion: &CaptureCompletion) -> anyhow::Result<()> {
        use std::io::Write;
        #[derive(Serialize)]
        struct Record<'a> {
            event: &'static str,
            #[serde(flatten)]
            completion: &'a CaptureCompletion,
        }
        let mut bytes = serde_json::to_vec(&Record {
            event: "capture-sealed",
            completion,
        })?;
        bytes.push(b'\n');
        anyhow::ensure!(
            bytes.len() <= self.atomic_limit,
            "capture completion exceeds PIPE_BUF"
        );
        loop {
            match self.file.write(&bytes) {
                Ok(written) if written == bytes.len() => return Ok(()),
                Ok(_) => anyhow::bail!("capture completion pipe write was not atomic"),
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) if error.raw_os_error() == Some(libc::EPIPE) => return Ok(()),
                Err(error) => return Err(error).context("failed to write capture completion"),
            }
        }
    }
}

#[derive(Default)]
pub(crate) struct CaptureNotifications {
    #[cfg(target_os = "linux")]
    pipe: Option<CompletionPipe>,
    pub(crate) report: Option<Arc<MicrovmReportPlan>>,
    pub(crate) pidfile: Option<crate::pidfile::PidfileRetention>,
}

impl CaptureNotifications {
    pub(crate) fn requested(&self) -> bool {
        #[cfg(target_os = "linux")]
        {
            self.pipe.is_some() || self.report.is_some()
        }
        #[cfg(not(target_os = "linux"))]
        false
    }

    pub(crate) fn from_options(opt: &crate::Options) -> anyhow::Result<Self> {
        #[cfg(target_os = "linux")]
        {
            anyhow::ensure!(
                opt.microvm.snapshot_completion_fd.is_none()
                    || (opt.machine == crate::cli_args::microvm::MachineProfileCli::Microvm
                        && opt.microvm.snapshot_destination.is_some()),
                "--snapshot-completion-fd requires a microVM snapshot destination"
            );
            let pipe = opt
                .microvm
                .snapshot_completion_fd
                .map(CompletionPipe::new)
                .transpose()?;
            Ok(Self {
                pipe,
                report: None,
                pidfile: None,
            })
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = opt;
            Ok(Self::default())
        }
    }

    pub(crate) fn notify(&mut self, destination: &Path) -> anyhow::Result<()> {
        #[cfg(target_os = "linux")]
        {
            let completion = CaptureCompletion::from_published(destination)?;
            if let Some(pidfile) = &self.pidfile {
                pidfile.keep_namespace();
            }
            if let Some(report) = &self.report {
                report.write_pending(&completion)?;
            }
            if let Some(pipe) = self.pipe.take() {
                pipe.write(&completion)?;
            }
            Ok(())
        }
        #[cfg(not(target_os = "linux"))]
        {
            let _ = destination;
            anyhow::bail!("sealed capture completion requires Linux")
        }
    }
}

#[cfg(all(test, target_os = "linux"))]
mod tests;
