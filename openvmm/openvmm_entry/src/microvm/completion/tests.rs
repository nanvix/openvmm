// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use std::io::Read;
use std::os::fd::AsRawFd;
use test_with_tracing::test;

fn capture_directory(scratch: bool) -> tempfile::TempDir {
    let directory = tempfile::tempdir().unwrap();
    std::fs::write(directory.path().join("memory.bin"), vec![0x51; 4096]).unwrap();
    if scratch {
        std::fs::write(directory.path().join("scratch.img"), vec![0x72; 4096]).unwrap();
    }
    directory
}

#[test]
fn raw_completion_is_one_bounded_json_line_with_exact_fixed_upper_identities() {
    for scratch in [false, true] {
        let directory = capture_directory(scratch);
        let before = pal::unix::inherited_io::monotonic_time_ns().unwrap();
        let info = CaptureCompletion::from_published(directory.path()).unwrap();
        let after = pal::unix::inherited_io::monotonic_time_ns().unwrap();
        assert!(before <= info.a_raw_mono_ns && info.a_raw_mono_ns <= after);
        let (mut reader, writer) = pal::unix::pipe::pair().unwrap();
        let limit = pal::unix::inherited_io::pipe_atomic_write_limit(&writer).unwrap();
        CompletionPipe::new(writer.as_raw_fd())
            .unwrap()
            .write(&info)
            .unwrap();
        let mut bytes = vec![0; limit];
        let length = reader.read(&mut bytes).unwrap();
        bytes.truncate(length);
        assert!(length <= limit && bytes.last() == Some(&b'\n'));
        assert_eq!(bytes.iter().filter(|byte| **byte == b'\n').count(), 1);
        let record: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(record.as_object().unwrap().len(), 5);
        assert_eq!(record["event"], "capture-sealed");
        assert_eq!(record["producer"]["pid"], std::process::id());
        assert_eq!(record["producer"]["boot"].as_str().unwrap().len(), 32);
        assert_eq!(
            record["uppers"].as_object().unwrap().len(),
            1 + usize::from(scratch)
        );
        assert_eq!(record["uppers"]["memory.bin"]["length"], 4096);
        if scratch {
            assert_eq!(record["uppers"]["scratch.img"]["length"], 4096);
        }
    }
}

#[test]
fn completion_rejects_non_pipe_and_read_only_descriptors_without_closing_the_original() {
    let file = tempfile::tempfile().unwrap();
    assert!(CompletionPipe::new(file.as_raw_fd()).is_err());
    assert!(file.metadata().is_ok());
    let (reader, writer) = pal::unix::pipe::pair().unwrap();
    assert!(CompletionPipe::new(reader.as_raw_fd()).is_err());
    assert!(writer.metadata().is_ok());
    assert!(CompletionPipe::new(1).is_err());
}

#[test]
fn receiver_loss_does_not_revoke_the_sealed_capture() {
    let directory = capture_directory(false);
    let info = CaptureCompletion::from_published(directory.path()).unwrap();
    let (reader, writer) = pal::unix::pipe::pair().unwrap();
    let pipe = CompletionPipe::new(writer.as_raw_fd()).unwrap();
    drop(reader);
    pipe.write(&info).unwrap();
    assert_eq!(
        std::fs::metadata(directory.path().join("memory.bin"))
            .unwrap()
            .len(),
        4096
    );
}

#[test]
fn no_notification_sink_keeps_exit_completion_without_examining_artifacts() {
    assert!(!CaptureNotifications::default().requested());
}

#[test]
fn absent_completion_sink_does_not_change_ordinary_pidfile_cleanup() {
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("producer.pid");
    let producer = crate::pidfile::Pidfile::new(&path).unwrap();
    let notifications = CaptureNotifications {
        pidfile: Some(producer.retention()),
        ..Default::default()
    };
    assert!(!notifications.requested());
    drop(producer);
    assert!(!path.exists());
}

#[test]
fn completion_fd_requires_a_destination_and_cannot_alias_stdio() {
    use clap::Parser;
    assert!(crate::Options::try_parse_from(["openvmm", "--snapshot-completion-fd", "3"]).is_err());
    assert!(
        crate::Options::try_parse_from([
            "openvmm",
            "--snapshot-destination",
            "B",
            "--snapshot-completion-fd",
            "2"
        ])
        .is_err()
    );
    let options = crate::Options::try_parse_from([
        "openvmm",
        "--machine",
        "microvm",
        "--snapshot-destination",
        "B",
        "--snapshot-completion-fd",
        "42",
        "--single-process",
    ])
    .unwrap();
    assert_eq!(options.microvm.snapshot_completion_fd, Some(42));
}

#[test]
fn malformed_capture_cannot_write_a_completion_record() {
    let directory = tempfile::tempdir().unwrap();
    let (mut reader, writer) = pal::unix::pipe::pair().unwrap();
    pal::unix::pipe::set_nonblocking(&reader, true).unwrap();
    let pidfile_path = directory.path().join("producer.pid");
    let producer = crate::pidfile::Pidfile::new(&pidfile_path).unwrap();
    let mut notifications = CaptureNotifications {
        pipe: Some(CompletionPipe::new(writer.as_raw_fd()).unwrap()),
        report: None,
        pidfile: Some(producer.retention()),
    };
    assert!(notifications.notify(directory.path()).is_err());
    let mut byte = [0];
    assert_eq!(
        reader.read(&mut byte).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
    drop(producer);
    assert!(
        !pidfile_path.exists(),
        "failed identity validation retains automatic pidfile cleanup"
    );
}

#[test]
fn completion_fd_is_rejected_in_all_rpc_server_modes_before_it_is_opened() {
    use clap::Parser;
    for (flag, value) in [
        ("--ttrpc", "ttrpc.sock"),
        ("--grpc", "grpc.sock"),
        ("--rpc", "path=rpc.sock,transport=auto"),
    ] {
        let options = crate::Options::try_parse_from([
            "openvmm",
            "--machine",
            "microvm",
            "--snapshot-destination",
            "B",
            "--snapshot-completion-fd",
            "42",
            flag,
            value,
        ])
        .unwrap();
        let error = super::super::report::validate_early_options(&options).unwrap_err();
        assert!(error.to_string().contains("RPC server mode"));
    }
}
