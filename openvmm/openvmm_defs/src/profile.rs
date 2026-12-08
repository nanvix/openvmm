// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Opt-in snapshot lifecycle profiling shared by OpenVMM components.
//!
//! Records contain whitespace-separated `key=value` fields after
//! [`SNAPSHOT_PROFILE_PREFIX`]. When available, `monotonic_end_ns` follows `pid`
//! and gives an absolute `CLOCK_MONOTONIC` sample immediately after the span
//! ends. Subtracting `duration_ns` estimates its start in the same host-boot
//! clock domain; scheduling can separate the two adjacent clock reads.
//! Unsupported or failed clock reads omit the field without affecting the VM.

use std::fmt::Write as _;
use std::io::Write as _;
use std::sync::OnceLock;
use std::time::Duration;
use std::time::Instant;

/// Environment variable that enables snapshot lifecycle profiling.
pub const SNAPSHOT_PROFILE_ENV: &str = "OPENVMM_STARTUP_PROFILE";

/// Prefix for machine-readable snapshot lifecycle profile records.
pub const SNAPSHOT_PROFILE_PREFIX: &str = "OPENVMM_SNAPSHOT_PROFILE_V1";

static ENABLED: OnceLock<bool> = OnceLock::new();
static PROCESS_STARTED: OnceLock<Instant> = OnceLock::new();

/// Optional counters associated with a completed lifecycle phase.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ProfileCounters {
    /// Logical artifact bytes handled by the phase.
    pub logical_bytes: Option<u64>,
    /// Physically allocated artifact bytes handled by the phase.
    pub allocated_bytes: Option<u64>,
    /// Guest-physical memory faults observed through the VMM resolver.
    pub gpa_faults: Option<u64>,
    /// Bytes populated while resolving guest-physical memory faults.
    pub populated_bytes: Option<u64>,
    /// Bytes written or copied by a memory export.
    pub written_bytes: Option<u64>,
    /// Guest pages processed (private overlay pages for M2).
    pub written_pages: Option<u64>,
    /// Base bytes copied rather than cloned by a memory export.
    pub copied_bytes: Option<u64>,
    /// Logical base bytes materialized by filesystem cloning.
    pub cloned_bytes: Option<u64>,
    /// Zero private pages processed by hole punching.
    pub punched_pages: Option<u64>,
    /// Selected private zero pages skipped after exact restored-hole proof.
    pub skipped_zero_pages: Option<u64>,
    /// Successful in-place overlay hole-punch syscalls.
    pub punch_operations: Option<u64>,
    /// Nanoseconds spent attempting in-place overlay hole punches.
    pub punch_duration_ns: Option<u64>,
    /// Exact restored zero-run hole checks.
    pub hole_probe_operations: Option<u64>,
    /// Nanoseconds spent on restored zero-run hole checks.
    pub hole_probe_duration_ns: Option<u64>,
    /// Allocated zero shmem pages omitted by cold memfd copy-out.
    pub copy_zero_pages: Option<u64>,
    /// Data extents visited by cold memfd copy-out.
    pub copy_extents: Option<u64>,
    /// Allocated shmem bytes read during cold copy-out.
    pub copy_read_bytes: Option<u64>,
}

/// An optional monotonic timer that is inert unless profiling is enabled.
#[derive(Debug)]
pub struct ProfileSpan {
    started: Option<Instant>,
}

/// Initializes the process-relative profile clock when profiling is enabled.
///
/// Call this as early as possible during process startup. Repeated calls are
/// harmless.
pub fn initialize() {
    if enabled() {
        PROCESS_STARTED.get_or_init(Instant::now);
    }
}

/// Returns whether snapshot lifecycle profiling is enabled.
pub fn enabled() -> bool {
    *ENABLED.get_or_init(|| {
        std::env::var_os(SNAPSHOT_PROFILE_ENV)
            .is_some_and(|value| !value.is_empty() && value != "0")
    })
}

impl ProfileSpan {
    /// Starts an interval only when profiling is enabled.
    pub fn start() -> Self {
        let started = enabled().then(|| {
            let now = Instant::now();
            PROCESS_STARTED.get_or_init(|| now);
            now
        });
        Self { started }
    }

    /// Emits one exclusive phase interval.
    pub fn complete(self, operation: &str, phase: &str, counters: ProfileCounters) {
        self.emit(operation, phase, true, counters);
    }

    /// Emits one cumulative milestone that may contain nested phase intervals.
    pub fn complete_milestone(self, operation: &str, phase: &str, counters: ProfileCounters) {
        self.emit(operation, phase, false, counters);
    }

    fn emit(self, operation: &str, phase: &str, exclusive: bool, counters: ProfileCounters) {
        let Some(started) = self.started else {
            return;
        };
        let ended = Instant::now();
        #[cfg(target_os = "linux")]
        let monotonic_end_ns = pal::unix::inherited_io::monotonic_time_ns().ok();
        #[cfg(not(target_os = "linux"))]
        let monotonic_end_ns = None;
        let process_started = PROCESS_STARTED.get().copied().unwrap_or(started);
        let line = format_record(
            operation,
            phase,
            exclusive,
            ended.duration_since(started),
            ended.duration_since(process_started),
            std::process::id(),
            monotonic_end_ns,
            counters,
        );
        // Profiling must never change VM behavior. In particular, a closed
        // diagnostic stream is not a lifecycle failure.
        let _ = writeln!(std::io::stderr().lock(), "{line}");
    }
}

#[expect(clippy::too_many_arguments)]
fn format_record(
    operation: &str,
    phase: &str,
    exclusive: bool,
    duration: Duration,
    process_elapsed: Duration,
    pid: u32,
    monotonic_end_ns: Option<u64>,
    counters: ProfileCounters,
) -> String {
    let mut line = format!(
        "{SNAPSHOT_PROFILE_PREFIX} operation={operation} phase={phase} exclusive={} \
         duration_ns={} process_elapsed_ns={} pid={pid}",
        u8::from(exclusive),
        duration.as_nanos(),
        process_elapsed.as_nanos(),
    );
    if let Some(value) = monotonic_end_ns {
        let _ = write!(line, " monotonic_end_ns={value}");
    }
    if let Some(value) = counters.logical_bytes {
        let _ = write!(line, " logical_bytes={value}");
    }
    if let Some(value) = counters.allocated_bytes {
        let _ = write!(line, " allocated_bytes={value}");
    }
    if let Some(value) = counters.gpa_faults {
        let _ = write!(line, " gpa_faults={value}");
    }
    if let Some(value) = counters.populated_bytes {
        let _ = write!(line, " populated_bytes={value}");
    }
    if let Some(value) = counters.written_bytes {
        let _ = write!(line, " written_bytes={value}");
    }
    if let Some(value) = counters.written_pages {
        let _ = write!(line, " written_pages={value}");
    }
    if let Some(value) = counters.copied_bytes {
        let _ = write!(line, " copied_bytes={value}");
    }
    if let Some(value) = counters.cloned_bytes {
        let _ = write!(line, " cloned_bytes={value}");
    }
    if let Some(value) = counters.punched_pages {
        let _ = write!(line, " punched_pages={value}");
    }
    if let Some(value) = counters.skipped_zero_pages {
        let _ = write!(line, " skipped_zero_pages={value}");
    }
    if let Some(value) = counters.punch_operations {
        let _ = write!(line, " punch_operations={value}");
    }
    if let Some(value) = counters.punch_duration_ns {
        let _ = write!(line, " punch_duration_ns={value}");
    }
    if let Some(value) = counters.hole_probe_operations {
        let _ = write!(line, " hole_probe_operations={value}");
    }
    if let Some(value) = counters.hole_probe_duration_ns {
        let _ = write!(line, " hole_probe_duration_ns={value}");
    }
    if let Some(value) = counters.copy_zero_pages {
        let _ = write!(line, " copy_zero_pages={value}");
    }
    if let Some(value) = counters.copy_extents {
        let _ = write!(line, " copy_extents={value}");
    }
    if let Some(value) = counters.copy_read_bytes {
        let _ = write!(line, " copy_read_bytes={value}");
    }
    line
}

#[cfg(test)]
mod tests {
    use super::ProfileCounters;
    use super::format_record;
    use std::time::Duration;

    #[test]
    fn profile_record_has_stable_machine_readable_fields() {
        assert_eq!(
            format_record(
                "restore",
                "artifact_open",
                true,
                Duration::from_nanos(12),
                Duration::from_nanos(34),
                56,
                Some(123456),
                ProfileCounters {
                    logical_bytes: Some(78),
                    allocated_bytes: Some(90),
                    gpa_faults: None,
                    populated_bytes: None,
                    ..Default::default()
                },
            ),
            "OPENVMM_SNAPSHOT_PROFILE_V1 operation=restore phase=artifact_open \
             exclusive=1 duration_ns=12 process_elapsed_ns=34 pid=56 \
             monotonic_end_ns=123456 \
             logical_bytes=78 allocated_bytes=90"
        );
    }

    #[test]
    fn unavailable_monotonic_clock_omits_the_absolute_timestamp() {
        assert_eq!(
            format_record(
                "restore",
                "guest_resume",
                false,
                Duration::from_nanos(12),
                Duration::from_nanos(34),
                56,
                None,
                ProfileCounters::default(),
            ),
            "OPENVMM_SNAPSHOT_PROFILE_V1 operation=restore phase=guest_resume \
             exclusive=0 duration_ns=12 process_elapsed_ns=34 pid=56"
        );
    }

    #[test]
    fn memory_export_counters_are_machine_readable() {
        let record = format_record(
            "capture",
            "memory_export_m2",
            true,
            Duration::ZERO,
            Duration::ZERO,
            1,
            None,
            ProfileCounters {
                written_bytes: Some(4096),
                written_pages: Some(5),
                copied_bytes: Some(0),
                cloned_bytes: Some(8192),
                punched_pages: Some(1),
                skipped_zero_pages: Some(3),
                punch_operations: Some(1),
                punch_duration_ns: Some(123),
                ..Default::default()
            },
        );
        assert!(record.ends_with(
            " written_bytes=4096 written_pages=5 copied_bytes=0 cloned_bytes=8192 punched_pages=1 skipped_zero_pages=3 punch_operations=1 punch_duration_ns=123"
        ));
    }
}
