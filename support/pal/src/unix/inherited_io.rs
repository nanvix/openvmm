// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Safe duplication of inherited pipe descriptors and same-boot timestamps.

use super::SyscallResult;
use std::fs::File;
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, RawFd};
use std::os::unix::fs::FileTypeExt;

/// Duplicates a writable inherited pipe into a close-on-exec owned file.
///
/// The original remains process-owned and is also marked close-on-exec.
/// This never takes ownership of, closes, or replaces a caller's descriptor.
pub fn duplicate_pipe_writer(fd: RawFd) -> io::Result<File> {
    if fd < 3 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "an inherited pipe must not alias stdio",
        ));
    }
    // SAFETY: fcntl only inspects the descriptor and returns a new owned duplicate.
    let duplicate = unsafe { libc::fcntl(fd, libc::F_DUPFD_CLOEXEC, 3) }.syscall_result()?;
    // SAFETY: F_DUPFD_CLOEXEC returned a newly owned descriptor.
    let file = unsafe { File::from_raw_fd(duplicate) };
    if !file.metadata()?.file_type().is_fifo() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "completion descriptor is not a pipe",
        ));
    }
    // SAFETY: the owned duplicate is live and F_GETFL only reads its status flags.
    let access = unsafe { libc::fcntl(file.as_raw_fd(), libc::F_GETFL) }.syscall_result()?;
    if access & libc::O_ACCMODE == libc::O_RDONLY {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "completion pipe is not writable",
        ));
    }
    // SAFETY: F_GETFD only reads the original inherited descriptor's flags.
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) }.syscall_result()?;
    // SAFETY: F_SETFD updates flags on the original without closing or replacing it.
    unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) }.syscall_result()?;
    super::pipe::set_nonblocking(&file, true)?;
    Ok(file)
}

/// Returns the largest single pipe write guaranteed to be atomic.
pub fn pipe_atomic_write_limit(file: &File) -> io::Result<usize> {
    // SAFETY: fpathconf only queries the live file descriptor.
    let limit = unsafe { libc::fpathconf(file.as_raw_fd(), libc::_PC_PIPE_BUF) };
    if limit <= 0 {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "pipe atomic write limit is unavailable",
        ));
    }
    usize::try_from(limit).map_err(|_| {
        io::Error::new(
            io::ErrorKind::InvalidData,
            "pipe write limit is out of range",
        )
    })
}

/// Reads absolute CLOCK_MONOTONIC nanoseconds, comparable across processes in one boot.
pub fn monotonic_time_ns() -> io::Result<u64> {
    let mut time = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    // SAFETY: clock_gettime writes only the supplied timespec and retains no pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut time) }.syscall_result()?;
    u64::try_from(time.tv_sec)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000_000_000))
        .zip(u64::try_from(time.tv_nsec).ok())
        .and_then(|(seconds, nanos)| seconds.checked_add(nanos))
        .ok_or_else(|| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "CLOCK_MONOTONIC is out of range",
            )
        })
}
