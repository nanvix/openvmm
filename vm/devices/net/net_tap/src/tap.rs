// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! A structure corresponding to a TAP interface.

// UNSAFETY: File-descriptor operations, bindgen-generated unions, and ioctls.
#![expect(unsafe_code)]

mod async_write;
pub mod persist;

use crate::VirtioNetHdr;
use futures::AsyncRead;
use linux_net_bindings::gen_if;
use linux_net_bindings::gen_if_tun;
use linux_net_bindings::tun_get_iff;
use linux_net_bindings::tun_get_vnet_hdr_sz;
use linux_net_bindings::tun_set_iff;
use linux_net_bindings::tun_set_offload;
use linux_net_bindings::tun_set_vnet_hdr_sz;
use pal_async::driver::Driver;
use pal_async::pipe::PolledPipe;
use std::ffi::CString;
use std::fs::File;
use std::io;
use std::io::Write;
use std::os::fd::FromRawFd;
use std::os::fd::OwnedFd;
use std::os::fd::RawFd;
use std::os::raw::c_short;
use std::os::unix::prelude::AsRawFd;
use std::pin::Pin;
use std::task::Context;
use std::task::Poll;
use thiserror::Error;

#[derive(Error, Debug)]
pub enum Error {
    #[error("TAP interface name is too long: {0:#}")]
    TapNameTooLong(usize),
    #[error("failed to open /dev/net/tun")]
    OpenTunFailed(#[source] io::Error),
    #[error("TUNSETIFF ioctl failed")]
    SetTapAttributes(#[source] io::Error),
    #[error("TUNGETIFF ioctl failed")]
    GetTapAttributes(#[source] io::Error),
    #[error("TUNGETVNETHDRSZ ioctl failed")]
    GetVnetHdrSize(#[source] io::Error),
    #[error("TUNSETVNETHDRSZ ioctl failed")]
    SetVnetHdrSize(#[source] io::Error),
    #[error("TUNSETOFFLOAD ioctl failed")]
    SetOffload(#[source] io::Error),
    #[error("TUNSETPERSIST ioctl failed")]
    SetPersistent(#[source] io::Error),
    #[error("TAP name conversion to C string failed")]
    TapNameConversion(#[source] std::ffi::NulError),
    #[error("TAP interface does not have IFF_VNET_HDR set")]
    NoVnetHdr,
    #[error("TAP interface has unexpected vnet header size {actual}, expected {expected}")]
    WrongVnetHdrSize { expected: usize, actual: usize },
    #[error("inherited TAP descriptor must be greater than 2: {0}")]
    InvalidInheritedFd(RawFd),
    #[error("failed to read inherited TAP descriptor flags")]
    GetInheritedFdFlags(#[source] io::Error),
    #[error("inherited TAP descriptor already has FD_CLOEXEC set")]
    InheritedFdAlreadyCloseOnExec,
    #[error("failed to duplicate inherited TAP descriptor")]
    DuplicateInheritedFd(#[source] io::Error),
    #[error("inherited microVM TAP has unsupported interface flags {0:#x}")]
    InvalidMicrovmTapFlags(u16),
    #[error("failed to set inherited TAP descriptor flags")]
    SetInheritedFdFlags(#[source] io::Error),
}

fn validate_microvm_tap_flags(flags: u16) -> Result<(), Error> {
    let required = gen_if_tun::IFF_TAP | gen_if_tun::IFF_NO_PI | gen_if_tun::IFF_VNET_HDR;
    if u32::from(flags) & required != required
        || u32::from(flags) & gen_if_tun::IFF_MULTI_QUEUE != 0
    {
        return Err(Error::InvalidMicrovmTapFlags(flags));
    }
    Ok(())
}

/// Duplicates an inherited TAP descriptor for microVM startup.
///
/// `raw_fd` must be inherited at process start, owned by no other code, and
/// neither closed nor replaced concurrently. The original is never owned or
/// closed here; retain it with `FD_CLOEXEC` until process exit. Only the returned
/// duplicate is owned, because this function creates it.
///
/// The caller must create the TAP with `IFF_NO_PI` and verify its type,
/// packet-information, vnet-header, and single-queue settings in its creation
/// namespace before handoff. Linux aliases `IFF_NOFILTER` and `IFF_NO_PI` in
/// `TUNGETIFF`: an unfiltered PI-enabled TAP reports the same bit as `IFF_NO_PI`.
/// This helper refuses a missing `IFF_NO_PI` only when the kernel exposes it;
/// otherwise that setting is creator-attested, not independently proven here.
///
/// Descriptors already marked `FD_CLOEXEC` are refused, including a second claim.
/// A non-CLOEXEC single-queue vnet TAP owned by other code is indistinguishable
/// from an inherited descriptor. This startup-only contract does not establish
/// general I/O safety for arbitrary safe callers supplying a `RawFd`.
///
/// Later in-process users must clone the retained [`OwnedFd`], not call again.
pub fn duplicate_inherited_microvm_tap_fd(raw_fd: RawFd) -> Result<OwnedFd, Error> {
    if raw_fd <= libc::STDERR_FILENO {
        return Err(Error::InvalidInheritedFd(raw_fd));
    }

    // SAFETY: F_GETFD only inspects the startup descriptor; no ownership is taken.
    let original_flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFD) };
    if original_flags < 0 {
        return Err(Error::GetInheritedFdFlags(io::Error::last_os_error()));
    }
    if original_flags & libc::FD_CLOEXEC != 0 {
        return Err(Error::InheritedFdAlreadyCloseOnExec);
    }

    // SAFETY: F_DUPFD_CLOEXEC creates a distinct descriptor without owning raw_fd.
    let duplicate = unsafe { libc::fcntl(raw_fd, libc::F_DUPFD_CLOEXEC, 3) };
    if duplicate < 0 {
        return Err(Error::DuplicateInheritedFd(io::Error::last_os_error()));
    }
    // SAFETY: fcntl just created this descriptor, whose sole owner is this helper.
    let duplicate = unsafe { OwnedFd::from_raw_fd(duplicate) };

    let mut ifreq: gen_if::ifreq = Default::default();
    // SAFETY: the duplicate is open and TUNGETIFF receives a full ifreq buffer.
    unsafe {
        tun_get_iff(duplicate.as_raw_fd(), &mut ifreq)
            .map_err(|_e| Error::GetTapAttributes(io::Error::last_os_error()))?;
    }
    // SAFETY: TUNGETIFF populated the interface flags in this union field.
    let flags = unsafe { ifreq.ifr_ifru.ifru_flags } as u16;
    validate_microvm_tap_flags(flags)?;

    // SAFETY: the startup contract retains raw_fd; only its descriptor flags change.
    if unsafe { libc::fcntl(raw_fd, libc::F_SETFD, original_flags | libc::FD_CLOEXEC) } < 0 {
        return Err(Error::SetInheritedFdFlags(io::Error::last_os_error()));
    }
    Ok(duplicate)
}

/// Opens a TAP interface by name and returns the fd.
///
/// The fd is configured with `IFF_TAP | IFF_NO_PI | IFF_VNET_HDR`.
pub fn open_tap(name: &str) -> Result<OwnedFd, Error> {
    let tap_file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/net/tun")
        .map_err(Error::OpenTunFailed)?;

    let mut ifreq: gen_if::ifreq = Default::default();

    let tap_name_cstr = CString::new(name.as_bytes()).map_err(Error::TapNameConversion)?;
    let tap_name_bytes = tap_name_cstr.into_bytes_with_nul();
    let tap_name_length = tap_name_bytes.len();

    // SAFETY: the ifr_ifrn union has a single member, and using
    // ifr_ifrn is consistent with issuing the TUNSETIFF ioctl below.
    let name_slice = unsafe { ifreq.ifr_ifrn.ifrn_name.as_mut() };

    if name_slice.len() < tap_name_length {
        return Err(Error::TapNameTooLong(tap_name_length));
    }

    for i in 0..tap_name_length {
        name_slice[i] = tap_name_bytes[i] as libc::c_char;
    }
    ifreq.ifr_ifru.ifru_flags =
        (gen_if_tun::IFF_TAP | gen_if_tun::IFF_NO_PI | gen_if_tun::IFF_VNET_HDR) as c_short;

    // SAFETY: calling the ioctl according to implementation requirements.
    unsafe {
        tun_set_iff(tap_file.as_raw_fd(), &ifreq)
            .map_err(|_e| Error::SetTapAttributes(io::Error::last_os_error()))?;
    };

    let fd = OwnedFd::from(tap_file);
    Ok(fd)
}

/// Structure corresponding to a TAP interface.
///
/// Wraps a validated TAP fd with `IFF_VNET_HDR` and the correct vnet header
/// size. Offloads are configured by
/// [`TapEndpoint::new`](super::TapEndpoint::new) via [`Tap::set_offloads`].
#[derive(Debug)]
pub struct Tap {
    tap: File,
}

impl Tap {
    #[cfg(test)]
    pub(crate) fn from_test_fd(fd: OwnedFd) -> Self {
        Self { tap: fd.into() }
    }

    /// Wraps an already-open TAP fd and validates it.
    ///
    /// The fd must already have `TUNSETIFF` applied with `IFF_VNET_HDR`.
    /// This function will:
    /// - Query the fd with `TUNGETIFF` to verify `IFF_VNET_HDR` is set
    /// - Set the vnet header size to the 12-byte v1 format
    pub fn new(fd: OwnedFd) -> Result<Self, Error> {
        let tap: File = fd.into();

        // Verify IFF_VNET_HDR is set.
        let mut ifreq: gen_if::ifreq = Default::default();
        // SAFETY: calling the ioctl with a valid fd and zeroed ifreq.
        unsafe {
            tun_get_iff(tap.as_raw_fd(), &mut ifreq)
                .map_err(|_e| Error::GetTapAttributes(io::Error::last_os_error()))?;
        };
        // SAFETY: the ifr_ifru union was populated by the TUNGETIFF ioctl,
        // which writes the interface flags into ifru_flags.
        if unsafe { ifreq.ifr_ifru.ifru_flags } as u32 & gen_if_tun::IFF_VNET_HDR == 0 {
            return Err(Error::NoVnetHdr);
        }

        // Set the vnet header size to the 12-byte v1 format.
        let expected_sz = size_of::<VirtioNetHdr>() as std::os::raw::c_int;
        // SAFETY: calling the ioctl with a valid fd and correct argument type.
        unsafe {
            tun_set_vnet_hdr_sz(tap.as_raw_fd(), &expected_sz)
                .map_err(|_e| Error::SetVnetHdrSize(io::Error::last_os_error()))?;
        };

        // Verify the header size was applied.
        let mut actual_sz: std::os::raw::c_int = 0;
        // SAFETY: calling the ioctl with a valid fd and correct argument type.
        unsafe {
            tun_get_vnet_hdr_sz(tap.as_raw_fd(), &mut actual_sz)
                .map_err(|_e| Error::GetVnetHdrSize(io::Error::last_os_error()))?;
        };
        if actual_sz != expected_sz {
            return Err(Error::WrongVnetHdrSize {
                expected: expected_sz as usize,
                actual: actual_sz as usize,
            });
        }

        Ok(Self { tap })
    }

    /// Sets RX offload flags via `TUNSETOFFLOAD`.
    ///
    /// `flags` is a bitmask of `TUN_F_*` constants (e.g., `TUN_F_CSUM | TUN_F_TSO4`).
    pub fn set_offloads(&self, flags: u32) -> Result<(), Error> {
        // SAFETY: calling the ioctl with a valid fd and correct argument type.
        unsafe {
            tun_set_offload(self.tap.as_raw_fd(), flags as std::os::raw::c_int)
                .map_err(|_e| Error::SetOffload(io::Error::last_os_error()))?;
        };
        Ok(())
    }

    pub fn polled(self, driver: &(impl Driver + ?Sized)) -> io::Result<PolledTap> {
        Ok(PolledTap {
            tap: PolledPipe::new(driver, self.tap)?,
        })
    }
}

/// A version of [`Tap`] that implements [`AsyncRead`].
pub struct PolledTap {
    tap: PolledPipe,
}

impl PolledTap {
    pub fn into_inner(self) -> Tap {
        Tap {
            tap: self.tap.into_inner(),
        }
    }
}

impl AsyncRead for PolledTap {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut [u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.tap).poll_read(cx, buf)
    }
}

impl Write for PolledTap {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        // N.B. This will be a non-blocking write because `PolledPipe::new` puts
        // the file into nonblocking mode.
        self.tap.get().write(buf)
    }

    fn write_vectored(&mut self, bufs: &[io::IoSlice<'_>]) -> io::Result<usize> {
        self.tap.get().write_vectored(bufs)
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}
