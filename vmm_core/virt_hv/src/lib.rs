// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! hv implementation of the `virt` traits, over hv's libhv and hvdrv's `/dev/hv`.
//!
//! hv is a type-1 hypervisor whose root partition runs Linux. OpenVMM runs in the root, and it
//! creates and runs child partitions through hvdrv's `/dev/hv`, which libhv wraps. hv's
//! `docs/openvmm-integration.md` gives the contracts that this backend relies on: the hypercalls
//! behind libhv, the run page, the exit messages, and the kick protocol.

#![cfg(all(target_os = "linux", guest_arch = "x86_64", guest_is_native))]

use thiserror::Error;

/// An error of the hv backend.
#[derive(Debug, Error)]
pub enum Error {
    /// A request to hvdrv failed.
    #[error("hv request failed")]
    Hv(#[from] libhv::Error),
}

/// The hv backend: an open `/dev/hv`, through which the VMM creates and runs its child
/// partitions.
pub struct Hv {
    hv: libhv::Hv,
}

impl Hv {
    /// Opens `/dev/hv`, which exists while hv runs with hvdrv loaded, and which only root may
    /// open.
    pub fn new() -> Result<Self, Error> {
        Ok(Self::from_libhv(libhv::Hv::open()?))
    }

    /// Takes an open `/dev/hv`, such as one that a more privileged process passed on.
    pub fn from_file(file: std::fs::File) -> Self {
        Self::from_libhv(libhv::Hv::from_file(file))
    }

    /// Uses `hv`, such as libhv over a test's fake of `/dev/hv`.
    pub fn from_libhv(hv: libhv::Hv) -> Self {
        Self { hv }
    }

    /// What hvdrv and hv report: their interface versions, and hv's limits.
    pub fn info(&self) -> Result<libhv::Info, Error> {
        Ok(self.hv.info()?)
    }
}
