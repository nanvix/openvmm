// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! nanvix/hv's backend, through hv's driver in the root partition, `/dev/hv`.

#![cfg(all(
    target_os = "linux",
    feature = "virt_hv",
    guest_arch = "x86_64",
    guest_is_native
))]

use anyhow::Context as _;
use hypervisor_resources::HvHandle;
use hypervisor_resources::HypervisorKind;
use vm_resource::IntoResource;
use vm_resource::Resource;

/// nanvix/hv's probe for auto-detection: `/dev/hv` exists only in hv's root partition.
pub struct HvProbe;

impl hypervisor_resources::HypervisorProbe for HvProbe {
    fn name(&self) -> &str {
        "hv"
    }

    fn try_new_resource(&self) -> anyhow::Result<Option<Resource<HypervisorKind>>> {
        let hv = match open_hv() {
            Ok(hv) => hv,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(err.into()),
        };
        Ok(Some(HvHandle { hv: hv.into() }.into_resource()))
    }

    fn new_resource(&self, params: &[(&str, &str)]) -> anyhow::Result<Resource<HypervisorKind>> {
        if let Some(&(key, _val)) = params.first() {
            anyhow::bail!("unknown hv parameter: {key}");
        }
        let hv = open_hv().context("hv is not available")?;
        Ok(HvHandle { hv: hv.into() }.into_resource())
    }
}

fn open_hv() -> std::io::Result<fs_err::File> {
    fs_err::File::options()
        .read(true)
        .write(true)
        .open("/dev/hv")
}
