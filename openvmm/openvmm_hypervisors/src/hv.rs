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

#[cfg(test)]
mod tests;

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
        let handle = HvHandle {
            hv: hv.into(),
            stimer_floor_ms: None,
        };
        Ok(Some(handle.into_resource()))
    }

    fn new_resource(&self, params: &[(&str, &str)]) -> anyhow::Result<Resource<HypervisorKind>> {
        let stimer_floor_ms = parse_hv_params(params)?;
        let hv = open_hv().context("hv is not available")?;
        let handle = HvHandle {
            hv: hv.into(),
            stimer_floor_ms,
        };
        Ok(handle.into_resource())
    }
}

/// Parses hv's parameters: `stimer_floor_ms=<n>`, the floor in milliseconds on the periods of the
/// guest's periodic synthetic timers (0 keeps the guest's periods), which it returns.
fn parse_hv_params(params: &[(&str, &str)]) -> anyhow::Result<Option<u32>> {
    let mut stimer_floor_ms = None;
    for &(key, value) in params {
        match key {
            "stimer_floor_ms" => {
                let ms = value
                    .parse()
                    .with_context(|| format!("invalid value for hv parameter {key}: {value}"))?;
                stimer_floor_ms = Some(ms);
            }
            _ => anyhow::bail!("unknown hv parameter: {key}"),
        }
    }
    Ok(stimer_floor_ms)
}

fn open_hv() -> std::io::Result<fs_err::File> {
    fs_err::File::options()
        .read(true)
        .write(true)
        .open("/dev/hv")
}
