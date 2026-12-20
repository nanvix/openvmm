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
            keep_stage_a: None,
        };
        Ok(Some(handle.into_resource()))
    }

    fn new_resource(&self, params: &[(&str, &str)]) -> anyhow::Result<Resource<HypervisorKind>> {
        let HvParams {
            stimer_floor_ms,
            keep_stage_a,
        } = parse_hv_params(params)?;
        let hv = open_hv().context("hv is not available")?;
        let handle = HvHandle {
            hv: hv.into(),
            stimer_floor_ms,
            keep_stage_a,
        };
        Ok(handle.into_resource())
    }
}

/// hv's parameters, from `--hypervisor hv:<key>=<value>,...`. `None` takes the backend's default.
#[derive(Debug, Default, PartialEq, Eq)]
struct HvParams {
    /// `stimer_floor_ms=<n>`: the floor in milliseconds on the periods of the guest's periodic
    /// synthetic timers (0 keeps the guest's periods).
    stimer_floor_ms: Option<u32>,
    /// `stage=a` or `stage=b`: whether the partition keeps stage A, the VMM's APICs (`true`), or
    /// takes stage B, hv's, where hv offers it (`false`).
    keep_stage_a: Option<bool>,
}

/// Parses hv's parameters, failing on an unknown key or a value that the key doesn't take.
fn parse_hv_params(params: &[(&str, &str)]) -> anyhow::Result<HvParams> {
    let mut parsed = HvParams::default();
    for &(key, value) in params {
        match key {
            "stimer_floor_ms" => {
                let ms = value
                    .parse()
                    .with_context(|| format!("invalid value for hv parameter {key}: {value}"))?;
                parsed.stimer_floor_ms = Some(ms);
            }
            "stage" => {
                parsed.keep_stage_a = Some(match value {
                    "a" => true,
                    "b" => false,
                    _ => anyhow::bail!("invalid value for hv parameter {key}: {value} (a or b)"),
                });
            }
            _ => anyhow::bail!("unknown hv parameter: {key}"),
        }
    }
    Ok(parsed)
}

fn open_hv() -> std::io::Result<fs_err::File> {
    fs_err::File::options()
        .read(true)
        .write(true)
        .open("/dev/hv")
}
