// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! nanvix/hv's resource resolver.

#![cfg(all(
    target_os = "linux",
    feature = "virt_hv",
    guest_arch = "x86_64",
    guest_is_native
))]

use hypervisor_resources::HvHandle;
use hypervisor_resources::HypervisorKind;
use openvmm_core::hypervisor_backend::ResolvedHypervisorBackend;
use std::convert::Infallible;
use std::time::Duration;

/// nanvix/hv's resource resolver.
pub struct HvResolver;

impl vm_resource::ResolveResource<HypervisorKind, HvHandle> for HvResolver {
    type Output = ResolvedHypervisorBackend;
    type Error = Infallible;

    fn resolve(&self, resource: HvHandle, _input: ()) -> Result<Self::Output, Self::Error> {
        let mut backend = virt_hv::Hv::from_file(resource.hv);
        if let Some(ms) = resource.stimer_floor_ms {
            backend.set_periodic_timer_floor(Duration::from_millis(ms.into()));
        }
        if let Some(keep) = resource.keep_stage_a {
            backend.set_keep_stage_a(keep);
        }
        Ok(ResolvedHypervisorBackend::new(backend))
    }
}

vm_resource::declare_static_resolver!(HvResolver, (HypervisorKind, HvHandle),);
