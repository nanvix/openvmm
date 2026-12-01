// Copyright (c) 2026 Pedro Henrique Penna.
// Licensed under the MIT License.

//! hv resource resolver.

#![cfg(all(
    target_os = "linux",
    feature = "virt_hv",
    guest_arch = "x86_64",
    guest_is_native
))]

use hypervisor_resources::HvHandle;
use hypervisor_resources::HypervisorKind;
use openvmm_core::hypervisor_backend::ResolvedHypervisorBackend;

/// hv resource resolver.
pub struct HvResolver;

impl vm_resource::ResolveResource<HypervisorKind, HvHandle> for HvResolver {
    type Output = ResolvedHypervisorBackend;
    type Error = std::convert::Infallible;

    fn resolve(&self, resource: HvHandle, _input: ()) -> Result<Self::Output, Self::Error> {
        Ok(ResolvedHypervisorBackend::new(virt_hv::Hv::from_file(
            resource.hv,
        )))
    }
}

vm_resource::declare_static_resolver!(HvResolver, (HypervisorKind, HvHandle),);
