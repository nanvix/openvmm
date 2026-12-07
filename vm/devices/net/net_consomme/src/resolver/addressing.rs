// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Static IPv4 addressing and host access overrides of Consomme resources.

use super::ResolveConsommeError;
use consomme::ConsommeParams;
use net_backend_resources::consomme::ConsommeHandle;

#[cfg(test)]
mod tests;

/// Applies the exact static IPv4 identity, which is mutually exclusive with a
/// CIDR, and the host access overrides of `resource` to `state`.
pub(super) fn configure(
    state: &mut ConsommeParams,
    resource: &ConsommeHandle,
) -> Result<(), ResolveConsommeError> {
    if resource.cidr.is_some() && resource.static_ipv4.is_some() {
        return Err(ResolveConsommeError::ConflictingIpv4Configuration);
    }
    if let Some(config) = &resource.static_ipv4 {
        state
            .set_static_ipv4(
                config.guest_ipv4,
                config.prefix_length,
                config.gateway_ipv4,
                config.gateway_mac.to_bytes(),
            )
            .map_err(ResolveConsommeError::InvalidStaticIpv4)?;
    } else {
        if let Some(cidr) = &resource.cidr {
            state
                .set_cidr(cidr)
                .map_err(ResolveConsommeError::InvalidCidr)?;
        }
        let params = &resource.params;
        if let Some(ip) = params.client_ip {
            state.client_ip = ip;
        }
        if let Some(ip) = params.gateway_ip {
            state.gateway_ip = ip;
        }
        if let Some(mask) = params.net_mask {
            state.net_mask = mask;
        }
    }
    state.allow_host_local_access = resource
        .allow_host_local_access
        .unwrap_or(resource.params.allow_host_local_access);
    if let Some(map) = resource.map_gateway_to_host_loopback {
        state.map_gateway_to_host_loopback = Some(map);
    }
    state.gateway_loopback_proxy_port = resource.gateway_loopback_proxy_port;
    Ok(())
}
