// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Exact static IPv4 identity and gateway loopback translation.
//!
//! [`ConsommeParams::set_static_ipv4`] replaces the default or CIDR-derived
//! addresses with an exact guest and gateway identity and enables the
//! translation of guest traffic to the gateway onto host loopback, which
//! [`ConsommeParams::map_gateway_to_host_loopback`] and
//! [`ConsommeParams::gateway_loopback_proxy_port`] control.

use crate::ConsommeParams;
use crate::ConsommeState;
use smoltcp::wire::EthernetAddress;
use smoltcp::wire::IpProtocol;
use std::net::Ipv4Addr;
use std::net::SocketAddr;
use std::net::SocketAddrV4;
use thiserror::Error;

/// An error indicating that a static IPv4 identity is internally inconsistent.
#[derive(Debug, Error)]
#[error("invalid static IPv4 identity")]
pub struct InvalidStaticIpv4;

impl ConsommeParams {
    /// Sets an exact static IPv4 client and gateway identity.
    pub fn set_static_ipv4(
        &mut self,
        guest_ipv4: Ipv4Addr,
        prefix_length: u8,
        gateway_ipv4: Ipv4Addr,
        gateway_mac: [u8; 6],
    ) -> Result<(), InvalidStaticIpv4> {
        if !(1..=30).contains(&prefix_length) {
            return Err(InvalidStaticIpv4);
        }
        let mask = u32::MAX << (32 - prefix_length);
        let guest = u32::from(guest_ipv4);
        let gateway = u32::from(gateway_ipv4);
        let network = guest & mask;
        let broadcast = network | !mask;
        if guest == network || guest == broadcast || gateway != network + 1 || guest == gateway {
            return Err(InvalidStaticIpv4);
        }

        self.client_ip = guest_ipv4;
        self.gateway_ip = gateway_ipv4;
        self.net_mask = Ipv4Addr::from(mask);
        self.gateway_mac = EthernetAddress(gateway_mac);
        self.advertise_routable_ipv6 = false;
        self.map_gateway_to_host_loopback = Some(true);
        Ok(())
    }
}

#[derive(Debug, PartialEq, Eq)]
pub(crate) enum FlowDestination {
    Host(SocketAddr),
    GatewayLoopback(u16),
}

impl FlowDestination {
    pub(crate) fn host_address(&self) -> SocketAddr {
        match self {
            Self::Host(addr) => *addr,
            Self::GatewayLoopback(port) => SocketAddrV4::new(Ipv4Addr::LOCALHOST, *port).into(),
        }
    }
}

impl ConsommeState {
    /// Resolves the host destination of a guest flow of `protocol`.
    ///
    /// Only an endpoint with a gateway policy intercepts these flows. A legacy
    /// endpoint resolves the gateway just like any other destination.
    pub(crate) fn resolve_flow_destination(
        &self,
        addr: &SocketAddr,
        protocol: IpProtocol,
    ) -> Option<FlowDestination> {
        if let SocketAddr::V4(address) = addr
            && *address.ip() == self.params.gateway_ip
            && (self.params.map_gateway_to_host_loopback.is_some()
                || self.params.gateway_loopback_proxy_port.is_some())
        {
            return (self.params.map_gateway_to_host_loopback == Some(true)
                || (protocol == IpProtocol::Tcp
                    && self.params.gateway_loopback_proxy_port == Some(address.port())))
            .then_some(FlowDestination::GatewayLoopback(address.port()));
        }
        Some(FlowDestination::Host(self.resolve_destination(addr)))
    }
}
