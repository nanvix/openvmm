// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use net_backend_resources::consomme::static_ipv4::StaticIpv4Config;
use std::net::Ipv4Addr;
use test_with_tracing::test;

fn legacy_handle() -> ConsommeHandle {
    ConsommeHandle {
        cidr: Some("192.0.2.32/28".into()),
        params: net_backend_resources::consomme::ConsommeParams {
            client_ip: Some(Ipv4Addr::new(192, 0, 2, 39)),
            allow_host_local_access: true,
            ..Default::default()
        },
        ports: vec![],
        internal_dns: true,
        recv: None,
        static_ipv4: None,
        allow_host_local_access: None,
        map_gateway_to_host_loopback: None,
        gateway_loopback_proxy_port: None,
    }
}

#[test]
fn legacy_resource_keeps_address_and_host_access_overrides() {
    let mut state = ConsommeParams::new().unwrap();
    configure(&mut state, &legacy_handle()).unwrap();
    assert_eq!(state.client_ip, Ipv4Addr::new(192, 0, 2, 39));
    assert_eq!(state.gateway_ip, Ipv4Addr::new(192, 0, 2, 33));
    assert!(state.allow_host_local_access);
    assert!(state.advertise_routable_ipv6);
    assert_eq!(state.map_gateway_to_host_loopback, None);
}

#[test]
fn static_identity_and_explicit_policy_take_precedence() {
    let mut handle = legacy_handle();
    let guest = Ipv4Addr::new(198, 51, 100, 12);
    handle.static_ipv4 = Some(StaticIpv4Config {
        guest_ipv4: guest,
        prefix_length: 24,
        gateway_ipv4: Ipv4Addr::new(198, 51, 100, 1),
        gateway_mac: [2, 0, 0, 0, 0, 1].into(),
    });
    let mut state = ConsommeParams::new().unwrap();
    assert!(matches!(
        configure(&mut state, &handle),
        Err(ResolveConsommeError::ConflictingIpv4Configuration)
    ));
    handle.cidr = None;
    handle.allow_host_local_access = Some(false);
    handle.map_gateway_to_host_loopback = Some(false);
    handle.gateway_loopback_proxy_port = Some(8443);
    configure(&mut state, &handle).unwrap();
    assert_eq!(state.client_ip, guest);
    assert!(!state.allow_host_local_access);
    assert_eq!(state.map_gateway_to_host_loopback, Some(false));
    assert_eq!(state.gateway_loopback_proxy_port, Some(8443));
}
