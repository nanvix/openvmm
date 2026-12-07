// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Tests of the exact static IPv4 identity and the gateway loopback
//! translation.

use super::*;
use crate::static_ipv4::FlowDestination;

#[tracing_test]
fn non_static_endpoints_preserve_ordinary_gateway_routing() {
    for cidr in [None, Some("192.0.2.32/28")] {
        let mut params = ConsommeParams::new().unwrap();
        if let Some(cidr) = cidr {
            params.set_cidr(cidr).unwrap();
        }
        let gateway = SocketAddr::from((params.gateway_ip, 8080));
        let consomme = Consomme::new(params);
        for protocol in [IpProtocol::Tcp, IpProtocol::Udp] {
            assert_eq!(
                consomme.state.resolve_flow_destination(&gateway, protocol),
                Some(FlowDestination::Host(gateway)),
            );
        }
    }
}

#[tracing_test]
fn static_ipv4_identity_is_exact_and_disables_ipv6_advertisement() {
    let mut params = ConsommeParams::new().unwrap();
    params
        .set_static_ipv4(
            Ipv4Addr::new(192, 168, 5, 37),
            28,
            Ipv4Addr::new(192, 168, 5, 33),
            [0x52, 0x54, 0, 168, 5, 33],
        )
        .unwrap();

    assert_eq!(params.client_ip, Ipv4Address::new(192, 168, 5, 37));
    assert_eq!(params.gateway_ip, Ipv4Address::new(192, 168, 5, 33));
    assert_eq!(params.net_mask, Ipv4Address::new(255, 255, 255, 240));
    assert_eq!(
        params.gateway_mac,
        EthernetAddress([0x52, 0x54, 0, 168, 5, 33])
    );
    assert!(!params.advertise_routable_ipv6);

    let consomme = Consomme::new(params);
    for protocol in [IpProtocol::Tcp, IpProtocol::Udp] {
        assert_eq!(
            consomme
                .state
                .resolve_flow_destination(&"192.168.5.33:8080".parse().unwrap(), protocol),
            Some(FlowDestination::GatewayLoopback(8080))
        );
    }
}

#[tracing_test]
fn gateway_loopback_can_be_denied_with_one_proxy_exception() {
    let mut params = ConsommeParams::new().unwrap();
    params
        .set_static_ipv4(
            Ipv4Addr::new(192, 168, 5, 37),
            28,
            Ipv4Addr::new(192, 168, 5, 33),
            [0x52, 0x54, 0, 168, 5, 33],
        )
        .unwrap();
    params.map_gateway_to_host_loopback = Some(false);
    params.gateway_loopback_proxy_port = Some(8443);
    let consomme = Consomme::new(params);

    for protocol in [IpProtocol::Tcp, IpProtocol::Udp] {
        for port in [8442, 8443, 8444] {
            let address = SocketAddr::from((Ipv4Addr::new(192, 168, 5, 33), port));
            let expected = (protocol == IpProtocol::Tcp && port == 8443)
                .then_some(FlowDestination::GatewayLoopback(8443));
            assert_eq!(
                consomme.state.resolve_flow_destination(&address, protocol),
                expected,
                "{protocol:?} port {port}"
            );
        }
    }
    assert_eq!(
        consomme
            .state
            .resolve_flow_destination(&"192.0.2.1:8443".parse().unwrap(), IpProtocol::Udp),
        Some(FlowDestination::Host("192.0.2.1:8443".parse().unwrap()))
    );
}

#[pal_async::async_test]
async fn gateway_proxy_exception_rejects_udp(driver: DefaultDriver) {
    let listener = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    listener.set_nonblocking(true).unwrap();
    let proxy_port = listener.local_addr().unwrap().port();
    let mut params = ConsommeParams::new().unwrap();
    params.gateway_loopback_proxy_port = Some(proxy_port);
    let guest_mac = params.client_mac;
    let gateway_mac = params.gateway_mac;
    let guest_ip = params.client_ip;
    let gateway_ip = params.gateway_ip;
    let mut consomme = Consomme::new(params);
    let mut client = TestClient::new(driver);

    for destination in [gateway_ip, Ipv4Addr::LOCALHOST] {
        let mut buf = [0u8; 1514];
        let len = build_ipv4_udp(
            &mut buf,
            guest_mac,
            gateway_mac,
            (guest_ip, 44444),
            (destination, proxy_port),
            b"proxy-exception-must-be-tcp",
        );
        let result = consomme
            .access(&mut client)
            .send(&buf[..len], &ChecksumState::NONE);
        assert!(
            matches!(result, Err(DropReason::DestinationNotAllowed)),
            "UDP proxy exception must be rejected, got {result:?}"
        );
    }
    assert_eq!(
        listener.recv(&mut [0; 64]).unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[tracing_test]
fn tcp_gateway_proxy_connects_to_the_host_service_not_a_guest_forward() {
    let server = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server.set_nonblocking(true).unwrap();
    let port = server.local_addr().unwrap().port();
    let mut params = ConsommeParams::new().unwrap();
    params.gateway_loopback_proxy_port = Some(port);
    let guest_ip = params.client_ip;
    let gateway_ip = params.gateway_ip;
    let mut buf = [0; 1514];
    let len = build_ipv4_syn(
        &mut buf,
        params.client_mac,
        params.gateway_mac,
        guest_ip,
        gateway_ip,
    );
    let mut ip = Ipv4Packet::new_unchecked(&mut buf[ETHERNET_HEADER_LEN..len]);
    let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
    tcp.set_dst_port(port);
    tcp.fill_checksum(&guest_ip.into(), &gateway_ip.into());

    let mut consomme = Consomme::new(params);
    let (thread, driver) = DriverThread::new();
    let mut client = TestClient::new(driver);
    let forward = Socket::new(Domain::IPV4, Type::STREAM, None).unwrap();
    forward
        .bind(&SocketAddr::from((Ipv4Addr::LOCALHOST, 0)).into())
        .unwrap();
    let mut access = consomme.access(&mut client);
    access.bind_tcp_port(forward, port).unwrap();
    access.send(&buf[..len], &ChecksumState::NONE).unwrap();
    let syn_ack = |packet: &[u8]| {
        let frame = EthernetFrame::new_checked(packet).unwrap();
        let ip = Ipv4Packet::new_checked(frame.payload()).unwrap();
        let tcp = TcpPacket::new_checked(ip.payload()).unwrap();
        ip.src_addr() == gateway_ip
            && ip.dst_addr() == guest_ip
            && tcp.syn()
            && tcp.ack()
            && tcp.src_port() == port
            && tcp.dst_port() == 44444
    };
    let wake = WakeChannel::new();
    wake.poll(&mut consomme, &mut client);
    if !client.received_packets.iter().any(|packet| syn_ack(packet)) {
        wake.wait_for_packet(&mut consomme, &mut client, syn_ack);
    }
    server.accept().unwrap();
    drop((client, consomme));
    thread.join();
}

#[tracing_test]
fn udp_gateway_and_mapped_peer_keep_distinct_reply_addresses() {
    let server = UdpSocket::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
    server
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let port = server.local_addr().unwrap().port();
    let mut params = ConsommeParams::new().unwrap();
    params.map_gateway_to_host_loopback = Some(true);
    let guest_ip = params.client_ip;
    let gateway_ip = params.gateway_ip;
    let guest_mac = params.client_mac;
    let gateway_mac = params.gateway_mac;
    let mut consomme = Consomme::new(params);
    let IpAddr::V4(alias) = consomme
        .create_virtual_address(Ipv4Addr::LOCALHOST.into())
        .unwrap()
    else {
        panic!("expected an IPv4 alias")
    };
    let (thread, driver) = DriverThread::new();
    let mut client = TestClient::new(driver);
    let wake = WakeChannel::new();

    // Same guest port, host address, and host service. Deliver the replies in
    // reverse order to rule out remembering just the most recent destination.
    let mut replies = Vec::new();
    for (addr, payload) in [(gateway_ip, b"G"), (alias, b"A")] {
        let mut buf = [0; 1514];
        let len = build_ipv4_udp(
            &mut buf,
            guest_mac,
            gateway_mac,
            (guest_ip, 44444),
            (addr, port),
            payload,
        );
        consomme
            .access(&mut client)
            .send(&buf[..len], &ChecksumState::NONE)
            .unwrap();
        let mut bytes = [0; 4];
        let (n, peer) = server.recv_from(&mut bytes).unwrap();
        assert_eq!(&bytes[..n], payload);
        replies.push((addr, payload, peer));
    }
    for (addr, payload, peer) in replies.into_iter().rev() {
        wake.poll(&mut consomme, &mut client);
        server.send_to(payload, peer).unwrap();
        wake.wait_for_packet(&mut consomme, &mut client, |packet| {
            let frame = EthernetFrame::new_checked(packet).unwrap();
            let ip = Ipv4Packet::new_checked(frame.payload()).unwrap();
            let udp = UdpPacket::new_checked(ip.payload()).unwrap();
            ip.src_addr() == addr
                && ip.dst_addr() == guest_ip
                && udp.src_port() == port
                && udp.dst_port() == 44444
                && udp.payload() == payload
        });
    }
    drop((client, consomme));
    thread.join();
}

#[tracing_test]
fn static_ipv4_identity_rejects_inconsistent_values() {
    let mut params = ConsommeParams::new().unwrap();
    for (guest, prefix, gateway) in [
        (2, 0, 1),
        (2, 31, 1),
        (2, 32, 1),
        (0, 24, 1),
        (255, 24, 1),
        (1, 24, 1),
        (2, 24, 9),
    ] {
        assert!(
            params
                .set_static_ipv4(
                    Ipv4Addr::new(10, 0, 0, guest),
                    prefix,
                    Ipv4Addr::new(10, 0, 0, gateway),
                    [2, 0, 0, 0, 0, 1]
                )
                .is_err()
        );
    }
}
