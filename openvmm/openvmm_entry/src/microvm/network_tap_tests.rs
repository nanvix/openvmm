// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

#![cfg(guest_arch = "x86_64")]

use super::*;
use clap::Parser;
#[cfg(not(target_os = "linux"))]
use test_with_tracing::test;

#[cfg(not(target_os = "linux"))]
#[test]
fn tap_options_require_linux_without_touching_descriptors() {
    assert!(Options::try_parse_from(["openvmm", "--network-profile", "tap"]).is_err());
    assert!(Options::try_parse_from(["openvmm", "--net-tap-fd", "3"]).is_err());
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use crate::microvm::network::effective_microvm_network;
    use crate::microvm::network::microvm_tap_network_device;
    use openvmm_defs::microvm::MICROVM_VIRTIO_NET_FEATURES;
    use openvmm_defs::microvm::MicrovmTapNetworkConfig;
    use std::fs::File;
    use std::io::Read;
    use std::os::fd::OwnedFd;
    use std::os::unix::net::UnixStream;
    use test_with_tracing::test;

    const TAP_ARGS: &[&str] = &[
        "openvmm",
        "--machine",
        "microvm",
        "--network-profile",
        "tap",
        "--net-tap-fd",
        "2147483647",
        "--net-mac",
        "02:00:00:00:00:02",
    ];

    fn tap_options() -> Options {
        Options::try_parse_from(TAP_ARGS).unwrap()
    }

    fn identity() -> MicrovmTapNetworkConfig {
        MicrovmTapNetworkConfig {
            guest_mac: "02:00:00:00:00:02".parse().unwrap(),
        }
    }

    fn inject(builder: &mut MicrovmConfigBuilder<'_>, fd: OwnedFd) {
        builder.network = Some(EffectiveMicrovmNetwork::from_owned_tap(identity(), fd));
    }

    fn peer() -> (OwnedFd, UnixStream) {
        let (owned, peer) = UnixStream::pair().unwrap();
        peer.set_nonblocking(true).unwrap();
        (owned.into(), peer)
    }

    fn assert_live(peer: &mut UnixStream) {
        assert_eq!(
            peer.read(&mut [0]).unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn tap_cli_parsing_and_validation_are_pure_and_require_a_complete_identity() {
        tap_options().validate_microvm_options().unwrap();
        for value in ["0", "1", "2", "-1", "2147483648", "not-a-descriptor"] {
            assert!(
                Options::try_parse_from(["openvmm", &format!("--net-tap-fd={value}")]).is_err()
            );
        }
        for missing in ["fd", "mac", "profile", "portable", "standard", "small-fd"] {
            let mut opt = tap_options();
            match missing {
                "fd" => opt.microvm.net_tap_fd = None,
                "mac" => opt.microvm.net_mac = None,
                "profile" => opt.microvm.network_profile = None,
                "portable" => {
                    opt.microvm.network_profile =
                        Some(cli_args::microvm::MicrovmNetworkProfileCli::Portable)
                }
                "standard" => opt.machine = MachineProfileCli::Standard,
                "small-fd" => opt.microvm.net_tap_fd = Some(2),
                _ => unreachable!(),
            }
            assert!(opt.validate_microvm_options().is_err(), "{missing}");
        }
        for mac in [
            "00:00:00:00:00:00",
            "01:00:00:00:00:02",
            "ff:ff:ff:ff:ff:ff",
        ] {
            let mut opt = tap_options();
            opt.microvm.net_mac = Some(mac.parse().unwrap());
            assert!(opt.validate_microvm_options().is_err(), "{mac}");
        }
    }

    #[test]
    fn tap_cli_rejects_portable_policy_and_named_tap() {
        for extra in [
            vec!["--net", "10.0.0.2/24"],
            vec!["--net-tap", "tap0"],
            vec!["--network-egress", "allow"],
            vec!["--network-ingress", "allow"],
            vec!["--allow-host", "192.0.2.0/24"],
            vec!["--block-host", "192.0.2.0/24"],
            vec!["--allow-endpoint", "192.0.2.1:443"],
            vec!["--network-egress-allow", "192.0.2.0/24:tcp:443"],
            vec!["--network-egress-deny", "192.0.2.0/24:tcp:443"],
            vec!["--host-loopback", "deny"],
            vec!["--host-loopback", "allow"],
            vec![
                "--host-loopback",
                "deny",
                "--network-proxy",
                "10.0.0.1:8080",
            ],
            vec![
                "--host-loopback",
                "allow",
                "--host-loopback-forward",
                "tcp:8080:80",
            ],
            vec!["--restore-snapshot", "snapshot", "--restore-network-policy"],
        ] {
            let result =
                Options::try_parse_from(TAP_ARGS.iter().copied().chain(extra.iter().copied()))
                    .map_err(anyhow::Error::from)
                    .and_then(|opt| opt.validate_microvm_options());
            assert!(result.is_err(), "{extra:?}");
        }
        let saved = crate::microvm::network::tests::network_contract();
        assert!(
            effective_microvm_network(&tap_options(), Some(&saved))
                .unwrap_err()
                .to_string()
                .contains("unsupported network policy or addressing")
        );
    }

    #[test]
    fn tap_device_and_attachment_are_portable_without_host_addressing() {
        let network = EffectiveMicrovmNetwork::from_owned_tap(
            identity(),
            File::open("/dev/null").unwrap().into(),
        );
        let attachment = network.attachment();
        assert_eq!(attachment.stable_id, "net:microvm0");
        assert_eq!(attachment.kind, "virtio-net");
        assert!(attachment.required);
        assert_eq!(attachment.reconnect_policy, "require-inherited-attachment");
        assert_eq!(attachment.identity_kind, "tap-fd");
        assert_eq!(attachment.identity.as_slice(), b"linux-tap-vnet-hdr-1q");
        assert_eq!(attachment.reconnect_timeout_ms, 0);
        assert_eq!(attachment.length, 0);
        let device =
            microvm_tap_network_device(&identity(), File::open("/dev/null").unwrap().into());
        assert_eq!(device.mac_address, identity().guest_mac);
        assert_eq!(device.max_queues, Some(1));
        assert!(!device.enable_rx_gso);
        assert!(device.save_restore);
        assert!(device.egress_policy.is_none());
        assert!(device.static_ipv4.is_none());
        assert_eq!(device.effective_features, Some(MICROVM_VIRTIO_NET_FEATURES));
        assert_eq!(device.endpoint.id(), "tap");
    }

    fn tap_contract() -> openvmm_helpers::snapshot::microvm::SnapshotMachineContract {
        let mut contract = crate::microvm::network::tests::network_contract();
        contract.microvm_network =
            Some(openvmm_helpers::snapshot::microvm::SnapshotMicrovmNetwork::tap(&identity()));
        contract
            .attachments
            .retain(|attachment| attachment.stable_id != "net:microvm0");
        contract
            .attachments
            .push(openvmm_helpers::snapshot::microvm::microvm_tap_network_attachment());
        contract
    }

    #[test]
    fn tap_restore_checks_identity_before_claiming_the_descriptor() {
        use crate::microvm::network::validate_tap_restore;
        let contract = tap_contract();
        validate_tap_restore(&identity(), &contract).unwrap();
        let changed = MicrovmTapNetworkConfig {
            guest_mac: "02:00:00:00:00:03".parse().unwrap(),
        };
        assert!(validate_tap_restore(&changed, &contract).is_err());
        for mutation in 0..6 {
            let mut contract = contract.clone();
            match mutation {
                0 => contract.microvm_network = None,
                1 => contract
                    .devices
                    .retain(|device| device.stable_id != "net:microvm0"),
                2 => contract.devices.push(
                    contract
                        .devices
                        .iter()
                        .find(|device| device.stable_id == "net:microvm0")
                        .unwrap()
                        .clone(),
                ),
                3 => {
                    contract
                        .devices
                        .iter_mut()
                        .find(|device| device.stable_id == "net:microvm0")
                        .unwrap()
                        .queue_count = 4
                }
                4 => contract
                    .attachments
                    .push(contract.attachments.last().unwrap().clone()),
                5 => contract.attachments.last_mut().unwrap().identity.push(0),
                _ => unreachable!(),
            }
            assert!(
                validate_tap_restore(&identity(), &contract).is_err(),
                "{mutation}"
            );
        }
        for extra in [
            vec!["--snapshot-destination", "snapshot"],
            vec!["--restore-snapshot", "snapshot"],
        ] {
            let options = Options::try_parse_from(TAP_ARGS.iter().copied().chain(extra)).unwrap();
            options.validate_microvm_options().unwrap();
        }
        assert!(
            format!(
                "{:#}",
                effective_microvm_network(&tap_options(), Some(&contract)).unwrap_err()
            )
            .contains("failed to duplicate inherited")
        );
    }

    #[test]
    fn builder_takes_tap_once_and_transfers_descriptor_ownership_to_the_device() {
        let opt = Options::try_parse_from(["openvmm", "--machine", "microvm"]).unwrap();
        let restore = MicrovmRestore::default();
        let mut builder = MicrovmConfigBuilder::new(&opt, &restore).unwrap();
        let (fd, mut peer) = peer();
        inject(&mut builder, fd);
        assert_live(&mut peer);
        let mut devices = Vec::new();
        builder
            .add_virtio_devices(&mut |bus, device| devices.push((bus, device)))
            .unwrap();
        assert_eq!(
            devices
                .iter()
                .filter(|(_, device)| device.id() == "virtio-net")
                .count(),
            1
        );
        let (bus, _) = devices
            .iter()
            .find(|(_, device)| device.id() == "virtio-net")
            .unwrap();
        assert!(matches!(bus, VirtioBusCli::Mmio));
        let mut callbacks = 0;
        assert!(
            builder
                .add_virtio_devices(&mut |_, _| callbacks += 1)
                .unwrap_err()
                .to_string()
                .contains("already been consumed")
        );
        assert_eq!(callbacks, 0);
        drop(builder);
        assert_live(&mut peer);
        drop(devices);
        assert_eq!(peer.read(&mut [0]).unwrap(), 0);
    }

    #[test]
    fn abandoned_builder_and_later_startup_error_close_only_the_owned_descriptor() {
        let opt = Options::try_parse_from(["openvmm", "--machine", "microvm"]).unwrap();
        let restore = MicrovmRestore::default();
        for fail_startup in [false, true] {
            let mut builder = MicrovmConfigBuilder::new(&opt, &restore).unwrap();
            let (fd, mut peer) = peer();
            inject(&mut builder, fd);
            assert_live(&mut peer);
            if fail_startup {
                let mut config = crate::microvm::launch::tests::launch_config(
                    openvmm_defs::microvm::MICROVM_BASE_COMMAND_LINE,
                );
                let mut resources = MicrovmResources::default();
                assert!(
                    builder
                        .finish(&mut config, &mut resources)
                        .unwrap_err()
                        .to_string()
                        .contains("configured together")
                );
            } else {
                drop(builder);
            }
            assert_eq!(peer.read(&mut [0]).unwrap(), 0);
        }
    }

    #[test]
    fn builder_finishes_tap_identity_and_discovery_for_the_emitted_mmio_nic() {
        pal_async::DefaultPool::run_with(async |driver| {
            let kernel = tempfile::NamedTempFile::new().unwrap();
            let opt = Options::try_parse_from([
                "openvmm",
                "--machine",
                "microvm",
                "--single-process",
                "--hypervisor",
                "kvm",
                "--kernel",
                kernel.path().to_str().unwrap(),
            ])
            .unwrap();
            let restore = MicrovmRestore::default();
            let mesh = crate::VmmMesh::new(&driver, true).unwrap();
            let (mut config, _) =
                crate::vm_config_from_command_line(driver.clone(), &mesh, &opt, &restore)
                    .await
                    .unwrap();
            mesh.shutdown().await;
            let mut builder = MicrovmConfigBuilder::new(&opt, &restore).unwrap();
            inject(&mut builder, File::open("/dev/null").unwrap().into());
            let mut devices = Vec::new();
            builder
                .add_virtio_devices(&mut |bus, device| devices.push((bus, device)))
                .unwrap();
            assert_eq!(
                devices
                    .iter()
                    .filter(|(_, device)| device.id() == "virtio-net")
                    .count(),
                1
            );
            config.virtio_devices = devices
                .into_iter()
                .map(|(bus, device)| {
                    assert!(matches!(bus, VirtioBusCli::Mmio));
                    (openvmm_defs::config::VirtioBus::Mmio, device)
                })
                .collect();
            let LoadMode::Linux { cmdline, .. } = &mut config.load_mode else {
                unreachable!()
            };
            *cmdline =
                build_effective_microvm_command_line(&[], opt.processors, false, false, None, None)
                    .unwrap();
            let mut resources = MicrovmResources::default();
            builder.finish(&mut config, &mut resources).unwrap();
            assert!(config.microvm.network.is_none());
            assert_eq!(config.microvm.tap_network, Some(identity()));
            let LoadMode::Linux { cmdline, .. } = &config.load_mode else {
                unreachable!()
            };
            assert_eq!(
                cmdline
                    .split_ascii_whitespace()
                    .filter(|token| *token == "virtio_mmio.device=0x1000@0xd0000000:16")
                    .count(),
                1
            );
            assert!(!cmdline.contains("virtnet_"));
        });
    }
}
