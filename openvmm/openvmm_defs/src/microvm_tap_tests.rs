// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;

fn tap_config() -> Config {
    let mut config = tests::valid_microvm_config();
    config.microvm.network = None;
    config.microvm.tap_network = Some(MicrovmTapNetworkConfig {
        guest_mac: "02:00:00:00:00:02".parse().unwrap(),
    });
    let LoadMode::Linux { cmdline, .. } = &mut config.load_mode else {
        unreachable!()
    };
    *cmdline = MICROVM_BASE_COMMAND_LINE.to_owned();
    config
}

#[cfg(target_os = "linux")]
mod linux {
    use super::*;
    use vm_resource::Resource;
    use vm_resource::ResourceId;
    use vm_resource::kind::VirtioDeviceHandle;

    #[derive(MeshPayload)]
    struct Console;
    impl ResourceId<VirtioDeviceHandle> for Console {
        const ID: &'static str = "virtio-console";
    }
    #[derive(MeshPayload)]
    struct ControlConsole;
    impl ResourceId<VirtioDeviceHandle> for ControlConsole {
        const ID: &'static str = MICROVM_VIRTIO_CONTROL_CONSOLE_ID;
    }
    #[derive(MeshPayload)]
    struct Block;
    impl ResourceId<VirtioDeviceHandle> for Block {
        const ID: &'static str = "virtio-blk";
    }

    fn prepared() -> Config {
        let mut config = tap_config();
        append_microvm_tap_virtio_discovery(&mut config).unwrap();
        config
    }

    #[test]
    fn tap_discovery_preserves_portable_non_network_inputs_and_fixed_slot() {
        for (consoles, ram_upper) in [(false, false), (true, false), (false, true)] {
            let mut config = tap_config();
            let prefix = if consoles {
                config
                    .virtio_devices
                    .push((VirtioBus::Mmio, Resource::new(Console)));
                config
                    .virtio_devices
                    .push((VirtioBus::Mmio, Resource::new(ControlConsole)));
                build_microvm_control_command_line(&[], true).unwrap()
            } else {
                build_microvm_command_line(
                    &if ram_upper {
                        vec!["nvx_overlay_upper=ramfs".to_owned()]
                    } else {
                        Vec::new()
                    },
                    false,
                )
                .unwrap()
            };
            config.microvm.filesystems = vec![
                MicrovmFilesystemConfig::new_aggregate(
                    "/workspace".to_owned(),
                    vec![
                        MicrovmFilesystemChildConfig::new(
                            "read".to_owned(),
                            MicrovmFilesystemAccess::ReadOnly,
                        )
                        .unwrap(),
                        MicrovmFilesystemChildConfig::new(
                            "write".to_owned(),
                            MicrovmFilesystemAccess::ReadWrite,
                        )
                        .unwrap(),
                    ],
                )
                .unwrap(),
            ];
            config.microvm.filesystem_bootstrap = true;
            if consoles || ram_upper {
                config
                    .microvm
                    .sandbox_blocks
                    .push(MicrovmSandboxBlockConfig {
                        role: MicrovmSandboxBlockRole::Distro,
                        read_only: true,
                    });
                config
                    .virtio_devices
                    .push((VirtioBus::Mmio, Resource::new(Block)));
                if !ram_upper {
                    config
                        .microvm
                        .sandbox_blocks
                        .push(MicrovmSandboxBlockConfig {
                            role: MicrovmSandboxBlockRole::Scratch,
                            read_only: false,
                        });
                    config
                        .virtio_devices
                        .push((VirtioBus::Mmio, Resource::new(Block)));
                }
            }
            let LoadMode::Linux { cmdline, .. } = &mut config.load_mode else {
                unreachable!()
            };
            *cmdline = prefix.clone();
            let mut portable = prefix;
            let identity = "10.0.0.2/24".parse::<MicrovmNetworkConfig>().unwrap();
            append_microvm_virtio_discovery(
                &mut portable,
                Some((&identity, None, None)),
                &config.microvm.filesystems,
                consoles,
                consoles,
                &config.microvm.sandbox_blocks,
            )
            .unwrap();
            append_microvm_tap_virtio_discovery(&mut config).unwrap();
            validate_machine_config(&config, Some("kvm")).unwrap();
            let LoadMode::Linux { cmdline, .. } = &config.load_mode else {
                unreachable!()
            };
            let expected = portable
                .split_ascii_whitespace()
                .filter(|token| !token.starts_with("virtnet_"))
                .collect::<Vec<_>>()
                .join(" ");
            assert_eq!(cmdline, &expected);
            assert_eq!(
                cmdline
                    .split_ascii_whitespace()
                    .filter(|token| *token == "virtio_mmio.device=0x1000@0xd0000000:16")
                    .count(),
                1
            );
            assert!(!cmdline.contains("virtnet_"));
        }
    }

    #[test]
    fn tap_identity_validation_rejects_conflicts_invalid_macs_and_standard() {
        let mut config = prepared();
        config.microvm.network = Some("10.0.0.2/24".parse().unwrap());
        assert!(
            validate_machine_config(&config, Some("kvm"))
                .unwrap_err()
                .to_string()
                .contains("mutually exclusive")
        );
        for mac in [
            "00:00:00:00:00:00",
            "01:00:00:00:00:02",
            "ff:ff:ff:ff:ff:ff",
        ] {
            let mut config = prepared();
            config.microvm.tap_network.as_mut().unwrap().guest_mac = mac.parse().unwrap();
            assert!(
                validate_machine_config(&config, Some("kvm"))
                    .unwrap_err()
                    .to_string()
                    .contains("nonzero unicast")
            );
        }
        let mut config = prepared();
        config.machine_profile = MachineProfile::Standard;
        let LoadMode::Linux { boot_mode, .. } = &mut config.load_mode else {
            unreachable!()
        };
        *boot_mode = LinuxDirectBootMode::Acpi;
        assert_eq!(
            validate_machine_config(&config, None)
                .unwrap_err()
                .to_string(),
            "TAP network identity requires the microVM profile"
        );
        for hypervisor in ["mshv", "whp"] {
            assert!(
                validate_machine_config(&prepared(), Some(hypervisor))
                    .unwrap_err()
                    .to_string()
                    .contains("Linux/KVM")
            );
        }
    }

    #[test]
    fn tap_requires_matching_nic_and_no_network_parameters() {
        for token in [
            "virtnet_ip=10.0.0.2",
            "virtnet_extra=1",
            "virtnet-extra=1",
            "\"virtnet-extra=1\"",
        ] {
            let mut config = prepared();
            let LoadMode::Linux { cmdline, .. } = &mut config.load_mode else {
                unreachable!()
            };
            cmdline.insert_str(MICROVM_BASE_COMMAND_LINE.len(), &format!(" {token}"));
            assert!(
                validate_machine_config(&config, Some("kvm"))
                    .unwrap_err()
                    .to_string()
                    .contains("virtnet_*")
            );
            let mut config = tap_config();
            let LoadMode::Linux { cmdline, .. } = &mut config.load_mode else {
                unreachable!()
            };
            cmdline.push_str(&format!(" {token}"));
            assert!(append_microvm_tap_virtio_discovery(&mut config).is_err());
        }
        let mut config = prepared();
        config
            .virtio_devices
            .retain(|(_, device)| device.id() != "virtio-net");
        assert!(
            validate_machine_config(&config, Some("kvm"))
                .unwrap_err()
                .to_string()
                .contains("configured together")
        );
        let mut config = prepared();
        config.microvm.tap_network = None;
        assert!(
            validate_machine_config(&config, Some("kvm"))
                .unwrap_err()
                .to_string()
                .contains("configured together")
        );
        let mut config = prepared();
        assert!(append_microvm_tap_virtio_discovery(&mut config).is_err());
        let mut config = tap_config();
        let LoadMode::Linux { cmdline, .. } = &mut config.load_mode else {
            unreachable!()
        };
        *cmdline = "x".repeat(MICROVM_COMMAND_LINE_MAX_SIZE - 1);
        assert!(
            append_microvm_tap_virtio_discovery(&mut config)
                .unwrap_err()
                .to_string()
                .contains("limit")
        );
    }
}

#[cfg(not(target_os = "linux"))]
#[test]
fn tap_machine_configuration_requires_linux() {
    let mut config = tap_config();
    append_microvm_tap_virtio_discovery(&mut config).unwrap();
    assert!(
        validate_machine_config(&config, Some("kvm"))
            .unwrap_err()
            .to_string()
            .contains("Linux/KVM")
    );
}
