// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

use super::*;
use crate::cli_args::microvm::SnapshotGenerationIdCli;
use crate::cli_args::microvm::SnapshotTierCli;
use crate::microvm::RecaptureFixture;
use crate::microvm::recapture::tests::MEMORY_SIZE;
use crate::microvm::recapture::tests::NEXT_GENERATION;
use crate::microvm::recapture::tests::PARENT_GENERATION;
use clap::Parser;
use test_with_tracing::test;

pub(crate) fn launch_config(command_line: &str) -> Config {
    Config {
        load_mode: LoadMode::Linux {
            kernel: tempfile::tempfile().unwrap(),
            initrd: None,
            cmdline: command_line.to_owned(),
            enable_serial: false,
            isolation: openvmm_defs::config::LinuxIsolationConfig::None,
            boot_mode: openvmm_defs::config::LinuxDirectBootMode::MpTable,
            smbios: Default::default(),
        },
        floppy_disks: Vec::new(),
        ide_disks: Vec::new(),
        pcie_root_complexes: Vec::new(),
        pcie_ecam_below_4gb: false,
        pcie_devices: Vec::new(),
        pcie_switches: Vec::new(),
        pcie_generic_initiators: Vec::new(),
        vpci_devices: Vec::new(),
        numa: mesh::Message::new(()).parse().unwrap(),
        processor_topology: openvmm_defs::config::ProcessorTopologyConfig {
            proc_count: 1,
            vps_per_socket: None,
            enable_smt: None,
            arch: None,
        },
        hypervisor: Default::default(),
        chipset: mesh::Message::new(()).parse().unwrap(),
        vmbus: None,
        vtl2_vmbus: None,
        #[cfg(windows)]
        kernel_vmnics: Vec::new(),
        input: mesh::Receiver::new(),
        framebuffer: None,
        vga_firmware: None,
        vtl2_gfx: false,
        virtio_devices: Vec::new(),
        #[cfg(windows)]
        vpci_resources: Vec::new(),
        vmgs: None,
        firmware_event_send: None,
        debugger_rpc: None,
        vmbus_devices: Vec::new(),
        chipset_devices: Vec::new(),
        pci_chipset_devices: Vec::new(),
        isa_dma_controller: None,
        chipset_capabilities: vmotherboard::options::VmChipsetCapabilities {
            with_ioapic: true,
            with_pic: true,
            with_pit: true,
            with_generic_isa_dma: false,
            with_psp: false,
            with_guest_watchdog: false,
            acpi_power_button_gsi: None,
            with_i440bx_host_pci_bridge: false,
            dt_com_ports: [false; 4],
            dt_pl011_uarts: false,
        },
        layout: mesh::Message::new(()).parse().unwrap(),
        rtc_delta_milliseconds: 0,
        machine_profile: openvmm_defs::microvm::MachineProfile::Microvm,
        microvm: Default::default(),
    }
}

#[test]
fn recapturable_restore_does_not_allocate_automatic_memory() {
    for tier in [
        SnapshotTierCli::WorkloadStart,
        SnapshotTierCli::InstanceCheckpoint,
    ] {
        for ram_upper in [false, true] {
            let fixture = RecaptureFixture::new(Some(tier), ram_upper, Some(MEMORY_SIZE * 2));
            let mut opt = fixture.options();
            let restore = super::super::prepare_restore(&mut opt, Some(&fixture.opened())).unwrap();
            let command_line = &fixture
                .manifest
                .machine_contract
                .as_ref()
                .unwrap()
                .effective_command_line;
            let config = launch_config(command_line);
            // Changing cold-capture options cannot replace the validated successor policy.
            opt.microvm.snapshot_tier = Some(SnapshotTierCli::Platform);
            opt.microvm.snapshot_generation_id = Some(SnapshotGenerationIdCli([0x33; 16]));
            opt.microvm.snapshot_scratch_restore_mode =
                Some(SnapshotScratchRestoreModeCli::DirectClaimed);
            opt.microvm.memory_capacity = Some(vmm_cli::MemorySize(MEMORY_SIZE * 3));
            let mut launch =
                MicrovmLaunch::new(&opt, &config, MicrovmResources::default(), restore).unwrap();
            assert!(matches!(
                launch.capture_memory,
                Some(CaptureMemory::RestoredWorkerMapping(_))
            ));
            assert!(launch.capture_shared_memory("kvm").unwrap().is_none());
            assert!(launch.memory_backing_file(&opt).is_none());
            assert_eq!(
                fs_err::read_dir(fixture.directory.path()).unwrap().count(),
                if ram_upper { 1 } else { 2 }
            );
            let controller = launch.into_controller(&opt, "kvm".to_owned(), None);
            assert_eq!(controller.snapshot_tier, Some(tier));
            assert_eq!(
                controller.snapshot_generation_id,
                Some(if ram_upper {
                    PARENT_GENERATION
                } else {
                    NEXT_GENERATION
                })
            );
            assert_eq!(
                controller.snapshot_scratch_restore_mode,
                SnapshotScratchRestoreModeCli::PrivateCopy
            );
            assert_eq!(controller.memory_capacity, Some(MEMORY_SIZE * 2));
            assert!(matches!(
                controller.capture_memory,
                Some(CaptureMemory::RestoredWorkerMapping(_))
            ));
        }
    }
}

#[test]
fn shared_cold_capture_retains_automatic_backing_and_exact_handle_checks() {
    let directory = tempfile::tempdir().unwrap();
    let mut opt = Options::try_parse_from(["openvmm", "--machine", "microvm"]).unwrap();
    opt.memory.size = Some(vmm_cli::MemorySize(4096));
    opt.microvm.snapshot_destination = Some(directory.path().join("B"));
    let config = launch_config("init=/test");
    let mut launch = MicrovmLaunch::new(
        &opt,
        &config,
        MicrovmResources::default(),
        MicrovmRestore::default(),
    )
    .unwrap();
    assert!(launch.capture_shared_memory("mshv").unwrap().is_some());
    let path = launch.memory_backing_file(&opt).unwrap();
    assert!(
        path.file_name()
            .unwrap()
            .to_string_lossy()
            .starts_with(".openvmm-microvm-memory-")
    );
    let memory = launch.capture_memory.as_ref().unwrap();
    memory.validate(Some(&path), 4096).unwrap();
    assert!(memory.validate(None, 4096).is_err());
    assert!(
        memory
            .validate(Some(&path.with_extension("other")), 4096)
            .is_err()
    );
    assert!(memory.validate(Some(&path), 8192).is_err());
    assert_eq!(fs_err::metadata(&path).unwrap().len(), 4096);
    drop(launch);
    assert!(!path.exists());
}

#[test]
fn destination_checks_do_not_depend_on_automatic_memory() {
    let directory = tempfile::tempdir().unwrap();
    let mut opt = Options::try_parse_from(["openvmm", "--machine", "microvm"]).unwrap();
    opt.memory.size = Some(vmm_cli::MemorySize(4096));
    opt.memory.file = Some(directory.path().join("memory"));
    fs_err::write(opt.memory.file.as_ref().unwrap(), vec![0; 4096]).unwrap();
    let config = launch_config("init=/test");
    for destination in [
        directory.path().to_owned(),
        directory.path().join("missing").join("B"),
    ] {
        opt.microvm.snapshot_destination = Some(destination);
        assert!(
            MicrovmLaunch::new(
                &opt,
                &config,
                MicrovmResources::default(),
                MicrovmRestore::default()
            )
            .is_err()
        );
    }
}

#[test]
fn cli_cold_mapping_uses_resolved_backend_and_automatic_provenance() {
    for backend in ["kvm", "mshv", "whp"] {
        for explicit in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let mut opt = Options::try_parse_from(["openvmm", "--machine", "microvm"]).unwrap();
            opt.memory.size = Some(vmm_cli::MemorySize(4096));
            opt.microvm.snapshot_destination = Some(directory.path().join("B"));
            if explicit {
                opt.memory.file = Some(directory.path().join("explicit"));
            }

            let mut launch = MicrovmLaunch::new(
                &opt,
                &launch_config("init=/test"),
                MicrovmResources::default(),
                MicrovmRestore::default(),
            )
            .unwrap();
            let shared = launch.capture_shared_memory(backend).unwrap();
            let memfd = cfg!(target_os = "linux") && backend == "kvm" && !explicit;
            assert_eq!(shared.is_none(), memfd);
            let backing = launch.take_cold_memory_copy();
            assert_eq!(backing.is_some(), memfd);
            if let Some(mut backing) = backing {
                use std::io::Seek;
                let Some(CaptureMemory::ColdMemfd { handle, .. }) = &launch.capture_memory else {
                    panic!("cold memfd provenance missing")
                };
                let mut observer = handle;
                backing.file.seek(std::io::SeekFrom::Start(17)).unwrap();
                assert_eq!(observer.stream_position().unwrap(), 0);
            }
        }
    }
}

#[test]
fn copy_pause_refuses_every_non_memfd_selection() {
    for backend in ["kvm", "mshv", "whp"] {
        for explicit in [false, true] {
            let directory = tempfile::tempdir().unwrap();
            let mut opt = Options::try_parse_from(["openvmm", "--machine", "microvm"]).unwrap();
            opt.memory.size = Some(vmm_cli::MemorySize(4096));
            opt.microvm.snapshot_destination = Some(directory.path().join("B"));
            opt.microvm.x_snapshot_memory_copy_pause = Some(directory.path().join("pause"));
            if explicit {
                opt.memory.file = Some(directory.path().join("explicit"));
            }
            let mut launch = MicrovmLaunch::new(
                &opt,
                &launch_config("init=/test"),
                MicrovmResources::default(),
                MicrovmRestore::default(),
            )
            .unwrap();
            let result = launch.capture_shared_memory(backend);
            assert_eq!(
                result.is_ok(),
                cfg!(target_os = "linux") && backend == "kvm" && !explicit
            );
            if let Err(error) = result {
                assert!(error.to_string().contains("automatic Linux/KVM cold memfd"));
            }
        }
    }
}

#[test]
fn overlay_pause_requires_a_direct_claimed_restore() {
    for restore in [false, true] {
        let directory = tempfile::tempdir().unwrap();
        let mut opt = Options::try_parse_from(["openvmm", "--machine", "microvm"]).unwrap();
        opt.microvm.snapshot_destination = Some(directory.path().join("B"));
        opt.microvm.x_snapshot_memory_overlay_pause = Some(directory.path().join("pause"));
        if restore {
            opt.restore_snapshot = Some(directory.path().join("A"));
        }
        let result = MicrovmLaunch::new(
            &opt,
            &launch_config("init=/test"),
            MicrovmResources::default(),
            MicrovmRestore::default(),
        );
        let Err(error) = result else {
            panic!("inactive overlay pause was accepted")
        };
        assert!(
            error
                .to_string()
                .contains("requires a direct-claimed restore")
        );
    }
}
