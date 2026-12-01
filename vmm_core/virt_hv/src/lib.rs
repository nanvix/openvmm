// Copyright (c) 2026 Pedro Henrique Penna.
// Licensed under the MIT License.

//! hv implementation of the `virt` traits.
//!
//! hv's `docs/openvmm-integration.md` specifies the contracts that this
//! backend relies on: the hypercalls behind `libhv`, the run page, the exit
//! messages, and the kick protocol. Interrupts go through the user-mode local
//! APIC (`virt_support_apic`), as in WHP's user-mode APIC mode: the VMM picks
//! the events, and hv injects them when it dispatches the VP.

#![cfg(all(target_os = "linux", guest_arch = "x86_64", guest_is_native))]
// UNSAFETY: Implementing the unsafe `PartitionMemoryMap::map_range`.
#![expect(unsafe_code)]

mod state;
mod vp;

pub use vp::HvProcessor;
pub use vp::HvProcessorBinder;

use hvdef::Vtl;
use inspect::Inspect;
use std::sync::Arc;
use thiserror::Error;
use virt::CpuidLeaf;
use virt::CpuidLeafSet;
use virt::PartitionConfig;
use virt::ProtoPartitionConfig;
use virt::VpIndex;
use virt::irqcon::IoApicRouting;
use virt::irqcon::IrqRoutes;
use virt::irqcon::MsiRequest;
use virt_support_apic::LocalApicSet;
use vm_topology::processor::x86::ApicMode;
use vm_topology::processor::x86::X86VpInfo;
use vmcore::reference_time::ReferenceTimeSource;
use x86defs::cpuid::CpuidFunction;
use x86defs::cpuid::VersionAndFeaturesEcx;

/// An hv backend error.
#[derive(Debug, Error)]
pub enum Error {
    /// A libhv request failed.
    #[error("hv request failed")]
    Hv(#[from] libhv::Error),
    /// hv runs only non-isolated children.
    #[error("isolated partitions are not supported")]
    IsolationNotSupported,
    /// hv has no VTLs.
    #[error("VTL2 is not supported")]
    Vtl2NotSupported,
    /// The CPUID policy contradicts the processor topology.
    #[error("the CPUID policy does not match the processor topology")]
    Capabilities(#[source] virt::PartitionCapabilitiesError),
    /// The topology leaves need a known processor vendor.
    #[error("failed to compute the topology CPUID leaves")]
    TopologyCpuid(#[source] virt::x86::topology::UnknownVendor),
    /// A restored APIC state has an invalid APIC base.
    #[error("invalid APIC base")]
    InvalidApicBase(#[source] virt_support_apic::InvalidApicBase),
    /// The backend does not support the operation.
    #[error("operation not supported by the hv backend")]
    NotSupported,
}

/// Returns whether hvdrv's device node exists.
pub fn is_available() -> std::io::Result<bool> {
    match std::fs::metadata(libhv::DEVICE_PATH) {
        Ok(_) => Ok(true),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(err) => Err(err),
    }
}

/// The hv hypervisor backend.
pub struct Hv {
    hv: libhv::Hv,
}

impl Hv {
    /// Creates the backend from an open `/dev/hv`.
    pub fn from_file(device: std::fs::File) -> Self {
        Self {
            hv: libhv::Hv::from_file(device),
        }
    }
}

impl virt::Hypervisor for Hv {
    type ProtoPartition<'a> = HvProtoPartition<'a>;
    type Partition = HvPartition;
    type Error = Error;

    fn platform_info(&self) -> virt::PlatformInfo {
        virt::PlatformInfo {}
    }

    fn new_partition<'a>(
        &'a mut self,
        config: ProtoPartitionConfig<'a>,
    ) -> Result<HvProtoPartition<'a>, Error> {
        if config.isolation.is_isolated() {
            return Err(Error::IsolationNotSupported);
        }
        if config
            .hv_config
            .as_ref()
            .is_some_and(|hv| hv.vtl2.is_some())
        {
            return Err(Error::Vtl2NotSupported);
        }
        let supported = self
            .hv
            .supported_cpuid()?
            .into_iter()
            .map(|entry| {
                let leaf = CpuidLeaf::new(entry.function, entry.result);
                entry.index.map_or(leaf, |index| leaf.indexed(index))
            })
            .collect();
        let partition = self.hv.create_partition(&libhv::PartitionConfig {
            vp_count: config.processor_topology.vp_count(),
        })?;
        Ok(HvProtoPartition {
            config,
            partition,
            cpuid: CpuidLeafSet::new(supported),
        })
    }
}

/// A partition that is not built yet.
pub struct HvProtoPartition<'a> {
    config: ProtoPartitionConfig<'a>,
    partition: libhv::Partition,
    cpuid: CpuidLeafSet,
}

impl virt::ProtoPartition for HvProtoPartition<'_> {
    type Partition = HvPartition;
    type ProcessorBinder = HvProcessorBinder;
    type Error = Error;

    fn max_physical_address_size(&self) -> u8 {
        virt::x86::max_physical_address_size_from_cpuid(|eax, ecx| {
            self.cpuid.result(eax, ecx, &[0; 4])
        })
    }

    fn build(
        self,
        config: PartitionConfig<'_>,
    ) -> Result<(HvPartition, Vec<HvProcessorBinder>), Error> {
        let topology = self.config.processor_topology;
        let mut topology_leaves = Vec::new();
        virt::x86::topology::topology_cpuid(
            topology,
            &|eax, ecx| self.cpuid.result(eax, ecx, &[0; 4]),
            &mut topology_leaves,
        )
        .map_err(Error::TopologyCpuid)?;

        // The user-mode APIC has no TSC-deadline mode, and x2APIC must match
        // the topology.
        let mut hidden = VersionAndFeaturesEcx::new().with_tsc_deadline_tmr(true);
        if matches!(topology.apic_mode(), ApicMode::XApic) {
            hidden.set_x2_apic(true);
        }
        let mut leaves = self.cpuid.into_leaves();
        leaves.extend(config.cpuid);
        leaves.extend(topology_leaves);
        leaves.push(
            CpuidLeaf::new(CpuidFunction::VersionAndFeatures.0, [0; 4]).masked([
                0,
                0,
                hidden.into(),
                0,
            ]),
        );
        let cpuid = CpuidLeafSet::new(leaves);

        let caps = virt::PartitionCapabilities::from_cpuid(topology, &mut |eax, ecx| {
            cpuid.result(eax, ecx, &[0; 4])
        })
        .map_err(Error::Capabilities)?;

        let lapic = LocalApicSet::builder()
            .x2apic_capable(caps.x2apic)
            .hyperv_enlightenments(self.config.hv_config.is_some())
            .build();
        let mut hv_vps = Vec::new();
        for vp_info in topology.vps_arch() {
            let index = vp_info.base.vp_index.index();
            self.partition
                .set_vp_cpuid(index, &vp_cpuid(&cpuid, &vp_info))?;
            hv_vps.push((
                self.partition.create_vp(index)?,
                lapic.add_apic(&vp_info, false),
            ));
        }
        self.partition.finalize()?;

        let inner = Arc::new(HvPartitionInner {
            partition: self.partition,
            caps,
            vps: topology.vps_arch().map(vp::HvVpInner::new).collect(),
            lapic,
            irq_routes: IrqRoutes::new(),
        });
        let binders = hv_vps
            .into_iter()
            .zip(topology.vps_arch())
            .map(|((vp, apic), vp_info)| {
                let vp_index = vp_info.base.vp_index;
                let vmtime = self
                    .config
                    .vmtime
                    .access(format!("vp-{}", vp_index.index()));
                HvProcessorBinder::new(inner.clone(), vp, vp_index, apic, vmtime)
            })
            .collect();
        Ok((HvPartition { inner }, binders))
    }
}

/// Returns the CPUID results of one VP: the partition's, with its APIC ID.
fn vp_cpuid(cpuid: &CpuidLeafSet, vp_info: &X86VpInfo) -> Vec<libhv::CpuidEntry> {
    cpuid
        .leaves()
        .iter()
        .map(|leaf| {
            let mut result = leaf.result;
            match CpuidFunction(leaf.function) {
                CpuidFunction::VersionAndFeatures => {
                    result[1] = (result[1] & 0x00ff_ffff) | (vp_info.apic_id << 24);
                }
                CpuidFunction::ExtendedTopologyEnumeration
                | CpuidFunction::V2ExtendedTopologyEnumeration => result[3] = vp_info.apic_id,
                _ => {}
            }
            libhv::CpuidEntry {
                function: leaf.function,
                index: leaf.index,
                result,
            }
        })
        .collect()
}

/// A child partition running on hv.
#[derive(Inspect)]
pub struct HvPartition {
    #[inspect(flatten)]
    inner: Arc<HvPartitionInner>,
}

#[derive(Inspect)]
struct HvPartitionInner {
    #[inspect(skip)]
    partition: libhv::Partition,
    caps: virt::PartitionCapabilities,
    #[inspect(skip)]
    vps: Vec<vp::HvVpInner>,
    lapic: LocalApicSet,
    irq_routes: IrqRoutes,
}

impl HvPartitionInner {
    fn vp(&self, vp_index: VpIndex) -> &vp::HvVpInner {
        &self.vps[vp_index.index() as usize]
    }

    fn request_msi(&self, request: MsiRequest) {
        self.lapic
            .request_interrupt(request.address, request.data, |vp| self.vp(vp).wake());
    }
}

impl virt::Partition for HvPartition {
    fn initial_vp_state_source(&self) -> virt::InitialVpStateSource {
        virt::InitialVpStateSource::Registers
    }

    fn supports_reset(&self) -> Option<&dyn virt::ResetPartition<Error = Error>> {
        None
    }

    fn request_msi(&self, _vtl: Vtl, request: MsiRequest) {
        self.inner.request_msi(request);
    }

    fn caps(&self) -> &virt::PartitionCapabilities {
        &self.inner.caps
    }

    fn request_yield(&self, vp_index: VpIndex) {
        self.inner.vp(vp_index).request_yield();
    }
}

impl virt::X86Partition for HvPartition {
    fn ioapic_routing(&self) -> Arc<dyn IoApicRouting> {
        self.inner.clone()
    }

    fn pulse_lint(&self, vp_index: VpIndex, _vtl: Vtl, lint: u8) {
        let inner = &self.inner;
        inner
            .lapic
            .lint(vp_index, lint.into(), |vp| inner.vp(vp).wake());
    }
}

impl IoApicRouting for HvPartitionInner {
    fn set_irq_route(&self, irq: u8, request: Option<MsiRequest>) {
        self.irq_routes.set_irq_route(irq, request);
    }

    fn assert_irq(&self, irq: u8) {
        self.irq_routes
            .assert_irq(irq, |request| self.request_msi(request));
    }
}

impl virt::Hv1 for HvPartition {
    type Error = Error;
    type Device = virt::UnimplementedDevice;

    fn reference_time_source(&self) -> Option<ReferenceTimeSource> {
        None
    }

    fn new_virtual_device(
        &self,
    ) -> Option<&dyn virt::DeviceBuilder<Device = Self::Device, Error = Self::Error>> {
        None
    }

    fn synic(&self) -> anyhow::Result<Arc<dyn vmcore::synic::SynicPortAccess>> {
        anyhow::bail!("the hv backend does not emulate the synic")
    }
}

impl virt::PartitionMemoryMapper for HvPartition {
    fn memory_mapper(&self, vtl: Vtl) -> Arc<dyn virt::PartitionMemoryMap> {
        assert_eq!(vtl, Vtl::Vtl0);
        self.inner.clone()
    }
}

impl virt::PartitionMemoryMap for HvPartitionInner {
    unsafe fn map_range(
        &self,
        data: *mut u8,
        size: usize,
        addr: u64,
        writable: bool,
        exec: bool,
    ) -> anyhow::Result<()> {
        let flags = libhv::MapFlags {
            writable,
            executable: exec,
        };
        // SAFETY: The caller keeps the range mapped until it unmaps it.
        unsafe { self.partition.map_gpa_range(data, size, addr, flags)? };
        Ok(())
    }

    fn unmap_range(&self, addr: u64, size: u64) -> anyhow::Result<()> {
        Ok(self.partition.unmap_gpa_range(addr, size)?)
    }
}
