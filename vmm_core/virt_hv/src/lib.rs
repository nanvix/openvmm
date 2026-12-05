// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! hv implementation of the `virt` traits, over hv's libhv and hvdrv's `/dev/hv`.
//!
//! hv is a type-1 hypervisor whose root partition runs Linux. OpenVMM runs in the root, and it
//! creates and runs child partitions through hvdrv's `/dev/hv`, which libhv wraps. hv's
//! `docs/openvmm-integration.md` gives the contracts that this backend relies on: the hypercalls
//! behind libhv, the run page, the exit messages, and the kick protocol. The local APIC is the
//! VMM's (`virt_support_apic`), as in WHP's user-mode APIC mode: the VMM picks the events, and hv
//! injects them when it dispatches the VP.

#![cfg(all(target_os = "linux", guest_arch = "x86_64", guest_is_native))]

mod apic;
mod cpuid;
mod emulate;
mod exit;
mod hv1;
mod hypercall;
mod kick;
mod memory;
mod msr;
mod state;
mod vp;

#[cfg(test)]
mod tests;

pub use vp::HvProcessor;
pub use vp::HvProcessorBinder;

use guestmem::GuestMemory;
use hvdef::Vtl;
use inspect::Inspect;
use libhv::hv_abi::partition::Property;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use virt::PartitionConfig;
use virt::ProtoPartitionConfig;
use virt::VpIndex;
use virt::irqcon::MsiRequest;
use vmcore::reference_time::ReferenceTimeSource;
use vp::HvVpInner;

/// An error of the hv backend.
#[derive(Debug, Error)]
pub enum Error {
    /// A request to hvdrv failed.
    #[error(transparent)]
    Hv(#[from] libhv::Error),
    /// hv runs only children without isolation.
    #[error("isolated partitions are not supported")]
    IsolationNotSupported,
    /// hv has no VTLs.
    #[error("VTL2 is not supported")]
    Vtl2NotSupported,
    /// The topology has more VPs than hv allows a partition.
    #[error("{0} VPs requested, but hv allows at most {1} per partition")]
    TooManyVps(u32, u32),
    /// The topology leaves need a known processor vendor.
    #[error("failed to compute the topology CPUID leaves")]
    TopologyCpuid(#[source] virt::x86::topology::UnknownVendor),
    /// The CPUID policy contradicts the processor topology.
    #[error("the CPUID policy does not match the processor topology")]
    Capabilities(#[source] virt::PartitionCapabilitiesError),
    /// The kick signal's handler couldn't be set up.
    #[error("failed to set up the kick signal")]
    KickSignal(#[source] Arc<std::io::Error>),
    /// hv found an invalid register value when it dispatched the VP.
    #[error("VP {0} has an invalid register value")]
    InvalidVpRegisterValue(u32),
    /// hv ended a dispatch with a message of a type that hv-abi v0 doesn't define.
    #[error("unknown exit message type {0:#x}")]
    UnknownExit(u32),
    /// The backend doesn't handle the exit yet.
    #[error("unhandled {0} exit")]
    UnhandledExit(&'static str),
    /// The backend doesn't support the operation.
    #[error("operation not supported by the hv backend")]
    NotSupported,
    /// The APIC state names an APIC base that the APIC can't take.
    #[error("invalid APIC base")]
    InvalidApicBase(#[source] virt_support_apic::InvalidApicBase),
    /// hv didn't take the CR8 that a write of the APIC's task priority set.
    #[error("failed to set CR8 to the APIC's task priority")]
    SetCr8(#[source] libhv::Error),
}

/// The hv backend: an open `/dev/hv`, through which the VMM creates and runs its child
/// partitions.
pub struct Hv {
    hv: libhv::Hv,
    /// The root's CPUID, which a child's starts from.
    cpuid: cpuid::CpuidFn,
    /// Reads the root's TSC, which a child's HV#1 reference time follows.
    rdtsc: fn() -> u64,
    /// The shortest period of a child's periodic synthetic timers.
    periodic_timer_floor: Duration,
}

/// The shortest period of a child's periodic synthetic timers by default: zero, which is no floor,
/// so every timer keeps the period that the guest programs. [`Hv::set_periodic_timer_floor`] sets
/// the floor: a non-zero one applies to the partitions created after it, and zero clears it.
pub const DEFAULT_PERIODIC_TIMER_FLOOR: Duration = Duration::ZERO;

impl Hv {
    /// Opens `/dev/hv`, which exists while hv runs with hvdrv loaded, and which only root may
    /// open.
    pub fn new() -> Result<Self, Error> {
        Ok(Self::from_libhv(libhv::Hv::open()?))
    }

    /// Takes an open `/dev/hv`, such as one that a more privileged process passed on.
    pub fn from_file(file: std::fs::File) -> Self {
        Self::from_libhv(libhv::Hv::from_file(file))
    }

    /// Uses `hv`, such as libhv over a test's fake of `/dev/hv`.
    pub fn from_libhv(hv: libhv::Hv) -> Self {
        Self {
            hv,
            cpuid: cpuid::native,
            rdtsc: safe_intrinsics::rdtsc,
            periodic_timer_floor: DEFAULT_PERIODIC_TIMER_FLOOR,
        }
    }

    /// Sets the floor on the periods of the HV#1 interface's periodic synthetic timers, for the
    /// partitions created from now on: a periodic timer that the guest programs with a shorter
    /// period expires at the floor instead, though its count register still reads the guest's
    /// period. Zero keeps the guest's periods. The default is [`DEFAULT_PERIODIC_TIMER_FLOOR`].
    /// The floor counts in the reference time's 100 ns units, rounded up, and stops just short of
    /// 2^63 of them (about 29,000 years), past which a timer's due time would wrap.
    ///
    /// A floor is for a host whose forwarded exits are too slow for a UEFI child's ticks. UEFI's
    /// SynIC timer driver acknowledges each 10 ms tick before it handles it, and turns interrupts
    /// back on, so a tick whose exits outlast the period nests the next one, until the firmware's
    /// stack overflows. The driver passes on the time that it measured between ticks, so the
    /// firmware's time stays right with a longer period, and only its timer events get coarser.
    /// Linux's synthetic timer is one-shot, which the floor leaves alone.
    pub fn set_periodic_timer_floor(&mut self, floor: Duration) {
        self.periodic_timer_floor = floor;
    }

    /// What hvdrv and hv report: their interface versions, and hv's limits.
    pub fn info(&self) -> Result<libhv::Info, Error> {
        Ok(self.hv.info()?)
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
        let info = self.hv.info()?;
        let vp_count = config.processor_topology.vp_count();
        if vp_count > info.max_vps {
            return Err(Error::TooManyVps(vp_count, info.max_vps));
        }
        let supported = cpuid::Supported::query(&self.hv, self.cpuid)?;
        kick::init()?;
        let partition = self.hv.create_partition()?;
        Ok(HvProtoPartition {
            config,
            info,
            supported,
            partition,
            rdtsc: self.rdtsc,
            periodic_timer_floor: self.periodic_timer_floor,
        })
    }
}

/// A partition in setup: hv's child, before its VPs exist.
pub struct HvProtoPartition<'a> {
    config: ProtoPartitionConfig<'a>,
    info: libhv::Info,
    /// What a child may get.
    supported: cpuid::Supported,
    partition: libhv::Partition,
    /// Reads the root's TSC.
    rdtsc: fn() -> u64,
    /// The shortest period of the periodic synthetic timers.
    periodic_timer_floor: Duration,
}

impl virt::ProtoPartition for HvProtoPartition<'_> {
    type Partition = HvPartition;
    type ProcessorBinder = HvProcessorBinder;
    type Error = Error;

    fn max_physical_address_size(&self) -> u8 {
        let cpuid = virt::x86::max_physical_address_size_from_cpuid(&|eax, ecx| {
            self.supported.base.result(eax, ecx, &[0; 4])
        });
        cpuid.min(self.info.gpa_width.try_into().unwrap_or(u8::MAX))
    }

    fn build(
        self,
        config: PartitionConfig<'_>,
    ) -> Result<(HvPartition, Vec<HvProcessorBinder>), Error> {
        let topology = self.config.processor_topology;
        // A partition with the HV#1 interface gets its leaves among the VMM's.
        let hv1 = self.config.hv_config.is_some();
        let mut vmm_leaves = config.cpuid.to_vec();
        if hv1 {
            vmm_leaves.extend(hv1::cpuid_leaves());
        }
        let cpuid = cpuid::policy(&self.supported, &vmm_leaves, topology)?;
        // The capabilities follow what the VPs see, so they read the policy as hv answers from it.
        let caps = virt::PartitionCapabilities::from_cpuid(topology, &mut |eax, ecx| {
            cpuid::answer(&cpuid, eax, ecx)
        })
        .map_err(Error::Capabilities)?;
        let hv = if hv1 {
            let tsc_offset = self.partition.property(Property::TSC_OFFSET)?;
            Some(hv1::PartitionHv1::new(
                topology.vp_count(),
                caps.vendor,
                self.info.tsc_frequency,
                tsc_offset,
                self.rdtsc,
                self.periodic_timer_floor,
            ))
        } else {
            None
        };

        // hv checks a VP's registers against its CPUID, so each VP gets its CPUID first. With the
        // HV#1 interface, the APICs answer their timer's frequency.
        let apics = virt_support_apic::LocalApicSet::builder()
            .x2apic_capable(caps.x2apic)
            .hyperv_enlightenments(hv1)
            .build();
        let mut vps = Vec::new();
        for vp_info in topology.vps_arch() {
            let index = vp_info.base.vp_index.index();
            let vp = self.partition.create_vp(index)?;
            vp.set_cpuid(&cpuid::vp_entries(&cpuid, &vp_info))?;
            let vmtime = self.config.vmtime.access(format!("vp-{index}"));
            let vp_hv = hv.as_ref().map(|hv| hv.add_vp(vp_info.base.vp_index));
            let apic = apic::ApicState::new(&apics, &vp_info, vmtime, &caps, vp_hv)?;
            vps.push((vp, apic));
        }
        self.partition.finalize()?;

        let inner = Arc::new(HvPartitionInner {
            partition: self.partition,
            caps,
            vps: vps.iter().map(|_| Arc::new(HvVpInner::new())).collect(),
            apics,
            irq_routes: Default::default(),
            mappings: Default::default(),
            gm: config.guest_memory.clone(),
            hv,
            synic_ports: Default::default(),
            pics: Default::default(),
        });
        let binders = vps
            .into_iter()
            .zip(&inner.vps)
            .map(|((vp, apic), vp_inner)| {
                HvProcessorBinder::new(inner.clone(), vp_inner.clone(), vp, apic)
            })
            .collect();
        let synic_ports = Arc::new(virt::synic::SynicPorts::new(inner.clone()));
        Ok((HvPartition { inner, synic_ports }, binders))
    }
}

/// A child partition on hv.
#[derive(Inspect)]
pub struct HvPartition {
    #[inspect(flatten)]
    inner: Arc<HvPartitionInner>,
    /// The SynIC's ports, which the VMM's devices reach through `Hv1::synic`.
    #[inspect(skip)]
    synic_ports: Arc<virt::synic::SynicPorts<HvPartitionInner>>,
}

#[derive(Inspect)]
struct HvPartitionInner {
    #[inspect(rename = "hv_partition_id", with = "|partition| partition.id().0")]
    partition: libhv::Partition,
    caps: virt::PartitionCapabilities,
    /// The VPs, by index.
    #[inspect(skip)]
    vps: Vec<Arc<HvVpInner>>,
    /// The VPs' APICs, which the VMM emulates.
    #[inspect(skip)]
    apics: virt_support_apic::LocalApicSet,
    /// The IOAPIC's routes: each IRQ's MSI.
    #[inspect(skip)]
    irq_routes: virt::irqcon::IrqRoutes,
    /// The ranges mapped into the partition, with the copies of those that the guest may not
    /// write, which outlive it.
    #[inspect(skip)]
    mappings: memory::Mappings,
    /// The guest's RAM, as the VMM maps it, for the instruction emulator.
    #[inspect(skip)]
    gm: GuestMemory,
    /// The HV#1 interface's partition-wide state, if the partition has the interface.
    #[inspect(skip)]
    hv: Option<hv1::PartitionHv1>,
    /// The SynIC's ports, for the HV#1 interface's hypercalls.
    #[inspect(skip)]
    synic_ports: virt::synic::SynicPortMap,
    /// The PICs, which the VPs hold while they access them, and while a dropped PIC interrupt
    /// waits to be ended (`apic::PicPorts`).
    #[inspect(skip)]
    pics: Arc<apic::Pics>,
}

impl virt::Partition for HvPartition {
    fn initial_vp_state_source(&self) -> virt::InitialVpStateSource {
        virt::InitialVpStateSource::Registers
    }

    fn supports_reset(&self) -> Option<&dyn virt::ResetPartition<Error = Error>> {
        None
    }

    // hv partitions have only VTL0: `new_partition` refuses VTL2.
    fn request_msi(&self, vtl: Vtl, request: MsiRequest) {
        if vtl != Vtl::Vtl0 {
            let (address, data) = (request.address, request.data);
            tracing::warn!(?vtl, address, data, "only VTL0 takes MSIs");
            return;
        }
        self.inner.request_msi(request);
    }

    fn caps(&self) -> &virt::PartitionCapabilities {
        &self.inner.caps
    }

    fn request_yield(&self, vp_index: VpIndex) {
        let vp = self.inner.vps.get(vp_index.index() as usize);
        debug_assert!(vp.is_some(), "no VP {}", vp_index.index());
        match vp {
            Some(vp) => vp.request_yield(),
            None => tracing::warn!(vp_index = vp_index.index(), "yield requested for no VP"),
        }
    }
}

impl virt::PartitionAccessState for HvPartition {
    type StateAccess<'a> = &'a HvPartition;

    fn access_state(&self, vtl: Vtl) -> &HvPartition {
        assert_eq!(vtl, Vtl::Vtl0);
        self
    }
}

impl virt::x86::vm::AccessVmState for &HvPartition {
    type Error = Error;

    fn caps(&self) -> &virt::PartitionCapabilities {
        &self.inner.caps
    }

    fn commit(&mut self) -> Result<(), Error> {
        Ok(())
    }

    // The HV#1 interface's hypercall MSRs and reference time aren't saved or restored yet; OpenVMM
    // reads the guest OS ID as zero without them.
    fn hypercall(&mut self) -> Result<virt::x86::vm::HypercallMsrs, Error> {
        Err(Error::NotSupported)
    }

    fn set_hypercall(&mut self, _value: &virt::x86::vm::HypercallMsrs) -> Result<(), Error> {
        Err(Error::NotSupported)
    }

    fn reftime(&mut self) -> Result<virt::x86::vm::ReferenceTime, Error> {
        Err(Error::NotSupported)
    }

    fn set_reftime(&mut self, _value: &virt::x86::vm::ReferenceTime) -> Result<(), Error> {
        Err(Error::NotSupported)
    }

    fn reference_tsc_page(&mut self) -> Result<virt::x86::vm::ReferenceTscPage, Error> {
        Err(Error::NotSupported)
    }

    fn set_reference_tsc_page(
        &mut self,
        _value: &virt::x86::vm::ReferenceTscPage,
    ) -> Result<(), Error> {
        Err(Error::NotSupported)
    }
}

impl virt::Hv1 for HvPartition {
    type Error = Error;
    type Device = virt::UnimplementedDevice;

    fn reference_time_source(&self) -> Option<ReferenceTimeSource> {
        let hv = self.inner.hv.as_ref()?;
        Some(hv.global.ref_time_source().clone())
    }

    fn new_virtual_device(
        &self,
    ) -> Option<&dyn virt::DeviceBuilder<Device = Self::Device, Error = Self::Error>> {
        None
    }

    fn synic(&self) -> anyhow::Result<Arc<dyn vmcore::synic::SynicPortAccess>> {
        anyhow::ensure!(
            self.inner.hv.is_some(),
            "the partition has no HV#1 interface, so no SynIC"
        );
        Ok(self.synic_ports.clone())
    }
}
