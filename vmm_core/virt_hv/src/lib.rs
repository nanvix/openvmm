// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! hv implementation of the `virt` traits, over hv's libhv and hvdrv's `/dev/hv`.
//!
//! hv is a type-1 hypervisor whose root partition runs Linux. OpenVMM runs in the root, and it
//! creates and runs child partitions through hvdrv's `/dev/hv`, which libhv wraps. hv's
//! `docs/openvmm-integration.md` gives the contracts that this backend relies on: the hypercalls
//! behind libhv, the run page, the exit messages, and the kick protocol. In stage A, the local
//! APIC is the VMM's (`virt_support_apic`), as in WHP's user-mode APIC mode: the VMM picks the
//! events, and hv injects them when it dispatches the VP. In stage B, the default where hv offers
//! it, the APIC is hv's, which takes the VMM's interrupts (hv's `docs/architecture/openvmm.md`,
//! "Interrupts").

#![cfg(all(target_os = "linux", guest_arch = "x86_64", guest_is_native))]

mod apic;
mod cpuid;
mod emulate;
mod exit;
mod fast_path;
mod hv1;
mod hypercall;
mod kick;
mod memory;
mod msr;
mod stage_b;
mod state;
mod vp;

#[cfg(test)]
mod tests;

pub use vp::HvProcessor;
pub use vp::HvProcessorBinder;

use guestmem::GuestMemory;
use hvdef::Vtl;
use inspect::Inspect;
use libhv::hv_abi::discovery::FastPaths;
use libhv::hv_abi::discovery::Features;
use libhv::hv_abi::partition::CreatePartitionInput;
use libhv::hv_abi::partition::Property;
use libhv::hv_abi::register::RegisterName;
use parking_lot::Mutex;
use parking_lot::MutexGuard;
use std::io;
use std::sync::Arc;
use std::time::Duration;
use thiserror::Error;
use virt::PartitionConfig;
use virt::ProtoPartitionConfig;
use virt::VpIndex;
use virt::irqcon::MsiRequest;
use virt::state::StateElement;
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
    KickSignal(#[source] Arc<io::Error>),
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
    /// Partition-wide register access needs the BSP's run page to be idle.
    #[error("the BSP is busy")]
    BspBusy,
    /// The APIC state names an APIC base that the APIC can't take.
    #[error("invalid APIC base")]
    InvalidApicBase(#[source] virt_support_apic::InvalidApicBase),
    /// hv didn't take the CR8 that a write of the APIC's task priority set.
    #[error("failed to set CR8 to the APIC's task priority")]
    SetCr8(#[source] libhv::Error),
    /// The state to restore is a stage A VP's, and the partition runs in stage B.
    #[error(
        "the state was saved in stage A, with the VMM's APICs, and the partition runs in stage B, \
         with hv's: restore it with `--hypervisor hv:stage=a`"
    )]
    SavedInStageA,
    /// The state to restore is a stage B VP's, and the partition runs in stage A.
    #[error(
        "the state was saved in stage B, with hv's APICs, and the partition runs in stage A, with \
         the VMM's: restore it with `--hypervisor hv:stage=b`, where hv offers stage B"
    )]
    SavedInStageB,
    /// The state to restore has an INIT or a SIPI that waits for its VP, which an older hv doesn't
    /// take.
    #[error(
        "the state was saved while an INIT or a SIPI waited for its VP, and this hv or its driver \
         is too old to take it: restore it with newer ones"
    )]
    NoLatchedInitSipi,
}

/// The hv backend: an open `/dev/hv`, through which the VMM creates and runs its child
/// partitions.
pub struct Hv {
    hv: libhv::Hv,
    /// The root's CPUID, which a child's starts from.
    cpuid: cpuid::CpuidFn,
    /// What the root's Linux says of a vulnerability, for a child's CPUID on AMD's processors.
    vulnerability: cpuid::VulnerabilityFn,
    /// Reads the root's TSC, which a child's HV#1 reference time follows.
    rdtsc: fn() -> u64,
    /// The shortest period of a child's periodic synthetic timers.
    periodic_timer_floor: Duration,
    /// Whether children keep stage A, the VMM's APIC, where hv offers stage B.
    keep_stage_a: bool,
}

/// The shortest period of a child's periodic synthetic timers by default: zero, which is no floor,
/// so every timer keeps the period that the guest programs. [`Hv::set_periodic_timer_floor`] sets
/// the floor: a non-zero one applies to the partitions created after it, and zero clears it.
pub const DEFAULT_PERIODIC_TIMER_FLOOR: Duration = Duration::ZERO;

/// Whether children keep stage A by default where hv offers stage B: they don't, so a partition
/// gets stage B there, unless `Hv::set_keep_stage_a(true)`, which OpenVMM's `--hypervisor
/// hv:stage=a` calls, keeps stage A for it.
pub const DEFAULT_KEEP_STAGE_A: bool = false;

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
            vulnerability: cpuid::vulnerability,
            rdtsc: safe_intrinsics::rdtsc,
            periodic_timer_floor: DEFAULT_PERIODIC_TIMER_FLOOR,
            keep_stage_a: DEFAULT_KEEP_STAGE_A,
        }
    }

    /// Sets whether the partitions created from now on keep stage A, the VMM's APIC, even where hv
    /// offers stage B, its own APIC for children (hv's `docs/abi.md`, "Stage B"): for comparisons,
    /// and for guests that need what hv's APIC lacks, such as auto-EOI. The default is
    /// [`DEFAULT_KEEP_STAGE_A`].
    pub fn set_keep_stage_a(&mut self, keep: bool) {
        self.keep_stage_a = keep;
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
        let supported = cpuid::Supported::query(&self.hv, self.cpuid, self.vulnerability)?;
        kick::init()?;
        let (partition, stage) = self.create_partition(&info)?;
        Ok(HvProtoPartition {
            config,
            info,
            supported,
            partition,
            stage_b: stage == Stage::B,
            rdtsc: self.rdtsc,
            periodic_timer_floor: self.periodic_timer_floor,
        })
    }
}

/// A child's stage, as [`Hv::create_partition`] chose it, and why it's stage A where it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Stage {
    /// Stage B: hv keeps the VPs' APICs.
    B,
    /// Stage A, the VMM's APICs, which the backend keeps ([`Hv::set_keep_stage_a`]).
    Kept,
    /// Stage A, since hv's features don't offer stage B.
    NotOffered,
    /// Stage A, since hvdrv refused stage B's flag.
    Refused,
}

// nanvix/hv's scenarios match `Hv::create_partition`'s line in the partition's journal: the stage B
// ones its start, "the partition runs in stage B", and the stage A ones the whole of `Kept`'s line,
// "the partition runs in stage A, the VMM's APICs, which the backend keeps", so that a partition that
// fell back to stage A doesn't pass for one that asked for it.
impl std::fmt::Display for Stage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Stage::B => "stage B, hv's APICs",
            Stage::Kept => "stage A, the VMM's APICs, which the backend keeps",
            Stage::NotOffered => "stage A, the VMM's APICs, since hv doesn't offer stage B",
            Stage::Refused => "stage A, the VMM's APICs, since hvdrv refused stage B",
        })
    }
}

impl Hv {
    /// Creates a child, in stage B where hv offers it and the backend doesn't keep stage A, and
    /// returns its stage. An hvdrv that doesn't serve stage B refuses the flag, though an older one
    /// still passes hv's features on, so the child keeps stage A then. It logs the stage at the
    /// info level, as "the partition runs in <stage>", with hvdrv's error where it refused stage B.
    fn create_partition(&self, info: &libhv::Info) -> Result<(libhv::Partition, Stage), Error> {
        let mut refusal = None;
        let (partition, stage) = if self.keep_stage_a {
            (self.hv.create_partition()?, Stage::Kept)
        } else if info.features.0 & Features::APIC.0 == 0 {
            (self.hv.create_partition()?, Stage::NotOffered)
        } else {
            match self
                .hv
                .create_partition_with(CreatePartitionInput::FLAG_APIC)
            {
                Ok(partition) => (partition, Stage::B),
                Err(error) if error.kind() == io::ErrorKind::InvalidInput => {
                    let partition = self.hv.create_partition()?;
                    refusal = Some(error);
                    (partition, Stage::Refused)
                }
                Err(error) => return Err(error.into()),
            }
        };
        match &refusal {
            Some(error) => tracing::info!(
                error = error as &dyn std::error::Error,
                "the partition runs in {stage}"
            ),
            None => tracing::info!("the partition runs in {stage}"),
        }
        Ok((partition, stage))
    }
}

/// A partition in setup: hv's child, before its VPs exist.
pub struct HvProtoPartition<'a> {
    config: ProtoPartitionConfig<'a>,
    info: libhv::Info,
    /// What a child may get.
    supported: cpuid::Supported,
    partition: libhv::Partition,
    /// hv keeps the VPs' APICs.
    stage_b: bool,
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
        // A partition with the HV#1 interface gets its leaves among the VMM's. hv handles the MSRs
        // and hypercalls of the fast paths that it reports and the backend takes: the MTRRs' for
        // every child, and the synthetic MSRs and hypercalls for a child with the interface, whose
        // leaves recommend those hypercalls.
        let hv1 = self.config.hv_config.is_some();
        let fast_paths = fast_path::chosen(self.info.fast_paths, hv1);
        let mut vmm_leaves = config.cpuid.to_vec();
        if hv1 {
            vmm_leaves.extend(hv1::cpuid_leaves(fast_path::recommends_flush(fast_paths)));
        }
        let cpuid = cpuid::policy(&self.supported, &vmm_leaves, topology, self.stage_b)?;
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
        // The guest takes the rate of its APIC's timer from the APICs' `HV_X64_MSR_APIC_FREQUENCY`
        // or from leaf 15h, as the crystal's, so the timer counts at the APICs' rate in both
        // stages. In stage B, it's hv's timer, which takes the rate before the first VP exists. An
        // hv without `APIC_FREQUENCY` has only the timer's TSC-deadline mode, and the leaf stays
        // the root's there. The capabilities don't read that leaf.
        let hv_timer_counts = self.info.features.0 & Features::APIC_FREQUENCY.0 != 0;
        if self.stage_b && hv_timer_counts {
            self.partition
                .set_property(Property::APIC_FREQUENCY, apics.frequency())?;
        }
        let cpuid = if self.stage_b && !hv_timer_counts {
            cpuid
        } else {
            cpuid::with_apic_crystal(cpuid, apics.frequency(), self.info.tsc_frequency)
        };
        if fast_paths != FastPaths::default() {
            fast_path::set_msr_policy(&self.partition, fast_paths)?;
            fast_path::set_hypercall_policy(&self.partition, fast_paths)?;
        }
        let mut vps = Vec::new();
        let mut bsp = None;
        for vp_info in topology.vps_arch() {
            let index = vp_info.base.vp_index.index();
            let vp = self.partition.create_vp(index)?;
            // hv's APIC, in stage B, takes the VP's APIC ID in setup.
            if self.stage_b {
                let apic_id = vp_info.apic_id.into();
                vp.set_registers(&[RegisterName::INITIAL_APIC_ID], &[apic_id])?;
            }
            vp.set_cpuid(&cpuid::vp_entries(&cpuid, &vp_info))?;
            // hv's APIC powers up in xAPIC mode (hv's `docs/abi.md`, `ApicBase`), so in stage B a
            // topology that enables x2APIC at reset sets it, as `apic::ApicState::new` sets the
            // VMM's own APIC in stage A: the transition that the guest's WRMSR makes, which the
            // VP's CPUID, set above, allows. Firmware that finds xAPIC mode programs the APIC
            // through its page, where hv completes only aligned 4-byte MOVs (hv's `docs/abi.md`,
            // "The xAPIC page").
            if self.stage_b && caps.x2apic_enabled {
                let base = virt::x86::vp::Apic::at_reset(&caps, &vp_info).apic_base;
                vp.set_registers(&[RegisterName::APIC_BASE], &[base.into()])?;
            }
            // hv creates every VP active (hv's `docs/abi.md`, "VPs"). In stage A,
            // `apic::ApicState` holds an AP back until its SIPI. In stage B, hv does, but only once
            // this write has the AP wait for one: without it, the AP would run from its reset
            // vector at its first dispatch. No other call in setup changes the activity. A reset
            // of the VPs, which the backend doesn't support, must set `ApicBase` and this again.
            if self.stage_b && !vp_info.base.is_bsp() {
                let waits = stage_b::activity_value(virt::x86::vp::MpState::WaitForSipi)?;
                vp.set_registers(&[RegisterName::INTERNAL_ACTIVITY_STATE], &[waits])?;
            }
            let vmtime = self.config.vmtime.access(format!("vp-{index}"));
            let vp_hv = hv.as_ref().map(|hv| hv.add_vp(vp_info.base.vp_index));
            let apic = apic::ApicState::new(&apics, &vp_info, vmtime, &caps, vp_hv, self.stage_b)?;
            let vp = Arc::new(Mutex::new(vp));
            if vp_info.base.vp_index == VpIndex::BSP && fast_paths.0 & fast_path::STATEFUL.0 != 0 {
                bsp = Some(vp.clone());
            }
            vps.push((vp, apic));
        }
        self.partition.finalize()?;

        let inner = Arc::new(HvPartitionInner {
            bsp,
            fast_paths,
            partition: self.partition,
            stage_b: self.stage_b,
            held_events: !self.stage_b && self.info.features.0 & Features::HELD_EVENTS.0 != 0,
            latched_init_sipi: self.stage_b
                && self.info.features.0 & Features::LATCHED_INIT_SIPI.0 != 0,
            apic_ids: topology.vps_arch().map(|vp| vp.apic_id).collect(),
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
    /// The BSP, for the partition-wide registers of the fast paths whose state hv keeps
    /// (`fast_path::STATEFUL`), if the partition has any of them. Dropped before the partition.
    #[inspect(skip)]
    bsp: Option<Arc<Mutex<libhv::Vp>>>,
    /// The fast paths whose MSRs and hypercalls hv handles for the partition (`fast_path`).
    #[inspect(hex, with = "|paths| paths.0")]
    fast_paths: FastPaths,
    #[inspect(rename = "hv_partition_id", with = "|partition| partition.id().0")]
    partition: libhv::Partition,
    /// hv keeps the VPs' APICs (stage B), which take the VMM's interrupts.
    stage_b: bool,
    /// hv gives the VMM the events that it holds for the VPs, in registers that only stage A has
    /// (`apic::HELD_EVENTS`). An older hv holds them too, but doesn't say what it holds.
    held_events: bool,
    /// hv gives the VMM the INIT and the SIPI that wait for a VP, in a register that only stage B
    /// has. An older hv holds them too, but doesn't say what it holds.
    latched_init_sipi: bool,
    /// The VPs' APIC IDs, by VP index.
    #[inspect(skip)]
    apic_ids: Vec<u32>,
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

impl HvPartition {
    /// The BSP, idle, for the partition-wide registers of fast path `path`, which hv keeps only for
    /// a partition that has the fast path. Callers stop the BSP first: while it runs, or while its
    /// own state is accessed, this fails with `BspBusy` rather than wait.
    fn fast_path_vp(&self, path: FastPaths) -> Result<MutexGuard<'_, libhv::Vp>, Error> {
        if self.inner.fast_paths.0 & path.0 == 0 {
            return Err(Error::NotSupported);
        }
        let bsp = self.inner.bsp.as_ref().ok_or(Error::NotSupported)?;
        bsp.try_lock().ok_or(Error::BspBusy)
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

    fn hypercall(&mut self) -> Result<virt::x86::vm::HypercallMsrs, Error> {
        state::get_register_state(&*self.fast_path_vp(FastPaths::HYPERCALL_PAGE)?)
    }

    fn set_hypercall(&mut self, value: &virt::x86::vm::HypercallMsrs) -> Result<(), Error> {
        state::set_register_state(&*self.fast_path_vp(FastPaths::HYPERCALL_PAGE)?, value)
    }

    // Reference time follows the guest's TSC, in hv's counter and page as in the HV#1 interface's
    // (`hv1`), so the interface's reference time is the partition's, whichever answers the guest.
    fn reftime(&mut self) -> Result<virt::x86::vm::ReferenceTime, Error> {
        let hv = self.inner.hv.as_ref().ok_or(Error::NotSupported)?;
        let value = hv.global.ref_time_source().now().ref_time;
        Ok(virt::x86::vm::ReferenceTime { value })
    }

    // Nothing holds reference time apart from the TSC: a restore sets each VP's TSC after the
    // partition's state, which sets the partition's TSC offset, and so carries the counter, in hv
    // and in the interface alike.
    fn set_reftime(&mut self, _value: &virt::x86::vm::ReferenceTime) -> Result<(), Error> {
        self.inner.hv.as_ref().ok_or(Error::NotSupported)?;
        Ok(())
    }

    // hv keeps the page's MSR with fast path 4, and the emulator's copy stays at its reset value.
    // Without the fast path, the emulator's MSR isn't saved yet.
    fn reference_tsc_page(&mut self) -> Result<virt::x86::vm::ReferenceTscPage, Error> {
        state::get_register_state(&*self.fast_path_vp(FastPaths::REFERENCE_TIME)?)
    }

    fn set_reference_tsc_page(
        &mut self,
        value: &virt::x86::vm::ReferenceTscPage,
    ) -> Result<(), Error> {
        state::set_register_state(&*self.fast_path_vp(FastPaths::REFERENCE_TIME)?, value)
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
