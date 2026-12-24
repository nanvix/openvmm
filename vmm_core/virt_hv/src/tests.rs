// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use crate::Error;
use crate::Hv;
use crate::HvPartition;
use crate::HvProcessorBinder;
use crate::Stage;
use guestmem::GuestMemory;
use hvdef::HV_X64_MSR_APIC_FREQUENCY;
use hvdef::Vtl;
use libhv::VirtualInterrupt;
use libhv::hv_abi::discovery::Features;
use libhv::hv_abi::event::InterruptControl;
use libhv::hv_abi::event::InterruptType;
use libhv::hv_abi::hypercall::Status;
use libhv::hv_abi::partition::Property;
use libhv::hv_abi::policy::CpuidEntry;
use libhv::hv_abi::policy::CpuidResult;
use libhv::hv_abi::register::RegisterName;
use libhv_fake::FakeHv;
use libhv_fake::VirtualInterruptCall;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::cell::Cell;
use std::io;
use virt::CpuidLeaf;
use virt::HvConfig;
use virt::Hypervisor;
use virt::PartitionConfig;
use virt::ProtoPartition;
use virt::ProtoPartitionConfig;
use virt::ProtoPartitionIsolation;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::io::CpuIo;
use virt::irqcon::MsiRequest;
use vm_topology::memory::MemoryLayout;
use vm_topology::processor::ProcessorTopology;
use vm_topology::processor::TopologyBuilder;
use vm_topology::processor::x86::X2ApicState;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeKeeper;
use vmcore::vmtime::VmTimeSource;
use x86defs::apic::DeliveryMode;

/// CPUID.01H:ECX's features that the tests use.
const VMX: u32 = 1 << 5;
const X2APIC: u32 = 1 << 21;
const TSC_DEADLINE: u32 = 1 << 24;
const XSAVE: u32 = 1 << 26;
const AVX: u32 = 1 << 28;
const HYPERVISOR: u32 = 1 << 31;

/// The root's TSC in the tests, which stands still, as libhv's fake's host TSC does, at the same
/// value: so a child's TSC reads as it plus the partition's TSC offset in both.
pub(crate) const ROOT_TSC: u64 = 1 << 40;

/// An edge-triggered fixed interrupt for APIC ID 0, with vector 41h: hv's destination-based call
/// takes it from a stage B partition, and refuses it from a stage A one.
const MSI: VirtualInterrupt = VirtualInterrupt {
    kind: InterruptType::FIXED,
    level_triggered: false,
    logical_destination: false,
    destination: 0,
    vector: 0x41,
};

fn root_tsc() -> u64 {
    ROOT_TSC
}

/// The root's CPUID in the tests: an Intel CPU whose highest leaves are 0Dh and 8000_0008h, with
/// two caches, performance monitoring, VMX, x2APIC, the TSC-deadline timer, XSAVE with AVX, and
/// 46-bit physical addresses. It also has hv's own leaves, and the hypervisor bit: hv hides that
/// from the root, but here, it lets the tests see that no child gets the root's.
fn host(leaf: u32, subleaf: u32) -> [u32; 4] {
    let [genu, inei, ntel] = [*b"Genu", *b"ineI", *b"ntel"].map(u32::from_le_bytes);
    let features = VMX | X2APIC | TSC_DEADLINE | XSAVE | AVX | HYPERVISOR;
    match (leaf, subleaf) {
        (0, _) => [0xd, genu, ntel, inei],
        (1, _) => [0x906a3, 0x0010_0800, features, 0],
        (4, 0) => [0x121, 0x01c0_003f, 0x3f, 0],
        (4, 1) => [0x143, 0x03c0_003f, 0x3ff, 0],
        (0xa, _) => [0x0703_0105, 0, 0, 0],
        (0xd, 0) => [0b111, 0x340, 0x340, 0],
        (0x4000_0000, _) => [0x4000_0001, 0, 0, 0],
        (0x8000_0000, _) => [0x8000_0008, 0, 0, 0],
        (0x8000_0008, _) => [0x302e, 0, 0, 0],
        _ => [0; 4],
    }
}

/// The root's CPUID in the tests on AMD's processors: [`host`]'s, but with AMD's vendor and a Zen 3
/// signature, without VMX, which AMD's processors don't have, and without leaves 04h and 0Ah,
/// which they reserve.
pub(crate) fn amd_host(leaf: u32, subleaf: u32) -> [u32; 4] {
    let [auth, enti, camd] = [*b"Auth", *b"enti", *b"cAMD"].map(u32::from_le_bytes);
    match (leaf, subleaf) {
        (0, _) => [0xd, auth, camd, enti],
        (0x8000_0000, _) => [0x8000_0008, auth, camd, enti],
        (1, _) => {
            let [_, ebx, ecx, edx] = host(leaf, subleaf);
            [0x00a2_0f10, ebx, ecx & !VMX, edx]
        }
        (4 | 0xa, _) => [0; 4],
        _ => host(leaf, subleaf),
    }
}

/// A fake hv that reports, as hv does, only what it supports for children: x2APIC, XSAVE, and
/// AVX, leaf 0Dh's XSAVE layout for x87, SSE, and AVX, and 39-bit physical addresses. The rest,
/// such as the vendor and the highest leaves, is zeros, for the VMM to set.
pub(crate) fn fake_hv() -> FakeHv {
    let fake = FakeHv::new();
    fake.set_supported_cpuid(1, 0, [0, 0, X2APIC | XSAVE | AVX, 0]);
    fake.set_supported_cpuid(0xd, 0, [0b111, 0, 0x340, 0]);
    fake.set_supported_cpuid(0xd, 2, [0x100, 0x240, 0, 0]);
    fake.set_supported_cpuid(0x8000_0008, 0, [0x3027, 0, 0, 0]);
    fake
}

/// Builds a partition with `topology` and the VMM's CPUID `leaves` on `fake`, for `host`'s root,
/// whose time stands still.
pub(crate) async fn build(
    driver: &DefaultDriver,
    fake: &FakeHv,
    topology: &ProcessorTopology,
    leaves: &[CpuidLeaf],
) -> Result<(HvPartition, Vec<HvProcessorBinder>), Error> {
    build_with(driver, fake, topology, leaves, None).await
}

/// Builds a partition as [`build`] does, with the HV#1 interface if `hv_config` is set.
pub(crate) async fn build_with(
    driver: &DefaultDriver,
    fake: &FakeHv,
    topology: &ProcessorTopology,
    leaves: &[CpuidLeaf],
    hv_config: Option<HvConfig>,
) -> Result<(HvPartition, Vec<HvProcessorBinder>), Error> {
    let keeper = VmTimeKeeper::new(driver, VmTime::from_100ns(0));
    let vmtime = keeper.builder().build(driver).await.unwrap();
    build_on(&vmtime, fake, topology, leaves, hv_config)
}

/// Builds a one-VP partition as [`build`] does, but for [`amd_host`]'s root.
pub(crate) async fn build_on_amd(
    driver: &DefaultDriver,
    fake: &FakeHv,
) -> Result<(HvPartition, Vec<HvProcessorBinder>), Error> {
    let keeper = VmTimeKeeper::new(driver, VmTime::from_100ns(0));
    let vmtime = keeper.builder().build(driver).await.unwrap();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let hv = Hv {
        cpuid: amd_host,
        ..test_hv(fake)
    };
    build_from(hv, &vmtime, &topology, &[], None)
}

/// Builds a partition as [`build_with`] does, on `vmtime`'s time.
pub(crate) fn build_on(
    vmtime: &VmTimeSource,
    fake: &FakeHv,
    topology: &ProcessorTopology,
    leaves: &[CpuidLeaf],
    hv_config: Option<HvConfig>,
) -> Result<(HvPartition, Vec<HvProcessorBinder>), Error> {
    build_from(test_hv(fake), vmtime, topology, leaves, hv_config)
}

/// The backend on `fake`, for `host`'s root, whose time stands still, and whose Linux says nothing
/// of its vulnerabilities.
pub(crate) fn test_hv(fake: &FakeHv) -> Hv {
    Hv {
        cpuid: host,
        vulnerability: |_| None,
        rdtsc: root_tsc,
        ..Hv::from_libhv(libhv::Hv::with_device(fake.clone()))
    }
}

/// Builds a partition as [`build_on`] does, with the backend `hv`.
pub(crate) fn build_from(
    mut hv: Hv,
    vmtime: &VmTimeSource,
    topology: &ProcessorTopology,
    leaves: &[CpuidLeaf],
    hv_config: Option<HvConfig>,
) -> Result<(HvPartition, Vec<HvProcessorBinder>), Error> {
    let proto = hv.new_partition(ProtoPartitionConfig {
        processor_topology: topology,
        hv_config,
        vmtime,
        isolation: ProtoPartitionIsolation::None,
        nested_virt: false,
    })?;
    assert_eq!(proto.max_physical_address_size(), 39);
    proto.build(PartitionConfig {
        mem_layout: &MemoryLayout::new(1 << 20, &[], &[], &[], None).unwrap(),
        guest_memory: &GuestMemory::allocate(1 << 20),
        cpuid: leaves,
        vtl0_alias_map: None,
        fault_resolver: None,
    })
}

/// Devices with a PIC that may hold an interrupt's vector, and nothing else.
#[derive(Default)]
pub(crate) struct Pic {
    vector: Cell<Option<u8>>,
}

impl Pic {
    /// Devices whose PIC holds an interrupt with `vector`.
    pub(crate) fn with_vector(vector: u8) -> Self {
        Self {
            vector: Cell::new(Some(vector)),
        }
    }
}

impl CpuIo for Pic {
    fn is_mmio(&self, _address: u64) -> bool {
        false
    }

    fn acknowledge_pic_interrupt(&self) -> Option<u8> {
        self.vector.take()
    }

    fn handle_eoi(&self, _irq: u32) {}

    async fn read_mmio(&self, _vp: VpIndex, _address: u64, _data: &mut [u8]) {
        unreachable!("no MMIO")
    }

    async fn write_mmio(&self, _vp: VpIndex, _address: u64, _data: &[u8]) {
        unreachable!("no MMIO")
    }

    async fn read_io(&self, _vp: VpIndex, _port: u16, _data: &mut [u8]) {
        unreachable!("no ports")
    }

    async fn write_io(&self, _vp: VpIndex, _port: u16, _data: &[u8]) {
        unreachable!("no ports")
    }

    fn fatal_error(&self, error: Box<dyn std::error::Error + Send + Sync>) -> VpHaltReason {
        panic!("fatal error: {error}")
    }
}

/// The entry of `entries` for `leaf` and `subleaf`.
fn entry(entries: &[CpuidEntry], leaf: u32, subleaf: u32) -> CpuidEntry {
    *entries
        .iter()
        .find(|entry| entry.leaf == leaf && entry.subleaf == subleaf)
        .unwrap_or_else(|| panic!("no entry for {leaf:#x}/{subleaf:#x}"))
}

// Test: Build a two-VP partition whose VMM leaves set the hypervisor bit, VMX (which hv doesn't
//       support for children), and a hypervisor leaf, then drop it.
// Expected: hv gets a finalized partition with both VPs. Each VP's CPUID table, which the fake
//       checks against what hv supports, holds the root's leaves with what hv supports, the VMM's
//       leaves and the topology over it, and the VP's APIC ID in leaves 01h and 0Bh, but neither
//       VMX nor the TSC-deadline timer, which the root reports. The entries of leaves 07h, 0Bh,
//       and 0Dh name their subleaf, and leaf 0Dh has one for AVX, the component that hv reports.
//       Dropping the partition and its VPs deletes it.
#[async_test]
async fn builds_a_partition_with_each_vps_cpuid(driver: DefaultDriver) {
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(2).unwrap();
    let requested = HYPERVISOR | VMX;
    let leaves = [
        CpuidLeaf::new(1, [0, 0, requested, 0]).masked([0, 0, requested, 0]),
        CpuidLeaf::new(0x4000_0080, [1, 2, 3, 4]),
    ];
    let (partition, vps) = build(&driver, &fake, &topology, &leaves).await.unwrap();

    let [id] = fake.partitions()[..] else {
        panic!("one partition expected");
    };
    assert!(fake.is_finalized(id));
    assert_eq!(fake.vps(id), [0, 1]);
    for vp in [0, 1] {
        let entries = fake.cpuid(id, vp);
        let features = entry(&entries, 1, 0).result;
        assert_eq!(features.ebx >> 24, vp);
        assert_eq!(features.ecx, HYPERVISOR | X2APIC | XSAVE | AVX);
        assert_eq!(entry(&entries, 0xb, 0).result.edx, vp);
        assert_eq!(entry(&entries, 0xd, 2).result.eax, 0x100);
        let significant = CpuidEntry::SUBLEAF_SIGNIFICANT;
        assert!(
            [(7, 0), (0xb, 0), (0xd, 2)].iter().all(|&(leaf, subleaf)| {
                entry(&entries, leaf, subleaf).flags & significant != 0
            })
        );
        assert_eq!(entry(&entries, 0x4000_0080, 0).result.ebx, 2);
    }
    let caps = virt::Partition::caps(&partition);
    assert!(caps.x2apic && !caps.tsc_deadline && caps.vendor.is_intel_compatible());
    drop((partition, vps));
    assert!(fake.partitions().is_empty());
}

// Test: Build a partition without VMM leaves on a fake hv that reports zeros for what is the
//       VMM's, as hv does.
// Expected: the VP's CPUID has the root's vendor, highest leaves, signature, and caches, and leaf
//       8000_0008h's address widths narrowed to hv's. It has neither the root's hypervisor bit
//       nor hv's leaves, nor the leaves of features that hv doesn't virtualize, such as
//       performance monitoring.
#[async_test]
async fn takes_the_vmms_part_from_the_roots_cpuid(driver: DefaultDriver) {
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (_partition, _vps) = build(&driver, &fake, &topology, &[]).await.unwrap();

    let entries = fake.cpuid(fake.partitions()[0], 0);
    let result = |leaf, subleaf| {
        let result = entry(&entries, leaf, subleaf).result;
        [result.eax, result.ebx, result.ecx, result.edx]
    };
    assert_eq!(result(0, 0), host(0, 0));
    assert_eq!(result(1, 0)[0], 0x906a3);
    assert_eq!(result(1, 0)[2] & HYPERVISOR, 0);
    assert_eq!(result(4, 1)[1..], host(4, 1)[1..]);
    assert_eq!(result(0x8000_0000, 0)[0], 0x8000_0008);
    assert_eq!(result(0x8000_0008, 0)[0], 0x3027);
    let copied = |leaf| entries.iter().any(|entry| entry.leaf == leaf);
    assert!(!copied(0xa) && !copied(0x4000_0000));
}

// Test: Build a partition whose topology has no x2APIC, with a VMM leaf for leaf 01h's subleaf 0
//       that sets x2APIC and the TSC-deadline timer.
// Expected: its VP's CPUID has one entry for leaf 01h, for every subleaf, without x2APIC or the
//       TSC-deadline timer, and its capabilities agree.
#[async_test]
async fn hides_x2apic_without_it_in_the_topology(driver: DefaultDriver) {
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86()
        .x2apic(X2ApicState::Unsupported)
        .build(1)
        .unwrap();
    let features = X2APIC | TSC_DEADLINE;
    let leaf = CpuidLeaf::new(1, [0, 0, features, 0]).masked([0, 0, features, 0]);
    let (partition, _vps) = build(&driver, &fake, &topology, &[leaf.indexed(0)])
        .await
        .unwrap();

    let entries = fake.cpuid(fake.partitions()[0], 0);
    let [leaf] = entries
        .iter()
        .filter(|entry| entry.leaf == 1)
        .collect::<Vec<_>>()[..]
    else {
        panic!("one entry for leaf 01h expected");
    };
    assert_eq!(leaf.flags & CpuidEntry::SUBLEAF_SIGNIFICANT, 0);
    assert_eq!(leaf.result.ecx & features, 0);
    let caps = virt::Partition::caps(&partition);
    assert!(!caps.x2apic && !caps.tsc_deadline);
}

/// The root's CPUID in the tests of leaf 15h: [`host`]'s, but with leaves 15h and 16h, for a TSC
/// that counts at 2,995.2 MHz, 156/2 times a crystal of 38.4 MHz. Leaf 15h gives that ratio where
/// `RATIO` holds, and the crystal's rate where `CRYSTAL` does. A ratio alone is a processor's
/// before the 11th generation, which Linux completes with leaf 16h's base frequency; a crystal
/// alone is a leaf without a ratio, which guests ignore.
fn crystal_host<const RATIO: bool, const CRYSTAL: bool>(leaf: u32, subleaf: u32) -> [u32; 4] {
    match leaf {
        0 => {
            let [_, ebx, ecx, edx] = host(leaf, subleaf);
            [0x16, ebx, ecx, edx]
        }
        0x15 => {
            let [eax, ebx] = if RATIO { [2, 156] } else { [0, 0] };
            [eax, ebx, if CRYSTAL { 38_400_000 } else { 0 }, 0]
        }
        0x16 => [2995, 3000, 100, 0],
        _ => host(leaf, subleaf),
    }
}

// Test: Build stage A partitions with the HV#1 interface on roots whose leaf 15h gives a crystal of
//       38.4 MHz and the ratio, only the ratio, or only the crystal, and stage B ones on the first,
//       on an hv whose timer has all its modes, at the partition's `APIC_FREQUENCY`, and on one
//       without the property. hv's TSC counts at the root's leaf's rate.
// Expected: where the timer counts at a rate that the VMM chooses, in stage A and on the first hv,
//       the VP's leaf 15h gives a crystal that counts at the rate that `HV_X64_MSR_APIC_FREQUENCY`
//       reads, with a ratio that keeps the TSC's; with only the ratio, zeros, so that the child
//       measures both rates; with only the crystal, the root's, which guests ignore. hv gets the
//       same rate for its own timer, in stage B alone. On the second hv, whose timer has only
//       TSC-deadline mode, the leaf stays the root's.
#[async_test]
async fn gives_a_child_one_rate_for_its_apic_timer(driver: DefaultDriver) {
    let tsc_hz = 2_995_200_000;
    let keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
    let vmtime = keeper.builder().build(&driver).await.unwrap();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    enum Leaf {
        Apics,
        Zeros,
        Roots,
    }
    let old = Features::APIC.0;
    let new = old | Features::APIC_FREQUENCY.0;
    let roots: [(fn(u32, u32) -> [u32; 4], bool, u32, Leaf); 5] = [
        (crystal_host::<true, true>, true, new, Leaf::Apics),
        (crystal_host::<true, false>, true, new, Leaf::Zeros),
        (crystal_host::<false, true>, true, new, Leaf::Roots),
        (crystal_host::<true, true>, false, new, Leaf::Apics),
        (crystal_host::<true, true>, false, old, Leaf::Roots),
    ];
    for (root, keep_stage_a, features, expected) in roots {
        let fake = fake_hv();
        fake.set_info(libhv::uapi::Info {
            version: libhv::uapi::VERSION,
            features,
            max_vps: 256,
            gpa_width: 48,
            max_partitions: 256,
            tsc_frequency: tsc_hz,
            ..Default::default()
        });
        let mut hv = Hv {
            cpuid: root,
            ..test_hv(&fake)
        };
        hv.set_keep_stage_a(keep_stage_a);
        let hv_config = HvConfig {
            allow_device_assignment: false,
            vtl2: None,
        };
        let (partition, mut vps) =
            build_from(hv, &vmtime, &topology, &[], Some(hv_config)).unwrap();

        let msr = HV_X64_MSR_APIC_FREQUENCY;
        let Ok(apic_hz) = vps[0].access().read_msr(&Pic::default(), msr) else {
            panic!("the guest can't read its APIC timer's rate");
        };
        if features == new {
            let set = partition.inner.partition.property(Property::APIC_FREQUENCY);
            assert_eq!(set.unwrap(), if keep_stage_a { 0 } else { apic_hz });
        }
        let entries = fake.cpuid(fake.partitions()[0], 0);
        let CpuidResult { eax, ebx, ecx, edx } = entry(&entries, 0x15, 0).result;
        match expected {
            Leaf::Apics => {
                assert_eq!(u64::from(ecx), apic_hz);
                assert_eq!(u64::from(ecx) * u64::from(ebx), tsc_hz * u64::from(eax));
            }
            Leaf::Zeros => assert_eq!([eax, ebx, ecx, edx], [0; 4]),
            Leaf::Roots => assert_eq!([eax, ebx, ecx, edx], root(0x15, 0)),
        }
    }
}

// Test: Ask for more VPs than hv allows a partition.
// Expected: the partition fails before hv creates it.
#[async_test]
async fn refuses_more_vps_than_hv_allows(driver: DefaultDriver) {
    let fake = fake_hv();
    fake.set_info(libhv::uapi::Info {
        max_vps: 1,
        gpa_width: 48,
        ..Default::default()
    });
    let topology = TopologyBuilder::new_x86().build(2).unwrap();
    let result = build(&driver, &fake, &topology, &[]).await;

    assert!(matches!(result, Err(Error::TooManyVps(2, 1))));
    assert!(fake.partitions().is_empty());
}

/// A fake hv as [`fake_hv`]'s that offers stage B, its own APICs for children. As hv does, it also
/// has the registers of the events that it holds, which only stage A's calls take, and of the INIT
/// and the SIPI that wait for a VP, which only stage B's do.
pub(crate) fn fake_hv_with_stage_b() -> FakeHv {
    let registers = Features::HELD_EVENTS.0 | Features::LATCHED_INIT_SIPI.0;
    let apic = Features::APIC.0 | Features::APIC_FREQUENCY.0;
    fake_hv_with(Features(apic | registers))
}

/// A fake hv as [`fake_hv`]'s that gives the VMM the events that it holds for a stage A VP.
pub(crate) fn fake_hv_with_held_events() -> FakeHv {
    fake_hv_with(Features::HELD_EVENTS)
}

/// A fake hv as [`fake_hv`]'s that has `features`.
pub(crate) fn fake_hv_with(features: Features) -> FakeHv {
    let fake = fake_hv();
    fake.set_info(libhv::uapi::Info {
        version: libhv::uapi::VERSION,
        features: features.0,
        max_vps: 256,
        gpa_width: 48,
        max_partitions: 256,
        tsc_frequency: 1_000_000_000,
        ..Default::default()
    });
    fake
}

/// Builds a two-VP partition on `fake`, whose backend keeps stage A as `keep_stage_a` says, and
/// returns the fake's ID for it too.
pub(crate) async fn build_two_vps(
    driver: &DefaultDriver,
    fake: &FakeHv,
    keep_stage_a: bool,
) -> (u64, HvPartition, Vec<HvProcessorBinder>) {
    let keeper = VmTimeKeeper::new(driver, VmTime::from_100ns(0));
    let vmtime = keeper.builder().build(driver).await.unwrap();
    let topology = TopologyBuilder::new_x86().build(2).unwrap();
    let mut hv = test_hv(fake);
    hv.set_keep_stage_a(keep_stage_a);
    let (partition, vps) = build_from(hv, &vmtime, &topology, &[], None).unwrap();
    let [id] = fake.partitions()[..] else {
        panic!("one partition expected");
    };
    (id, partition, vps)
}

/// Asks `partition` for the interrupts that stage B sends to hv: a fixed, level-triggered MSI for
/// APIC ID 1 with vector 41h, a pulse of VP 1's LINT1, and a SINT's interrupt with vector 52h for
/// VP 0.
fn interrupt(partition: &HvPartition) {
    let msi = MsiRequest::new_x86(DeliveryMode::FIXED, 1, false, 0x41, true);
    virt::Partition::request_msi(partition, Vtl::Vtl0, msi);
    virt::X86Partition::pulse_lint(partition, VpIndex::new(1), Vtl::Vtl0, 1);
    partition.inner.synic_interrupt(VpIndex::BSP, 0x52, false);
}

// Test: Build a two-VP partition on a fake hv that offers stage B, with the backend asked for it,
//       and ask it for an MSI, a LINT1 pulse, and a SINT's interrupt.
// Expected: hv's APICs take them: the MSI as it names its APIC, the pulse at VP 1's APIC ID, both
//       through the destination-based call, and the SINT's through AssertInterrupt. Each VP's CPUID
//       reports the TSC-deadline timer, which is hv's APIC's.
#[async_test]
async fn sends_a_stage_b_partitions_interrupts_to_hv(driver: DefaultDriver) {
    let fake = fake_hv_with_stage_b();
    let (id, partition, _vps) = build_two_vps(&driver, &fake, false).await;
    for vp in [0, 1] {
        assert_ne!(
            entry(&fake.cpuid(id, vp), 1, 0).result.ecx & TSC_DEADLINE,
            0
        );
    }
    assert!(virt::Partition::caps(&partition).tsc_deadline);

    interrupt(&partition);
    let level = InterruptControl::LEVEL_TRIGGERED;
    let taken = [
        VirtualInterruptCall {
            control: InterruptControl(u64::from(InterruptType::FIXED.0) | level),
            destination: 1,
            vector: 0x41,
        },
        VirtualInterruptCall {
            control: InterruptControl(InterruptType::LOCAL_INT1.0.into()),
            destination: 1,
            vector: 0,
        },
    ];
    assert_eq!(fake.virtual_interrupts(id), taken);
    assert_eq!(fake.interrupts(id, 0), [(InterruptType::FIXED, 0x52)]);
}

// Test: Build a two-VP partition on a fake hv that offers stage B, with the backend keeping stage A,
//       and ask it for the same interrupts.
// Expected: it keeps stage A: the VMM's APICs take the interrupts, which never reach hv, and the
//       VPs' CPUID hides the TSC-deadline timer.
#[async_test]
async fn keeps_stage_a_where_asked(driver: DefaultDriver) {
    let fake = fake_hv_with_stage_b();
    let (id, partition, _vps) = build_two_vps(&driver, &fake, true).await;
    assert!(!partition.inner.stage_b);
    assert_eq!(entry(&fake.cpuid(id, 0), 1, 0).result.ecx & TSC_DEADLINE, 0);
    interrupt(&partition);
    assert!(fake.virtual_interrupts(id).is_empty());
    assert!(fake.interrupts(id, 0).is_empty());
}

// Test: Build two-VP partitions on a fake hv that offers stage B: in stage B with a topology that
//       enables x2APIC at reset, in stage B with one that only supports x2APIC, and in stage A with
//       one that enables it.
// Expected: in stage B with x2APIC enabled at reset, hv's APIC of each VP starts in x2APIC mode, as
//       the VMM's own APIC does in stage A: the BSP's ApicBase is FEE0_0D00h and the AP's
//       FEE0_0C00h. Otherwise the backend leaves hv's ApicBase alone, which the fake reads as 0.
#[async_test]
async fn starts_hvs_apics_in_x2apic_mode_where_the_topology_does(driver: DefaultDriver) {
    let cases = [
        (false, X2ApicState::Enabled, [0xfee0_0d00, 0xfee0_0c00]),
        (false, X2ApicState::Supported, [0, 0]),
        (true, X2ApicState::Enabled, [0, 0]),
    ];
    for (keep_stage_a, x2apic, bases) in cases {
        let fake = fake_hv_with_stage_b();
        let keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
        let vmtime = keeper.builder().build(&driver).await.unwrap();
        let topology = TopologyBuilder::new_x86().x2apic(x2apic).build(2).unwrap();
        let mut hv = test_hv(&fake);
        hv.set_keep_stage_a(keep_stage_a);
        let (partition, _vps) = build_from(hv, &vmtime, &topology, &[], None).unwrap();
        assert_eq!(partition.inner.stage_b, !keep_stage_a);
        let [id] = fake.partitions()[..] else {
            panic!("one partition expected");
        };
        for (vp, base) in [0, 1].into_iter().zip(bases) {
            let apic_base = fake.register(id, vp, RegisterName::APIC_BASE.0);
            assert_eq!(
                apic_base, base,
                "{x2apic:?}, keep_stage_a {keep_stage_a}, VP {vp}"
            );
        }
    }
}

// Test: Ask for stage B from a fake hv that offers it, with hvdrv refusing stage B's flag, as an
//       hvdrv from before stage B does.
// Expected: the backend creates the partition again in stage A, which hv's destination-based call
//       refuses, and says that hvdrv refused stage B.
#[test]
fn falls_back_to_stage_a_where_hvdrv_refuses_stage_b() {
    let fake = fake_hv_with_stage_b();
    let mut hv = test_hv(&fake);
    hv.set_keep_stage_a(false);
    let info = hv.info().unwrap();
    fake.fail_next(io::ErrorKind::InvalidInput, Status::SUCCESS);
    let (child, stage) = hv.create_partition(&info).unwrap();
    assert_eq!(stage, Stage::Refused);
    let error = child.assert_virtual_interrupt(MSI).unwrap_err();
    assert_eq!(error.status(), Some(Status::FEATURE_UNAVAILABLE));
}

// Test: Create a partition on a fake hv that offers stage B, with the backend as it is by default,
//       asked for stage B, and keeping stage A, and on one that doesn't offer it, with the backend
//       as it is by default.
// Expected: the backend says which stage each partition got, and why it's stage A where it is:
//       stage B, by default too; stage A, which the backend keeps; and stage A, since hv doesn't
//       offer stage B. Only a stage B partition takes hv's destination-based call. The first two
//       have the words that nanvix/hv's scenarios match in the log.
#[test]
fn says_which_stage_it_chose() {
    assert!(Stage::B.to_string().starts_with("stage B"));
    assert_eq!(
        Stage::Kept.to_string(),
        "stage A, the VMM's APICs, which the backend keeps"
    );
    let cases = [
        (fake_hv_with_stage_b(), None, Stage::B),
        (fake_hv_with_stage_b(), Some(false), Stage::B),
        (fake_hv_with_stage_b(), Some(true), Stage::Kept),
        (fake_hv(), None, Stage::NotOffered),
    ];
    for (fake, keep_stage_a, expected) in cases {
        let mut hv = test_hv(&fake);
        if let Some(keep) = keep_stage_a {
            hv.set_keep_stage_a(keep);
        }
        let info = hv.info().unwrap();
        let (child, stage) = hv.create_partition(&info).unwrap();
        assert_eq!(stage, expected);
        assert_eq!(
            child.assert_virtual_interrupt(MSI).is_ok(),
            stage == Stage::B,
            "{stage}"
        );
    }
}
