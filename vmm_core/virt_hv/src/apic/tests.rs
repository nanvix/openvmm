// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use crate::HvPartition;
use crate::HvProcessorBinder;
use crate::tests::build;
use crate::tests::build_on;
use crate::tests::fake_hv;
use crate::vp::HvProcessor;
use chipset::pic::DualPic;
use chipset_device::interrupt::AcknowledgePicInterrupt;
use chipset_device::interrupt::LineInterruptTarget;
use chipset_device::pio::ExternallyManagedPortIoIntercepts;
use chipset_device::pio::PortIoIntercept;
use hvdef::Vtl;
use libhv::hv_abi::register::InterruptState;
use libhv::hv_abi::register::PendingInterruption;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::cell::Cell;
use std::cell::RefCell;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use virt::BindProcessor;
use virt::Partition;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::X86Partition;
use virt::io::CpuIo;
use virt::irqcon::MsiRequest;
use virt_support_apic::ApicClient;
use vm_topology::processor::TopologyBuilder;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeKeeper;

/// RFLAGS with interrupts on, and off.
const IF_ON: u64 = 0x202;
const IF_OFF: u64 = 0x2;

/// An MSI for VP 0's APIC with `data`: a fixed interrupt's vector, or 0x400 for an NMI.
fn msi(data: u32) -> MsiRequest {
    MsiRequest {
        address: 0xfee0_0000,
        data,
    }
}

/// An external interrupt for hv to inject.
fn interrupt(vector: u8) -> PendingInterruption {
    PendingInterruption::new(PendingInterruption::EXTERNAL_INTERRUPT, vector)
}

/// A one-VP partition whose guest has enabled its APIC, as it does through the spurious-interrupt
/// register, and has interrupts on.
async fn one_vp(driver: &DefaultDriver) -> (HvPartition, HvProcessorBinder) {
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (partition, mut binders) = build(driver, &fake, &topology, &[]).await.unwrap();
    let mut binder = binders.remove(0);
    {
        let processor = binder.bind().unwrap();
        let svr = 0x1ff_u32.to_le_bytes();
        (processor.apic.apic.access(&mut Client)).mmio_write(0xfee0_00f0, &svr);
        processor.vp.run_page().registers.rflags = IF_ON;
    }
    (partition, binder)
}

/// Scans the VP's APIC, as the run loop does before a dispatch.
fn scan(processor: &mut HvProcessor<'_>, dev: &impl CpuIo) -> Poll<Result<(), VpHaltReason>> {
    processor.scan(dev, &mut Context::from_waker(Waker::noop()), true)
}

// Test: Send an NMI to an AP, which waits for a SIPI from reset, and scan it; then let it run, as
//       a SIPI does, and scan it again.
// Expected: the first scan waits, takes no event, and keeps the NMI pending; the second injects
//       the NMI.
#[async_test]
async fn an_ap_that_waits_for_a_sipi_takes_no_events(driver: DefaultDriver) {
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(2).unwrap();
    let (partition, mut binders) = build(&driver, &fake, &topology, &[]).await.unwrap();
    let mut ap = binders[1].bind().unwrap();
    let apic_id = topology.vps_arch().nth(1).unwrap().apic_id;
    let nmi = MsiRequest {
        address: 0xfee0_0000 | u64::from(apic_id) << 12,
        data: 0x400,
    };

    partition.request_msi(Vtl::Vtl0, nmi);
    assert!(scan(&mut ap, &Pic::default()).is_pending());
    assert!(!ap.vp.run_page().control.injection.is_pending());
    assert!(ap.apic.nmi_pending);
    ap.apic.startup_suspend = false;
    assert!(matches!(
        scan(&mut ap, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    let injection = ap.vp.run_page().control.injection;
    assert_eq!(
        injection,
        PendingInterruption::new(PendingInterruption::NMI, 2)
    );
}

// Test: Send an MSI to a VP that can take it, scan, then send another before hv takes the first.
// Expected: the first scan injects the interrupt through the run page, without a window, and the
//       second leaves it there, rather than replace it.
#[async_test]
async fn injects_an_interrupt_that_the_vp_can_take(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.bind().unwrap();

    partition.request_msi(Vtl::Vtl0, msi(0x30));
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    let control = processor.vp.run_page().control;
    assert_eq!(control.injection, interrupt(0x30));
    assert_eq!((control.interrupt_window, control.nmi_window), (0, 0));
    partition.request_msi(Vtl::Vtl0, msi(0x31));
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(processor.vp.run_page().control.injection, interrupt(0x30));
}

// Test: Send an MSI to a VP with interrupts off, then on with CR8 at the vector's class, then
//       below it, scanning each time.
// Expected: the first two scans ask hv for an interrupt window with the vector's class, and the
//       third injects the interrupt.
#[async_test]
async fn waits_for_a_window_until_the_vp_can_take_it(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.bind().unwrap();

    partition.request_msi(Vtl::Vtl0, msi(0x30));
    for (rflags, cr8) in [(IF_OFF, 0), (IF_ON, 3)] {
        let registers = &mut processor.vp.run_page().registers;
        (registers.rflags, registers.cr8) = (rflags, cr8);
        assert!(matches!(
            scan(&mut processor, &Pic::default()),
            Poll::Ready(Ok(()))
        ));
        let control = processor.vp.run_page().control;
        assert!(!control.injection.is_pending());
        assert_eq!(
            (control.interrupt_window, control.interrupt_priority),
            (1, 3)
        );
    }
    processor.vp.run_page().registers.cr8 = 2;
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    let control = processor.vp.run_page().control;
    assert_eq!(
        (control.injection, control.interrupt_window),
        (interrupt(0x30), 0)
    );
}

// Test: Halt the VP, as its HLT exit does, scan, then send it an MSI and scan again.
// Expected: the first scan waits, without dispatching the VP, and the second injects the
//       interrupt and dispatches it.
#[async_test]
async fn a_halted_vp_waits_for_an_interrupt(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.bind().unwrap();

    processor.apic.halt();
    assert!(scan(&mut processor, &Pic::default()).is_pending());
    partition.request_msi(Vtl::Vtl0, msi(0x30));
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(processor.vp.run_page().control.injection, interrupt(0x30));
}

// Test: Route IOAPIC IRQ 4 to an MSI, then assert IRQs 5 and 4, scanning after each.
// Expected: IRQ 5, which has no route, delivers nothing, and IRQ 4 delivers its MSI's interrupt.
#[async_test]
async fn routes_ioapic_interrupts_to_the_apic(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.bind().unwrap();
    let routing = partition.ioapic_routing();
    routing.set_irq_route(4, Some(msi(0x34)));

    routing.assert_irq(5);
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    assert!(!processor.vp.run_page().control.injection.is_pending());
    routing.assert_irq(4);
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(processor.vp.run_page().control.injection, interrupt(0x34));
}

// Test: Send an NMI to a VP that blocks NMIs, scan, then unblock them and scan again.
// Expected: the first scan asks hv for an NMI window, and the second injects the NMI.
#[async_test]
async fn waits_for_an_nmi_window(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.bind().unwrap();

    partition.request_msi(Vtl::Vtl0, msi(0x400));
    processor.vp.run_page().registers.interrupt_state = InterruptState(InterruptState::NMI_MASKED);
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    let control = processor.vp.run_page().control;
    assert_eq!(
        (control.injection.is_pending(), control.nmi_window),
        (false, 1)
    );
    processor.vp.run_page().registers.interrupt_state = InterruptState(0);
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    let nmi = PendingInterruption::new(PendingInterruption::NMI, 2);
    assert_eq!(processor.vp.run_page().control.injection, nmi);
}

// Test: Have the PIC raise an ExtINT through LINT0, in ExtINT mode, to a VP with interrupts off,
//       and scan; then turn interrupts on and scan again.
// Expected: the first scan asks hv for an interrupt window, which the TPR doesn't hold back (class
//       0), and the second injects the vector that the PIC gives.
#[async_test]
async fn injects_the_pics_extint(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.bind().unwrap();
    let lint0 = 0x700_u32.to_le_bytes();
    (processor.apic.apic.access(&mut Client)).mmio_write(0xfee0_0350, &lint0);
    let pic = Pic {
        vector: Cell::new(Some(0x20)),
    };

    partition.pulse_lint(VpIndex::BSP, Vtl::Vtl0, 0);
    processor.vp.run_page().registers.rflags = IF_OFF;
    assert!(matches!(scan(&mut processor, &pic), Poll::Ready(Ok(()))));
    let control = processor.vp.run_page().control;
    assert!(!control.injection.is_pending());
    assert_eq!(
        (control.interrupt_window, control.interrupt_priority),
        (1, 0)
    );
    processor.vp.run_page().registers.rflags = IF_ON;
    assert!(matches!(scan(&mut processor, &pic), Poll::Ready(Ok(()))));
    assert_eq!(processor.vp.run_page().control.injection, interrupt(0x20));
}

// Test: With OpenVMM's dual PIC set up as a real-mode BIOS does, with the primary's vectors from 8
//       and the secondary's from 70h, raise IRQ0 through LINT0, in ExtINT mode, to a VP that can
//       take it, scan, and end the dropped interrupt, as the run loop does. Then raise IRQ12, of a
//       lower priority, through the secondary, and end it as the guest does; then raise IRQ0 again
//       on a new edge, and IRQ3, of a lower priority still.
// Expected: IRQ0's vector, 8, never reaches the run page, and the PIC then gives IRQ12's, 74h,
//       which the scan injects. IRQ0 comes again on its next edge, and IRQ3 after it, so neither
//       dropped interrupt stays in service in the PIC.
#[async_test]
async fn ends_the_pic_interrupts_that_it_drops(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.bind().unwrap();
    let lint0 = 0x700_u32.to_le_bytes();
    (processor.apic.apic.access(&mut Client)).mmio_write(0xfee0_0350, &lint0);
    let dev = PicDevices::new(8, 0x70);

    assert!(raise(&partition, &mut processor, &dev, 0).await);
    assert!(!processor.vp.run_page().control.injection.is_pending());
    assert!(!raise(&partition, &mut processor, &dev, 12).await);
    assert_eq!(processor.vp.run_page().control.injection, interrupt(0x74));
    // hv takes the interrupt, and the guest's handler sends each PIC a non-specific EOI.
    processor.vp.run_page().control.injection = PendingInterruption::default();
    for port in [0xa0, 0x20] {
        dev.write_io(VpIndex::BSP, port, &[0x20]).await;
    }
    assert!(raise(&partition, &mut processor, &dev, 0).await);
    assert!(raise(&partition, &mut processor, &dev, 3).await);
    assert_eq!(*dev.vectors.borrow(), [8, 0x74, 8, 11]);
}

// Test: With the primary PIC's vectors from 8 and the secondary's from 70h, raise IRQ8, and leave
//       its interrupt in service, as while its handler runs; raise IRQ0, whose interrupt the scan
//       drops, then IRQ9; end IRQ8's interrupt as the guest does, and raise IRQ9 again. Then do
//       the same with the primary's vectors from 20h and the secondary's from 8, and IRQ3, IRQ11
//       (dropped) and IRQ4.
// Expected: ending the dropped interrupt ends it on its own PIC only, so the other PIC's
//       interrupt stays in service, and IRQ9, then IRQ4, wait for the guest's EOI.
#[async_test]
async fn leaves_the_other_pics_interrupt_in_service(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.bind().unwrap();
    let lint0 = 0x700_u32.to_le_bytes();
    (processor.apic.apic.access(&mut Client)).mmio_write(0xfee0_0350, &lint0);

    let cases = [
        ((8, 0x70), [8, 0, 9], &[0xa0, 0x20][..], [0x70, 8, 0x71]),
        ((0x20, 8), [3, 11, 4], &[0x20][..], [0x23, 11, 0x24]),
    ];
    for ((primary, secondary), [first, dropped, waits], eois, vectors) in cases {
        let dev = PicDevices::new(primary, secondary);
        assert!(!raise(&partition, &mut processor, &dev, first).await);
        processor.vp.run_page().control.injection = PendingInterruption::default();
        assert!(raise(&partition, &mut processor, &dev, dropped).await);
        assert!(!raise(&partition, &mut processor, &dev, waits).await);
        assert!(!processor.vp.run_page().control.injection.is_pending());
        for &port in eois {
            dev.write_io(VpIndex::BSP, port, &[0x20]).await;
        }
        assert!(!raise(&partition, &mut processor, &dev, waits).await);
        assert_eq!(*dev.vectors.borrow(), vectors);
        processor.vp.run_page().control.injection = PendingInterruption::default();
    }
}

/// Raises IRQ `irq` of `dev`'s PIC on a new edge, which LINT0 brings to VP 0, scans the VP, and
/// ends the PIC interrupt that the scan dropped, if any, as the run loop does. Says whether the
/// scan dropped one.
async fn raise(
    partition: &HvPartition,
    processor: &mut HvProcessor<'_>,
    dev: &PicDevices,
    irq: u32,
) -> bool {
    dev.set_irq(irq, false);
    dev.set_irq(irq, true);
    partition.pulse_lint(VpIndex::BSP, Vtl::Vtl0, 0);
    assert!(matches!(scan(processor, dev), Poll::Ready(Ok(()))));
    processor.end_dropped_pic_interrupt(dev).await
}

// Test: Send an NMI and a fixed interrupt to a VP that can take both, and scan; then let hv take
//       the NMI, as a dispatch does, and scan again without a new request, as after the interrupt
//       window's exit.
// Expected: the first scan injects the NMI and asks hv for an interrupt window with the
//       interrupt's class, and the second injects the interrupt.
#[async_test]
async fn asks_for_a_window_for_an_interrupt_behind_an_nmi(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.bind().unwrap();

    partition.request_msi(Vtl::Vtl0, msi(0x400));
    partition.request_msi(Vtl::Vtl0, msi(0x30));
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    let control = processor.vp.run_page().control;
    let nmi = PendingInterruption::new(PendingInterruption::NMI, 2);
    assert_eq!(control.injection, nmi);
    assert_eq!(
        (control.interrupt_window, control.interrupt_priority),
        (1, 3)
    );
    processor.vp.run_page().control.injection = PendingInterruption::default();
    let cx = &mut Context::from_waker(Waker::noop());
    assert!(matches!(
        processor.scan(&Pic::default(), cx, false),
        Poll::Ready(Ok(()))
    ));
    let control = processor.vp.run_page().control;
    assert_eq!(
        (control.injection, control.interrupt_window),
        (interrupt(0x30), 0)
    );
}

// Test: Leave an interrupt in the run page, as a cancelled dispatch does, then send the VP an NMI
//       and another interrupt, and scan.
// Expected: the scan keeps the run page's interrupt, and asks hv for an NMI window, and for an
//       interrupt window with the other interrupt's class.
#[async_test]
async fn asks_for_windows_while_the_run_page_holds_an_event(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.bind().unwrap();
    processor.vp.run_page().control.injection = interrupt(0x50);

    partition.request_msi(Vtl::Vtl0, msi(0x400));
    partition.request_msi(Vtl::Vtl0, msi(0x30));
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    let control = processor.vp.run_page().control;
    assert_eq!(control.injection, interrupt(0x50));
    assert_eq!(
        (
            control.nmi_window,
            control.interrupt_window,
            control.interrupt_priority
        ),
        (1, 1, 3)
    );
}

// Test: With the time running, program VP 0's APIC timer as periodic, with a 5 ns period, shorter
//       than a scan, then scan the VP while it runs, and while it halts with interrupts off.
// Expected: every scan returns: it dispatches the running VP, with the timer's interrupt, and the
//       halted one waits.
#[async_test]
async fn a_timer_shorter_than_a_scan_doesnt_hold_it(driver: DefaultDriver) {
    let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
    let vmtime = keeper.builder().build(&driver).await.unwrap();
    keeper.start().await;
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (_partition, mut binders) = build_on(&vmtime, &fake, &topology, &[]).unwrap();
    let mut processor = binders[0].bind().unwrap();
    // The spurious-interrupt register enables the APIC, and the timer counts at 200 MHz, divided
    // by 1, down from 1, then raises vector 40h and starts again.
    for (offset, value) in [
        (0xf0, 0x1ff),
        (0x3e0, 0xb),
        (0x320, 0x2_0040),
        (0x380, 1_u32),
    ] {
        let address = 0xfee0_0000 + offset;
        (processor.apic.apic.access(&mut Client)).mmio_write(address, &value.to_le_bytes());
    }
    processor.vp.run_page().registers.rflags = IF_ON;

    for _ in 0..100 {
        assert!(matches!(
            scan(&mut processor, &Pic::default()),
            Poll::Ready(Ok(()))
        ));
    }
    assert_eq!(processor.vp.run_page().control.injection, interrupt(0x40));
    processor.vp.run_page().control.injection = PendingInterruption::default();
    processor.vp.run_page().registers.rflags = IF_OFF;
    processor.apic.halt();
    for _ in 0..100 {
        assert!(scan(&mut processor, &Pic::default()).is_pending());
    }
}

/// Devices with a PIC that may hold an interrupt's vector.
#[derive(Default)]
struct Pic {
    vector: Cell<Option<u8>>,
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

/// Devices with OpenVMM's dual PIC on its ports, which record the vectors that the PIC gives.
struct PicDevices {
    pic: RefCell<DualPic>,
    vectors: RefCell<Vec<u8>>,
}

impl PicDevices {
    /// A dual PIC that the guest set up, with all its IRQs unmasked, the primary's vectors from
    /// `primary`, and the secondary's from `secondary`.
    fn new(primary: u8, secondary: u8) -> Self {
        let mut pic = DualPic::new(
            LineInterrupt::detached(),
            &mut ExternallyManagedPortIoIntercepts,
        );
        let icws = [
            (0x20, 0x11),
            (0x21, primary),
            (0x21, 0x04),
            (0x21, 0x01),
            (0xa0, 0x11),
            (0xa1, secondary),
            (0xa1, 0x02),
            (0xa1, 0x01),
        ];
        for (port, icw) in icws {
            pic.io_write(port, &[icw]).unwrap();
        }
        Self {
            pic: RefCell::new(pic),
            vectors: RefCell::default(),
        }
    }

    /// Raises or lowers IRQ `irq`.
    fn set_irq(&self, irq: u32, high: bool) {
        LineInterruptTarget::set_irq(&mut *self.pic.borrow_mut(), irq, high);
    }
}

impl CpuIo for PicDevices {
    fn is_mmio(&self, _address: u64) -> bool {
        false
    }

    fn acknowledge_pic_interrupt(&self) -> Option<u8> {
        let vector = self.pic.borrow_mut().acknowledge_interrupt();
        self.vectors.borrow_mut().extend(vector);
        vector
    }

    fn handle_eoi(&self, _irq: u32) {}

    async fn read_mmio(&self, _vp: VpIndex, _address: u64, _data: &mut [u8]) {
        unreachable!("no MMIO")
    }

    async fn write_mmio(&self, _vp: VpIndex, _address: u64, _data: &[u8]) {
        unreachable!("no MMIO")
    }

    async fn read_io(&self, _vp: VpIndex, port: u16, data: &mut [u8]) {
        self.pic.borrow_mut().io_read(port, data).unwrap();
    }

    async fn write_io(&self, _vp: VpIndex, port: u16, data: &[u8]) {
        self.pic.borrow_mut().io_write(port, data).unwrap();
    }

    fn fatal_error(&self, error: Box<dyn std::error::Error + Send + Sync>) -> VpHaltReason {
        panic!("fatal error: {error}")
    }
}

/// The guest's side of its APIC, for register writes.
struct Client;

impl ApicClient for Client {
    fn cr8(&mut self) -> u32 {
        0
    }

    fn set_cr8(&mut self, _value: u32) {}

    fn set_apic_base(&mut self, _value: u64) {}

    fn wake(&mut self, _vp_index: VpIndex) {}

    fn eoi(&mut self, _vector: u8) {}

    fn now(&mut self) -> VmTime {
        VmTime::from_100ns(0)
    }

    fn pull_offload(&mut self) -> ([u32; 8], [u32; 8]) {
        unreachable!("no offload")
    }
}
