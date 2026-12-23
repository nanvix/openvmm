// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use crate::Error;
use crate::HvPartition;
use crate::HvProcessorBinder;
use crate::apic::HELD_EVENTS;
use crate::apic::HV_EVENTS;
use crate::apic::PicPorts;
use crate::apic::Pics;
use crate::apic::Posted;
use crate::apic::apic_bit;
use crate::apic::debug_pending;
use crate::msr::MsrFault;
use crate::tests::Pic;
use crate::tests::build;
use crate::tests::build_on;
use crate::tests::build_two_vps;
use crate::tests::fake_hv;
use crate::tests::fake_hv_with_held_events;
use crate::tests::fake_hv_with_stage_b;
use crate::vp::VpAccess;
use chipset::pic::DualPic;
use chipset_device::interrupt::AcknowledgePicInterrupt;
use chipset_device::interrupt::LineInterruptTarget;
use chipset_device::pio::ExternallyManagedPortIoIntercepts;
use chipset_device::pio::PortIoIntercept;
use hvdef::Vtl;
use libhv::hv_abi::event::InterruptControl;
use libhv::hv_abi::event::InterruptType;
use libhv::hv_abi::hypercall::Status;
use libhv::hv_abi::message::AccessType;
use libhv::hv_abi::message::ExecutionState;
use libhv::hv_abi::message::InterceptHeader;
use libhv::hv_abi::message::Message;
use libhv::hv_abi::message::MessageType;
use libhv::hv_abi::register::InterruptState;
use libhv::hv_abi::register::PendingDebugException;
use libhv::hv_abi::register::PendingInterruption;
use libhv::hv_abi::register::RegisterName;
use libhv::hv_abi::register::SegmentRegister;
use libhv::hv_abi::run_page::RegisterPage;
use libhv_fake::FakeHv;
use libhv_fake::message;
use pal_async::DefaultDriver;
use pal_async::DefaultPool;
use pal_async::async_test;
use pal_async::timer::PolledTimer;
use parking_lot::Mutex;
use std::cell::RefCell;
use std::future::poll_fn;
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::Wake;
use std::task::Waker;
use std::time::Duration;
use std::time::Instant;
use virt::BindProcessor;
use virt::Partition;
use virt::Processor;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::X86Partition;
use virt::io::CpuIo;
use virt::irqcon::MsiRequest;
use virt::x86::MsrError;
use virt::x86::vp;
use virt::x86::vp::AccessVpState;
use virt::x86::vp::VpSavedState;
use vm_topology::processor::TopologyBuilder;
use vm_topology::processor::x86::X2ApicState;
use vmcore::line_interrupt::LineInterrupt;
use vmcore::vmtime::VmTime;
use vmcore::vmtime::VmTimeKeeper;
use x86defs::apic::DeliveryMode;
use x86defs::apic::Icr;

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

/// A partition with `count` VPs, whose guest has enabled VP 0's APIC, as it does through the
/// spurious-interrupt register, and has interrupts on there.
async fn vps(driver: &DefaultDriver, count: u32) -> (HvPartition, Vec<HvProcessorBinder>) {
    vps_on(driver, &fake_hv(), count).await
}

/// A partition as [`vps`] makes it, on `fake`.
async fn vps_on(
    driver: &DefaultDriver,
    fake: &FakeHv,
    count: u32,
) -> (HvPartition, Vec<HvProcessorBinder>) {
    let topology = TopologyBuilder::new_x86().build(count).unwrap();
    let (partition, mut binders) = build(driver, fake, &topology, &[]).await.unwrap();
    {
        let mut processor = binders[0].access();
        processor.apic_write(&Pic::default(), 0xfee0_00f0, &0x1ff_u32.to_le_bytes());
        processor.vp.run_page().registers.rflags = IF_ON;
    }
    (partition, binders)
}

/// A one-VP partition, as [`vps`] makes it.
async fn one_vp(driver: &DefaultDriver) -> (HvPartition, HvProcessorBinder) {
    let (partition, mut binders) = vps(driver, 1).await;
    (partition, binders.remove(0))
}

/// Scans the VP's APIC, as the run loop does before a dispatch.
fn scan(processor: &mut VpAccess<'_>, dev: &impl CpuIo) -> Poll<Result<(), VpHaltReason>> {
    processor.scan(dev, &mut Context::from_waker(Waker::noop()), true)
}

/// INIT, as Linux sends it to start an AP: asserted, and level-triggered.
fn init() -> Icr {
    let init = Icr::new().with_delivery_mode(DeliveryMode::INIT.0);
    init.with_level_assert(true).with_trigger_mode_level(true)
}

/// INIT's de-assert, which Linux sends after INIT, and which the APIC ignores.
fn init_deassert() -> Icr {
    let init = Icr::new().with_delivery_mode(DeliveryMode::INIT.0);
    init.with_trigger_mode_level(true)
}

/// A SIPI for the start-up page `vector`: asserted, and edge-triggered.
fn sipi(vector: u8) -> Icr {
    let sipi = Icr::new().with_delivery_mode(DeliveryMode::SIPI.0);
    sipi.with_vector(vector).with_level_assert(true)
}

/// Has `from` send the APIC whose ID is `apic_id` the IPI `icr`, as a guest does: it writes the
/// ICR's high half, which names the destination, then its low half, which sends the IPI. The
/// xAPIC's ICR takes 8-bit APIC IDs.
fn send_ipi(from: &mut VpAccess<'_>, apic_id: u32, icr: Icr) {
    let destination = u8::try_from(apic_id).expect("an xAPIC destination");
    let icr = u64::from(icr.with_xapic_mda(destination));
    for (offset, value) in [(0x310, icr >> 32), (0x300, icr & 0xffff_ffff)] {
        let value = (value as u32).to_le_bytes();
        from.apic_write(&Pic::default(), 0xfee0_0000 + offset, &value);
    }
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
    let mut ap = binders[1].access();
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
    let mut processor = binder.access();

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

// Test: Send an MSI to a VP with interrupts off and CR8 at the vector's class, then on with CR8
//       there, then below it, scanning each time.
// Expected: the first two scans ask hv for an interrupt window with the vector's class, and the
//       third injects the interrupt.
#[async_test]
async fn waits_for_a_window_until_the_vp_can_take_it(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.access();

    partition.request_msi(Vtl::Vtl0, msi(0x30));
    for (rflags, cr8) in [(IF_OFF, 3), (IF_ON, 3)] {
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

/// The xAPIC's in-service register `bank`, which holds vectors 32 × `bank` to 32 × `bank` + 31.
fn isr(processor: &mut VpAccess<'_>, bank: u64) -> u32 {
    let mut value = [0; 4];
    processor.apic_read(&Pic::default(), 0xfee0_0100 + 0x10 * bank, &mut value);
    u32::from_le_bytes(value)
}

// Test: Send an MSI to a VP that only has interrupts off, or only an interrupt shadow, and scan.
// Expected: each scan posts the interrupt in the run page for hv to hold, without a window, and
//       the APIC has it in service.
#[async_test]
async fn posts_an_interrupt_that_only_if_or_a_shadow_holds_back(driver: DefaultDriver) {
    for (rflags, shadow) in [(IF_OFF, 0), (IF_ON, InterruptState::INTERRUPT_SHADOW)] {
        let (partition, mut binder) = one_vp(&driver).await;
        let mut processor = binder.access();
        let registers = &mut processor.vp.run_page().registers;
        (registers.rflags, registers.interrupt_state.0) = (rflags, shadow);

        partition.request_msi(Vtl::Vtl0, msi(0x30));
        assert!(matches!(
            scan(&mut processor, &Pic::default()),
            Poll::Ready(Ok(()))
        ));
        let control = processor.vp.run_page().control;
        assert_eq!(
            (control.injection, control.interrupt_window),
            (interrupt(0x30), 0)
        );
        assert_eq!(isr(&mut processor, 1), 1 << 16);
    }
}

// Test: Send an MSI to a VP that can take it, and scan; let hv take it, as a dispatch does, turn
//       interrupts off, send a higher one, and scan again.
// Expected: the second scan posts nothing while the first interrupt is in service, and asks hv for
//       an interrupt window with the second's class.
#[async_test]
async fn waits_for_a_window_while_an_interrupt_is_in_service(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.access();

    partition.request_msi(Vtl::Vtl0, msi(0x30));
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(processor.vp.run_page().control.injection, interrupt(0x30));
    processor.vp.run_page().control.injection = PendingInterruption::default();
    processor.vp.run_page().registers.rflags = IF_OFF;
    partition.request_msi(Vtl::Vtl0, msi(0x40));
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    let control = processor.vp.run_page().control;
    assert!(!control.injection.is_pending());
    assert_eq!(
        (control.interrupt_window, control.interrupt_priority),
        (1, 4)
    );
}

// Test: Post an interrupt to a VP with interrupts off, and let hv take it, as a dispatch does; then
//       halt the VP with interrupts on, as `STI; HLT` does while hv holds the interrupt, and scan.
//       Then do the same with interrupts off at the HLT, as `CLI; HLT` does.
// Expected: with interrupts on, the VP doesn't halt: the scan dispatches it, for hv to deliver the
//       interrupt. With interrupts off, the VP halts, and the scan waits.
#[async_test]
async fn a_posted_interrupt_keeps_sti_hlt_from_halting(driver: DefaultDriver) {
    for (rflags, waits) in [(IF_ON, false), (IF_OFF, true)] {
        let (partition, mut binder) = one_vp(&driver).await;
        let mut processor = binder.access();
        processor.vp.run_page().registers.rflags = IF_OFF;
        partition.request_msi(Vtl::Vtl0, msi(0x30));
        assert!(matches!(
            scan(&mut processor, &Pic::default()),
            Poll::Ready(Ok(()))
        ));
        assert_eq!(processor.vp.run_page().control.injection, interrupt(0x30));
        processor.vp.run_page().control.injection = PendingInterruption::default();

        processor.vp.run_page().registers.rflags = rflags;
        processor.halt(rflags.into(), 0).unwrap();
        assert_eq!(scan(&mut processor, &Pic::default()).is_pending(), waits);
    }
}

// Test: Post an interrupt to a VP with interrupts off, and let hv take it, as a dispatch does; then
//       scan with interrupts on and no shadow, as the exit after hv's delivery shows, and halt the
//       VP with interrupts on.
// Expected: that scan forgets the posted interrupt, so the VP halts, and the next scan waits.
#[async_test]
async fn an_exit_that_can_take_interrupts_ends_a_post(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.access();
    processor.vp.run_page().registers.rflags = IF_OFF;
    partition.request_msi(Vtl::Vtl0, msi(0x30));
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(processor.vp.run_page().control.injection, interrupt(0x30));
    processor.vp.run_page().control.injection = PendingInterruption::default();

    processor.vp.run_page().registers.rflags = IF_ON;
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    processor.halt(IF_ON.into(), 0).unwrap();
    assert!(scan(&mut processor, &Pic::default()).is_pending());
}

/// The message of the exit for a `HLT` with interrupts on and CR8 at `cr8`, which hv completed.
fn hlt(cr8: u8) -> Message {
    hlt_with(IF_ON, cr8)
}

/// The message of the exit for a `HLT` with RFLAGS `rflags` and CR8 at `cr8`, which hv completed.
fn hlt_with(rflags: u64, cr8: u8) -> Message {
    let header = InterceptHeader {
        vp: libhv::hv_abi::vp::VpIndex(0),
        instruction_length_and_cr8: cr8 << 4 | 1,
        access_type: AccessType::EXECUTE,
        execution_state: ExecutionState::default(),
        cs: SegmentRegister::default(),
        rip: 0,
        rflags,
    };
    message(MessageType::X64_HALT, header)
}

/// A one-VP partition, as [`vps`] makes it, on an hv that gives the VMM the events that it holds.
async fn one_vp_with_held_events(driver: &DefaultDriver) -> (HvPartition, HvProcessorBinder) {
    let (partition, mut binders) = vps_on(driver, &fake_hv_with_held_events(), 1).await;
    (partition, binders.remove(0))
}

/// Starts a dispatch as hv does, which takes the run page's event, and then holds `vectors`, the
/// NMI as vector 2.
fn hold(processor: &mut VpAccess<'_>, vectors: &[u8]) {
    let mut events = [0; 2];
    for &vector in vectors {
        events[usize::from(vector) / 128] |= 1 << (vector % 128);
    }
    processor.vp.set_registers(&HELD_EVENTS, &events).unwrap();
    processor.vp.run_page().control.injection = PendingInterruption::default();
}

/// Whether hv holds an event for the VP.
fn holds(processor: &mut VpAccess<'_>) -> bool {
    let mut events = [0; 2];
    (processor.vp)
        .get_registers(&HELD_EVENTS, &mut events)
        .unwrap();
    events != [0; 2]
}

// Test: Give hv an interrupt, and have it hold several events, or none. Then halt the VP, with
//       interrupts on or off, NMIs blocked or not, and CR8 below the class of what hv holds or at
//       it, and scan.
// Expected: the VP doesn't halt while hv holds an event that its next entry delivers, an NMI that
//       nothing blocks, or with interrupts on, an interrupt whose class is above CR8: the scan
//       dispatches it. Otherwise it halts, and the scan waits.
#[async_test]
async fn a_halt_asks_hv_what_it_holds(driver: DefaultDriver) {
    let masked = InterruptState(InterruptState::NMI_MASKED);
    let open = InterruptState::default();
    let cases: [(&[u8], u64, InterruptState, u8, bool); 10] = [
        (&[], IF_ON, open, 0, true),
        (&[0x30], IF_ON, open, 2, false),
        (&[0x30], IF_ON, open, 3, true),
        (&[0x30], IF_OFF, open, 0, true),
        (&[0x30, 0x90], IF_ON, open, 8, false),
        (&[0x30, 0x90], IF_ON, open, 9, true),
        (&[0xff], IF_ON, open, 14, false),
        (&[0xff], IF_ON, open, 15, true),
        (&[2], IF_OFF, open, 15, false),
        (&[2], IF_OFF, masked, 15, true),
    ];
    for (vectors, rflags, blocking, cr8, waits) in cases {
        let (partition, mut binder) = one_vp_with_held_events(&driver).await;
        let mut processor = binder.access();
        let dev = Pic::default();
        processor.vp.run_page().registers.rflags = IF_ON;
        partition.request_msi(Vtl::Vtl0, msi(0x30));
        assert!(matches!(scan(&mut processor, &dev), Poll::Ready(Ok(()))));

        hold(&mut processor, vectors);
        let page = processor.vp.run_page();
        (page.registers.rflags, page.registers.cr8) = (rflags, cr8.into());
        page.registers.interrupt_state = blocking;
        page.control.message = hlt_with(rflags, cr8);
        assert!(processor.handle_exit(&dev).await.is_ok());
        let waited = scan(&mut processor, &dev).is_pending();
        assert_eq!(
            waited, waits,
            "{vectors:x?}, RFLAGS {rflags:#x}, {blocking:?}, CR8 {cr8}"
        );
    }
}

// Test: Post an interrupt to a VP with interrupts off, have hv hold it, and leave an NMI in the run
//       page, as a cancelled dispatch does. Save the VP's activity and APIC, and restore both; then
//       scan with interrupts on, twice.
// Expected: the saved state has the NMI pending, and the interrupt requested rather than in
//       service, while the running VP keeps it in service. The restore drops what hv held, and the
//       scans inject the NMI, and then the interrupt.
#[async_test]
async fn saves_what_hv_holds_in_the_apic(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp_with_held_events(&driver).await;
    let mut processor = binder.access();
    let dev = Pic::default();
    processor.vp.run_page().registers.rflags = IF_OFF;
    partition.request_msi(Vtl::Vtl0, msi(0x30));
    assert!(matches!(scan(&mut processor, &dev), Poll::Ready(Ok(()))));
    hold(&mut processor, &[0x30]);
    let nmi = PendingInterruption::new(PendingInterruption::NMI, 2);
    processor.vp.run_page().control.injection = nmi;

    let activity = processor.save_activity().unwrap();
    let apic = processor.save_apic().unwrap();
    assert!(activity.nmi_pending);
    let bit = 1 << (0x30 % 32);
    assert_eq!((apic.registers().isr[1], apic.registers().irr[1]), (0, bit));
    assert_eq!(isr(&mut processor, 1), bit);

    processor.restore_activity(&activity).unwrap();
    processor.restore_apic(&apic).unwrap();
    assert!(!holds(&mut processor));
    processor.vp.run_page().registers.rflags = IF_ON;
    for injection in [nmi, interrupt(0x30)] {
        assert!(!processor.vp.run_page().control.injection.is_pending());
        assert!(matches!(scan(&mut processor, &dev), Poll::Ready(Ok(()))));
        let control = &mut processor.vp.run_page().control;
        assert_eq!(control.injection, injection);
        control.injection = PendingInterruption::default();
    }
}

// Test: Have the PIC raise an ExtINT to a VP whose CR8 lets its vector in, 30h, and to one whose
//       CR8 doesn't, 90h, which hv gets as the pending interruption; scan, and save the VP's
//       activity. Then have hv hold the interrupt, as it does once an exception goes ahead of it,
//       and save again. Do the same with the PIC's next vector, which the VP takes while hv still
//       holds the first. Halt the VP with CR8 at 0, scan, and save once more. Last, give hv an
//       interrupt of the APIC's with the first vector, as a guest that moved on to its APIC may
//       have, an MSI or a SINT's with auto-EOI, and save the APIC.
// Expected: each save of the activity fails, since the saved state has no place for the PIC's
//       interrupt. The VP doesn't halt, since hv delivers the interrupt at its next entry. The last
//       save has the APIC's interrupt requested.
#[async_test]
async fn hv_holds_the_pics_interrupt(driver: DefaultDriver) {
    for (cr8, first, auto_eoi) in [(0, 0x30, false), (9, 0x90, true)] {
        let (partition, mut binder) = one_vp_with_held_events(&driver).await;
        let mut processor = binder.access();
        let dev = Pic::default();
        processor.apic_write(&dev, 0xfee0_0350, &0x700_u32.to_le_bytes());
        for vector in [first, first + 1] {
            let registers = &mut processor.vp.run_page().registers;
            (registers.rflags, registers.cr8) = (IF_ON, cr8);
            partition.pulse_lint(VpIndex::BSP, Vtl::Vtl0, 0);
            let pic = Pic::with_vector(vector);
            assert!(matches!(scan(&mut processor, &pic), Poll::Ready(Ok(()))));
            assert!(!processor.apic.extint_pending);
            let saved = processor.save_activity();
            assert!(matches!(saved, Err(Error::NotSupported)), "{saved:?}");

            hold(&mut processor, &[first]);
            let name = [RegisterName::PENDING_INTERRUPTION];
            processor.vp.set_registers(&name, &[0]).unwrap();
            let saved = processor.save_activity();
            assert!(matches!(saved, Err(Error::NotSupported)), "{saved:?}");
        }

        let page = processor.vp.run_page();
        page.registers.cr8 = 0;
        page.control.message = hlt(0);
        assert!(processor.handle_exit(&dev).await.is_ok());
        assert!(matches!(scan(&mut processor, &dev), Poll::Ready(Ok(()))));
        let saved = processor.save_activity();
        assert!(matches!(saved, Err(Error::NotSupported)), "{saved:?}");

        hold(&mut processor, &[]);
        if auto_eoi {
            (partition.inner).synic_interrupt(VpIndex::BSP, first.into(), true);
        } else {
            partition.request_msi(Vtl::Vtl0, msi(first.into()));
        }
        assert!(matches!(scan(&mut processor, &dev), Poll::Ready(Ok(()))));
        assert_eq!(processor.vp.run_page().control.injection, interrupt(first));
        hold(&mut processor, &[first]);
        let apic = processor.save_apic().unwrap();
        let (bank, mask) = apic_bit(first);
        assert_eq!(apic.registers().irr[bank], mask);
    }
}

// Test: Have the VP take an interrupt of the PIC's. Then halt it while hv holds nothing, or save
//       and restore its activity. Give hv an MSI with the same vector, which the guest ends early,
//       with an EOI for another interrupt, and save the APIC.
// Expected: the vector is the PIC's no more, so the save has the MSI requested.
#[async_test]
async fn a_halt_and_a_restore_forget_the_pics_vectors(driver: DefaultDriver) {
    for halts in [true, false] {
        let (partition, mut binder) = one_vp_with_held_events(&driver).await;
        let mut processor = binder.access();
        let pic = Pic::with_vector(0x30);
        processor.apic_write(&pic, 0xfee0_0350, &0x700_u32.to_le_bytes());
        partition.pulse_lint(VpIndex::BSP, Vtl::Vtl0, 0);
        assert!(matches!(scan(&mut processor, &pic), Poll::Ready(Ok(()))));
        hold(&mut processor, &[]);
        if halts {
            processor.halt(IF_ON.into(), 0).unwrap();
        } else {
            let activity = processor.save_activity().unwrap();
            processor.restore_activity(&activity).unwrap();
        }

        processor.vp.run_page().registers.rflags = IF_ON;
        partition.request_msi(Vtl::Vtl0, msi(0x30));
        assert!(matches!(scan(&mut processor, &pic), Poll::Ready(Ok(()))));
        assert_eq!(processor.vp.run_page().control.injection, interrupt(0x30));
        hold(&mut processor, &[0x30]);
        processor.apic_write(&pic, 0xfee0_00b0, &0_u32.to_le_bytes());
        let apic = processor.save_apic().unwrap();
        assert_eq!(apic.registers().irr[1], 1 << (0x30 % 32));
    }
}

// Test: Ask for each breakpoint with each of DR7's enable bits set on its own, and for a single step
//       with none of them set.
// Expected: hv delivers breakpoint n only with bit 2n or 2n + 1, its local and its global enable,
//       and the single step always.
#[test]
fn hv_delivers_a_single_step_and_the_breakpoints_that_dr7_enables() {
    for enable in 0..8 {
        for breakpoint in 0..4 {
            let delivered = debug_pending(1 << breakpoint, 1 << enable);
            assert_eq!(
                delivered,
                enable / 2 == breakpoint,
                "breakpoint {breakpoint}, DR7's bit {enable}"
            );
        }
    }
    assert!(debug_pending(PendingDebugException::SINGLE_STEP, 0));
}

// Test: Halt a VP with interrupts off while a debug exception is pending in hv: the single step
//       over the HLT, with RFLAGS.TF set, a breakpoint that DR7 enables, or one that it doesn't,
//       with another enabled. Then scan.
// Expected: the VP doesn't halt for the first two: the scan dispatches it, for hv to deliver the
//       exception. For the last, which hv doesn't deliver, the VP halts, and the scan waits.
#[async_test]
async fn a_debug_exception_keeps_hlt_from_halting(driver: DefaultDriver) {
    const TF: u64 = 1 << 8;
    // Breakpoint 3's global enable, the last of the enable bits.
    const G3: u64 = 1 << 7;
    let cases = [
        (IF_OFF | TF, 0, PendingDebugException::SINGLE_STEP, false),
        (IF_OFF, G3, 1 << 3, false),
        (IF_OFF, G3, 1 << 0, true),
    ];
    for (rflags, dr7, debug, waits) in cases {
        let (_partition, mut binder) = one_vp(&driver).await;
        let mut processor = binder.access();
        let dev = Pic::default();
        let names = [RegisterName::DR7, RegisterName::PENDING_DEBUG_EXCEPTION];
        processor
            .vp
            .set_registers(&names, &[dr7.into(), debug.into()])
            .unwrap();
        processor.vp.run_page().control.message = hlt_with(rflags, 0);
        assert!(processor.handle_exit(&dev).await.is_ok());
        let waited = scan(&mut processor, &dev).is_pending();
        assert_eq!(
            waited, waits,
            "RFLAGS {rflags:#x}, DR7 {dr7:#x}, pending {debug:#x}"
        );
    }
}

// Test: Post an interrupt to a VP with interrupts off, and let hv take it, as a dispatch does. The
//       guest then raises CR8 to the interrupt's class and turns interrupts on, so hv still holds
//       the interrupt at the next exit: scan. Then the guest halts with interrupts on, once it has
//       lowered CR8 again, as `CLI; MOV CR8; STI; HLT` does, or with CR8 still there.
// Expected: the exit doesn't end the post. With CR8 below the class, the HLT doesn't halt the VP:
//       the scan dispatches it, for hv to deliver the interrupt. With CR8 at the class, it does,
//       as it halts the CPU, and the scan waits.
#[async_test]
async fn an_exit_with_cr8_raised_keeps_a_post(driver: DefaultDriver) {
    for (cr8, waits) in [(2, false), (3, true)] {
        let (partition, mut binder) = one_vp(&driver).await;
        let mut processor = binder.access();
        let dev = Pic::default();
        processor.vp.run_page().registers.rflags = IF_OFF;
        partition.request_msi(Vtl::Vtl0, msi(0x30));
        assert!(matches!(scan(&mut processor, &dev), Poll::Ready(Ok(()))));
        let page = processor.vp.run_page();
        assert_eq!(page.control.injection, interrupt(0x30));
        page.control.injection = PendingInterruption::default();

        (page.registers.rflags, page.registers.cr8) = (IF_ON, 3);
        assert!(matches!(scan(&mut processor, &dev), Poll::Ready(Ok(()))));
        let page = processor.vp.run_page();
        page.registers.cr8 = cr8.into();
        page.control.message = hlt(cr8);
        assert!(processor.handle_exit(&dev).await.is_ok());
        let waited = scan(&mut processor, &dev).is_pending();
        assert_eq!(waited, waits, "CR8 {cr8}");
    }
}

// Test: Post an interrupt to a VP with interrupts off, and let hv take it, as a dispatch does; have
//       the guest end it with an EOI, and scan; then, with interrupts still off, send another MSI
//       and scan again.
// Expected: the EOI ends the post, so the last scan posts the second interrupt, without a window.
#[async_test]
async fn an_eoi_ends_a_post(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.access();
    processor.vp.run_page().registers.rflags = IF_OFF;
    partition.request_msi(Vtl::Vtl0, msi(0x30));
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(processor.vp.run_page().control.injection, interrupt(0x30));
    processor.vp.run_page().control.injection = PendingInterruption::default();

    processor.apic_write(&Pic::default(), 0xfee0_00b0, &0_u32.to_le_bytes());
    assert_eq!(isr(&mut processor, 1), 0);
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    partition.request_msi(Vtl::Vtl0, msi(0x31));
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    let control = processor.vp.run_page().control;
    assert_eq!(
        (control.injection, control.interrupt_window),
        (interrupt(0x31), 0)
    );
}

// Test: Halt a VP with interrupts off, as `CLI; HLT` does, with nothing in service and nothing
//       posted; then send it an MSI and scan.
// Expected: the scan posts nothing and waits, so the VP stays halted, as the CPU does; it asks hv
//       for an interrupt window with the vector's class.
#[async_test]
async fn a_vp_halted_with_interrupts_off_stays_halted(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.access();
    processor.vp.run_page().registers.rflags = IF_OFF;
    processor.halt(IF_OFF.into(), 0).unwrap();

    partition.request_msi(Vtl::Vtl0, msi(0x30));
    assert!(scan(&mut processor, &Pic::default()).is_pending());
    let control = processor.vp.run_page().control;
    assert!(!control.injection.is_pending());
    assert_eq!(
        (control.interrupt_window, control.interrupt_priority),
        (1, 3)
    );
    assert_eq!(isr(&mut processor, 1), 0);
}

// Test: Send a SINT's interrupt with auto-EOI to a VP with interrupts off, and scan; let hv take
//       it, as a dispatch does; then, with interrupts still off, send a higher MSI and scan again.
// Expected: the first scan posts the interrupt, which auto-EOI keeps out of service. hv may still
//       hold it, so the second scan posts nothing, and asks hv for an interrupt window with the
//       MSI's class.
#[async_test]
async fn an_auto_eoi_post_holds_back_the_next_interrupt(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.access();
    processor.vp.run_page().registers.rflags = IF_OFF;
    partition.inner.synic_interrupt(VpIndex::BSP, 0x30, true);
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    assert_eq!(processor.vp.run_page().control.injection, interrupt(0x30));
    assert_eq!(isr(&mut processor, 1), 0);
    processor.vp.run_page().control.injection = PendingInterruption::default();

    partition.request_msi(Vtl::Vtl0, msi(0x40));
    assert!(matches!(
        scan(&mut processor, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    let control = processor.vp.run_page().control;
    assert!(!control.injection.is_pending());
    assert_eq!(
        (control.interrupt_window, control.interrupt_priority),
        (1, 4)
    );
}

// Test: Halt the VP, as its HLT exit does, scan, then send it an MSI and scan again.
// Expected: the first scan waits, without dispatching the VP, and the second injects the
//       interrupt and dispatches it.
#[async_test]
async fn a_halted_vp_waits_for_an_interrupt(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.access();

    processor.halt(IF_ON.into(), 0).unwrap();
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
    let mut processor = binder.access();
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
    let mut processor = binder.access();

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

// Test: Send VP 1 an NMI and scan it; have VP 0 send it an INIT through its ICR, and scan it;
//       then have VP 0 send it INIT's de-assert and a SIPI for page 9Ah, as Linux does, and scan
//       it again.
// Expected: VP 1 waits for a SIPI until the SIPI, without taking the NMI, which the INIT drops.
//       The SIPI starts VP 1 in real mode at 9A00:0000, with CS and RIP dirty in its register
//       page, next to the data segments that hv rewrote the page with when INIT's state went to
//       its registers, and without an event.
#[async_test]
async fn starts_an_ap_with_init_and_sipi(driver: DefaultDriver) {
    let (partition, mut binders) = vps(&driver, 2).await;
    let [bsp, ap] = &mut binders[..] else {
        panic!("two VPs expected");
    };
    let (mut bsp, mut ap) = (bsp.access(), ap.access());
    let apic_id = ap.apic.vp_info.apic_id;
    let nmi = MsiRequest {
        address: 0xfee0_0000 | u64::from(apic_id) << 12,
        data: 0x400,
    };
    partition.request_msi(Vtl::Vtl0, nmi);
    assert!(scan(&mut ap, &Pic::default()).is_pending());
    assert!(!ap.vp.run_page().control.injection.is_pending());

    send_ipi(&mut bsp, apic_id, init());
    assert!(scan(&mut ap, &Pic::default()).is_pending());
    send_ipi(&mut bsp, apic_id, init_deassert());
    send_ipi(&mut bsp, apic_id, sipi(0x9a));
    assert!(matches!(
        scan(&mut ap, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    let page = ap.vp.run_page();
    let [es, cs, ss, ds, fs, gs] = page.registers.segments;
    assert_eq!(cs, segment(0x9a000, 0xffff, 0x9a00, 0x9b));
    assert_eq!([es, ss, ds, fs, gs], [segment(0, 0xffff, 0, 0x93); 5]);
    assert_eq!(page.registers.rip, 0);
    let dirty = RegisterPage::DIRTY_SEGMENTS | RegisterPage::DIRTY_INSTRUCTION_POINTER;
    assert_eq!(page.registers.dirty, dirty);
    assert!(!page.control.injection.is_pending());
}

// Test: In stage A, start VP 1, and have it enable its APIC. Send it an interrupt, and before its next
//       scan, have VP 0 send it an INIT and a SIPI for page 10h. Then send VP 0 an interrupt and an
//       INIT, which starts it without a SIPI, before its next scan.
// Expected: neither scan gives its VP the interrupt, which the INIT drops with the rest of the APIC's
//       state, and VP 1 starts at 1000:0000.
#[async_test]
async fn an_init_drops_the_interrupt_that_the_same_scan_found(driver: DefaultDriver) {
    let (partition, mut binders) = vps(&driver, 2).await;
    let [bsp, ap] = &mut binders[..] else {
        panic!("two VPs expected");
    };
    let (mut bsp, mut ap) = (bsp.access(), ap.access());
    let apic_id = ap.apic.vp_info.apic_id;
    send_ipi(&mut bsp, apic_id, init());
    send_ipi(&mut bsp, apic_id, sipi(0x9a));
    let started = scan(&mut ap, &Pic::default());
    assert!(matches!(started, Poll::Ready(Ok(()))));
    ap.apic_write(&Pic::default(), 0xfee0_00f0, &0x1ff_u32.to_le_bytes());

    let mut to_ap = msi(0x30);
    to_ap.address |= u64::from(apic_id) << 12;
    partition.request_msi(Vtl::Vtl0, to_ap);
    send_ipi(&mut bsp, apic_id, init());
    send_ipi(&mut bsp, apic_id, sipi(0x10));
    let started = scan(&mut ap, &Pic::default());
    assert!(matches!(started, Poll::Ready(Ok(()))));
    let page = ap.vp.run_page();
    assert_eq!(page.registers.segments[1].selector, 0x1000);
    assert!(!page.control.injection.is_pending());

    partition.request_msi(Vtl::Vtl0, msi(0x30));
    send_ipi(&mut ap, 0, init());
    let started = scan(&mut bsp, &Pic::default());
    assert!(matches!(started, Poll::Ready(Ok(()))));
    assert!(!bsp.vp.run_page().control.injection.is_pending());
}

/// A segment register.
fn segment(base: u64, limit: u32, selector: u16, attributes: u16) -> SegmentRegister {
    SegmentRegister {
        base,
        limit,
        selector,
        attributes,
    }
}

// Test: Start VP 1 with INIT and SIPI, and let it run until it halts at an exit that leaves hv an
//       interrupt to deliver again, the exception that an exit's handler raised, and a single step
//       that an interrupt shadow held back (hv holds only one of the first two at a time; the test
//       checks that INIT drops each), with an interrupt posted. Then have VP 0 send it INIT and a
//       SIPI for page 10h, and scan VP 1 after each.
// Expected: INIT makes the running VP 1 wait for a SIPI again, and drops the events that hv held
//       and the posted interrupt, so the activity saves; the SIPI starts it at 1000:0000.
#[async_test]
async fn restarts_a_running_ap_with_init_and_sipi(driver: DefaultDriver) {
    let (_partition, mut binders) = vps(&driver, 2).await;
    let [bsp, ap] = &mut binders[..] else {
        panic!("two VPs expected");
    };
    let (mut bsp, mut ap) = (bsp.access(), ap.access());
    let apic_id = ap.apic.vp_info.apic_id;
    send_ipi(&mut bsp, apic_id, init());
    send_ipi(&mut bsp, apic_id, sipi(0x9a));
    assert!(matches!(
        scan(&mut ap, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    let events = [
        RegisterName::PENDING_INTERRUPTION,
        RegisterName::PENDING_EVENT0,
        RegisterName::PENDING_DEBUG_EXCEPTION,
    ];
    let interrupted = interrupt(0x30).0.into();
    let single_step = PendingDebugException::SINGLE_STEP.into();
    let names = [
        RegisterName::PENDING_INTERRUPTION,
        RegisterName::PENDING_DEBUG_EXCEPTION,
    ];
    ap.vp
        .set_registers(&names, &[interrupted, single_step])
        .unwrap();
    ap.inject_exception(13, Some(0)).unwrap();
    ap.apic.posted = Some(Posted {
        vector: 0x30,
        in_service: true,
    });
    ap.halt(IF_OFF.into(), 0).unwrap();

    send_ipi(&mut bsp, apic_id, init());
    assert!(scan(&mut ap, &Pic::default()).is_pending());
    assert_eq!(
        ap.save_activity().unwrap().mp_state,
        vp::MpState::WaitForSipi
    );
    let mut held = [1; 3];
    ap.vp.get_registers(&events, &mut held).unwrap();
    assert_eq!(held, [0; 3]);
    send_ipi(&mut bsp, apic_id, sipi(0x10));
    assert!(matches!(
        scan(&mut ap, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
    let registers = &ap.vp.run_page().registers;
    let [_, cs, ..] = registers.segments;
    assert_eq!(cs, segment(0x10000, 0xffff, 0x1000, 0x9b));
    assert_eq!(registers.rip, 0);
}

// Test: Start VP 1 with INIT and SIPI, have hv hold an NMI and an interrupt for it, and have VP 0
//       send it INIT; then scan VP 1.
// Expected: INIT drops both events in hv, which would deliver them once VP 1 runs again.
#[async_test]
async fn init_drops_what_hv_holds(driver: DefaultDriver) {
    let (_partition, mut binders) = vps_on(&driver, &fake_hv_with_held_events(), 2).await;
    let [bsp, ap] = &mut binders[..] else {
        panic!("two VPs expected");
    };
    let (mut bsp, mut ap) = (bsp.access(), ap.access());
    let dev = Pic::default();
    let apic_id = ap.apic.vp_info.apic_id;
    send_ipi(&mut bsp, apic_id, init());
    send_ipi(&mut bsp, apic_id, sipi(0x9a));
    assert!(matches!(scan(&mut ap, &dev), Poll::Ready(Ok(()))));
    hold(&mut ap, &[2, 0x90]);

    send_ipi(&mut bsp, apic_id, init());
    assert!(scan(&mut ap, &dev).is_pending());
    assert!(!holds(&mut ap));
}

/// Saves a VP's state as OpenVMM does, which has the VP take what others asked of it first.
fn save(binder: &mut HvProcessorBinder) -> VpSavedState {
    let mut processor = binder.bind().unwrap();
    processor.flush_async_requests();
    processor.access_state(Vtl::Vtl0).save_all().unwrap()
}

// Test: In stage A, start VP 1 with INIT and SIPI. Then send it an NMI, and have VP 0 send it an
//       INIT, and then a SIPI for page 10h, and save VP 1 after each, twice after the NMI. VP 1
//       never scans its APIC for them, as when the VM stops just before.
// Expected: Each saved state has the effect of what was asked: the NMI pending, both times; VP 1
//       waiting for a SIPI with INIT's CS, without the NMI, which the INIT drops; and VP 1 running
//       at the SIPI's page, 1000:0000.
#[async_test]
async fn a_saved_state_has_what_the_vp_hasnt_scanned(driver: DefaultDriver) {
    let (partition, mut binders) = vps(&driver, 2).await;
    let [bsp, ap] = &mut binders[..] else {
        panic!("two VPs expected");
    };
    let apic_id = ap.access().apic.vp_info.apic_id;
    send_ipi(&mut bsp.access(), apic_id, init());
    send_ipi(&mut bsp.access(), apic_id, sipi(0x9a));
    assert!(matches!(
        scan(&mut ap.access(), &Pic::default()),
        Poll::Ready(Ok(()))
    ));

    let nmi = MsiRequest {
        address: 0xfee0_0000 | u64::from(apic_id) << 12,
        data: 0x400,
    };
    partition.request_msi(Vtl::Vtl0, nmi);
    let mut states = vec![save(ap), save(ap)];
    for ipi in [init(), sipi(0x10)] {
        send_ipi(&mut bsp.access(), apic_id, ipi);
        states.push(save(ap));
    }
    let saved = states.iter().map(|state| {
        let activity = state.activity().unwrap();
        let cs = state.registers().unwrap().cs.selector;
        (activity.mp_state, activity.nmi_pending, cs)
    });
    let nmi_waits = (vp::MpState::Running, true, 0x9a00);
    let expected = [
        nmi_waits,
        nmi_waits,
        (vp::MpState::WaitForSipi, false, 0xf000),
        (vp::MpState::Running, false, 0x1000),
    ];
    assert_eq!(saved.collect::<Vec<_>>(), expected);
}

// Test: In stage A, save a VP: VP 0 with LINT0 in ExtINT mode, then with that masked, then with it in
//       fixed mode, and VP 1 in ExtINT mode. Restore each in another partition. As in a VM's
//       restore, the PIC comes first, and pulses VP 0's LINT0, which is still masked then.
// Expected: only VP 0 in ExtINT mode, unmasked, asks the PIC for its interrupt afterwards, and its
//       scan injects it: the PIC's line goes to VP 0 only.
#[async_test]
async fn asks_a_restored_pic_for_its_interrupt(driver: DefaultDriver) {
    let cases = [
        (0, 0x700, true),
        (0, 0x1_0700, false),
        (0, 0x30, false),
        (1, 0x700, false),
    ];
    for (vp, lint0, asks) in cases {
        let (_partition, mut binders) = vps(&driver, 2).await;
        let mut processor = binders[vp].access();
        for (offset, value) in [(0xf0, 0x1ff_u32), (0x350, lint0)] {
            processor.apic_write(&Pic::default(), 0xfee0_0000 + offset, &value.to_le_bytes());
        }
        drop(processor);
        let state = save(&mut binders[vp]);

        let (partition, mut binders) = vps(&driver, 2).await;
        partition.pulse_lint(VpIndex::BSP, Vtl::Vtl0, 0);
        let mut processor = binders[vp].access();
        processor.restore_all(&state).unwrap();
        let asked = processor.apic.extint_pending;
        assert_eq!(asked, asks, "VP {vp}, LINT0 {lint0:#x}");
        if asks {
            processor.vp.run_page().registers.rflags = IF_ON;
            let pic = Pic::with_vector(0x20);
            assert!(matches!(scan(&mut processor, &pic), Poll::Ready(Ok(()))));
            let injection = processor.vp.run_page().control.injection;
            assert_eq!(injection, interrupt(0x20));
        }
    }
}

// Test: Read VP 0's spurious-interrupt register and APIC base MSR, switch the APIC to x2APIC mode
//       through the MSR, and read the x2APIC ID register and an MSR that nothing emulates.
// Expected: The register reads what the guest wrote, and the APIC base is the BSP's at reset,
//       with the APIC's page at FEE00000h; in x2APIC mode, the APIC has no page, and the ID
//       register reads the APIC ID. The other MSR fails.
#[async_test]
async fn switches_to_x2apic_through_the_base_msr(driver: DefaultDriver) {
    let (_partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.access();
    let dev = Pic::default();

    let mut svr = [0; 4];
    processor.apic_read(&dev, 0xfee0_00f0, &mut svr);
    assert_eq!(u32::from_le_bytes(svr), 0x1ff);
    assert!(matches!(processor.read_msr(&dev, 0x1b), Ok(0xfee0_0900)));
    assert_eq!(processor.apic_base(), Some(0xfee0_0000));
    assert!(processor.write_msr(&dev, 0x1b, 0xfee0_0d00).is_ok());
    assert_eq!(processor.apic_base(), None);
    assert!(matches!(processor.read_msr(&dev, 0x802), Ok(0)));
    assert!(matches!(
        processor.read_msr(&dev, 0x1234),
        Err(MsrFault::Gp(MsrError::Unknown))
    ));
}

// Test: Build a two-VP partition whose topology enables x2APIC, as `--x2apic on` does, and read
//       each VP's APIC base MSR and x2APIC ID register; then write VP 0's TPR and EOI registers
//       through their x2APIC MSRs.
// Expected: each APIC starts in x2APIC mode, without a page, with its VP's base (the BSP flag on
//       VP 0 only) and APIC ID. The TPR write sets hv's CR8, and the EOI write succeeds.
#[async_test]
async fn starts_in_x2apic_mode_when_the_topology_enables_it(driver: DefaultDriver) {
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86()
        .x2apic(X2ApicState::Enabled)
        .build(2)
        .unwrap();
    let (_partition, mut binders) = build(&driver, &fake, &topology, &[]).await.unwrap();
    let dev = Pic::default();

    for (index, binder) in binders.iter_mut().enumerate() {
        let mut processor = binder.access();
        let base = if index == 0 { 0xfee0_0d00 } else { 0xfee0_0c00 };
        assert!(matches!(processor.read_msr(&dev, 0x1b), Ok(value) if value == base));
        assert_eq!(processor.apic_base(), None);
        assert!(matches!(processor.read_msr(&dev, 0x802), Ok(id) if id == index as u64));
    }
    let mut processor = binders[0].access();
    assert!(processor.write_msr(&dev, 0x808, 0x30).is_ok());
    let mut cr8 = [0];
    processor
        .vp
        .get_registers(&[RegisterName::CR8], &mut cr8)
        .unwrap();
    assert_eq!(cr8[0], 3);
    assert!(processor.write_msr(&dev, 0x80b, 0).is_ok());
}

// Test: Write VP 0's TPR through the APIC page; then change the register page's CR8, as hv does at
//       an exit after the guest's MOV to CR8, and read the TPR.
// Expected: the write sets hv's CR8 to the TPR's class, which the register page then shows, and
//       the read gives the new CR8's class back.
#[async_test]
async fn aliases_the_tpr_to_cr8(driver: DefaultDriver) {
    let (_partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.access();
    let dev = Pic::default();

    processor.apic_write(&dev, 0xfee0_0080, &0x50_u32.to_le_bytes());
    let mut cr8 = [0];
    processor
        .vp
        .get_registers(&[RegisterName::CR8], &mut cr8)
        .unwrap();
    assert_eq!(cr8[0], 5);
    assert_eq!(processor.vp.run_page().registers.cr8, 5);
    processor.vp.run_page().registers.cr8 = 9;
    let mut tpr = [0; 4];
    processor.apic_read(&dev, 0xfee0_0080, &mut tpr);
    assert_eq!(u32::from_le_bytes(tpr), 0x90);
}

// Test: Have hv fail its next request, write VP 0's TPR through the APIC page, whose CR8 hv then
//       doesn't take, and scan the VP.
// Expected: the scan halts the VP with a fatal error, rather than run it with a CR8 that its TPR
//       doesn't match.
#[async_test]
async fn halts_a_vp_whose_cr8_hv_doesnt_take(driver: DefaultDriver) {
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (_partition, mut binders) = build(&driver, &fake, &topology, &[]).await.unwrap();
    let mut processor = binders[0].access();
    let dev = Errors::default();

    fake.fail_next(io::ErrorKind::InvalidInput, Status::INVALID_PARAMETER);
    processor.apic_write(&dev, 0xfee0_0080, &0x50_u32.to_le_bytes());
    assert!(matches!(
        scan(&mut processor, &dev),
        Poll::Ready(Err(VpHaltReason::Cancel))
    ));
    assert_eq!(
        *dev.0.borrow(),
        ["failed to set CR8 to the APIC's task priority"]
    );
}

// Test: Write VP 0's TPR through the APIC page with 135h, which sets a reserved bit (bit 8); then
//       switch the APIC to x2APIC mode, write 50h to the TPR's MSR, then 100h, and scan the VP.
// Expected: the page write sets hv's CR8 to 3, ignoring the reserved bits, as hardware does; the
//       MSR write of 50h sets it to 5, and the one of 100h raises #GP and leaves it at 5. hv took
//       every CR8, so the scan runs the VP. libhv's fake takes any CR8, unlike hv, which takes
//       only values below 16, so the test checks the values that reached it.
#[async_test]
async fn keeps_the_tprs_reserved_bits_out_of_cr8(driver: DefaultDriver) {
    let (_partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.access();
    let dev = Errors::default();
    let cr8 = |processor: &VpAccess<'_>| {
        let mut cr8 = [0];
        let names = [RegisterName::CR8];
        processor.vp.get_registers(&names, &mut cr8).unwrap();
        cr8[0]
    };

    processor.apic_write(&dev, 0xfee0_0080, &0x135_u32.to_le_bytes());
    assert_eq!(cr8(&processor), 3);
    assert!(processor.write_msr(&dev, 0x1b, 0xfee0_0d00).is_ok());
    assert!(processor.write_msr(&dev, 0x808, 0x50).is_ok());
    assert_eq!(cr8(&processor), 5);
    assert!(matches!(
        processor.write_msr(&dev, 0x808, 0x100),
        Err(MsrFault::Gp(MsrError::InvalidAccess))
    ));
    assert_eq!(cr8(&processor), 5);
    assert!(matches!(scan(&mut processor, &dev), Poll::Ready(Ok(()))));
    assert!(dev.0.borrow().is_empty());
}

/// Devices without interrupts, which record fatal errors.
#[derive(Default)]
struct Errors(RefCell<Vec<String>>);

impl CpuIo for Errors {
    fn is_mmio(&self, _address: u64) -> bool {
        false
    }

    fn acknowledge_pic_interrupt(&self) -> Option<u8> {
        None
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
        self.0.borrow_mut().push(error.to_string());
        VpHaltReason::Cancel
    }
}

// Test: With the time running, program a halted VP 0's APIC timer to fire once in 20 ms, and scan
//       the VP until it can run.
// Expected: the scan waits for the timer, then injects the timer's vector.
#[async_test]
async fn wakes_a_halted_vp_for_its_timer(driver: DefaultDriver) {
    let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
    let vmtime = keeper.builder().build(&driver).await.unwrap();
    keeper.start().await;
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (_partition, mut binders) = build_on(&vmtime, &fake, &topology, &[], None).unwrap();
    let mut processor = binders[0].access();
    let dev = Pic::default();
    // The spurious-interrupt register enables the APIC, and the timer counts at 200 MHz, divided
    // by 1, down from 4000000, then raises vector 40h once.
    let writes = [
        (0xf0, 0x1ff),
        (0x3e0, 0xb),
        (0x320, 0x40),
        (0x380, 4_000_000_u32),
    ];
    for (offset, value) in writes {
        processor.apic_write(&dev, 0xfee0_0000 + offset, &value.to_le_bytes());
    }
    processor.vp.run_page().registers.rflags = IF_ON;
    processor.halt(IF_ON.into(), 0).unwrap();

    let mut waited = false;
    let result = poll_fn(|cx| {
        let poll = processor.scan(&dev, cx, false);
        waited |= poll.is_pending();
        poll
    })
    .await;
    assert!(matches!(result, Ok(())));
    assert!(waited);
    assert_eq!(processor.vp.run_page().control.injection, interrupt(0x40));
}

// Test: Restore VP 0's activity as halted, with an NMI pending and NMIs blocked, and save it.
// Expected: The saved activity is the restored one, and hv has the VP's NMI blocking.
#[async_test]
async fn saves_and_restores_the_activity(driver: DefaultDriver) {
    let (_partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.access();
    let activity = vp::Activity {
        mp_state: vp::MpState::Halted,
        nmi_pending: true,
        nmi_masked: true,
        ..Default::default()
    };

    processor.restore_activity(&activity).unwrap();
    assert_eq!(processor.save_activity().unwrap(), activity);
    let interrupt_state = processor.vp.run_page().registers.interrupt_state;
    assert_eq!(interrupt_state.0, InterruptState::NMI_MASKED);
}

// Test: Leave VP 0 each event that waits for its delivery in turn: an interrupt in the run page,
//       as a cancelled dispatch does, an interrupt in hv whose delivery an exit interrupted, an
//       exception that an exit's handler raised, a single step that an interrupt shadow held
//       back, and an interrupt that the scan posted for hv to hold. Save the VP's activity,
//       restore one without events, and save it again.
// Expected: The first save fails, and the restore drops the event, so the second save gives the
//       restored activity.
#[async_test]
async fn restores_an_activity_without_the_events_that_the_vp_held(driver: DefaultDriver) {
    let (_partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.access();
    let holds: [fn(&mut VpAccess<'_>); 5] = [
        |processor| processor.vp.run_page().control.injection = interrupt(0x40),
        |processor| {
            let name = [RegisterName::PENDING_INTERRUPTION];
            let interrupted = interrupt(0x30).0.into();
            processor.vp.set_registers(&name, &[interrupted]).unwrap();
        },
        |processor| processor.inject_exception(13, Some(0)).unwrap(),
        |processor| {
            let name = [RegisterName::PENDING_DEBUG_EXCEPTION];
            let single_step = PendingDebugException::SINGLE_STEP.into();
            processor.vp.set_registers(&name, &[single_step]).unwrap();
        },
        |processor| {
            processor.apic.posted = Some(Posted {
                vector: 0x30,
                in_service: true,
            });
        },
    ];
    let activity = vp::Activity::default();

    for hold in holds {
        hold(&mut processor);
        let saved = processor.save_activity();
        assert!(matches!(saved, Err(Error::NotSupported)), "{saved:?}");
        processor.restore_activity(&activity).unwrap();
        assert_eq!(processor.save_activity().unwrap(), activity);
    }
}

// Test: Have the PIC raise an ExtINT through LINT0, in ExtINT mode, to a VP with interrupts off,
//       and scan; then turn interrupts on and scan again.
// Expected: the first scan asks hv for an interrupt window, which the TPR doesn't hold back (class
//       0), and the second injects the vector that the PIC gives.
#[async_test]
async fn injects_the_pics_extint(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.access();
    let lint0 = 0x700_u32.to_le_bytes();
    processor.apic_write(&Pic::default(), 0xfee0_0350, &lint0);
    let pic = Pic::with_vector(0x20);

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

/// The VP's pending interruption, in hv.
fn pending_interruption(processor: &mut VpAccess<'_>) -> PendingInterruption {
    let mut value = [0];
    let name = [RegisterName::PENDING_INTERRUPTION];
    processor.vp.get_registers(&name, &mut value).unwrap();
    PendingInterruption(value[0] as u64)
}

// Test: Have the PIC raise an ExtINT with vector 30h to a VP that can take it, with CR8 below the
//       vector's class, then at it, and scan.
// Expected: below the class, the vector goes in the run page. At the class, where hv would hold the
//       run page's interrupt back, it's the VP's pending interruption instead, and the run page
//       holds none. Neither asks for a window.
#[async_test]
async fn gives_hv_the_pics_extint_whatever_cr8_is(driver: DefaultDriver) {
    let none = PendingInterruption::default();
    for (cr8, expected) in [(2, (interrupt(0x30), none)), (3, (none, interrupt(0x30)))] {
        let (partition, mut binder) = one_vp(&driver).await;
        let mut processor = binder.access();
        let lint0 = 0x700_u32.to_le_bytes();
        processor.apic_write(&Pic::default(), 0xfee0_0350, &lint0);
        processor.vp.run_page().registers.cr8 = cr8;

        partition.pulse_lint(VpIndex::BSP, Vtl::Vtl0, 0);
        let pic = Pic::with_vector(0x30);
        assert!(matches!(scan(&mut processor, &pic), Poll::Ready(Ok(()))));
        let control = processor.vp.run_page().control;
        let held = pending_interruption(&mut processor);
        assert_eq!((control.injection, held), expected, "CR8 {cr8}");
        assert_eq!(control.interrupt_window, 0);
    }
}

// Test: Leave hv each exception that it may hold for a halted VP, with CR8 at the class of the PIC's
//       vector: a single step, as a HLT under RFLAGS.TF leaves it, a breakpoint that DR7 enables,
//       and an exception that an exit's handler raised. Have the PIC raise its ExtINT, and scan.
//       Then have hv deliver the exception, but keep a breakpoint that DR7 doesn't enable; halt the
//       VP with interrupts off, and scan; and turn interrupts on, and scan again.
// Expected: with the interrupt as the pending interruption too, hv would lose the single step or the
//       enabled breakpoint, and refuse to run the VP with the raised exception. So the first scan
//       leaves the interrupt in the PIC, asks hv for an interrupt window (class 0), and dispatches
//       the VP, which the exception wakes. hv delivers nothing for the other breakpoint, so the
//       second scan leaves the VP halted, and the third gives hv the interrupt.
#[async_test]
async fn the_pics_extint_waits_for_an_exception_that_hv_holds(driver: DefaultDriver) {
    let holds: [fn(&mut VpAccess<'_>); 3] = [
        |processor| {
            let name = [RegisterName::PENDING_DEBUG_EXCEPTION];
            let single_step = PendingDebugException::SINGLE_STEP.into();
            processor.vp.set_registers(&name, &[single_step]).unwrap();
        },
        |processor| {
            // Breakpoint 3, with its global enable.
            let names = [RegisterName::DR7, RegisterName::PENDING_DEBUG_EXCEPTION];
            processor
                .vp
                .set_registers(&names, &[1 << 7, 1 << 3])
                .unwrap();
        },
        |processor| processor.inject_exception(13, Some(0)).unwrap(),
    ];
    for hold in holds {
        let (partition, mut binder) = one_vp(&driver).await;
        let mut processor = binder.access();
        let lint0 = 0x700_u32.to_le_bytes();
        processor.apic_write(&Pic::default(), 0xfee0_0350, &lint0);
        let pic = Pic::with_vector(0x30);

        hold(&mut processor);
        let registers = &mut processor.vp.run_page().registers;
        (registers.rflags, registers.cr8) = (IF_ON, 3);
        processor.halt(IF_ON.into(), 3).unwrap();
        partition.pulse_lint(VpIndex::BSP, Vtl::Vtl0, 0);
        assert!(matches!(scan(&mut processor, &pic), Poll::Ready(Ok(()))));
        let control = processor.vp.run_page().control;
        assert!(!control.injection.is_pending());
        assert_eq!(
            (control.interrupt_window, control.interrupt_priority),
            (1, 0)
        );
        assert!(!pending_interruption(&mut processor).is_pending());

        let [_, exception, debug] = HV_EVENTS;
        let breakpoint_0 = 1;
        (processor.vp)
            .set_registers(&[exception, debug], &[0, breakpoint_0])
            .unwrap();
        let registers = &mut processor.vp.run_page().registers;
        (registers.rflags, registers.cr8) = (IF_OFF, 3);
        processor.halt(IF_OFF.into(), 3).unwrap();
        assert!(scan(&mut processor, &pic).is_pending());
        processor.vp.run_page().registers.rflags = IF_ON;
        assert!(matches!(scan(&mut processor, &pic), Poll::Ready(Ok(()))));
        assert_eq!(pending_interruption(&mut processor), interrupt(0x30));
    }
}

// Test: In a stage B partition, scan its AP, which hv holds until its SIPI.
// Expected: the scan dispatches the AP, which the VMM's APIC doesn't hold back.
#[async_test]
async fn leaves_an_ap_to_hv_in_stage_b(driver: DefaultDriver) {
    let fake = fake_hv_with_stage_b();
    let (_id, _partition, mut binders) = build_two_vps(&driver, &fake, false).await;
    let mut ap = binders[1].access();
    assert!(matches!(
        scan(&mut ap, &Pic::default()),
        Poll::Ready(Ok(()))
    ));
}

// Test: In a stage B partition, have the PIC raise its interrupt through the BSP's LINT0, and scan
//       with interrupts on and CR8 at the vector's class; then open the interrupt window, as hv's
//       window exit does, and scan again, then once more.
// Expected: the pulse reaches hv's LINT0 too. The first scan asks hv for the interrupt window at
//       class 0, since only hv knows whether the VP's APIC accepts the PIC's interrupt, and injects
//       nothing. The second injects the vector that the PIC gives in the run page, whose interrupt
//       hv takes for the PIC's whatever CR8 is, and asks for no window; the third asks for none
//       either.
#[async_test]
async fn injects_the_pics_interrupt_at_hvs_window_in_stage_b(driver: DefaultDriver) {
    let fake = fake_hv_with_stage_b();
    let (id, partition, mut binders) = build_two_vps(&driver, &fake, false).await;
    let mut processor = binders[0].access();
    let registers = &mut processor.vp.run_page().registers;
    (registers.rflags, registers.cr8) = (IF_ON, 2);
    let pic = Pic::with_vector(0x20);

    partition.pulse_lint(VpIndex::BSP, Vtl::Vtl0, 0);
    let pulse = InterruptControl(InterruptType::LOCAL_INT0.0.into());
    assert_eq!(fake.virtual_interrupts(id)[0].control, pulse);
    assert!(matches!(scan(&mut processor, &pic), Poll::Ready(Ok(()))));
    let control = processor.vp.run_page().control;
    assert!(!control.injection.is_pending());
    assert_eq!(
        (control.interrupt_window, control.interrupt_priority),
        (1, 0)
    );
    processor.apic.open_window();
    assert!(matches!(scan(&mut processor, &pic), Poll::Ready(Ok(()))));
    let control = processor.vp.run_page().control;
    assert_eq!(control.injection, interrupt(0x20));
    assert_eq!(control.interrupt_window, 0);
    assert!(matches!(scan(&mut processor, &pic), Poll::Ready(Ok(()))));
    assert_eq!(processor.vp.run_page().control.interrupt_window, 0);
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
    let mut processor = binder.access();
    let lint0 = 0x700_u32.to_le_bytes();
    processor.apic_write(&Pic::default(), 0xfee0_0350, &lint0);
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
    let mut processor = binder.access();
    let lint0 = 0x700_u32.to_le_bytes();
    processor.apic_write(&Pic::default(), 0xfee0_0350, &lint0);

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
/// ends the PIC interrupt that the scan dropped, if any, through the partition's `PicPorts`, as
/// the run loop does. Says whether the scan dropped one.
async fn raise(
    partition: &HvPartition,
    processor: &mut VpAccess<'_>,
    dev: &PicDevices,
    irq: u32,
) -> bool {
    dev.set_irq(irq, false);
    dev.set_irq(irq, true);
    partition.pulse_lint(VpIndex::BSP, Vtl::Vtl0, 0);
    assert!(matches!(scan(processor, dev), Poll::Ready(Ok(()))));
    let ports = PicPorts {
        dev,
        pics: &partition.inner.pics,
    };
    processor.end_dropped_pic_interrupt(&ports).await
}

// Test: With the primary PIC's vectors from 8, raise IRQ0 through LINT0, in ExtINT mode, to a VP
//       that can take it, and scan it twice; then end the dropped interrupt through the
//       partition's `PicPorts`, as the run loop does.
// Expected: the first scan drops IRQ0's vector, and holds the partition's PICs, so that no other
//       VP's access to them comes in between, until the interrupt ends. The second scan returns at
//       once, without acknowledging again. Ending the interrupt doesn't wait for the PICs that it
//       holds itself.
#[async_test]
async fn holds_the_pics_until_a_dropped_interrupt_ends(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.access();
    let lint0 = 0x700_u32.to_le_bytes();
    processor.apic_write(&Pic::default(), 0xfee0_0350, &lint0);
    let dev = PicDevices::new(8, 0x70);

    dev.set_irq(0, true);
    partition.pulse_lint(VpIndex::BSP, Vtl::Vtl0, 0);
    assert!(matches!(scan(&mut processor, &dev), Poll::Ready(Ok(()))));
    let pics = &partition.inner.pics;
    assert_eq!(*pics.holder.lock(), Some(VpIndex::BSP));
    assert!(matches!(scan(&mut processor, &dev), Poll::Ready(Ok(()))));
    let ports = PicPorts { dev: &dev, pics };
    assert!(processor.end_dropped_pic_interrupt(&ports).await);
    assert!(pics.holder.lock().is_none());
    assert_eq!(*dev.vectors.borrow(), [8]);
}

// Test: Hold the PICs for VP 0, then hold them again for VP 0, as an access to the PICs through
//       `PicPorts` would while the VP's dropped interrupt holds them.
// Expected: the second hold panics, rather than wait for its own VP forever.
#[test]
#[should_panic(expected = "a VP held the PICs twice")]
fn holding_the_pics_twice_for_a_vp_panics() {
    let pics = Arc::new(Pics::default());
    let _held = pics.hold(VpIndex::BSP);
    let _again = pics.hold(VpIndex::BSP);
}

// Test: Hold the PICs for VP 1, as its dropped interrupt does, and have another thread write, for
//       VP 0, a port outside them, then the secondary PIC's command port, through `PicPorts`;
//       then release the PICs.
// Expected: the write outside the PICs goes through at once, and the PIC's waits for the release.
#[test]
fn serializes_the_accesses_to_the_pics() {
    let pics = Arc::new(Pics::default());
    let ports = Arc::new(PortWrites::default());
    let held = pics.hold(VpIndex::new(1));
    let writer = std::thread::spawn({
        let (pics, ports) = (pics.clone(), ports.clone());
        move || {
            let dev = PicPorts {
                dev: &*ports,
                pics: &pics,
            };
            DefaultPool::run_with(async |_| {
                dev.write_io(VpIndex::BSP, 0x80, &[0]).await;
                dev.write_io(VpIndex::BSP, 0xa0, &[0x20]).await;
            });
        }
    });
    let deadline = Instant::now() + Duration::from_secs(10);
    while ports.0.lock().is_empty() {
        assert!(Instant::now() < deadline, "the other write waited");
        std::thread::sleep(Duration::from_millis(1));
    }
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(*ports.0.lock(), [0x80]);
    drop(held);
    writer.join().unwrap();
    assert_eq!(*ports.0.lock(), [0x80, 0xa0]);
}

// Test: Ask `PicPorts` to hold the PICs for accesses of 1, 2, and 4 bytes around the PICs' ports.
// Expected: it holds them for exactly the accesses that reach 20h, 21h, A0h, or A1h with any of
//       their bytes.
#[test]
fn holds_the_pics_for_the_accesses_that_reach_their_ports() {
    let pics = Arc::new(Pics::default());
    let ports = PortWrites::default();
    let dev = PicPorts {
        dev: &ports,
        pics: &pics,
    };
    let accesses = [
        (0x1c, 4, false),
        (0x1d, 4, true),
        (0x21, 1, true),
        (0x21, 2, true),
        (0x22, 4, false),
        (0x9f, 1, false),
        (0x9f, 2, true),
        (0xa1, 4, true),
        (0xa2, 1, false),
    ];
    for (port, len, reaches) in accesses {
        let held = dev.hold(VpIndex::BSP, port, len).is_some();
        assert_eq!(held, reaches, "{len} bytes at {port:#x}");
    }
}

/// Devices that record the ports that any thread writes.
#[derive(Default)]
struct PortWrites(Mutex<Vec<u16>>);

impl CpuIo for PortWrites {
    fn is_mmio(&self, _address: u64) -> bool {
        false
    }

    fn acknowledge_pic_interrupt(&self) -> Option<u8> {
        None
    }

    fn handle_eoi(&self, _irq: u32) {}

    async fn read_mmio(&self, _vp: VpIndex, _address: u64, _data: &mut [u8]) {
        unreachable!("no MMIO")
    }

    async fn write_mmio(&self, _vp: VpIndex, _address: u64, _data: &[u8]) {
        unreachable!("no MMIO")
    }

    async fn read_io(&self, _vp: VpIndex, _port: u16, _data: &mut [u8]) {
        unreachable!("no port reads")
    }

    async fn write_io(&self, _vp: VpIndex, port: u16, _data: &[u8]) {
        self.0.lock().push(port);
    }

    fn fatal_error(&self, error: Box<dyn std::error::Error + Send + Sync>) -> VpHaltReason {
        panic!("fatal error: {error}")
    }
}

// Test: Send an NMI and a fixed interrupt to a VP that can take both, and scan; then let hv take
//       the NMI, as a dispatch does, and scan again without a new request, as after the interrupt
//       window's exit.
// Expected: the first scan injects the NMI and asks hv for an interrupt window with the
//       interrupt's class, and the second injects the interrupt.
#[async_test]
async fn asks_for_a_window_for_an_interrupt_behind_an_nmi(driver: DefaultDriver) {
    let (partition, mut binder) = one_vp(&driver).await;
    let mut processor = binder.access();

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
    let mut processor = binder.access();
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
// Expected: every scan returns: it dispatches the running VP, with the timer's interrupt and with
//       the VP's wake armed, though the scan's poll of the timer used up its timeout, and the wake
//       comes; and the halted one waits.
#[async_test]
async fn a_timer_shorter_than_a_scan_doesnt_hold_it(driver: DefaultDriver) {
    let mut keeper = VmTimeKeeper::new(&driver, VmTime::from_100ns(0));
    let vmtime = keeper.builder().build(&driver).await.unwrap();
    keeper.start().await;
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (_partition, mut binders) = build_on(&vmtime, &fake, &topology, &[], None).unwrap();
    let mut processor = binders[0].access();
    let dev = Pic::default();
    // The spurious-interrupt register enables the APIC, and the timer counts at 200 MHz, divided
    // by 1, down from 1, then raises vector 40h and starts again. The timer has fired by the first
    // scan.
    for (offset, value) in [
        (0xf0, 0x1ff),
        (0x3e0, 0xb),
        (0x320, 0x2_0040),
        (0x380, 1_u32),
    ] {
        processor.apic_write(&dev, 0xfee0_0000 + offset, &value.to_le_bytes());
    }
    PolledTimer::new(&driver)
        .sleep(Duration::from_millis(1))
        .await;
    processor.vp.run_page().registers.rflags = IF_ON;

    for _ in 0..100 {
        assert!(matches!(scan(&mut processor, &dev), Poll::Ready(Ok(()))));
        assert!(processor.apic.vmtime.get_timeout().is_some());
    }
    // The wake comes, as the kick that ends a running VP's dispatch would.
    let woken = Arc::new(Woken::default());
    let waker = Waker::from(woken.clone());
    let ready = processor.scan(&dev, &mut Context::from_waker(&waker), true);
    assert!(matches!(ready, Poll::Ready(Ok(()))));
    let deadline = Instant::now() + Duration::from_secs(10);
    while !woken.0.load(Ordering::Acquire) {
        assert!(Instant::now() < deadline, "the VP's wake didn't come");
        PolledTimer::new(&driver)
            .sleep(Duration::from_millis(1))
            .await;
    }
    assert_eq!(processor.vp.run_page().control.injection, interrupt(0x40));
    processor.vp.run_page().control.injection = PendingInterruption::default();
    processor.vp.run_page().registers.rflags = IF_OFF;
    processor.halt(IF_OFF.into(), 0).unwrap();
    for _ in 0..100 {
        assert!(scan(&mut processor, &dev).is_pending());
    }
}

/// A waker that records that it was woken.
#[derive(Default)]
struct Woken(AtomicBool);

impl Wake for Woken {
    fn wake(self: Arc<Self>) {
        self.0.store(true, Ordering::Release);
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
