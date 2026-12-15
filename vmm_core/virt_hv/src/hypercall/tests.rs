// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use crate::HvPartition;
use crate::HvProcessorBinder;
use crate::tests::Pic;
use crate::tests::build_with;
use crate::tests::fake_hv;
use hvdef::Vtl;
use libhv::hv_abi::discovery::FastPaths;
use libhv::hv_abi::message::AccessType;
use libhv::hv_abi::message::ExecutionState;
use libhv::hv_abi::message::HypercallIntercept;
use libhv::hv_abi::message::InterceptHeader;
use libhv::hv_abi::message::MessageType;
use libhv::hv_abi::register::PendingException;
use libhv::hv_abi::register::RegisterName;
use libhv::hv_abi::register::SegmentRegister;
use libhv::hv_abi::run_page::RegisterPage;
use libhv_fake::FakeHv;
use libhv_fake::message;
use pal_async::DefaultDriver;
use pal_async::async_test;
use parking_lot::Mutex;
use std::sync::Arc;
use std::task::Context;
use std::task::Poll;
use virt::BindProcessor;
use virt::Hv1;
use virt::HvConfig;
use virt::PartitionAccessState;
use virt::Processor;
use virt::x86::vm::AccessVmState;
use virt::x86::vm::HypercallMsrs;
use vm_topology::processor::TopologyBuilder;
use vmcore::synic::EventPort;
use vmcore::synic::MessagePort;

const RAX: usize = 0;
const RCX: usize = 1;
const RDX: usize = 2;
const RBX: usize = 3;
const R8: usize = 8;
/// `HvCallPostMessage` and `HvCallSignalEvent`, and the fast-call bit of the control.
const POST_MESSAGE: u64 = 0x5c;
const SIGNAL_EVENT: u64 = 0x5d;
const FAST: u64 = 1 << 16;
/// A call code that the VMM doesn't serve.
const UNKNOWN_CALL: u64 = 0x99;
/// The HV#1 interface's hypercall MSR, and its value that enables the hypercall page at page 10h.
const HYPERCALL: u32 = 0x4000_0001;
const HYPERCALL_PAGE: u64 = 0x10_001;
/// The statuses of an unknown call code, of a control that the call doesn't take, and of a
/// connection without a port, as the TLFS numbers them: `HV_STATUS_INVALID_HYPERCALL_CODE`,
/// `HV_STATUS_INVALID_HYPERCALL_INPUT` and `HV_STATUS_INVALID_CONNECTION_ID`.
const INVALID_HYPERCALL_CODE: u64 = 0x2;
const INVALID_HYPERCALL_INPUT: u64 = 0x3;
const INVALID_CONNECTION_ID: u64 = 0x12;
/// A flat code segment's attributes: 64-bit (L), and 32-bit (D/B); and real mode's, 16-bit.
const CS_64: u16 = 0xa09b;
const CS_32: u16 = 0xc09b;
const CS_16: u16 = 0x9b;

/// A fast `HvSignalEvent`'s input: the connection ID, and the flag number above it.
fn signal_input(connection: u32, flag: u16) -> u64 {
    u64::from(connection) | (u64::from(flag) << 32)
}

/// A one-VP partition, with the HV#1 interface if `hv1`, with its fake hv and its ID there.
async fn one_vp(
    driver: &DefaultDriver,
    hv1: bool,
) -> (FakeHv, u64, HvPartition, HvProcessorBinder) {
    one_vp_with_paths(driver, hv1, FastPaths::default()).await
}

async fn one_vp_with_paths(
    driver: &DefaultDriver,
    hv1: bool,
    paths: FastPaths,
) -> (FakeHv, u64, HvPartition, HvProcessorBinder) {
    let fake = fake_hv();
    fake.set_fast_paths(paths);
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let hv_config = hv1.then_some(HvConfig {
        allow_device_assignment: false,
        vtl2: None,
    });
    let (partition, mut binders) = build_with(driver, &fake, &topology, &[], hv_config)
        .await
        .unwrap();
    let [id] = fake.partitions()[..] else {
        panic!("one partition expected");
    };
    (fake, id, partition, binders.remove(0))
}

/// The exit of a VMCALL at 1000h in 64-bit mode, at privilege level `cpl`.
fn vmcall(cpl: u16) -> libhv::hv_abi::message::Message {
    let state = ExecutionState::CR0_PE | ExecutionState::EFER_LMA | cpl;
    vmcall_in(state, CS_64)
}

/// The exit of a VMCALL at 1000h, with the execution state `state`, from a code segment with
/// `cs_attributes`.
fn vmcall_in(state: u16, cs_attributes: u16) -> libhv::hv_abi::message::Message {
    let header = InterceptHeader {
        vp: libhv::hv_abi::vp::VpIndex(0),
        instruction_length_and_cr8: 3,
        access_type: AccessType::EXECUTE,
        execution_state: ExecutionState(state),
        cs: SegmentRegister {
            base: 0,
            limit: 0xffff_ffff,
            selector: 8,
            attributes: cs_attributes,
        },
        rip: 0x1000,
        rflags: 2,
    };
    let exit = HypercallIntercept {
        header,
        rax: 0,
        rbx: 0,
        rcx: 0,
        rdx: 0,
        r8: 0,
        rsi: 0,
        rdi: 0,
        xmm: [0; 6],
        flags: 0,
        reserved: [0; 3],
    };
    message(MessageType::HYPERCALL_INTERCEPT, exit)
}

/// A message port that keeps the messages that it gets.
#[derive(Default)]
struct Messages(Mutex<Vec<Vec<u8>>>);

impl MessagePort for Messages {
    fn poll_handle_message(&self, _cx: &mut Context<'_>, msg: &[u8], _trusted: bool) -> Poll<()> {
        self.0.lock().push(msg.to_vec());
        Poll::Ready(())
    }
}

/// An event port that keeps the flags that it gets.
#[derive(Default)]
struct Flags(Mutex<Vec<u16>>);

impl EventPort for Flags {
    fn handle_event(&self, flag: u16) {
        self.0.lock().push(flag);
    }
}

// Test: With the HV#1 interface, have VP 0 enable its hypercall page, then post a 4-byte message to
//       connection 7 through a slow HvPostMessage, whose input page is at 30000h, and signal flag 5
//       of connection 8 through a fast HvSignalEvent, each with VMCALL at 1000h.
// Expected: The ports of connections 7 and 8 get the message and the flag. Each call returns
//       success in RAX, and RIP moves past the VMCALL.
#[async_test]
async fn posts_messages_and_signals_events(driver: DefaultDriver) {
    let (_fake, _id, partition, mut binder) = one_vp(&driver, true).await;
    let ports = partition.synic().unwrap();
    let messages = Arc::new(Messages::default());
    let _message_port = ports
        .add_message_port(7, Vtl::Vtl0, messages.clone())
        .unwrap();
    let flags = Arc::new(Flags::default());
    let _event_port = ports
        .add_event_port(8, Vtl::Vtl0, flags.clone(), None)
        .unwrap();
    let mut input = [0; 20];
    input[..4].copy_from_slice(&7_u32.to_le_bytes());
    input[8..12].copy_from_slice(&1_u32.to_le_bytes());
    input[12..16].copy_from_slice(&4_u32.to_le_bytes());
    input[16..].copy_from_slice(&[1, 2, 3, 4]);
    partition.inner.gm.write_at(0x30_000, &input).unwrap();
    let mut processor = binder.access();
    let dev = Pic::default();
    processor
        .write_msr(&dev, HYPERCALL, HYPERCALL_PAGE)
        .unwrap();

    let calls = [
        (POST_MESSAGE, 0x30_000, 0),
        (SIGNAL_EVENT | FAST, signal_input(8, 5), 0),
    ];
    for (control, rdx, r8) in calls {
        let registers = &mut processor.vp.run_page().registers;
        registers.rip = 0x1000;
        (registers.gp[RCX], registers.gp[RDX], registers.gp[R8]) = (control, rdx, r8);
        processor.vp.run_page().control.message = vmcall(0);
        processor.handle_exit(&dev).await.unwrap();
        let registers = &processor.vp.run_page().registers;
        assert_eq!((registers.rip, registers.gp[RAX]), (0x1003, 0));
        assert_ne!(registers.dirty & RegisterPage::DIRTY_INSTRUCTION_POINTER, 0);
    }
    assert_eq!(*messages.0.lock(), [vec![1, 2, 3, 4]]);
    assert_eq!(*flags.0.lock(), [5]);
}

// Test: With the HV#1 interface, have VP 0 enable its hypercall page, then make hypercalls with
//       VMCALL at 1000h: in 64-bit mode, one with an unknown call code (99h), and a fast
//       HvSignalEvent to connection 9, which has no port; then, in compatibility mode and in 32-bit
//       protected mode, a fast HvSignalEvent of flags 5 and 6 of connection 8, with the 32-bit
//       convention: the control in EDX:EAX, and the input in EBX:ECX.
// Expected: The first two fail, with HV_STATUS_INVALID_HYPERCALL_CODE (2) and
//       HV_STATUS_INVALID_CONNECTION_ID (12h) in RAX. The 32-bit calls signal their flags, and
//       return success in EDX:EAX. Each call moves RIP past the VMCALL.
#[async_test]
async fn fails_unknown_calls_and_takes_the_32_bit_convention(driver: DefaultDriver) {
    let (_fake, _id, partition, mut binder) = one_vp(&driver, true).await;
    let ports = partition.synic().unwrap();
    let flags = Arc::new(Flags::default());
    let _event_port = ports
        .add_event_port(8, Vtl::Vtl0, flags.clone(), None)
        .unwrap();
    let mut processor = binder.access();
    let dev = Pic::default();
    processor
        .write_msr(&dev, HYPERCALL, HYPERCALL_PAGE)
        .unwrap();

    let long_mode = ExecutionState::CR0_PE | ExecutionState::EFER_LMA;
    let calls = [
        (UNKNOWN_CALL, 0, INVALID_HYPERCALL_CODE),
        (
            SIGNAL_EVENT | FAST,
            signal_input(9, 5),
            INVALID_CONNECTION_ID,
        ),
    ];
    for (control, rdx, status) in calls {
        let registers = &mut processor.vp.run_page().registers;
        registers.rip = 0x1000;
        (registers.gp[RCX], registers.gp[RDX]) = (control, rdx);
        processor.vp.run_page().control.message = vmcall_in(long_mode, CS_64);
        processor.handle_exit(&dev).await.unwrap();
        let registers = &processor.vp.run_page().registers;
        assert_eq!((registers.rip, registers.gp[RAX]), (0x1003, status));
    }
    // The 32-bit convention splits the control and the input in halves.
    for (state, flag) in [(long_mode, 5), (ExecutionState::CR0_PE, 6)] {
        let input = signal_input(8, flag);
        let registers = &mut processor.vp.run_page().registers;
        registers.rip = 0x1000;
        (registers.gp[RDX], registers.gp[RAX]) = (0, SIGNAL_EVENT | FAST);
        (registers.gp[RBX], registers.gp[RCX]) = (input >> 32, input & 0xffff_ffff);
        processor.vp.run_page().control.message = vmcall_in(state, CS_32);
        processor.handle_exit(&dev).await.unwrap();
        let registers = &processor.vp.run_page().registers;
        let result = (registers.rip, registers.gp[RDX], registers.gp[RAX]);
        assert_eq!(result, (0x1003, 0, 0));
    }
    assert_eq!(*flags.0.lock(), [5, 6]);
}

// Test: With the HV#1 interface, have VP 0 enable its hypercall page, then make a fast
//       HvSignalEvent in compatibility mode, with VMCALL at 1000h, whose control's high half
//       (EDX = 1) asks for a rep count, which a simple call doesn't take.
// Expected: The call fails with HV_STATUS_INVALID_HYPERCALL_INPUT (3) in EDX:EAX: EDX takes the
//       result's high half, 0 reps completed, in place of the control's 1. RIP moves past the
//       VMCALL.
#[async_test]
async fn returns_32_bit_results_in_edx_and_eax(driver: DefaultDriver) {
    let (_fake, _id, _partition, mut binder) = one_vp(&driver, true).await;
    let mut processor = binder.access();
    let dev = Pic::default();
    processor
        .write_msr(&dev, HYPERCALL, HYPERCALL_PAGE)
        .unwrap();
    let registers = &mut processor.vp.run_page().registers;
    registers.rip = 0x1000;
    (registers.gp[RDX], registers.gp[RAX]) = (1, SIGNAL_EVENT | FAST);
    // Long mode, with a 32-bit code segment: compatibility mode.
    let long_mode = ExecutionState::CR0_PE | ExecutionState::EFER_LMA;
    processor.vp.run_page().control.message = vmcall_in(long_mode, CS_32);
    processor.handle_exit(&dev).await.unwrap();
    let registers = &processor.vp.run_page().registers;
    let result = (registers.rip, registers.gp[RDX], registers.gp[RAX]);
    assert_eq!(result, (0x1003, 0, INVALID_HYPERCALL_INPUT));
}

// Test: Have VP 0 make a hypercall with VMCALL at 1000h without the HV#1 interface; then, with it,
//       before the guest enables its hypercall page, from user mode, in real mode, and after the
//       guest disables the page again.
// Expected: Each VMCALL raises #UD, as the TLFS says, which goes to hv's PENDING_EVENT0 register,
//       and RIP stays.
#[async_test]
async fn raises_ud_outside_the_interfaces_rules(driver: DefaultDriver) {
    let long_mode = ExecutionState::CR0_PE | ExecutionState::EFER_LMA;
    // The interface, the hypercall MSR's writes, and the VMCALL's execution state and CS.
    let cases: [(bool, &[u64], u16, u16); 5] = [
        (false, &[], long_mode, CS_64),
        (true, &[], long_mode, CS_64),
        (true, &[HYPERCALL_PAGE], long_mode | 3, CS_64),
        (true, &[HYPERCALL_PAGE], 0, CS_16),
        (true, &[HYPERCALL_PAGE, 0], long_mode, CS_64),
    ];
    for (hv1, writes, state, cs_attributes) in cases {
        let (fake, id, _partition, mut binder) = one_vp(&driver, hv1).await;
        let mut processor = binder.access();
        let dev = Pic::default();
        for &value in writes {
            processor.write_msr(&dev, HYPERCALL, value).unwrap();
        }
        let registers = &mut processor.vp.run_page().registers;
        registers.rip = 0x1000;
        registers.dirty |= RegisterPage::DIRTY_INSTRUCTION_POINTER;
        processor.vp.run_page().control.message = vmcall_in(state, cs_attributes);
        processor.handle_exit(&dev).await.unwrap();
        assert_eq!(processor.vp.run_page().registers.rip, 0x1000);
        let ud = PendingException::PENDING | 6 << PendingException::VECTOR_SHIFT;
        assert_eq!(fake.register(id, 0, RegisterName::PENDING_EVENT0.0), ud);
    }
}

// Test: With the HV#1 interface, on a fake hv whose only fast path is reference time, which keeps
//       the BSP for the reference TSC page's MSR but leaves the hypercall page to the emulator,
//       have VP 0 make a hypercall with VMCALL at 1000h before the guest enables its page.
// Expected: The VMCALL raises #UD, as the emulator's disabled page says, and RIP stays.
#[async_test]
async fn checks_the_emulators_page_without_fast_path_0(driver: DefaultDriver) {
    let (fake, id, _partition, mut binder) =
        one_vp_with_paths(&driver, true, FastPaths::REFERENCE_TIME).await;
    let mut processor = binder.access();
    let registers = &mut processor.vp.run_page().registers;
    registers.rip = 0x1000;
    registers.dirty |= RegisterPage::DIRTY_INSTRUCTION_POINTER;
    processor.vp.run_page().control.message = vmcall(0);
    processor.handle_exit(&Pic::default()).await.unwrap();
    assert_eq!(processor.vp.run_page().registers.rip, 0x1000);
    let ud = PendingException::PENDING | 6 << PendingException::VECTOR_SHIFT;
    assert_eq!(fake.register(id, 0, RegisterName::PENDING_EVENT0.0), ud);
}

// hv forwards this call after checking its own enabled page. No WRMSR reached the emulator.
#[async_test]
async fn dispatches_a_call_forwarded_by_the_page_owner(driver: DefaultDriver) {
    let (fake, id, _partition, mut binder) =
        one_vp_with_paths(&driver, true, FastPaths::HYPERCALL_PAGE).await;
    let mut processor = binder.access();
    processor
        .vp
        .set_registers(&[RegisterName::HYPERCALL], &[HYPERCALL_PAGE.into()])
        .unwrap();
    assert_eq!(
        processor
            .apic
            .hv
            .as_ref()
            .unwrap()
            .msr_read(HYPERCALL)
            .unwrap(),
        0
    );
    let registers = &mut processor.vp.run_page().registers;
    registers.rip = 0x1000;
    registers.dirty |= RegisterPage::DIRTY_INSTRUCTION_POINTER;
    registers.gp[RCX] = UNKNOWN_CALL;
    processor.vp.run_page().control.message = vmcall(0);
    processor.handle_exit(&Pic::default()).await.unwrap();
    assert_eq!(fake.register(id, 0, RegisterName::PENDING_EVENT0.0), 0);
    let registers = &processor.vp.run_page().registers;
    assert_eq!(
        (registers.rip, registers.gp[RAX]),
        (0x1003, INVALID_HYPERCALL_CODE)
    );
}

#[async_test]
async fn transfers_hvs_page_msrs_between_stopped_bound_vps(driver: DefaultDriver) {
    let (_, _, source, mut src) = one_vp_with_paths(&driver, true, FastPaths::HYPERCALL_PAGE).await;
    let mut bound = src.bind().unwrap();
    let msrs = HypercallMsrs {
        guest_os_id: 0x8100_0000_0000_0042,
        hypercall: 0x1_0002, // Locked, disabled: no backing frame is needed.
    };
    let mut source_state = source.access_state(Vtl::Vtl0);
    {
        let active = bound.access_state(Vtl::Vtl0);
        active
            .vp
            .set_registers(
                &[RegisterName::GUEST_OS_ID, RegisterName::HYPERCALL],
                &[msrs.guest_os_id.into(), msrs.hypercall.into()],
            )
            .unwrap();
        assert!(matches!(
            source_state.hypercall(),
            Err(crate::Error::BspBusy)
        ));
    }
    let saved = source_state.hypercall().unwrap();
    assert_eq!(saved, msrs);

    let (fake, id, target, mut dst) =
        one_vp_with_paths(&driver, true, FastPaths::HYPERCALL_PAGE).await;
    let _bound = dst.bind().unwrap();
    let mut target_state = target.access_state(Vtl::Vtl0);
    target_state.set_hypercall(&saved).unwrap();
    assert_eq!(
        fake.register(id, 0, RegisterName::GUEST_OS_ID.0),
        msrs.guest_os_id.into()
    );
    assert_eq!(
        fake.register(id, 0, RegisterName::HYPERCALL.0),
        msrs.hypercall.into()
    );
}
