// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use crate::HvPartition;
use crate::HvProcessorBinder;
use crate::kick;
use crate::tests::build;
use crate::tests::fake_hv;
use crate::vp::HvVpInner;
use crate::vp::KICK_ATTEMPTS;
use hvdef::Vtl;
use libhv::DispatchOutcome;
use libhv::hv_abi::message::AccessType;
use libhv::hv_abi::message::ExecutionState;
use libhv::hv_abi::message::InterceptHeader;
use libhv::hv_abi::message::IoPortIntercept;
use libhv::hv_abi::message::Message;
use libhv::hv_abi::message::MessageType;
use libhv::hv_abi::message::MsrIntercept;
use libhv::hv_abi::register::PendingException;
use libhv::hv_abi::register::RegisterName;
use libhv::hv_abi::register::SegmentRegister;
use libhv_fake::FakeHv;
use libhv_fake::message;
use pal::unix::pthread::Pthread;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::cell::RefCell;
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use virt::BindProcessor;
use virt::Partition;
use virt::Processor;
use virt::StopVpSource;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::io::CpuIo;
use vm_topology::processor::TopologyBuilder;

/// A partition with one VP on a fake hv, and the fake's ID for it.
async fn one_vp(driver: &DefaultDriver) -> (FakeHv, u64, HvPartition, HvProcessorBinder) {
    let fake = fake_hv();
    let topology = TopologyBuilder::new_x86().build(1).unwrap();
    let (partition, mut binders) = build(driver, &fake, &topology, &[]).await.unwrap();
    let [id] = fake.partitions()[..] else {
        panic!("one partition expected");
    };
    (fake, id, partition, binders.remove(0))
}

/// A message of `kind` whose payload is zeros.
fn zeros(kind: MessageType) -> Message {
    message(kind, 0u64)
}

/// Port I/O by a 1-byte instruction at `rip`: an access to `port` that `access_info` describes,
/// with `rax`.
fn io(access_type: AccessType, rip: u64, port: u16, access_info: u8, rax: u64) -> Message {
    let header = InterceptHeader {
        vp: libhv::hv_abi::vp::VpIndex(0),
        instruction_length_and_cr8: 1,
        access_type,
        execution_state: ExecutionState::default(),
        cs: SegmentRegister::default(),
        rip,
        rflags: 2,
    };
    let io = IoPortIntercept {
        header,
        port,
        access_info,
        instruction_byte_count: 0,
        reserved: 0,
        rax,
        instruction_bytes: [0; 16],
        ds: SegmentRegister::default(),
        es: SegmentRegister::default(),
        rcx: 0,
        rsi: 0,
        rdi: 0,
    };
    message(MessageType::X64_IO_PORT_INTERCEPT, io)
}

/// An MSR access to `msr` by a 2-byte instruction at `rip`, with `rax` and `rdx`.
fn msr(access_type: AccessType, rip: u64, msr: u32, rax: u64, rdx: u64) -> Message {
    let header = InterceptHeader {
        vp: libhv::hv_abi::vp::VpIndex(0),
        instruction_length_and_cr8: 2,
        access_type,
        execution_state: ExecutionState::default(),
        cs: SegmentRegister::default(),
        rip,
        rflags: 2,
    };
    let msr = MsrIntercept {
        header,
        msr,
        reserved: 0,
        rdx,
        rax,
    };
    message(MessageType::MSR_INTERCEPT, msr)
}

/// Sends the calling thread a kick.
fn kick_self() {
    Pthread::current().signal(libc::SIGRTMIN()).unwrap();
}

/// Devices whose ports read as `input`, and which record port writes and fatal errors.
#[derive(Default)]
struct Devices {
    input: u64,
    writes: RefCell<Vec<(u16, Vec<u8>)>>,
    errors: RefCell<Vec<String>>,
}

impl CpuIo for Devices {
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

    async fn read_io(&self, _vp: VpIndex, _port: u16, data: &mut [u8]) {
        data.copy_from_slice(&self.input.to_le_bytes()[..data.len()]);
    }

    async fn write_io(&self, _vp: VpIndex, port: u16, data: &[u8]) {
        self.writes.borrow_mut().push((port, data.to_vec()));
    }

    fn fatal_error(&self, error: Box<dyn std::error::Error + Send + Sync>) -> VpHaltReason {
        self.errors.borrow_mut().push(error.to_string());
        VpHaltReason::Cancel
    }
}

/// Runs the VP until it halts, and says why.
async fn run(binder: &mut HvProcessorBinder, dev: &Devices) -> VpHaltReason {
    let source = StopVpSource::new();
    let Err(reason) = binder.bind().unwrap().run_vp(source.checker(), dev).await;
    reason
}

// Test: Kick the VP's thread while it doesn't dispatch, with a triple fault scripted, and then
//       dispatch the VP twice.
// Expected: The kick cancels the first dispatch before the VP runs, and the second runs it.
#[async_test]
async fn a_kick_cancels_the_next_dispatch(driver: DefaultDriver) {
    let (fake, id, _partition, mut binder) = one_vp(&driver).await;
    let triple_fault = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    fake.on_run(id, 0, move |run| *run.message = triple_fault);
    let processor = binder.bind().unwrap();
    kick_self();
    assert_eq!(
        kick::dispatch(processor.vp).unwrap(),
        DispatchOutcome::Cancelled
    );
    assert_eq!(kick::dispatch(processor.vp).unwrap(), DispatchOutcome::Exit);
}

// Test: Kick the VP's thread while the VP runs, and then dispatch the VP again.
// Expected: The kick sets the run page's immediate_exit, which the next dispatch clears before it
//       runs the VP.
#[async_test]
async fn a_kick_during_a_dispatch_spares_the_next(driver: DefaultDriver) {
    let (fake, id, _partition, mut binder) = one_vp(&driver).await;
    let triple_fault = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    fake.on_run(id, 0, move |run| {
        kick_self();
        *run.message = triple_fault;
    });
    fake.on_run(id, 0, move |run| *run.message = triple_fault);
    let processor = binder.bind().unwrap();
    assert_eq!(kick::dispatch(processor.vp).unwrap(), DispatchOutcome::Exit);
    assert_eq!(processor.vp.immediate_exit().load(Ordering::Relaxed), 1);
    assert_eq!(kick::dispatch(processor.vp).unwrap(), DispatchOutcome::Exit);
}

// Test: Block the kick signal on the VP's thread, as the thread may inherit a mask that does, and
//       kick the thread. Run the VP, and while it runs, ask it to yield from another thread. The
//       VP triple faults.
// Expected: run_vp unblocks the signal: the pending kick cancels the first dispatch, and run_vp
//       dispatches the VP again. The yield request kicks the VP's thread during that dispatch,
//       which sets immediate_exit, and the triple fault halts the VP. The thread blocks the signal
//       again once run_vp returns.
#[async_test]
async fn request_yield_kicks_the_vps_thread(driver: DefaultDriver) {
    let (fake, id, partition, mut binder) = one_vp(&driver).await;
    let partition = Arc::new(partition);
    let kicker = partition.clone();
    let triple_fault = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    fake.on_run(id, 0, move |run| {
        let yield_vp = move || kicker.request_yield(VpIndex::new(0));
        std::thread::spawn(yield_vp).join().unwrap();
        *run.message = triple_fault;
    });
    kick::block();
    kick_self();
    let dev = Devices::default();
    let reason = run(&mut binder, &dev).await;
    // run_vp blocked the signal again; unblocking it restores the test thread's own mask.
    let blocked_again = kick::unblock();
    assert!(blocked_again);
    assert!(matches!(
        reason,
        VpHaltReason::TripleFault { vtl: Vtl::Vtl0 }
    ));
    let processor = binder.bind().unwrap();
    assert_eq!(processor.vp.immediate_exit().load(Ordering::Relaxed), 1);
}

// Test: Run VPs whose dispatches end with the exits that the backend doesn't handle yet, with an
//       invalid register value, and with a message type that hv-abi v0 doesn't define.
// Expected: Each VP halts with a fatal error that names its exit.
#[async_test]
async fn fails_cleanly_at_other_exits(driver: DefaultDriver) {
    let unhandled = [
        // A string IN of a byte.
        (
            io(AccessType::READ, 0, 0x60, 0b1001, 0),
            "string or REP port I/O",
        ),
        (zeros(MessageType::UNMAPPED_GPA), "memory"),
        (zeros(MessageType::HYPERCALL_INTERCEPT), "hypercall"),
        (zeros(MessageType::X64_HALT), "HLT"),
        (
            zeros(MessageType::X64_INTERRUPTION_DELIVERABLE),
            "interruption-deliverable",
        ),
    ]
    .map(|(exit, kind)| (exit, format!("unhandled {kind} exit")));
    let others = [
        (
            zeros(MessageType::INVALID_VP_REGISTER_VALUE),
            "VP 0 has an invalid register value".to_owned(),
        ),
        (
            zeros(MessageType(0x8000_0002)),
            "unknown exit message type 0x80000002".to_owned(),
        ),
    ];
    for (exit, error) in unhandled.into_iter().chain(others) {
        let (fake, id, _partition, mut binder) = one_vp(&driver).await;
        fake.on_run(id, 0, move |run| *run.message = exit);
        let dev = Devices::default();
        assert!(matches!(run(&mut binder, &dev).await, VpHaltReason::Cancel));
        assert_eq!(*dev.errors.borrow(), [error]);
    }
}

/// A VP's kick state, as if another thread ran the VP, whose kicks go through `send`.
fn running_elsewhere(send: fn(Pthread) -> io::Result<()>) -> HvVpInner {
    let inner = HvVpInner::with_send(send);
    *inner.thread.write() = Some(std::thread::spawn(Pthread::current).join().unwrap());
    inner
}

// Test: Ask a VP that another thread runs to yield twice while the kernel can't queue the kick
//       signal (EAGAIN), and then twice more once it can.
// Expected: The first request tries the signal a bounded number of times. The second tries again,
//       although the first latched the request, since no kick reached the thread. The third
//       delivers the kick, and the fourth sends none, since the request stays latched.
#[test]
fn retries_a_kick_that_the_kernel_couldnt_queue() {
    static SENT: AtomicUsize = AtomicUsize::new(0);
    static QUEUE_FULL: AtomicBool = AtomicBool::new(true);
    fn send(_thread: Pthread) -> io::Result<()> {
        SENT.fetch_add(1, Ordering::Relaxed);
        if QUEUE_FULL.load(Ordering::Relaxed) {
            Err(io::Error::from_raw_os_error(libc::EAGAIN))
        } else {
            Ok(())
        }
    }
    let inner = running_elsewhere(send);
    inner.request_yield();
    assert_eq!(SENT.load(Ordering::Relaxed), KICK_ATTEMPTS);
    inner.request_yield();
    assert_eq!(SENT.load(Ordering::Relaxed), 2 * KICK_ATTEMPTS);
    QUEUE_FULL.store(false, Ordering::Relaxed);
    inner.request_yield();
    inner.request_yield();
    assert_eq!(SENT.load(Ordering::Relaxed), 2 * KICK_ATTEMPTS + 1);
}

// Test: Ask a VP that another thread runs to yield when the kick signal fails with an error other
//       than EAGAIN.
// Expected: The request panics, rather than leave the VP running until its next exit.
#[test]
#[should_panic(expected = "failed to kick the VP's thread")]
fn fails_fast_when_a_kick_cant_be_sent() {
    fn send(_thread: Pthread) -> io::Result<()> {
        Err(io::Error::from_raw_os_error(libc::EPERM))
    }
    running_elsewhere(send).request_yield();
}

// Test: Run a VP that writes a byte to a port, reads a word from another, and triple faults.
// Expected: The devices get the byte, and the word replaces RAX's low 16 bits. Each instruction
//       completes, so the next dispatch takes RIP past it.
#[async_test]
async fn completes_port_io(driver: DefaultDriver) {
    let (fake, id, _partition, mut binder) = one_vp(&driver).await;
    let rax = 0x1111_2222_3333_4441;
    let out = io(AccessType::WRITE, 0x1000, 0x80, 1, rax);
    fake.on_run(id, 0, move |run| *run.message = out);
    let input = io(AccessType::READ, 0x1001, 0x60, 2, rax);
    fake.on_run(id, 0, move |run| {
        assert_eq!(run.registers.rip, 0x1001);
        *run.message = input;
    });
    fake.on_run(id, 0, |run| {
        assert_eq!(run.registers.rip, 0x1002);
        assert_eq!(run.registers.gp[0], 0x1111_2222_3333_abcd);
        *run.message = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    });
    let dev = Devices {
        input: 0xabcd,
        ..Default::default()
    };
    let reason = run(&mut binder, &dev).await;
    assert!(matches!(reason, VpHaltReason::TripleFault { .. }));
    assert_eq!(*dev.writes.borrow(), [(0x80, vec![0x41])]);
    assert!(dev.errors.borrow().is_empty());
}

// Test: Run a VP that reads IA32_MISC_ENABLE, writes an MSR that nothing emulates, and triple
//       faults.
// Expected: The read completes with the VMM's value in EDX:EAX, and RIP moves past it. The write
//       fails: hv gets #GP(0) as the VP's pending exception, and RIP stays at the write.
#[async_test]
async fn completes_msr_accesses_or_fails_them_with_gp(driver: DefaultDriver) {
    let (fake, id, _partition, mut binder) = one_vp(&driver).await;
    let read = msr(AccessType::READ, 0x1000, 0x1a0, !0, !0);
    fake.on_run(id, 0, move |run| *run.message = read);
    let write = msr(AccessType::WRITE, 0x1002, 0x1234, 1, 0);
    fake.on_run(id, 0, move |run| {
        assert_eq!(run.registers.rip, 0x1002);
        assert_eq!((run.registers.gp[0], run.registers.gp[2]), (0x1801, 0));
        *run.message = write;
    });
    fake.on_run(id, 0, |run| {
        assert_eq!(run.registers.rip, 0x1002);
        *run.message = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    });
    let dev = Devices::default();
    let reason = run(&mut binder, &dev).await;
    assert!(matches!(reason, VpHaltReason::TripleFault { .. }));
    assert!(dev.errors.borrow().is_empty());
    let gp = PendingException::PENDING
        | PendingException::DELIVER_ERROR_CODE
        | 13 << PendingException::VECTOR_SHIFT;
    assert_eq!(fake.register(id, 0, RegisterName::PENDING_EVENT0.0), gp);
}
