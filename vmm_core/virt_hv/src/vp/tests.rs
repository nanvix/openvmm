// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

use crate::HvPartition;
use crate::HvProcessorBinder;
use crate::kick;
use crate::tests::build;
use crate::tests::fake_hv;
use hvdef::Vtl;
use libhv::DispatchOutcome;
use libhv::hv_abi::message::Message;
use libhv::hv_abi::message::MessageType;
use libhv_fake::FakeHv;
use libhv_fake::message;
use pal::unix::pthread::Pthread;
use pal_async::DefaultDriver;
use pal_async::async_test;
use std::cell::RefCell;
use std::sync::Arc;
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

/// Sends the calling thread a kick.
fn kick_self() {
    Pthread::current().signal(libc::SIGRTMIN()).unwrap();
}

/// Devices that record fatal errors.
#[derive(Default)]
struct Devices {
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

    async fn read_io(&self, _vp: VpIndex, _port: u16, _data: &mut [u8]) {
        unreachable!("no ports")
    }

    async fn write_io(&self, _vp: VpIndex, _port: u16, _data: &[u8]) {
        unreachable!("no ports")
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
        (MessageType::X64_IO_PORT_INTERCEPT, "port I/O"),
        (MessageType::UNMAPPED_GPA, "memory"),
        (MessageType::MSR_INTERCEPT, "MSR"),
        (MessageType::HYPERCALL_INTERCEPT, "hypercall"),
        (MessageType::X64_HALT, "HLT"),
        (
            MessageType::X64_INTERRUPTION_DELIVERABLE,
            "interruption-deliverable",
        ),
    ]
    .map(|(kind, exit)| (kind, format!("unhandled {exit} exit")));
    let others = [
        (
            MessageType::INVALID_VP_REGISTER_VALUE,
            "VP 0 has an invalid register value".to_owned(),
        ),
        (
            MessageType(0x8000_0002),
            "unknown exit message type 0x80000002".to_owned(),
        ),
    ];
    for (kind, error) in unhandled.into_iter().chain(others) {
        let (fake, id, _partition, mut binder) = one_vp(&driver).await;
        fake.on_run(id, 0, move |run| *run.message = zeros(kind));
        let dev = Devices::default();
        assert!(matches!(run(&mut binder, &dev).await, VpHaltReason::Cancel));
        assert_eq!(*dev.errors.borrow(), [error]);
    }
}
