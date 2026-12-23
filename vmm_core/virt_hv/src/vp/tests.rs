// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

// UNSAFETY: Mapping a read-only range of the test's memory into a partition, which the memory
// outlives.
#![expect(unsafe_code)]

use crate::HvPartition;
use crate::HvProcessorBinder;
use crate::kick;
use crate::tests::build;
use crate::tests::build_two_vps;
use crate::tests::fake_hv;
use crate::tests::fake_hv_with_stage_b;
use crate::vp::HvVpInner;
use crate::vp::KICK_ATTEMPTS;
use hvdef::Vtl;
use libhv::DispatchOutcome;
use libhv::hv_abi::message::AccessType;
use libhv::hv_abi::message::ApicEoi;
use libhv::hv_abi::message::ExecutionState;
use libhv::hv_abi::message::InterceptHeader;
use libhv::hv_abi::message::IoPortIntercept;
use libhv::hv_abi::message::MemoryIntercept;
use libhv::hv_abi::message::Message;
use libhv::hv_abi::message::MessageType;
use libhv::hv_abi::message::MsrIntercept;
use libhv::hv_abi::register::PendingException;
use libhv::hv_abi::register::RegisterName;
use libhv::hv_abi::register::SegmentRegister;
use libhv::hv_abi::run_page::RegisterPage;
use libhv::hv_abi::vp::InterruptControllerState;
use libhv_fake::FakeHv;
use libhv_fake::message;
use pal::unix::pthread::Pthread;
use pal_async::DefaultDriver;
use pal_async::async_test;
use parking_lot::Mutex;
use sparse_mmap::SparseMapping;
use std::cell::RefCell;
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::time::Duration;
use virt::BindProcessor;
use virt::Partition;
use virt::PartitionMemoryMapper;
use virt::Processor;
use virt::StopVpSource;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::io::CpuIo;
use vm_topology::processor::TopologyBuilder;
use x86emu::Gp;

/// An MMIO address: outside the tests' 1 MiB of RAM.
const MMIO: u64 = 0xfed0_0000;

/// The BIOS area's first page, which OpenVMM maps as read-only RAM when the legacy chipset's PAM
/// registers write-protect it, as for the PCAT BIOS.
const ROM: u64 = 0xf_0000;

/// The VGA window, RAM that OpenVMM's chipset may hide from the guest, which then reaches its MMIO.
const VGA: std::ops::Range<u64> = 0xa_0000..0xc_0000;

/// How long [`unmap_window`]'s hook waits for its unmap, which a view of the mappings that the
/// emulator still holds blocks.
const UNMAP_TIMEOUT: Duration = Duration::from_secs(10);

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

/// Maps the tests' RAM in `range` into the partition from its guest memory, as OpenVMM's memory
/// manager does.
fn map_ram(partition: &HvPartition, range: std::ops::Range<u64>) {
    let (base, _) = partition.inner.gm.full_mapping().unwrap();
    let size = (range.end - range.start) as usize;
    // SAFETY: The partition's guest memory outlives its mappings.
    unsafe {
        let data = base.wrapping_add(range.start as usize);
        let mapper = partition.memory_mapper(Vtl::Vtl0);
        mapper
            .map_range(data, size, range.start, true, true)
            .unwrap();
    }
}

/// A message of `kind` whose payload is zeros.
fn zeros(kind: MessageType) -> Message {
    message(kind, 0u64)
}

/// The header of an exit at an instruction of `length` bytes at `rip`.
fn header(access_type: AccessType, rip: u64, length: u8) -> InterceptHeader {
    InterceptHeader {
        vp: libhv::hv_abi::vp::VpIndex(0),
        instruction_length_and_cr8: length,
        access_type,
        execution_state: ExecutionState::default(),
        cs: SegmentRegister::default(),
        rip,
        rflags: 2,
    }
}

/// Port I/O by a 1-byte instruction at `rip`: an access to `port` that `access_info` describes,
/// with `rax`, and the instruction's `bytes` if it's a string instruction.
fn io(
    access_type: AccessType,
    rip: u64,
    port: u16,
    access_info: u8,
    rax: u64,
    bytes: &[u8],
) -> Message {
    let mut instruction_bytes = [0; 16];
    instruction_bytes[..bytes.len()].copy_from_slice(bytes);
    let io = IoPortIntercept {
        header: header(access_type, rip, 1),
        port,
        access_info,
        instruction_byte_count: bytes.len() as u8,
        reserved: 0,
        rax,
        instruction_bytes,
        ds: SegmentRegister::default(),
        es: SegmentRegister::default(),
        rcx: 0,
        rsi: 0,
        rdi: 0,
    };
    message(MessageType::X64_IO_PORT_INTERCEPT, io)
}

/// An access to `gva`, unmapped MMIO, by the instruction `bytes` at `rip`. hv found the GVA's
/// translation, and the address is the same.
fn memory(access_type: AccessType, rip: u64, gva: u64, bytes: &[u8]) -> Message {
    let mut instruction_bytes = [0; 16];
    instruction_bytes[..bytes.len()].copy_from_slice(bytes);
    let memory = MemoryIntercept {
        header: header(access_type, rip, 0),
        cache_type: 0,
        instruction_byte_count: bytes.len() as u8,
        access_info: 0b11,
        tpr_priority: 0,
        reserved: 0,
        gva,
        gpa: gva,
        instruction_bytes,
    };
    message(MessageType::UNMAPPED_GPA, memory)
}

/// An access to `gpa`, unmapped MMIO, by the instruction at `rip`, as hv reports it under SVM, whose
/// nested page faults give no guest-linear address: the message has neither the access's GVA nor
/// the instruction's bytes, so the emulator translates RIP and the operand's address itself.
fn memory_without_gva(access_type: AccessType, rip: u64, gpa: u64) -> Message {
    let memory = MemoryIntercept {
        header: header(access_type, rip, 0),
        cache_type: 0,
        instruction_byte_count: 0,
        access_info: 0,
        tpr_priority: 0,
        reserved: 0,
        gva: 0,
        gpa,
        instruction_bytes: [0; 16],
    };
    message(MessageType::UNMAPPED_GPA, memory)
}

/// An MSR access to `msr` by a 2-byte instruction at `rip`, with `rax` and `rdx`.
fn msr(access_type: AccessType, rip: u64, msr: u32, rax: u64, rdx: u64) -> Message {
    let msr = MsrIntercept {
        header: header(access_type, rip, 2),
        msr,
        reserved: 0,
        rdx,
        rax,
    };
    message(MessageType::MSR_INTERCEPT, msr)
}

/// Puts the register page in flat 32-bit protected mode without paging, or in 64-bit mode if
/// `long`, as hv leaves it at an exit.
fn flat(registers: &mut RegisterPage, long: bool) {
    // Present, read/write or execute/read, accessed, with 4-KiB granularity, and 32-bit, or 64-bit
    // code.
    let (code, cr0, cr4, efer) = if long {
        (0xa09b, 0x8000_0011, 0x20, 0x500)
    } else {
        (0xc09b, 0x11, 0, 0)
    };
    let segment = |selector, attributes| SegmentRegister {
        base: 0,
        limit: 0xffff_ffff,
        selector,
        attributes,
    };
    let data = segment(0x10, 0xc093);
    registers.segments = [data, segment(8, code), data, data, data, data];
    (registers.cr0, registers.cr4, registers.efer) = (cr0, cr4, efer);
    registers.rflags = 2;
}

/// Sends the calling thread a kick.
fn kick_self() {
    Pthread::current().signal(libc::SIGRTMIN()).unwrap();
}

/// Devices whose ports and MMIO read as `input`, and which record port and MMIO writes, EOIs, and
/// fatal errors. An MMIO write also runs `on_mmio_write`, and a port write runs `on_io_write`, if
/// set.
#[derive(Default)]
struct Devices {
    input: u64,
    writes: RefCell<Vec<(u16, Vec<u8>)>>,
    mmio: RefCell<Vec<(u64, Vec<u8>)>>,
    eois: RefCell<Vec<u32>>,
    errors: RefCell<Vec<String>>,
    on_mmio_write: Option<Box<dyn Fn()>>,
    on_io_write: Option<Box<dyn Fn()>>,
}

impl CpuIo for Devices {
    fn is_mmio(&self, _address: u64) -> bool {
        false
    }

    fn acknowledge_pic_interrupt(&self) -> Option<u8> {
        None
    }

    fn handle_eoi(&self, irq: u32) {
        self.eois.borrow_mut().push(irq);
    }

    async fn read_mmio(&self, _vp: VpIndex, _address: u64, data: &mut [u8]) {
        data.copy_from_slice(&self.input.to_le_bytes()[..data.len()]);
    }

    async fn write_mmio(&self, _vp: VpIndex, address: u64, data: &[u8]) {
        self.mmio.borrow_mut().push((address, data.to_vec()));
        if let Some(on_mmio_write) = &self.on_mmio_write {
            on_mmio_write();
        }
    }

    async fn read_io(&self, _vp: VpIndex, _port: u16, data: &mut [u8]) {
        data.copy_from_slice(&self.input.to_le_bytes()[..data.len()]);
    }

    async fn write_io(&self, _vp: VpIndex, port: u16, data: &[u8]) {
        self.writes.borrow_mut().push((port, data.to_vec()));
        if let Some(on_io_write) = &self.on_io_write {
            on_io_write();
        }
    }

    fn fatal_error(&self, error: Box<dyn std::error::Error + Send + Sync>) -> VpHaltReason {
        self.errors.borrow_mut().push(error.to_string());
        VpHaltReason::Cancel
    }
}

/// A device's hook that unmaps the VGA window from another thread and waits for the unmap, as
/// OpenVMM's i440BX bridge waits for the remap of a PAM write. The unmap waits for any view of the
/// partition's mappings, so the hook fails after [`UNMAP_TIMEOUT`] if the emulator still holds one.
fn unmap_window(partition: &HvPartition) -> Box<dyn Fn()> {
    let mapper = partition.memory_mapper(Vtl::Vtl0);
    Box::new(move || {
        let mapper = mapper.clone();
        let (unmapped_tx, unmapped_rx) = mpsc::channel();
        let unmapper = std::thread::spawn(move || {
            let result = mapper.unmap_range(VGA.start, VGA.end - VGA.start);
            // The receiver is gone only once the hook has failed on its timeout, which then
            // stays the test's only failure.
            let _ = unmapped_tx.send(result.map_err(|error| format!("{error:#}")));
        });
        let unmapped = unmapped_rx
            .recv_timeout(UNMAP_TIMEOUT)
            .unwrap_or_else(|error| {
                panic!("the unmap still waits for the emulator after {UNMAP_TIMEOUT:?}: {error}")
            });
        unmapped.unwrap();
        unmapper.join().unwrap();
    })
}

/// Whether libhv's fake maps any of the VGA window for partition `id`.
fn maps_the_window(fake: &FakeHv, id: u64) -> bool {
    let overlaps = |gpa: u64, size: u64| gpa < VGA.end && VGA.start < gpa + size;
    let mappings = fake.mappings(id);
    mappings
        .iter()
        .any(|mapping| overlaps(mapping.gpa, mapping.size))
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
    let processor = binder.access();
    kick_self();
    assert_eq!(
        kick::dispatch(&processor.vp).unwrap(),
        DispatchOutcome::Cancelled
    );
    assert_eq!(
        kick::dispatch(&processor.vp).unwrap(),
        DispatchOutcome::Exit
    );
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
    let processor = binder.access();
    assert_eq!(
        kick::dispatch(&processor.vp).unwrap(),
        DispatchOutcome::Exit
    );
    assert_eq!(processor.vp.immediate_exit().load(Ordering::Relaxed), 1);
    assert_eq!(
        kick::dispatch(&processor.vp).unwrap(),
        DispatchOutcome::Exit
    );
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
    let processor = binder.access();
    assert_eq!(processor.vp.immediate_exit().load(Ordering::Relaxed), 1);
}

// Test: Run VPs whose dispatches end with an invalid register value, and with a message type that
//       hv-abi v0 doesn't define.
// Expected: Each VP halts with a fatal error that names its exit.
#[async_test]
async fn fails_cleanly_at_other_exits(driver: DefaultDriver) {
    let others = [
        (
            MessageType::INVALID_VP_REGISTER_VALUE,
            "VP 0 has an invalid register value",
        ),
        (
            MessageType(0x8000_0002),
            "unknown exit message type 0x80000002",
        ),
    ];
    for (kind, error) in others {
        let (fake, id, _partition, mut binder) = one_vp(&driver).await;
        fake.on_run(id, 0, move |run| *run.message = zeros(kind));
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
    let out = io(AccessType::WRITE, 0x1000, 0x80, 1, rax, &[]);
    fake.on_run(id, 0, move |run| *run.message = out);
    let input = io(AccessType::READ, 0x1001, 0x60, 2, rax, &[]);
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

// Test: Run a VP whose dispatch ends with hv's EOI message, as hv's APIC reports a level-triggered
//       vector's EOI in stage B, and then triple faults.
// Expected: The devices get the vector's EOI, for the IOAPIC, and the VP runs on.
#[async_test]
async fn passes_hvs_eois_to_the_devices(driver: DefaultDriver) {
    let (fake, id, _partition, mut binder) = one_vp(&driver).await;
    let eoi = ApicEoi {
        vp: libhv::hv_abi::vp::VpIndex(0),
        vector: 0x41,
    };
    let eoi = message(MessageType::X64_APIC_EOI, eoi);
    fake.on_run(id, 0, move |run| *run.message = eoi);
    fake.on_run(id, 0, |run| {
        *run.message = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    });
    let dev = Devices::default();
    let reason = run(&mut binder, &dev).await;
    assert!(matches!(reason, VpHaltReason::TripleFault { .. }));
    assert_eq!(*dev.eois.borrow(), [0x41]);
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

// Test: Run a VP in 32-bit protected mode that reads a dword from MMIO into EAX
//       (`mov eax, [ebx]`), writes it back (`mov [ebx], eax`), and triple faults.
// Expected: The emulator reads the devices' dword into EAX and writes it back to the same
//       address. Each instruction completes, so the next dispatch takes RIP past it.
#[async_test]
async fn emulates_mmio(driver: DefaultDriver) {
    let (fake, id, _partition, mut binder) = one_vp(&driver).await;
    let read = memory(AccessType::READ, 0x1000, MMIO, &[0x8b, 0x03]);
    fake.on_run(id, 0, move |run| {
        flat(run.registers, false);
        run.registers.rip = 0x1000;
        run.registers.gp[Gp::RBX as usize] = MMIO;
        *run.message = read;
    });
    let write = memory(AccessType::WRITE, 0x1002, MMIO, &[0x89, 0x03]);
    fake.on_run(id, 0, move |run| {
        assert_eq!(run.registers.rip, 0x1002);
        assert_eq!(run.registers.gp[Gp::RAX as usize], 0x1234_5678);
        *run.message = write;
    });
    fake.on_run(id, 0, |run| {
        assert_eq!(run.registers.rip, 0x1004);
        *run.message = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    });
    let dev = Devices {
        input: 0x1234_5678,
        ..Default::default()
    };
    let reason = run(&mut binder, &dev).await;
    assert!(matches!(reason, VpHaltReason::TripleFault { .. }));
    let dword = 0x1234_5678u32.to_le_bytes().to_vec();
    assert_eq!(*dev.mmio.borrow(), [(MMIO, dword)]);
    assert!(dev.errors.borrow().is_empty());
}

// Test: Run a VP in 64-bit mode, with 4-level paging that maps the 2 MiB of guest-linear addresses
//       at 40_0000h to the first 2 MiB of guest memory, where its code is, and the 2 MiB at
//       20_0000h to the 2 MiB of physical addresses at FEC0_0000h, around MMIO. The VP reads a dword
//       from MMIO into EAX (`mov eax, [rbx]`), writes it back (`mov [rbx], eax`), and triple faults.
//       Each memory exit comes as hv reports it under SVM: without the access's GVA or the
//       instruction's bytes.
// Expected: The emulator fetches each instruction through the VP's page tables, since neither
//       RIP nor RBX holds the physical address that it maps to, and translates RBX's address to
//       MMIO: it reads the devices' dword into EAX and writes it back to MMIO, not to the address
//       that RBX holds. Each instruction completes, so the next dispatch takes RIP past it.
#[async_test]
async fn emulates_mmio_without_a_gva(driver: DefaultDriver) {
    let (fake, id, partition, mut binder) = one_vp(&driver).await;
    let gm = &partition.inner.gm;
    // The page tables: the PML4, the page-directory-pointer table, and the page directory, whose
    // 2 MiB pages map 20_0000h to MMIO's 2 MiB and 40_0000h to the first 2 MiB.
    let (pml4, pdpt, pd) = (0x1_0000, 0x1_1000, 0x1_2000);
    let (present_writable, large_page) = (0x3, 0x80);
    let mmio_page = 0xfec0_0000;
    let entries: [(u64, u64); 4] = [
        (pml4, pdpt | present_writable),
        (pdpt, pd | present_writable),
        (pd + 8, mmio_page | large_page | present_writable),
        (pd + 16, large_page | present_writable),
    ];
    for (gpa, entry) in entries {
        gm.write_at(gpa, &entry.to_le_bytes()).unwrap();
    }
    gm.write_at(0x1000, &[0x8b, 0x03, 0x89, 0x03]).unwrap();
    let code = 0x40_1000;
    let address = 0x20_0000 + (MMIO - mmio_page);
    let read = memory_without_gva(AccessType::READ, code, MMIO);
    fake.on_run(id, 0, move |run| {
        flat(run.registers, true);
        run.registers.cr3 = pml4;
        run.registers.rip = code;
        run.registers.gp[Gp::RBX as usize] = address;
        *run.message = read;
    });
    let write = memory_without_gva(AccessType::WRITE, code + 2, MMIO);
    fake.on_run(id, 0, move |run| {
        assert_eq!(run.registers.rip, code + 2);
        assert_eq!(run.registers.gp[Gp::RAX as usize], 0x1234_5678);
        *run.message = write;
    });
    fake.on_run(id, 0, move |run| {
        assert_eq!(run.registers.rip, code + 4);
        *run.message = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    });
    let dev = Devices {
        input: 0x1234_5678,
        ..Default::default()
    };
    let reason = run(&mut binder, &dev).await;
    assert!(matches!(reason, VpHaltReason::TripleFault { .. }));
    let dword = 0x1234_5678u32.to_le_bytes().to_vec();
    assert_eq!(*dev.mmio.borrow(), [(MMIO, dword)]);
    assert!(dev.errors.borrow().is_empty());
}

// Test: Map a read-only page over RAM, as OpenVMM maps RAM that the legacy chipset's PAM registers
//       write-protect, and run a VP in 32-bit protected mode that writes to it (`mov [ebx], eax`),
//       which hv's mapping denies, and triple faults.
// Expected: The emulator gives the write to the devices, not to guest memory, and the instruction
//       completes.
#[async_test]
async fn sends_writes_to_read_only_memory_to_the_devices(driver: DefaultDriver) {
    let page = SparseMapping::new(0x1000).unwrap();
    page.alloc(0, 0x1000).unwrap();
    let (fake, id, partition, mut binder) = one_vp(&driver).await;
    // SAFETY: The page stays mapped, and unchanged, while the partition maps it.
    unsafe {
        let mapper = partition.memory_mapper(Vtl::Vtl0);
        mapper
            .map_range(page.as_ptr().cast(), 0x1000, ROM, false, false)
            .unwrap();
    }
    let mut write = memory(AccessType::WRITE, 0x1000, ROM, &[0x89, 0x03]);
    write.header.kind = MessageType::GPA_INTERCEPT;
    fake.on_run(id, 0, move |run| {
        flat(run.registers, false);
        run.registers.rip = 0x1000;
        run.registers.gp[Gp::RAX as usize] = 0x1234_5678;
        run.registers.gp[Gp::RBX as usize] = ROM;
        *run.message = write;
    });
    fake.on_run(id, 0, |run| {
        assert_eq!(run.registers.rip, 0x1002);
        *run.message = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    });
    let dev = Devices::default();
    let reason = run(&mut binder, &dev).await;
    assert!(matches!(reason, VpHaltReason::TripleFault { .. }));
    let dword = 0x1234_5678u32.to_le_bytes().to_vec();
    assert_eq!(*dev.mmio.borrow(), [(ROM, dword)]);
    let mut memory = [0; 4];
    partition.inner.gm.read_at(ROM, &mut memory).unwrap();
    assert_eq!(memory, [0; 4]);
    assert!(dev.errors.borrow().is_empty());
}

// Test: Run a VP in 32-bit protected mode that writes a byte of its memory to a port (`outsb`),
//       and triple faults.
// Expected: The emulator writes the byte at DS:ESI to port DX, and moves ESI and RIP past it.
#[async_test]
async fn emulates_string_port_io(driver: DefaultDriver) {
    let (fake, id, partition, mut binder) = one_vp(&driver).await;
    map_ram(&partition, 0..1 << 20);
    partition.inner.gm.write_at(0x500, &[0x5a]).unwrap();
    let outsb = io(AccessType::WRITE, 0x1000, 0x80, 0b1001, 0, &[0x6e]);
    fake.on_run(id, 0, move |run| {
        flat(run.registers, false);
        run.registers.rip = 0x1000;
        run.registers.gp[Gp::RDX as usize] = 0x80;
        run.registers.gp[Gp::RSI as usize] = 0x500;
        *run.message = outsb;
    });
    fake.on_run(id, 0, |run| {
        assert_eq!(run.registers.rip, 0x1001);
        assert_eq!(run.registers.gp[Gp::RSI as usize], 0x501);
        *run.message = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    });
    let dev = Devices::default();
    let reason = run(&mut binder, &dev).await;
    assert!(matches!(reason, VpHaltReason::TripleFault { .. }));
    assert_eq!(*dev.writes.borrow(), [(0x80, vec![0x5a])]);
    assert!(dev.errors.borrow().is_empty());
}

// Test: Map the tests' RAM, then unmap the VGA window from it, as OpenVMM's chipset hides it. Run a
//       VP in 32-bit protected mode that writes a byte from the window to a port (`outsb`), then
//       reads a dword (`mov eax, [ebx]`) in mapped RAM that hv's exit says is unmapped, and
//       triple faults.
// Expected: The emulator reads both from the devices, not from guest memory, whose bytes differ.
#[async_test]
async fn sends_accesses_to_unmapped_ram_to_the_devices(driver: DefaultDriver) {
    let (fake, id, partition, mut binder) = one_vp(&driver).await;
    map_ram(&partition, 0..VGA.start);
    map_ram(&partition, VGA);
    let mapper = partition.memory_mapper(Vtl::Vtl0);
    mapper.unmap_range(VGA.start, VGA.end - VGA.start).unwrap();
    partition.inner.gm.write_at(VGA.start, &[0x5a]).unwrap();
    partition.inner.gm.write_at(0x2000, &[0x11; 4]).unwrap();
    let outsb = io(AccessType::WRITE, 0x1000, 0x80, 0b1001, 0, &[0x6e]);
    fake.on_run(id, 0, move |run| {
        flat(run.registers, false);
        run.registers.rip = 0x1000;
        run.registers.gp[Gp::RDX as usize] = 0x80;
        run.registers.gp[Gp::RSI as usize] = VGA.start;
        *run.message = outsb;
    });
    let read = memory(AccessType::READ, 0x1001, 0x2000, &[0x8b, 0x03]);
    fake.on_run(id, 0, move |run| {
        run.registers.gp[Gp::RBX as usize] = 0x2000;
        *run.message = read;
    });
    fake.on_run(id, 0, |run| {
        assert_eq!(run.registers.rip, 0x1003);
        assert_eq!(run.registers.gp[Gp::RAX as usize], 0x1234_5678);
        *run.message = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    });
    let dev = Devices {
        input: 0x1234_5678,
        ..Default::default()
    };
    let reason = run(&mut binder, &dev).await;
    assert!(matches!(reason, VpHaltReason::TripleFault { .. }));
    assert_eq!(*dev.writes.borrow(), [(0x80, vec![0x78])]);
    assert!(dev.errors.borrow().is_empty());
}

// Test: Map the tests' RAM, with the VGA window, and run a VP in 32-bit protected mode that copies
//       the window's first byte to MMIO (`movsb`), whose device then unmaps the window from another
//       thread, as OpenVMM's chipset hides it; then the VP writes the window's next byte to a port
//       (`outsb`), and triple faults.
// Expected: the unmap doesn't wait for the emulator, which holds the partition's mappings only for
//       its guest-memory access. The MMIO write takes the byte from guest memory, and the port
//       write takes the next one from the devices, since the window is unmapped by then.
#[async_test]
async fn lets_a_device_unmap_memory_during_an_emulation(driver: DefaultDriver) {
    let (fake, id, partition, mut binder) = one_vp(&driver).await;
    map_ram(&partition, 0..VGA.start);
    map_ram(&partition, VGA);
    let gm = &partition.inner.gm;
    gm.write_at(VGA.start, &[0x5a, 0x11]).unwrap();
    let movsb = memory(AccessType::WRITE, 0x1000, MMIO, &[0xa4]);
    fake.on_run(id, 0, move |run| {
        flat(run.registers, false);
        run.registers.rip = 0x1000;
        run.registers.gp[Gp::RSI as usize] = VGA.start;
        run.registers.gp[Gp::RDI as usize] = MMIO;
        *run.message = movsb;
    });
    let outsb = io(AccessType::WRITE, 0x1001, 0x80, 0b1001, 0, &[0x6e]);
    fake.on_run(id, 0, move |run| {
        assert_eq!(run.registers.gp[Gp::RSI as usize], VGA.start + 1);
        run.registers.gp[Gp::RDX as usize] = 0x80;
        *run.message = outsb;
    });
    fake.on_run(id, 0, |run| {
        assert_eq!(run.registers.rip, 0x1002);
        *run.message = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    });
    // The check of the MMIO address has already dropped the emulator's view of the mappings when
    // the device unmaps, so this test doesn't need the device calls to drop it; the next one does.
    let dev = Devices {
        input: 0x77,
        on_mmio_write: Some(unmap_window(&partition)),
        ..Default::default()
    };
    let reason = run(&mut binder, &dev).await;
    assert!(matches!(reason, VpHaltReason::TripleFault { .. }));
    assert_eq!(*dev.mmio.borrow(), [(MMIO, vec![0x5a])]);
    assert_eq!(*dev.writes.borrow(), [(0x80, vec![0x77])]);
    assert!(!maps_the_window(&fake, id));
    assert!(dev.errors.borrow().is_empty());
}

// Test: Map the tests' RAM, with the VGA window, and run a VP in 32-bit protected mode that writes
//       the window's first byte to port 80h (`outsb`), whose device then unmaps the window from
//       another thread and waits for the unmap, as OpenVMM's i440BX bridge does for a PAM write
//       through CFCh; then the VP triple faults.
// Expected: the port write takes the byte from guest memory, and the unmap completes while the
//       device waits: the emulator holds its view of the mappings from its check of the byte's
//       address, and drops it before it calls the device. A view held across the call would fail
//       the test once the hook's wait times out.
#[async_test]
async fn lets_a_port_write_unmap_the_memory_that_it_reads(driver: DefaultDriver) {
    let (fake, id, partition, mut binder) = one_vp(&driver).await;
    map_ram(&partition, 0..VGA.start);
    map_ram(&partition, VGA);
    partition.inner.gm.write_at(VGA.start, &[0x5a]).unwrap();
    let outsb = io(AccessType::WRITE, 0x1000, 0x80, 0b1001, 0, &[0x6e]);
    fake.on_run(id, 0, move |run| {
        flat(run.registers, false);
        run.registers.rip = 0x1000;
        run.registers.gp[Gp::RSI as usize] = VGA.start;
        run.registers.gp[Gp::RDX as usize] = 0x80;
        *run.message = outsb;
    });
    fake.on_run(id, 0, |run| {
        assert_eq!(run.registers.rip, 0x1001);
        assert_eq!(run.registers.gp[Gp::RSI as usize], VGA.start + 1);
        *run.message = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    });
    let dev = Devices {
        on_io_write: Some(unmap_window(&partition)),
        ..Default::default()
    };
    let reason = run(&mut binder, &dev).await;
    assert!(matches!(reason, VpHaltReason::TripleFault { .. }));
    assert_eq!(*dev.writes.borrow(), [(0x80, vec![0x5a])]);
    assert!(!maps_the_window(&fake, id));
    assert!(dev.errors.borrow().is_empty());
}

// Test: Run a VP in 64-bit mode whose MMIO read (`mov eax, [rbx]`) has a non-canonical address,
//       and which then triple faults.
// Expected: The emulator raises #GP(0), which goes to hv's PENDING_EVENT0 register, and touches
//       neither the devices nor RIP.
#[async_test]
async fn raises_the_emulators_exceptions(driver: DefaultDriver) {
    let (fake, id, _partition, mut binder) = one_vp(&driver).await;
    let non_canonical = 1 << 63;
    let read = memory(AccessType::READ, 0x1000, non_canonical, &[0x8b, 0x03]);
    fake.on_run(id, 0, move |run| {
        flat(run.registers, true);
        run.registers.rip = 0x1000;
        run.registers.gp[Gp::RBX as usize] = non_canonical;
        *run.message = read;
    });
    fake.on_run(id, 0, |run| {
        assert_eq!(run.registers.rip, 0x1000);
        *run.message = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    });
    let dev = Devices::default();
    let reason = run(&mut binder, &dev).await;
    assert!(matches!(reason, VpHaltReason::TripleFault { .. }));
    let gp = hvdef::HvX64PendingExceptionEvent::new()
        .with_event_pending(true)
        .with_event_type(hvdef::HV_X64_PENDING_EVENT_EXCEPTION)
        .with_deliver_error_code(true)
        .with_vector(x86defs::Exception::GENERAL_PROTECTION_FAULT.0.into());
    let event = fake.register(id, 0, RegisterName::PENDING_EVENT0.0);
    assert_eq!(event, u128::from(gp));
    assert!(dev.mmio.borrow().is_empty());
    assert!(dev.errors.borrow().is_empty());
}

/// A tracing subscriber that records each warning's fields, as `name=value` pairs, but for the
/// message and the rate limiter's count.
#[derive(Clone)]
struct Warnings(Arc<Mutex<Vec<String>>>);

impl Warnings {
    /// Turns the rate limiter off, for the whole process: it drops a warning while another test's
    /// thread logs the same one.
    fn new() -> Self {
        tracelimit::disable_rate_limiting(true);
        Self(Arc::default())
    }
}

impl tracing::Subscriber for Warnings {
    fn enabled(&self, metadata: &tracing::Metadata<'_>) -> bool {
        *metadata.level() == tracing::Level::WARN
    }

    fn new_span(&self, _span: &tracing::span::Attributes<'_>) -> tracing::span::Id {
        tracing::span::Id::from_u64(1)
    }

    fn record(&self, _span: &tracing::span::Id, _values: &tracing::span::Record<'_>) {}

    fn record_follows_from(&self, _span: &tracing::span::Id, _follows: &tracing::span::Id) {}

    fn event(&self, event: &tracing::Event<'_>) {
        let mut fields = Vec::new();
        event.record(
            &mut |field: &tracing::field::Field, value: &dyn std::fmt::Debug| {
                if !matches!(field.name(), "message" | "dropped_ratelimited") {
                    fields.push(format!("{}={value:?}", field.name()));
                }
            },
        );
        self.0.lock().push(fields.join(" "));
    }

    fn enter(&self, _span: &tracing::span::Id) {}

    fn exit(&self, _span: &tracing::span::Id) {}
}

/// The VP's 1-byte write of AL to the TPR, in the APIC page at FEE0_0000h (`mov [ebx], al`) at
/// 1000h, with AL 50h.
fn tpr_byte_write(run: libhv_fake::RunView<'_>) {
    flat(run.registers, false);
    run.registers.rip = 0x1000;
    run.registers.gp[Gp::RAX as usize] = 0x50;
    run.registers.gp[Gp::RBX as usize] = 0xfee0_0080;
    *run.message = memory(AccessType::WRITE, 0x1000, 0xfee0_0080, &[0x88, 0x03]);
}

// Test: In a stage B partition, with hv's APIC of VP 0 in xAPIC mode at FEE0_0000h, run VP 0 in
//       32-bit protected mode, which hv leaves the VMM three accesses to the page: a byte written
//       to the TPR (`mov [ebx], al`), a read of the version register's bytes 4 to 7
//       (`mov eax, [ebx]`), and a compare-exchange of the TPR (`lock cmpxchg [ebx], ecx`), with
//       EAX 0; then the VP triple faults.
// Expected: The writes and the read past the register's 4 bytes warn, with the VP, the address,
//       the length, and the direction, and reach neither the devices nor OpenVMM's idle APIC,
//       whose TPR would set hv's CR8. That read gives zeros. The compare-exchange's read gets hv's
//       TPR, 0, without a warning, so it writes too. Each instruction completes.
#[async_test]
async fn drops_and_warns_of_the_xapic_page_accesses_that_reach_it_in_stage_b(
    driver: DefaultDriver,
) {
    let fake = fake_hv_with_stage_b();
    let (id, _partition, mut binders) = build_two_vps(&driver, &fake, false).await;
    let binder = &mut binders[0];
    let base = [RegisterName::APIC_BASE];
    binder
        .access()
        .vp
        .set_registers(&base, &[0xfee0_0900])
        .unwrap();
    fake.on_run(id, 0, tpr_byte_write);
    let read = memory(AccessType::READ, 0x1002, 0xfee0_0034, &[0x8b, 0x03]);
    fake.on_run(id, 0, move |run| {
        assert_eq!(run.registers.rip, 0x1002);
        run.registers.gp[Gp::RAX as usize] = 0xffff_ffff;
        run.registers.gp[Gp::RBX as usize] = 0xfee0_0034;
        *run.message = read;
    });
    let cmpxchg = memory(
        AccessType::WRITE,
        0x1004,
        0xfee0_0080,
        &[0xf0, 0x0f, 0xb1, 0x0b],
    );
    fake.on_run(id, 0, move |run| {
        assert_eq!(run.registers.rip, 0x1004);
        assert_eq!(run.registers.gp[Gp::RAX as usize], 0);
        run.registers.gp[Gp::RBX as usize] = 0xfee0_0080;
        run.registers.gp[Gp::RCX as usize] = 0x60;
        *run.message = cmpxchg;
    });
    fake.on_run(id, 0, |run| {
        assert_eq!(run.registers.rip, 0x1008);
        assert_ne!(run.registers.rflags & 0x40, 0, "ZF");
        *run.message = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    });
    let dev = Devices::default();
    let warnings = Warnings::new();
    let reason = {
        let _default = tracing::subscriber::set_default(warnings.clone());
        run(binder, &dev).await
    };
    assert!(matches!(reason, VpHaltReason::TripleFault { .. }));
    let access = |address: u64, len, direction| {
        format!("vp=0 address={address} len={len} direction=\"{direction}\"")
    };
    let expected = [
        access(0xfee0_0080, 1, "write"),
        access(0xfee0_0034, 4, "read"),
        access(0xfee0_0080, 4, "write"),
    ];
    assert_eq!(*warnings.0.lock(), expected);
    assert!(dev.mmio.borrow().is_empty());
    assert_eq!(fake.register(id, 0, RegisterName::CR8.0), 0);
    assert!(dev.errors.borrow().is_empty());
}

// Test: In a stage B partition, give hv's APIC of VP 0, in xAPIC mode at FEE0_0000h, a spurious-
//       interrupt vector register of 1FFh, LVT LINT1 in NMI mode (400h), vectors 31h and 51h in
//       service, and a pending NMI, which the state holds in IRR bit 2, with CR8 3. Run VP 0 in
//       32-bit protected mode through reads that hv leaves the VMM: `and ecx, [eax+0F0h]`, with
//       ECX FFFF_FF0Fh, as UEFI's firmware reads the register; `and ecx, [eax]` at LINT1 and at
//       IRR bits 31:0, with ECX all ones; byte reads (`mov cl, [eax]`) of the TPR, the PPR, the
//       PPR again with CR8 6, and the SVR's byte 1, with ECX 0; and a 4-byte read at the SVR's
//       byte 2 (`mov ecx, [eax]`), with ECX all ones. Then the VP triple faults.
// Expected: Each read within a register's 4 bytes gets hv's register, as hv's MOV would: the
//       first `AND` keeps 10Fh of 1FFh, and the others 400h, and 0, since the pending NMI is no
//       vector; the TPR is CR8's class, 30h; the PPR is the highest in-service vector's class,
//       50h, while it's above the TPR's, and then the TPR, 60h; and the SVR's byte 1 is 01h. None
//       of them warns. The read that goes past the SVR's 4 bytes gives zeros, with a warning. No
//       read reaches a device.
#[async_test]
async fn answers_the_xapic_page_reads_from_hvs_apic_in_stage_b(driver: DefaultDriver) {
    let fake = fake_hv_with_stage_b();
    let (id, _partition, mut binders) = build_two_vps(&driver, &fake, false).await;
    let binder = &mut binders[0];
    {
        let access = binder.access();
        let names = [RegisterName::APIC_BASE, RegisterName::CR8];
        access.vp.set_registers(&names, &[0xfee0_0900, 3]).unwrap();
        let mut state = InterruptControllerState {
            apic_spurious: 0x1ff,
            apic_lvt_lint1: 0x400,
            ..Default::default()
        };
        state.apic_isr[1] = 1 << (0x31 - 32);
        state.apic_isr[2] = 1 << (0x51 - 64);
        state.apic_irr[0] = 1 << 2;
        access.vp.set_apic_state(&state).unwrap();
    }
    // Each read: the instruction, the address that it reads, CR8, EAX, ECX before, and ECX after.
    let reads: [(&[u8], u64, u64, u64, u64, u64); 8] = [
        (
            &[0x23, 0x88, 0xf0, 0, 0, 0],
            0xfee0_00f0,
            3,
            0xfee0_0000,
            0xffff_ff0f,
            0x10f,
        ),
        (
            &[0x23, 0x08],
            0xfee0_0360,
            3,
            0xfee0_0360,
            0xffff_ffff,
            0x400,
        ),
        (&[0x23, 0x08], 0xfee0_0200, 3, 0xfee0_0200, 0xffff_ffff, 0),
        (&[0x8a, 0x08], 0xfee0_0080, 3, 0xfee0_0080, 0, 0x30),
        (&[0x8a, 0x08], 0xfee0_00a0, 3, 0xfee0_00a0, 0, 0x50),
        (&[0x8a, 0x08], 0xfee0_00a0, 6, 0xfee0_00a0, 0, 0x60),
        (&[0x8a, 0x08], 0xfee0_00f1, 6, 0xfee0_00f1, 0, 0x01),
        (&[0x8b, 0x08], 0xfee0_00f2, 6, 0xfee0_00f2, 0xffff_ffff, 0),
    ];
    let mut rip = 0x1000;
    let mut expected = None;
    for (bytes, address, cr8, eax, ecx, after) in reads {
        let read = memory(AccessType::READ, rip, address, bytes);
        fake.on_run(id, 0, move |run| {
            if let Some(ecx) = expected {
                assert_eq!(run.registers.gp[Gp::RCX as usize], ecx);
            } else {
                flat(run.registers, false);
                run.registers.rip = rip;
            }
            assert_eq!(run.registers.rip, rip);
            run.registers.cr8 = cr8;
            run.registers.gp[Gp::RAX as usize] = eax;
            run.registers.gp[Gp::RCX as usize] = ecx;
            *run.message = read;
        });
        rip += bytes.len() as u64;
        expected = Some(after);
    }
    fake.on_run(id, 0, move |run| {
        assert_eq!(run.registers.rip, rip);
        assert_eq!(Some(run.registers.gp[Gp::RCX as usize]), expected);
        *run.message = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
    });
    let dev = Devices::default();
    let warnings = Warnings::new();
    let reason = {
        let _default = tracing::subscriber::set_default(warnings.clone());
        run(binder, &dev).await
    };
    assert!(matches!(reason, VpHaltReason::TripleFault { .. }));
    let past = "vp=0 address=4276093170 len=4 direction=\"read\"";
    assert_eq!(*warnings.0.lock(), [past]);
    assert!(dev.mmio.borrow().is_empty());
    assert!(dev.errors.borrow().is_empty());
}

// Test: Run VP 0 of a stage A partition, and VP 0 of a stage B partition whose hv's APIC is in
//       x2APIC mode, in 32-bit protected mode, each writing a byte to FEE0_0080h, the TPR in the
//       xAPIC page (`mov [ebx], al`), and then triple faulting.
// Expected: Neither warns. In stage A, OpenVMM's APIC takes the write, which sets hv's CR8 to the
//       TPR's class. In stage B, the page is no APIC's, as on hardware in x2APIC mode, so the
//       write goes to the devices.
#[async_test]
async fn sends_the_xapic_page_to_the_apic_that_owns_it(driver: DefaultDriver) {
    let (fake, id, _partition, mut binder) = one_vp(&driver).await;
    let stage_b = fake_hv_with_stage_b();
    let (stage_b_id, _stage_b, mut binders) = build_two_vps(&driver, &stage_b, false).await;
    let base = [RegisterName::APIC_BASE];
    let x2apic = binders[0].access().vp.set_registers(&base, &[0xfee0_0d00]);
    x2apic.unwrap();
    for (fake, id, binder, cr8, mmio) in [
        (&fake, id, &mut binder, 5, vec![]),
        (
            &stage_b,
            stage_b_id,
            &mut binders[0],
            0,
            vec![(0xfee0_0080, vec![0x50])],
        ),
    ] {
        fake.on_run(id, 0, tpr_byte_write);
        fake.on_run(id, 0, |run| {
            assert_eq!(run.registers.rip, 0x1002);
            *run.message = zeros(MessageType::UNRECOVERABLE_EXCEPTION);
        });
        let dev = Devices::default();
        let warnings = Warnings::new();
        let reason = {
            let _default = tracing::subscriber::set_default(warnings.clone());
            run(binder, &dev).await
        };
        assert!(matches!(reason, VpHaltReason::TripleFault { .. }));
        assert!(warnings.0.lock().is_empty());
        assert_eq!(*dev.mmio.borrow(), mmio);
        assert_eq!(fake.register(id, 0, RegisterName::CR8.0), cr8);
        assert!(dev.errors.borrow().is_empty());
    }
}
