// Copyright (c) 2026 Pedro Henrique Penna.
// Licensed under the MIT License.

//! VP binding, the dispatch loop, and the kick protocol.

use crate::Error;
use crate::HvPartitionInner;
use hvdef::HvInterceptAccessType;
use hvdef::HvMessage;
use hvdef::HvMessageType;
use hvdef::HvX64RegisterPage;
use hvdef::Vtl;
use inspect::InspectMut;
use libhv::DispatchOutcome;
use libhv::InjectEvent;
use pal::unix::pthread::Pthread;
use parking_lot::RwLock;
use std::convert::Infallible;
use std::future::poll_fn;
use std::sync::Once;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;
use std::task::Poll;
use std::task::Waker;
use virt::NeedsYield;
use virt::StopVp;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::io::CpuIo;
use virt_support_apic::LocalApic;
use vm_topology::processor::x86::X86VpInfo;
use vmcore::vmtime::VmTimeAccess;
use x86defs::RFlags;
use zerocopy::FromBytes;

/// The VP state that other threads use to kick and wake the VP.
pub(crate) struct HvVpInner {
    vp_info: X86VpInfo,
    needs_yield: NeedsYield,
    /// The thread that is running the VP, if any.
    thread: RwLock<Option<Pthread>>,
    /// The waker of the VP's run loop.
    waker: RwLock<Option<Waker>>,
    /// Set when the APIC has new requests in its IRR.
    scan_irr: AtomicBool,
}

impl HvVpInner {
    pub(crate) fn new(vp_info: X86VpInfo) -> Self {
        Self {
            vp_info,
            needs_yield: NeedsYield::new(),
            thread: RwLock::new(None),
            waker: RwLock::new(None),
            scan_irr: AtomicBool::new(false),
        }
    }

    /// Makes the VP's `run_vp` return `Poll::Pending` soon.
    pub(crate) fn request_yield(&self) {
        if self.needs_yield.request_yield() {
            if let Some(thread) = *self.thread.read() {
                if thread != Pthread::current() {
                    thread.signal(libc::SIGRTMIN()).expect("kick signal failed");
                }
            }
        }
    }

    /// Makes the VP scan its APIC. The waker kicks the VP if it is running.
    pub(crate) fn wake(&self) {
        self.scan_irr.store(true, Ordering::Release);
        if let Some(waker) = &*self.waker.read() {
            waker.wake_by_ref();
        }
    }
}

const NOT_DISPATCHING: usize = 0;
const KICKED: usize = 1;

thread_local! {
    /// The address of the immediate-exit flag of the VP that this thread is
    /// dispatching, `NOT_DISPATCHING`, or `KICKED` if a kick arrived while
    /// the thread was not dispatching.
    static DISPATCH_STATE: AtomicUsize = const { AtomicUsize::new(NOT_DISPATCHING) };
}

/// Installs the kick signal handler, which cancels the current or next
/// dispatch on the signaled thread.
fn register_kick_handler() {
    static REGISTER: Once = Once::new();
    REGISTER.call_once(|| {
        let handler = || {
            DISPATCH_STATE.with(|state| match state.load(Ordering::Relaxed) {
                NOT_DISPATCHING => state.store(KICKED, Ordering::Relaxed),
                KICKED => {}
                flag => {
                    // SAFETY: The flag is published only while its VP
                    // dispatches, which keeps the run page mapped.
                    unsafe { (*(flag as *const AtomicU8)).store(1, Ordering::Relaxed) }
                }
            })
        };
        // SAFETY: The handler only accesses thread-local and run-page atomics,
        // which is async-signal-safe.
        unsafe { signal_hook::low_level::register(libc::SIGRTMIN(), handler) }
            .expect("failed to register the kick signal handler");
    });
}

/// Binds a VP to the thread that runs it.
pub struct HvProcessorBinder {
    partition: std::sync::Arc<HvPartitionInner>,
    vp: libhv::Vp,
    vp_index: VpIndex,
    apic: LocalApic,
    vmtime: VmTimeAccess,
}

impl HvProcessorBinder {
    pub(crate) fn new(
        partition: std::sync::Arc<HvPartitionInner>,
        vp: libhv::Vp,
        vp_index: VpIndex,
        apic: LocalApic,
        vmtime: VmTimeAccess,
    ) -> Self {
        Self {
            partition,
            vp,
            vp_index,
            apic,
            vmtime,
        }
    }
}

impl virt::BindProcessor for HvProcessorBinder {
    type Processor<'a> = HvProcessor<'a>;
    type Error = Error;

    fn bind(&mut self) -> Result<HvProcessor<'_>, Error> {
        register_kick_handler();
        Ok(HvProcessor {
            partition: &self.partition,
            inner: self.partition.vp(self.vp_index),
            vp: &mut self.vp,
            apic: &mut self.apic,
            vmtime: &mut self.vmtime,
            halted: false,
            startup_suspend: !self.vp_index.is_bsp(),
            nmi_pending: false,
            extint_pending: false,
        })
    }
}

/// A VP bound to the current thread.
#[derive(InspectMut)]
pub struct HvProcessor<'a> {
    #[inspect(skip)]
    pub(crate) partition: &'a HvPartitionInner,
    #[inspect(skip)]
    pub(crate) inner: &'a HvVpInner,
    #[inspect(skip)]
    pub(crate) vp: &'a mut libhv::Vp,
    #[inspect(skip)]
    pub(crate) apic: &'a mut LocalApic,
    #[inspect(skip)]
    vmtime: &'a mut VmTimeAccess,
    pub(crate) halted: bool,
    pub(crate) startup_suspend: bool,
    pub(crate) nmi_pending: bool,
    extint_pending: bool,
}

#[derive(Debug, thiserror::Error)]
#[error("unsupported exit {0:?}")]
struct UnsupportedExit(HvMessageType);

/// Unpublishes the VP's thread and waker when `run_vp` returns.
struct RunningGuard<'a>(&'a HvVpInner);

impl Drop for RunningGuard<'_> {
    fn drop(&mut self) {
        self.0.thread.write().take();
        self.0.waker.write().take();
    }
}

impl HvProcessor<'_> {
    pub(crate) fn registers(&mut self) -> &mut HvX64RegisterPage {
        HvX64RegisterPage::mut_from_bytes(&mut self.vp.register_page().0)
            .expect("the register page is page-sized and page-aligned")
    }

    /// Dispatches the VP, honoring kicks that arrive at any point.
    fn dispatch(&self) -> Result<DispatchOutcome, libhv::Error> {
        let immediate_exit = self.vp.immediate_exit();
        immediate_exit.store(0, Ordering::Relaxed);
        DISPATCH_STATE.with(|state| {
            let flag = std::ptr::from_ref(immediate_exit) as usize;
            if state.swap(flag, Ordering::Relaxed) == KICKED {
                immediate_exit.store(1, Ordering::Relaxed);
            }
        });
        let outcome = self.vp.dispatch();
        DISPATCH_STATE.with(|state| state.store(NOT_DISPATCHING, Ordering::Relaxed));
        outcome
    }

    async fn handle_exit(&mut self, dev: &impl CpuIo) -> Result<(), VpHaltReason> {
        let message = HvMessage::read_from_bytes(&self.vp.control().message)
            .expect("the exit message is message-sized");
        match message.header.typ {
            HvMessageType::HvMessageTypeX64IoPortIntercept => self.handle_io(&message, dev).await,
            HvMessageType::HvMessageTypeX64Halt => {
                self.halted = true;
                Ok(())
            }
            HvMessageType::HvMessageTypeX64InterruptionDeliverable => Ok(()),
            HvMessageType::HvMessageTypeUnrecoverableException => {
                Err(VpHaltReason::TripleFault { vtl: Vtl::Vtl0 })
            }
            typ => Err(dev.fatal_error(UnsupportedExit(typ).into())),
        }
    }

    /// Completes a port access that is not a string instruction.
    async fn handle_io(
        &mut self,
        message: &HvMessage,
        dev: &impl CpuIo,
    ) -> Result<(), VpHaltReason> {
        let info = message.as_message::<hvdef::HvX64IoPortInterceptMessage>();
        if info.access_info.string_op() || info.access_info.rep_prefix() {
            return Err(dev.fatal_error(UnsupportedExit(message.header.typ).into()));
        }
        let mut rax = info.rax;
        virt_support_x86emu::emulate::emulate_io(
            self.inner.vp_info.base.vp_index,
            info.header.intercept_access_type == HvInterceptAccessType::WRITE,
            info.port_number,
            &mut rax,
            info.access_info.access_size(),
            dev,
        )
        .await;
        let next_rip = info.header.rip + u64::from(info.header.instruction_len());
        let registers = self.registers();
        registers.gp_registers[x86emu::Gp::RAX as usize] = rax;
        registers.rip = next_rip;
        registers.dirty.set_general_purpose(true);
        registers.dirty.set_instruction_pointer(true);
        Ok(())
    }

    /// Returns whether the VP can take an external interrupt with `priority`.
    fn interruptible(&mut self, priority: u8) -> bool {
        let registers = self.registers();
        RFlags::from(registers.rflags).interrupt_enable()
            && !registers.interrupt_state.interrupt_shadow()
            && !registers.pending_interruption.interruption_pending()
            && registers.cr8 < u64::from(priority)
    }

    /// Scans the APIC and asks hv to inject the most urgent pending event.
    /// Returns whether the VP should be dispatched.
    fn process_apic(&mut self, dev: &impl CpuIo) -> Result<bool, VpHaltReason> {
        let scan_irr = self.inner.scan_irr.swap(false, Ordering::Acquire);
        let work = self.apic.scan(self.vmtime, scan_irr);
        if work.init {
            let vp_info = self.inner.vp_info;
            let mut access = virt::Processor::access_state(self, Vtl::Vtl0);
            virt::vp::x86_init(&mut access, &vp_info).map_err(|err| dev.fatal_error(err.into()))?;
            self.startup_suspend = !vp_info.base.is_bsp();
        }
        if let (Some(vector), true) = (work.sipi, self.startup_suspend) {
            let registers = self.registers();
            registers.segment[x86emu::Segment::CS as usize] = hvdef::HvX64SegmentRegister {
                base: u64::from(vector) << 12,
                limit: 0xffff,
                selector: u16::from(vector) << 8,
                attributes: 0x9b,
            };
            registers.rip = 0;
            registers.dirty.set_segments(true);
            registers.dirty.set_instruction_pointer(true);
            self.startup_suspend = false;
        }
        self.nmi_pending |= work.nmi;
        self.extint_pending |= work.extint;

        self.vp.control().request_interrupt_window = 0;
        let control_pending = self.vp.control().inject.is_pending();
        if !control_pending {
            let registers = self.registers();
            let nmi_ready = !registers.interrupt_state.nmi_masked()
                && !registers.interrupt_state.interrupt_shadow();
            if self.nmi_pending && nmi_ready {
                self.inject(InjectEvent::nmi());
                self.nmi_pending = false;
            } else if let Some(vector) = work.interrupt {
                if self.interruptible(vector >> 4) {
                    self.inject(InjectEvent::interrupt(vector));
                    self.apic.acknowledge_interrupt(vector);
                } else {
                    self.vp.control().request_interrupt_window = 1;
                }
            } else if self.extint_pending {
                // The TPR does not mask ExtINT, so any priority above 15 works.
                if self.interruptible(16) {
                    if let Some(vector) = dev.acknowledge_pic_interrupt() {
                        self.inject(InjectEvent::interrupt(vector));
                    }
                    self.extint_pending = false;
                } else {
                    self.vp.control().request_interrupt_window = 1;
                }
            }
        }
        self.vp.control().request_nmi_window = u8::from(self.nmi_pending);
        Ok(!(self.halted || self.startup_suspend))
    }

    fn inject(&mut self, event: InjectEvent) {
        self.vp.control().inject = event;
        self.halted = false;
    }
}

impl virt::Processor for HvProcessor<'_> {
    type StateAccess<'b>
        = &'b mut Self
    where
        Self: 'b;

    fn set_debug_state(
        &mut self,
        _vtl: Vtl,
        _state: Option<&virt::x86::DebugState>,
    ) -> Result<(), Error> {
        Err(Error::NotSupported)
    }

    async fn run_vp(
        &mut self,
        stop: StopVp<'_>,
        dev: &impl CpuIo,
    ) -> Result<Infallible, VpHaltReason> {
        let inner = self.inner;
        assert!(inner.thread.write().replace(Pthread::current()).is_none());
        let _running = RunningGuard(inner);
        loop {
            inner.needs_yield.maybe_yield().await;
            stop.check()?;
            poll_fn(|cx| -> Poll<Result<(), VpHaltReason>> {
                stop.check()?;
                if !inner
                    .waker
                    .read()
                    .as_ref()
                    .is_some_and(|w| w.will_wake(cx.waker()))
                {
                    *inner.waker.write() = Some(cx.waker().clone());
                }
                self.vmtime.cancel_timeout();
                let runnable = self.process_apic(dev)?;
                if self.vmtime.poll_timeout(cx).is_ready() {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                if runnable {
                    Poll::Ready(Ok(()))
                } else {
                    Poll::Pending
                }
            })
            .await?;
            match self.dispatch() {
                Ok(DispatchOutcome::Exit) => self.handle_exit(dev).await?,
                Ok(DispatchOutcome::Cancelled) => {}
                Err(err) => return Err(dev.fatal_error(err.into())),
            }
        }
    }

    fn flush_async_requests(&mut self) {}

    fn access_state(&mut self, vtl: Vtl) -> &mut Self {
        assert_eq!(vtl, Vtl::Vtl0);
        self
    }
}
