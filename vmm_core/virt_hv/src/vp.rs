// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! VPs, their binding to the thread that runs them, and their run loop.

#[cfg(test)]
mod tests;

use crate::Error;
use crate::HvPartitionInner;
use crate::apic::ApicState;
use crate::apic::PicPorts;
use crate::kick;
use hvdef::Vtl;
use inspect::InspectMut;
use libhv::DispatchOutcome;
use pal::unix::pthread::Pthread;
use parking_lot::Mutex;
use parking_lot::MutexGuard;
use parking_lot::RwLock;
use std::convert::Infallible;
use std::future::poll_fn;
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Waker;
use virt::NeedsYield;
use virt::StopVp;
use virt::VpHaltReason;
use virt::VpIndex;
use virt::io::CpuIo;

/// How many times a kick tries to send its signal while the kernel can't queue it (`EAGAIN`).
const KICK_ATTEMPTS: usize = 8;

/// What other threads reach of a VP: they end its dispatch, and wake its task.
pub(crate) struct HvVpInner {
    needs_yield: NeedsYield,
    /// The thread in `run_vp`, which the kick signal targets.
    thread: RwLock<Option<Pthread>>,
    /// The waker of the task in `run_vp`.
    waker: RwLock<Option<Waker>>,
    /// Whether [`Self::wake`] asked for a scan since the last one.
    scan: AtomicBool,
    /// Stage B: whether the PIC raised its interrupt for the VP, through LINT0, since the last
    /// scan, which then asks hv for the interrupt window.
    pub(crate) pic: AtomicBool,
    /// Whether a yield request's kick didn't reach the thread, which `needs_yield` doesn't tell
    /// once it holds the request: the next request kicks again.
    unkicked: AtomicBool,
    /// Sends the kick signal to a thread: [`kick::send`], or a test's.
    send: fn(Pthread) -> io::Result<()>,
}

impl HvVpInner {
    pub(crate) fn new() -> Self {
        Self::with_send(kick::send)
    }

    fn with_send(send: fn(Pthread) -> io::Result<()>) -> Self {
        Self {
            needs_yield: NeedsYield::new(),
            thread: RwLock::new(None),
            waker: RwLock::new(None),
            scan: AtomicBool::new(false),
            pic: AtomicBool::new(false),
            unkicked: AtomicBool::new(false),
            send,
        }
    }

    /// Asks the VP to scan for work before its next dispatch, such as an interrupt that the APIC
    /// holds, and wakes its task, whose `VpWaker` kicks the VP. Any thread may call it.
    pub(crate) fn wake(&self) {
        // The task stores its waker before it takes the flag, and the waker's lock orders the two
        // sides: either the task takes the flag, or this finds its waker.
        self.scan.store(true, Ordering::Release);
        // Woken without the lock, which the waker's own work then can't wait for.
        let waker = self.waker.read().clone();
        if let Some(waker) = waker {
            waker.wake();
        }
    }

    /// Ends the VP's dispatch soon, or its next one, so that its task yields:
    /// `Partition::request_yield`.
    pub(crate) fn request_yield(&self) {
        if self.needs_yield.request_yield() || self.unkicked.load(Ordering::Acquire) {
            self.kick();
        }
    }

    /// Sends the kick signal to the thread in `run_vp`, unless it's the calling thread.
    fn kick(&self) {
        // `Running` clears the record under the write lock before `run_vp` returns, so the
        // thread is in `run_vp`, and alive, while this holds the read lock.
        let thread = self.thread.read();
        let Some(target) = *thread else {
            return;
        };
        if target == Pthread::current() {
            return;
        }
        for attempt in 1..=KICK_ATTEMPTS {
            match (self.send)(target) {
                Ok(()) => {
                    self.unkicked.store(false, Ordering::Release);
                    return;
                }
                // The kernel couldn't queue a real-time signal: its queue limit or its memory
                // ran out for now.
                Err(error) if error.raw_os_error() == Some(libc::EAGAIN) => {
                    if attempt < KICK_ATTEMPTS {
                        std::thread::yield_now();
                    }
                }
                // The thread lives and the signal is valid, so no other error can happen; a VP
                // that no kick reaches could run on indefinitely, so fail fast.
                Err(error) => panic!("failed to kick the VP's thread: {error}"),
            }
        }
        self.unkicked.store(true, Ordering::Release);
        tracing::warn!("failed to kick the VP's thread, for now: the next yield request retries");
    }
}

/// Binds a VP to the thread that runs it.
pub struct HvProcessorBinder {
    vp: Arc<Mutex<libhv::Vp>>,
    partition: Arc<HvPartitionInner>,
    inner: Arc<HvVpInner>,
    apic: ApicState,
}

impl HvProcessorBinder {
    pub(crate) fn new(
        partition: Arc<HvPartitionInner>,
        inner: Arc<HvVpInner>,
        vp: Arc<Mutex<libhv::Vp>>,
        apic: ApicState,
    ) -> Self {
        Self {
            vp,
            partition,
            inner,
            apic,
        }
    }

    /// Binding lasts for the VP thread's lifetime, including stops. Borrow the run page only for
    /// the duration of a run or state access, so the partition can use the idle BSP's registers.
    pub(crate) fn access(&mut self) -> VpAccess<'_> {
        VpAccess {
            vp: self.vp.lock(),
            partition: &self.partition,
            inner: &self.inner,
            apic: &mut self.apic,
        }
    }
}

impl virt::BindProcessor for HvProcessorBinder {
    type Processor<'a> = HvProcessor<'a>;
    type Error = Error;

    fn bind(&mut self) -> Result<HvProcessor<'_>, Error> {
        Ok(HvProcessor(self))
    }
}

/// A VP bound to the current thread.
#[derive(InspectMut)]
pub struct HvProcessor<'a>(#[inspect(skip)] &'a mut HvProcessorBinder);

/// Exclusive access to a VP and its run page.
pub struct VpAccess<'a> {
    pub(crate) vp: MutexGuard<'a, libhv::Vp>,
    pub(crate) partition: &'a HvPartitionInner,
    pub(crate) inner: &'a HvVpInner,
    pub(crate) apic: &'a mut ApicState,
}

impl VpAccess<'_> {
    pub(crate) fn vp_index(&self) -> VpIndex {
        VpIndex::new(self.vp.index().0)
    }
}

/// Records the thread that runs the VP, for kicks, with the kick signal unblocked, until `run_vp`
/// ends.
struct Running<'a> {
    inner: &'a HvVpInner,
    /// Whether the thread blocked the kick signal before, as it does again after.
    blocked: bool,
}

impl<'a> Running<'a> {
    fn new(inner: &'a HvVpInner) -> Self {
        let blocked = kick::unblock();
        *inner.thread.write() = Some(Pthread::current());
        Self { inner, blocked }
    }
}

impl Drop for Running<'_> {
    fn drop(&mut self) {
        *self.inner.thread.write() = None;
        // The waker, vmm_core's `VpWaker`, holds the partition, which holds the waker here: drop
        // it, so that they don't keep each other alive.
        *self.inner.waker.write() = None;
        if self.blocked {
            kick::block();
        }
    }
}

impl virt::Processor for HvProcessor<'_> {
    type StateAccess<'b>
        = VpAccess<'b>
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
        self.0.access().run_vp(stop, dev).await
    }

    // A save calls this first. hv refuses INIT's state only where the backend has a bug, for which
    // the scan before the next dispatch would stop the VP too.
    fn flush_async_requests(&mut self) {
        let flushed = self.0.access().flush_apic();
        flushed.expect("hv takes INIT's state");
    }

    fn access_state(&mut self, vtl: Vtl) -> VpAccess<'_> {
        assert_eq!(vtl, Vtl::Vtl0);
        self.0.access()
    }
}

impl VpAccess<'_> {
    async fn run_vp(
        &mut self,
        stop: StopVp<'_>,
        dev: &impl CpuIo,
    ) -> Result<Infallible, VpHaltReason> {
        let inner = self.inner;
        let _running = Running::new(inner);
        let partition = self.partition;
        let pic_ports = PicPorts {
            dev,
            pics: &partition.pics,
        };
        let mut last_waker: Option<Waker> = None;
        loop {
            inner.needs_yield.maybe_yield().await;
            poll_fn(|cx| {
                stop.check()?;
                // Stored before the scan takes the flag, so that a wake after the scan finds it.
                if !last_waker.as_ref().is_some_and(|w| cx.waker().will_wake(w)) {
                    last_waker = Some(cx.waker().clone());
                    inner.waker.write().clone_from(&last_waker);
                }
                let scan_requested = inner.scan.swap(false, Ordering::Acquire);
                self.scan(&pic_ports, cx, scan_requested)
            })
            .await?;
            if self.end_dropped_pic_interrupt(&pic_ports).await {
                continue;
            }
            match kick::dispatch(&self.vp) {
                Ok(DispatchOutcome::Exit) => self.handle_exit(&pic_ports).await?,
                Ok(DispatchOutcome::Cancelled) => {}
                Err(error) => return Err(dev.fatal_error(Error::Hv(error).into())),
            }
        }
    }
}
