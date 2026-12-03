// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! VPs, their binding to the thread that runs them, and their run loop.

#[cfg(test)]
mod tests;

use crate::Error;
use crate::HvPartitionInner;
use crate::kick;
use hvdef::Vtl;
use inspect::InspectMut;
use libhv::DispatchOutcome;
use pal::unix::pthread::Pthread;
use parking_lot::RwLock;
use std::convert::Infallible;
use std::future::poll_fn;
use std::io;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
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
            unkicked: AtomicBool::new(false),
            send,
        }
    }

    /// Asks the VP to scan for work before its next dispatch, such as an interrupt that the APIC
    /// holds, and wakes its task, whose `VpWaker` kicks the VP. Any thread may call it.
    #[expect(dead_code, reason = "the APIC will call it")]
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
    /// The VP, which lives as long as its binder, and goes before its partition.
    vp: libhv::Vp,
    partition: Arc<HvPartitionInner>,
    inner: Arc<HvVpInner>,
}

impl HvProcessorBinder {
    pub(crate) fn new(
        partition: Arc<HvPartitionInner>,
        inner: Arc<HvVpInner>,
        vp: libhv::Vp,
    ) -> Self {
        Self {
            vp,
            partition,
            inner,
        }
    }
}

impl virt::BindProcessor for HvProcessorBinder {
    type Processor<'a> = HvProcessor<'a>;
    type Error = Error;

    fn bind(&mut self) -> Result<HvProcessor<'_>, Error> {
        Ok(HvProcessor {
            vp: &mut self.vp,
            partition: &self.partition,
            inner: &self.inner,
        })
    }
}

/// A VP bound to the current thread.
#[derive(InspectMut)]
pub struct HvProcessor<'a> {
    #[inspect(skip)]
    pub(crate) vp: &'a mut libhv::Vp,
    #[inspect(skip)]
    pub(crate) partition: &'a HvPartitionInner,
    #[inspect(skip)]
    pub(crate) inner: &'a HvVpInner,
}

impl HvProcessor<'_> {
    pub(crate) fn vp_index(&self) -> VpIndex {
        VpIndex::new(self.vp.index().0)
    }

    /// Prepares the VP's next dispatch, such as with an event from the APIC, and says whether to
    /// dispatch: `Ready(Ok(()))` dispatches the VP; `Pending` waits for a wake, as a halted VP
    /// does, after arranging one, with `cx` for a timer; and an error halts the VP.
    /// `scan_requested` says whether [`HvVpInner::wake`] asked for a scan since the last one.
    fn scan(
        &mut self,
        _dev: &impl CpuIo,
        _cx: &mut Context<'_>,
        _scan_requested: bool,
    ) -> Poll<Result<(), VpHaltReason>> {
        Poll::Ready(Ok(()))
    }

    /// The base of the APIC's page while the APIC decodes xAPIC MMIO, whose accesses the
    /// instruction emulator then hands to [`Self::apic_read`] and [`Self::apic_write`].
    pub(crate) fn apic_base(&self) -> Option<u64> {
        None
    }

    /// Reads the APIC's page at `address`.
    pub(crate) fn apic_read(&mut self, _dev: &impl CpuIo, _address: u64, _data: &mut [u8]) {
        unreachable!("the APIC has no page")
    }

    /// Writes the APIC's page at `address`.
    pub(crate) fn apic_write(&mut self, _dev: &impl CpuIo, _address: u64, _data: &[u8]) {
        unreachable!("the APIC has no page")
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
        let _running = Running::new(inner);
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
                self.scan(dev, cx, scan_requested)
            })
            .await?;
            match kick::dispatch(self.vp) {
                Ok(DispatchOutcome::Exit) => self.handle_exit(dev).await?,
                Ok(DispatchOutcome::Cancelled) => {}
                Err(error) => return Err(dev.fatal_error(Error::Hv(error).into())),
            }
        }
    }

    fn flush_async_requests(&mut self) {}

    fn access_state(&mut self, vtl: Vtl) -> &mut Self {
        assert_eq!(vtl, Vtl::Vtl0);
        self
    }
}
