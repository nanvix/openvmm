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
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::task::Context;
use std::task::Poll;
use std::task::Waker;
use virt::NeedsYield;
use virt::StopVp;
use virt::VpHaltReason;
use virt::io::CpuIo;

/// What other threads reach of a VP: they end its dispatch, and wake its task.
pub(crate) struct HvVpInner {
    needs_yield: NeedsYield,
    /// The thread in `run_vp`, which kicks signal.
    thread: RwLock<Option<Pthread>>,
    /// The waker of the task in `run_vp`.
    waker: RwLock<Option<Waker>>,
    /// Whether [`Self::wake`] asked for a scan since the last one.
    scan: AtomicBool,
}

impl HvVpInner {
    pub(crate) fn new() -> Self {
        Self {
            needs_yield: NeedsYield::new(),
            thread: RwLock::new(None),
            waker: RwLock::new(None),
            scan: AtomicBool::new(false),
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
        if self.needs_yield.request_yield() {
            // `Running` clears the record under the write lock before `run_vp` returns, so the
            // thread is in `run_vp`, and alive, while this holds the read lock: the signal can't
            // fail but for a broken invariant.
            if let Some(thread) = *self.thread.read() {
                if thread != Pthread::current() {
                    let signaled = thread.signal(libc::SIGRTMIN());
                    if let Err(error) = &signaled {
                        let error = error as &dyn std::error::Error;
                        tracing::error!(error, "failed to kick the VP's thread");
                    }
                    debug_assert!(signaled.is_ok(), "failed to kick the VP's thread");
                }
            }
        }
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
