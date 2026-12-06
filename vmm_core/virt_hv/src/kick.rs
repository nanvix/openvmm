// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! Kicks: a signal, `SIGRTMIN`, that ends the dispatch of the VP that the signaled thread runs, or
//! its next dispatch if it isn't dispatching (hv's `docs/openvmm-integration.md`, "Threads,
//! dispatch, and kicks"). This is `virt_kvm`'s protocol, over the run page's `immediate_exit`. A
//! yield request sends it only to a thread that dispatches its VP, or is about to
//! (`HvVpInner::request_yield`): any other thread finds the request before it dispatches.

// UNSAFETY: Registering the kick signal's handler, which sets an `immediate_exit` that a dispatch
// publishes, and changing the thread's mask for the signal.
#![expect(unsafe_code)]

use crate::Error;
use libhv::DispatchOutcome;
use pal::unix::pthread::Pthread;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::AtomicPtr;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::Ordering;

/// Where a kick lands while the thread isn't dispatching, for its next dispatch to find. Kicks
/// that follow it set it too, which nothing reads.
static KICKED: AtomicU8 = AtomicU8::new(0);

thread_local! {
    /// The flag that a kick sets on this thread: none while the thread doesn't dispatch, [`KICKED`]
    /// once a kick came then, or the `immediate_exit` of the VP that the thread dispatches.
    static CURRENT: AtomicPtr<AtomicU8> = const { AtomicPtr::new(std::ptr::null_mut()) };
}

/// The pointer that stands for [`KICKED`] in [`CURRENT`].
fn kicked() -> *mut AtomicU8 {
    std::ptr::from_ref(&KICKED).cast_mut()
}

/// Sets up the kick signal's handler, once per process.
pub(crate) fn init() -> Result<(), Error> {
    static INIT: OnceLock<Result<(), Arc<std::io::Error>>> = OnceLock::new();
    let init = INIT.get_or_init(|| {
        // SAFETY: The handler only accesses atomics: the thread's state, which needs no lazy
        // initialization that it could interrupt, and the flag that the state names.
        let registered = unsafe { signal_hook::low_level::register(libc::SIGRTMIN(), kick) };
        registered.map(drop).map_err(Arc::new)
    });
    init.clone().map_err(Error::KickSignal)
}

/// Sends the kick signal to `thread`.
pub(crate) fn send(thread: Pthread) -> std::io::Result<()> {
    thread.signal(libc::SIGRTMIN())
}

/// Unblocks the kick signal on the calling thread, which may have inherited a mask that blocks
/// it, so that a kick would stay pending and never end a dispatch. Returns whether the signal was
/// blocked, for [`block`].
pub(crate) fn unblock() -> bool {
    mask(libc::SIG_UNBLOCK)
}

/// Blocks the kick signal on the calling thread.
pub(crate) fn block() {
    mask(libc::SIG_BLOCK);
}

/// Changes the calling thread's mask for the kick signal as `how` says, and returns whether the
/// signal was blocked before.
fn mask(how: libc::c_int) -> bool {
    // SAFETY: Zeros are an empty `sigset_t`, and the calls only access the sets that they're
    // given.
    unsafe {
        let mut set: libc::sigset_t = std::mem::zeroed();
        let mut old: libc::sigset_t = std::mem::zeroed();
        libc::sigemptyset(&mut set);
        libc::sigaddset(&mut set, libc::SIGRTMIN());
        // It fails only for an invalid `how`.
        let result = libc::pthread_sigmask(how, &set, &mut old);
        assert_eq!(result, 0, "pthread_sigmask failed");
        libc::sigismember(&old, libc::SIGRTMIN()) == 1
    }
}

/// The kick signal's handler, on the signaled thread.
fn kick() {
    CURRENT.with(|current| {
        // The handler interrupts the thread's other accesses to its state, which needs no
        // compare-and-exchange then.
        let flag = current.load(Ordering::Relaxed);
        if flag.is_null() {
            current.store(kicked(), Ordering::Relaxed);
        } else {
            // SAFETY: The flag is `KICKED`, a static, or the `immediate_exit` that `dispatch`
            // publishes while it borrows the VP, and withdraws before it returns, so it's live.
            unsafe { &*flag }.store(1, Ordering::Relaxed);
        }
    });
}

/// Withdraws the published `immediate_exit` when the dispatch ends, even if it panics.
struct Dispatching;

impl Drop for Dispatching {
    fn drop(&mut self) {
        CURRENT.with(|current| current.store(std::ptr::null_mut(), Ordering::Relaxed));
    }
}

/// Dispatches `vp` on the calling thread. A kick before the dispatch, or during it, makes it
/// return [`DispatchOutcome::Cancelled`]; a kick during an earlier dispatch doesn't.
pub(crate) fn dispatch(vp: &libhv::Vp) -> libhv::Result<DispatchOutcome> {
    let immediate_exit = vp.immediate_exit();
    // hvdrv never clears it. The clear loses only kicks during an earlier dispatch, and the loop
    // has checked since the state that their kickers set first.
    immediate_exit.store(0, Ordering::Relaxed);
    let flag = std::ptr::from_ref(immediate_exit).cast_mut();
    // Release: the clear comes before the handler can see the flag.
    if CURRENT.with(|current| current.swap(flag, Ordering::Release)) == kicked() {
        immediate_exit.store(1, Ordering::Relaxed);
    }
    let _dispatching = Dispatching;
    vp.dispatch()
}
