// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! Kicks: a signal, `SIGRTMIN`, that ends the dispatch of the VP that the signaled thread runs, or
//! its next dispatch if it isn't dispatching (hv's `docs/openvmm-integration.md`, "Threads,
//! dispatch, and kicks"). This is `virt_kvm`'s protocol, over the run page's `immediate_exit`.

// UNSAFETY: Registering the kick signal's handler, which sets an `immediate_exit` that a dispatch
// publishes, and changing the thread's mask for the signal.
#![expect(unsafe_code)]

use crate::Error;
use libhv::DispatchOutcome;
use std::sync::Arc;
use std::sync::OnceLock;
use std::sync::atomic::AtomicU8;
use std::sync::atomic::AtomicUsize;
use std::sync::atomic::Ordering;

/// The thread isn't dispatching.
const IDLE: usize = 0;
/// A kick arrived while the thread wasn't dispatching, so its next dispatch returns at once.
const KICKED: usize = 1;

thread_local! {
    /// The thread's dispatch state: `IDLE`, `KICKED`, or the address of the `immediate_exit` of
    /// the VP that it dispatches.
    static CURRENT: AtomicUsize = const { AtomicUsize::new(IDLE) };
}

/// Sets up the kick signal's handler, once per process.
pub(crate) fn init() -> Result<(), Error> {
    static INIT: OnceLock<Result<(), Arc<std::io::Error>>> = OnceLock::new();
    let init = INIT.get_or_init(|| {
        // SAFETY: The handler only accesses atomics: the thread's state, which needs no lazy
        // initialization that it could interrupt, and the `immediate_exit` that `dispatch`
        // publishes in it.
        let registered = unsafe { signal_hook::low_level::register(libc::SIGRTMIN(), kick) };
        registered.map(drop).map_err(Arc::new)
    });
    init.clone().map_err(Error::KickSignal)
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
        debug_assert_eq!(result, 0, "pthread_sigmask failed");
        result == 0 && libc::sigismember(&old, libc::SIGRTMIN()) == 1
    }
}

/// The kick signal's handler, on the signaled thread.
fn kick() {
    CURRENT.with(|current| {
        // The handler interrupts the thread's other accesses to its state, which needs no
        // compare-and-exchange then.
        match current.load(Ordering::Relaxed) {
            IDLE => current.store(KICKED, Ordering::Relaxed),
            KICKED => {}
            immediate_exit => {
                let immediate_exit = std::ptr::with_exposed_provenance::<AtomicU8>(immediate_exit);
                // SAFETY: `dispatch` publishes the `immediate_exit` of a VP that it borrows, and
                // withdraws it before it returns, so the VP and its run page live.
                unsafe { &*immediate_exit }.store(1, Ordering::Relaxed);
            }
        }
    });
}

/// Withdraws the published `immediate_exit` when the dispatch ends, even if it panics.
struct Dispatching;

impl Drop for Dispatching {
    fn drop(&mut self) {
        CURRENT.with(|current| current.store(IDLE, Ordering::Relaxed));
    }
}

/// Dispatches `vp` on the calling thread. A kick before the dispatch, or during it, makes it
/// return [`DispatchOutcome::Cancelled`]; a kick during an earlier dispatch doesn't.
pub(crate) fn dispatch(vp: &libhv::Vp) -> libhv::Result<DispatchOutcome> {
    let immediate_exit = vp.immediate_exit();
    // hvdrv never clears it. The clear loses only kicks during an earlier dispatch, and the loop
    // has checked since the state that their kickers set first.
    immediate_exit.store(0, Ordering::Relaxed);
    let address = std::ptr::from_ref(immediate_exit).expose_provenance();
    // Release: the clear comes before the handler can see the address.
    if CURRENT.with(|current| current.swap(address, Ordering::Release)) == KICKED {
        immediate_exit.store(1, Ordering::Relaxed);
    }
    let _dispatching = Dispatching;
    vp.dispatch()
}
