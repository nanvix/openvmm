// Copyright(c) The Maintainers of Nanvix.
// Licensed under the MIT License.

//! VPs, and their binding to the thread that runs them.

use crate::Error;
use crate::HvPartitionInner;
use hvdef::Vtl;
use inspect::InspectMut;
use std::convert::Infallible;
use std::sync::Arc;
use virt::StopVp;
use virt::VpHaltReason;
use virt::io::CpuIo;

/// Binds a VP to the thread that runs it.
pub struct HvProcessorBinder {
    /// The VP, which lives as long as its binder, and goes before its partition.
    vp: libhv::Vp,
    partition: Arc<HvPartitionInner>,
}

impl HvProcessorBinder {
    pub(crate) fn new(partition: Arc<HvPartitionInner>, vp: libhv::Vp) -> Self {
        Self { vp, partition }
    }
}

impl virt::BindProcessor for HvProcessorBinder {
    type Processor<'a> = HvProcessor<'a>;
    type Error = Error;

    fn bind(&mut self) -> Result<HvProcessor<'_>, Error> {
        Ok(HvProcessor {
            vp: &mut self.vp,
            partition: &self.partition,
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
        _stop: StopVp<'_>,
        dev: &impl CpuIo,
    ) -> Result<Infallible, VpHaltReason> {
        Err(dev.fatal_error(Error::NotSupported.into()))
    }

    fn flush_async_requests(&mut self) {}

    fn access_state(&mut self, vtl: Vtl) -> &mut Self {
        assert_eq!(vtl, Vtl::Vtl0);
        self
    }
}
