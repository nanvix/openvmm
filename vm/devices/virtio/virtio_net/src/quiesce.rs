// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Input quiesce of the virtio-net queue workers.
//!
//! Quiescing input stops the coordinator and the workers, lets each endpoint
//! queue finish the work it already accepted while it stops admitting new host
//! RX, drains the resulting completions, and restarts the workers. The device
//! latches the input gate, which a reset of the device keeps, and its
//! coordinator re-establishes the gate whenever it starts or restarts the
//! endpoint queues; resuming input releases it. Only devices built with
//! [`NicBuilder::save_restore`](crate::NicBuilder::save_restore) support input
//! quiesce.

use crate::Coordinator;
use crate::Device;
use crate::EndpointQueueState;
use crate::Worker;
use crate::WorkerError;
use anyhow::Context as _;
use pal_async::timer::Instant;
use pal_async::timer::PolledTimer;
use std::future::pending;
use std::task::Poll;
use std::time::Duration;
use task_control::StopTask;

const QUIESCE_TIMEOUT: Duration = Duration::from_secs(5);

/// The disposition of a failed input-quiesce transaction.
#[derive(Debug, thiserror::Error)]
pub enum InputQuiesceError {
    /// Input and workers were restored; the source can retry the checkpoint.
    #[error("virtio-net input quiesce failed; source input was restored: {0:#}")]
    RolledBack(#[source] anyhow::Error),
    /// Device ownership could not be restored; the source must not resume.
    #[error("virtio-net input quiesce failed ({quiesce:#}); rollback failed ({rollback:#})")]
    Terminal {
        #[source]
        quiesce: anyhow::Error,
        rollback: anyhow::Error,
    },
}

#[derive(Debug, thiserror::Error)]
#[error("network endpoint quiesce timed out")]
struct QuiesceTimeout;

impl Device {
    /// Implements `quiesce_input`.
    pub(crate) async fn quiesce_endpoint_input(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(
            self.adapter.save_restore.is_some(),
            "virtio-net input quiesce is unavailable without saved-state configuration"
        );
        anyhow::ensure!(
            !self.lifecycle.input_quiesce_failed,
            "virtio-net input quiesce rollback failed; device cannot continue"
        );
        self.lifecycle.input_quiesced = true;
        match self.quiesce_active_workers(true).await {
            Ok(()) => Ok(()),
            Err(quiesce) => match self.resume_endpoint_input().await {
                Ok(()) => Err(InputQuiesceError::RolledBack(quiesce).into()),
                Err(rollback) => {
                    self.lifecycle.input_quiesce_failed = true;
                    Err(InputQuiesceError::Terminal { quiesce, rollback }.into())
                }
            },
        }
    }

    /// Implements `resume_input`.
    pub(crate) async fn resume_endpoint_input(&mut self) -> anyhow::Result<()> {
        anyhow::ensure!(
            !self.lifecycle.input_quiesce_failed,
            "virtio-net input quiesce rollback failed; device cannot resume"
        );
        // The snapshot boundary also resumes every unit after a failed gate.
        // A successful device-local rollback must not re-admit RX a second time.
        if !self.lifecycle.input_quiesced {
            return Ok(());
        }
        self.resume_quiesced_input().await?;
        self.lifecycle.input_quiesced = false;
        Ok(())
    }

    pub(crate) async fn quiesce_active_workers(&mut self, restart: bool) -> anyhow::Result<()> {
        let deadline = Instant::now() + QUIESCE_TIMEOUT;
        if !self.coordinator.is_running() && self.coordinator.state().is_none() {
            anyhow::ensure!(
                !self
                    .pairs
                    .iter()
                    .any(|pair| matches!(pair, crate::QueuePairState::Active)),
                "active virtio-net coordinator is unavailable"
            );
            return Ok(());
        }
        self.coordinator.stop().await;
        {
            let coordinator = self
                .coordinator
                .state_mut()
                .context("virtio-net coordinator state is unavailable")?;
            coordinator.input_quiesced = self.lifecycle.input_quiesced;
            for worker in &mut coordinator.workers {
                worker.stop().await;
            }
            for worker in &mut coordinator.workers {
                let (queue, state) = worker.get_mut();
                let state =
                    state.context("virtio-net worker state is unavailable during quiesce")?;
                if let Some(queue) = queue.state.as_mut() {
                    state
                        .quiesce_endpoint(queue, deadline)
                        .await
                        .map_err(anyhow::Error::new)?;
                }
            }
            if restart {
                for worker in &mut coordinator.workers {
                    worker.start();
                }
            }
        }
        if restart {
            self.coordinator.start();
        }
        Ok(())
    }

    pub(crate) async fn resume_quiesced_input(&mut self) -> anyhow::Result<()> {
        if !self.coordinator.is_running() && self.coordinator.state().is_none() {
            anyhow::ensure!(
                !self
                    .pairs
                    .iter()
                    .any(|pair| matches!(pair, crate::QueuePairState::Active)),
                "active virtio-net coordinator is unavailable"
            );
            return Ok(());
        }
        self.coordinator.stop().await;
        {
            let coordinator = self
                .coordinator
                .state_mut()
                .context("virtio-net coordinator state is unavailable")?;
            for worker in &mut coordinator.workers {
                worker.stop().await;
            }
            for worker in &mut coordinator.workers {
                let (queue, state) = worker.get_mut();
                let state = state.context("virtio-net worker state is unavailable")?;
                if let Some(queue) = queue.state.as_mut() {
                    state.resume_endpoint(queue)?;
                }
            }
            coordinator.input_quiesced = false;
            for worker in &mut coordinator.workers {
                worker.start();
            }
        }
        self.coordinator.start();
        Ok(())
    }
}

impl Coordinator {
    /// Re-establishes a latched input gate after the endpoint queues restart.
    ///
    /// If the gate cannot be established, waits until the coordinator is
    /// stopped instead of starting the workers.
    pub(crate) async fn establish_input_gate(
        &mut self,
        stop: &mut StopTask<'_>,
    ) -> Result<(), task_control::Cancelled> {
        if self.input_quiesced
            && let Err(err) = stop.until_stopped(self.quiesce_workers()).await?
        {
            tracing::error!(
                error = %err,
                "failed to establish virtio-net input gate"
            );
            stop.until_stopped(pending::<()>()).await?;
        }
        Ok(())
    }

    async fn quiesce_workers(&mut self) -> anyhow::Result<()> {
        let deadline = Instant::now() + QUIESCE_TIMEOUT;
        for worker in &mut self.workers {
            let (queue, state) = worker.get_mut();
            let state = state.context("virtio-net worker state is unavailable")?;
            if let Some(queue) = queue.state.as_mut() {
                state
                    .quiesce_endpoint(queue, deadline)
                    .await
                    .map_err(anyhow::Error::new)?;
            }
        }
        Ok(())
    }
}

impl Worker {
    async fn quiesce_endpoint(
        &mut self,
        queue_state: &mut EndpointQueueState,
        deadline: Instant,
    ) -> Result<(), WorkerError> {
        for _ in 0..=usize::from(self.virtio_state.tx_queue_size) {
            while self.transmit_pending_segments(queue_state)? {}

            self.quiesce_queue(queue_state, deadline).await?;
            self.process_endpoint_rx(queue_state.queue.as_mut())?;
            self.process_endpoint_tx(queue_state.queue.as_mut())?;

            if self.active_state.data.tx_segments.is_empty()
                && self
                    .active_state
                    .pending_tx_packets
                    .iter()
                    .all(Option::is_none)
            {
                let ownership = self.quiesce_queue(queue_state, deadline).await?;
                if ownership.rx_ready != 0 || ownership.tx_ready != 0 {
                    return Err(WorkerError::Endpoint(anyhow::anyhow!(
                        "network endpoint retained completions after quiesce drain"
                    )));
                }
                return Ok(());
            }
        }
        Err(WorkerError::Endpoint(anyhow::anyhow!(
            "network endpoint did not drain within the queue-size bound"
        )))
    }

    async fn quiesce_queue(
        &mut self,
        queue_state: &mut EndpointQueueState,
        deadline: Instant,
    ) -> Result<net_backend::quiesce::QueueQuiesceResult, WorkerError> {
        let mut timer = PolledTimer::new(&self.driver);
        let mut quiesce = queue_state
            .queue
            .quiesce(&mut self.active_state.pending_rx_packets);
        std::future::poll_fn(|cx| {
            if timer.poll_until(cx, deadline).is_ready() {
                return Poll::Ready(Err(anyhow::Error::new(QuiesceTimeout)));
            }
            quiesce.as_mut().poll(cx)
        })
        .await
        .map_err(WorkerError::Endpoint)
    }

    fn resume_endpoint(&mut self, queue_state: &mut EndpointQueueState) -> anyhow::Result<()> {
        // A failed quiesce may still hold completions. Publish them before
        // re-admitting the remaining RX descriptors, never the completed ones.
        self.process_endpoint_rx(queue_state.queue.as_mut())
            .map_err(anyhow::Error::new)?;
        self.process_endpoint_tx(queue_state.queue.as_mut())
            .map_err(anyhow::Error::new)?;
        queue_state.queue.resume()?;
        let count = self
            .active_state
            .pending_rx_packets
            .fill_ready(&mut self.active_state.data.rx_ready);
        queue_state.queue.rx_avail(
            &mut self.active_state.pending_rx_packets,
            &self.active_state.data.rx_ready[..count],
        );
        Ok(())
    }
}
