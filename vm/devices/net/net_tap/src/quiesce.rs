// Copyright (c) Microsoft Corporation.
// Licensed under the MIT License.

//! Quiesce of a TAP queue.
//!
//! A quiesced queue drops its free RX buffers and stops reading from the TAP
//! interface, finishes writing its pending packet, and reports the
//! completions that it still holds.

use crate::TapQueue;
use anyhow::Context as _;
use net_backend::quiesce::QueueQuiesceResult;
use pal_async::timer::Instant;
use std::task::Poll;
use std::time::Duration;

const QUIESCE_TIMEOUT: Duration = Duration::from_secs(1);

#[derive(Debug, thiserror::Error)]
#[error("TAP transmit queue quiesce timed out; accepted packet ownership is retained")]
pub(crate) struct QuiesceTimeout;

impl TapQueue {
    /// Implements `quiesce`.
    pub(crate) async fn quiesce_queue(&mut self) -> anyhow::Result<QueueQuiesceResult> {
        self.quiesce_queue_until(Instant::now() + QUIESCE_TIMEOUT)
            .await
    }

    async fn quiesce_queue_until(
        &mut self,
        deadline: Instant,
    ) -> anyhow::Result<QueueQuiesceResult> {
        self.input_quiesced = true;
        self.inner.rx_free.clear();
        std::future::poll_fn(|cx| {
            self.poll_pending_tx(cx);
            if self.tx.pending.is_none() || self.tx.error.is_some() {
                Poll::Ready(Ok(()))
            } else if self.quiesce_timer.poll_until(cx, deadline).is_ready() {
                Poll::Ready(Err(QuiesceTimeout))
            } else {
                Poll::Pending
            }
        })
        .await?;
        if let Some(error) = &self.tx.error {
            return Err(anyhow::Error::new(error.clone()))
                .context("failed to quiesce TAP transmit queue");
        }
        Ok(QueueQuiesceResult {
            rx_ready: self.inner.rx_ready.len(),
            tx_ready: self.tx.ready.len(),
        })
    }
}

#[cfg(test)]
mod tests;
